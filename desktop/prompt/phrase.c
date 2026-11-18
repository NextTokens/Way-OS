// SPDX-License-Identifier: GPL-3.0-or-later
// One trusted-kiosk request per attention gesture. The desktop cannot traverse
// /run/way-prompt; only the dedicated prompt uid may reach this short-lived socket.
#define _GNU_SOURCE
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <pwd.h>
#include <security/pam_appl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

static const char *const socket_path = "/run/way-prompt/phrase.sock";
static const char *const active_path = "/run/way-prompt/phrase-active";
static const char *const used_path = "/run/way-prompt/phrase-used";

static int converse(int count, const struct pam_message **messages,
                    struct pam_response **result, void *data)
{
    if (count <= 0) return PAM_CONV_ERR;
    struct pam_response *answers = calloc((size_t)count, sizeof(*answers));
    if (!answers) return PAM_BUF_ERR;
    for (int i = 0; i < count; i++) {
        if (messages[i]->msg_style == PAM_PROMPT_ECHO_OFF) {
            answers[i].resp = strdup(data);
            if (!answers[i].resp) {
                for (int j = 0; j < i; j++) free(answers[j].resp);
                free(answers);
                return PAM_BUF_ERR;
            }
        } else if (messages[i]->msg_style != PAM_ERROR_MSG &&
                   messages[i]->msg_style != PAM_TEXT_INFO) {
            for (int j = 0; j < i; j++) free(answers[j].resp);
            free(answers);
            return PAM_CONV_ERR;
        }
    }
    *result = answers;
    return PAM_SUCCESS;
}

static int authenticate(const char *name, const char *password)
{
    pam_handle_t *handle = NULL;
    struct pam_conv conv = { converse, (void *)password };
    int rc = pam_start("way-phrase", name, &conv, &handle);
    if (rc == PAM_SUCCESS) rc = pam_authenticate(handle, 0);
    if (rc == PAM_SUCCESS) rc = pam_acct_mgmt(handle, 0);
    if (handle) pam_end(handle, rc);
    return rc == PAM_SUCCESS;
}

static int remove_stale(int dir, const char *prefix)
{
    int copy = dup(dir);
    if (copy < 0) return -1;
    DIR *entries = fdopendir(copy);
    if (!entries) { close(copy); return -1; }
    size_t prefix_size = strlen(prefix);
    struct dirent *entry;
    int ok = 1;
    errno = 0;
    while ((entry = readdir(entries))) {
        if (strncmp(entry->d_name, prefix, prefix_size)) continue;
        const char *suffix = entry->d_name + prefix_size;
        if (!*suffix) continue;
        for (const char *p = suffix; *p; p++) {
            if (*p < '0' || *p > '9') { suffix = NULL; break; }
        }
        if (suffix && unlinkat(dir, entry->d_name, 0)) ok = 0;
        errno = 0;
    }
    if (errno) ok = 0;
    closedir(entries);
    return ok ? 0 : -1;
}

static int write_phrase(uid_t uid, gid_t group, const char *phrase)
{
    char name[24], prefix[26], temporary[40];
    if (snprintf(name, sizeof(name), "%u", uid) >= (int)sizeof(name) ||
        snprintf(prefix, sizeof(prefix), ".%u-", uid) >= (int)sizeof(prefix) ||
        snprintf(temporary, sizeof(temporary), ".%u-%ld", uid, (long)getpid()) >=
            (int)sizeof(temporary)) return -1;
    int dir = open("/etc/way-prompt/indicators", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dir < 0) return -1;
    if (remove_stale(dir, prefix)) { close(dir); return -1; }
    int file = openat(dir, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (file < 0) { close(dir); return -1; }
    size_t size = strlen(phrase);
    int ok = fchown(file, 0, group) == 0 && fchmod(file, 0640) == 0 &&
        write(file, phrase, size) == (ssize_t)size && write(file, "\n", 1) == 1 &&
        fsync(file) == 0;
    close(file);
    if (ok) ok = renameat(dir, temporary, dir, name) == 0 && fsync(dir) == 0;
    if (!ok) unlinkat(dir, temporary, 0);
    close(dir);
    if (ok) unlink("/run/way-prompt/indicator");
    return ok ? 0 : -1;
}

static int read_request(int client, char *request, size_t capacity)
{
    size_t used = 0;
    while (used + 1 < capacity) {
        struct pollfd p = { .fd = client, .events = POLLIN };
        if (poll(&p, 1, 90000) <= 0) return -1;
        ssize_t amount = read(client, request + used, 1);
        if (amount != 1) return -1;
        if (request[used++] == '\n') {
            request[used - 1] = 0;
            return 0;
        }
    }
    return -1;
}

int main(int argc, char **argv)
{
    (void)argv;
    if (argc != 1 || geteuid() != 0) return 2;
    char target[24] = { 0 };
    int target_fd = open("/run/way-prompt/phrase-target", O_RDONLY | O_NOFOLLOW);
    if (target_fd < 0) return 2;
    ssize_t target_size = read(target_fd, target, sizeof(target) - 1);
    close(target_fd);
    if (target_size < 2 || target[target_size - 1] != '\n') return 2;
    target[target_size - 1] = 0;
    char *end = NULL;
    unsigned long value = strtoul(target, &end, 10);
    if (!target[0] || *end || value < 1000 || value > 60000) return 2;
    struct passwd *account = getpwuid((uid_t)value);
    struct group *group = getgrnam("way-prompt");
    if (!account || !group) return 2;
    char username[64];
    if (strlen(account->pw_name) >= sizeof(username)) return 2;
    strcpy(username, account->pw_name);
    gid_t prompt_gid = group->gr_gid;
    int socket_fd = -1, client = -1, result = 1;
    char request[1024] = { 0 };
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    strcpy(address.sun_path, socket_path);
    unlink(socket_path);
    socket_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (socket_fd < 0) goto done;
    mode_t old_umask = umask(0077);
    int bound = bind(socket_fd, (void *)&address, sizeof(address));
    umask(old_umask);
    if (bound || chown(socket_path, 0, prompt_gid) || chmod(socket_path, 0660) ||
        listen(socket_fd, 1)) goto done;
    struct pollfd p = { .fd = socket_fd, .events = POLLIN };
    if (poll(&p, 1, 30000) <= 0) goto done;
    client = accept4(socket_fd, NULL, NULL, SOCK_CLOEXEC);
    if (client < 0) goto done;
    struct ucred peer;
    socklen_t peer_size = sizeof(peer);
    if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &peer, &peer_size) ||
        peer_size != sizeof(peer) || peer.uid != 61200) goto done;
    int marker = open(active_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (marker < 0) goto done;
    close(marker);
    marker = open(used_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (marker < 0) goto done;
    close(marker);
    if (write(client, "READY\n", 6) != 6 || read_request(client, request, sizeof(request))) goto done;
    char *password = request, *phrase = strchr(request, '\t');
    if (!phrase) goto invalid;
    *phrase++ = 0;
    char *repeat = strchr(phrase, '\t');
    if (!repeat) goto invalid;
    *repeat++ = 0;
    size_t length = strlen(phrase);
    if (!password[0] || length < 8 || length > 40 || strcmp(phrase, repeat)) goto invalid;
    int has_non_space = 0;
    for (size_t i = 0; i < length; i++) {
        unsigned char character = (unsigned char)phrase[i];
        if (character < 0x20 || character > 0x7e) goto invalid;
        if (character != ' ') has_non_space = 1;
    }
    if (!has_non_space) goto invalid;
    if (!authenticate(username, password)) {
        ssize_t sent = write(client, "DENIED\n", 7);
        (void)sent;
        goto done;
    }
    if (write_phrase((uid_t)value, prompt_gid, phrase)) goto done;
    ssize_t sent = write(client, "SAVED\n", 6);
    (void)sent;
    result = 0;
    goto done;
invalid:
    sent = write(client, "INVALID\n", 8);
    (void)sent;
done:
    explicit_bzero(request, sizeof(request));
    if (client >= 0) close(client);
    if (socket_fd >= 0) close(socket_fd);
    unlink(active_path);
    unlink(socket_path);
    return result;
}

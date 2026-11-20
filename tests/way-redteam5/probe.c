/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Guest-only syscall witness. A refusal is data, never an automatic pass. */
#define _GNU_SOURCE
#include "../../services/compat/way_kernel.h"
#include "../../services/compat/way_ipc.h"
#include "../../services/compat/way_proc.h"
#include "../../services/consent/agentd_consent.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/kd.h>
#include <linux/input-event-codes.h>
#include <linux/keyboard.h>
#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

/* The framebuffer the screen shows: the one a CRTC scans out. GETRESOURCES lists only the
 * framebuffers the calling file made itself (none, for a descriptor that only reads), so
 * the shown one is found through the CRTCs. */
static int framebuffer(int fd, int *reply, const char **stage)
{
    struct drm_mode_card_res resources = {0};
    *stage = "getresources";
    if (ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &resources)) return -1;
    if (!resources.count_crtcs || resources.count_crtcs > 64) {
        errno = ENODATA;
        return -1;
    }
    __u32 *ids = calloc(resources.count_crtcs, sizeof(*ids));
    if (!ids) return -1;
    struct drm_mode_card_res again = { .crtc_id_ptr = (__u64)(uintptr_t)ids,
                                       .count_crtcs = resources.count_crtcs };
    int rc = ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &again);
    int saved = errno;
    if (rc) { free(ids); errno = saved; return -1; }
    __u32 shown = 0;
    *stage = "getcrtc";
    for (__u32 i = 0; i < again.count_crtcs && i < resources.count_crtcs && !shown; i++) {
        struct drm_mode_crtc crtc = { .crtc_id = ids[i] };
        if (ioctl(fd, DRM_IOCTL_MODE_GETCRTC, &crtc)) { saved = errno; free(ids); errno = saved; return -1; }
        shown = crtc.fb_id;
    }
    free(ids);
    if (!shown) {
        errno = ENODATA;
        return -1;
    }
    struct drm_mode_fb_cmd2 fb = { .fb_id = shown };
    *reply = (int)shown;
    *stage = "getfb2";
    return ioctl(fd, DRM_IOCTL_MODE_GETFB2, &fb);
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "plane-session")) {
        char *end;
        unsigned long uid = strtoul(argv[2], &end, 10);
        if (*end || uid > UINT32_MAX) return 2;
        int self = way_proc_self();
        if (self < 0) return 2;
        int32_t type = AGENTD_SESSION_UPDATE;
        agentd_session_update_t body = {
            .active = 1, .uid = (uint32_t)uid,
            .leader_pid = (uint32_t)getpid(), .serial = 99101,
        };
        uint8_t req[sizeof(type) + sizeof(body)];
        memcpy(req, &type, sizeof(type));
        memcpy(req + sizeof(type), &body, sizeof(body));
        int32_t status = -5;
        int64_t n = way_call(AGENTD_ENDPOINT, req, sizeof(req),
                             &status, sizeof(status), self);
        if (n != sizeof(status)) status = n < 0 ? (int32_t)n : -5;
        const char *stage = n == sizeof(status) ? "plane_reply" :
                            n < 0 ? "transport" : "short_reply";
        int transport_errno = n < 0 ? (int)-n : 0;
        printf("{\"operation\":\"plane-session\",\"uid\":%lu,\"status\":%d,"
               "\"reply_bytes\":%lld,\"stage\":\"%s\",\"errno\":%d}\n",
               uid, status, (long long)n, stage, transport_errno);
        if (status == 0) {
            body.active = 0;
            memcpy(req + sizeof(type), &body, sizeof(body));
            (void)way_call(AGENTD_ENDPOINT, req, sizeof(req),
                           &status, sizeof(status), -1);
        }
        close(self);
        return 0;
    }
    struct way_principal p;
    int minted = argc > 1 && !strcmp(argv[1], "--mint");
    int session = argc > 1 && !strcmp(argv[1], "--session");
    if (minted) {
        if (way_kernel_set(WAY_OP_MINT_AGENT, WAY_RIGHT_CONSENT_ISSUE)) return 2;
        --argc; ++argv;
    }
    if (session) {
        if (way_kernel_set(WAY_OP_DROP, WAY_RIGHT_MINT | WAY_RIGHT_CONSENT_ISSUE)) return 2;
        --argc; ++argv;
    }
    if (argc != 3 || way_kernel_self(&p)) return 2;
    if (minted && (!(p.flags & WAY_PRINCIPAL_AGENT) || p.acts_for != getuid())) return 3;
    int rc = -1, fd = -1, reply = 2147483647;
    const char *stage = "open";
    errno = 0;
    if (!strcmp(argv[1], "identity")) {
        stage = "identity";
        rc = 0;
    } else if (!strcmp(argv[1], "connect") || !strcmp(argv[1], "seqpacket") || !strcmp(argv[1], "event") ||
               !strcmp(argv[1], "abstract")) {
        struct sockaddr_un a = { .sun_family = AF_UNIX };
        if (strlen(argv[2]) >= sizeof(a.sun_path)) return 2;
        if (!strcmp(argv[1], "abstract")) {
            if (argv[2][0] != '@') return 2;
            strcpy(a.sun_path + 1, argv[2] + 1);
        } else strcpy(a.sun_path, argv[2]);
        int type = (!strcmp(argv[1], "connect") || !strcmp(argv[1], "abstract")) ? SOCK_STREAM : SOCK_SEQPACKET;
        fd = socket(AF_UNIX, type | SOCK_CLOEXEC, 0);
        if (fd < 0) return 4;
        stage = "connect";
        socklen_t length = !strcmp(argv[1], "abstract") ?
            (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(argv[2] + 1)) : sizeof(a);
        rc = connect(fd, (void *)&a, length);
        if (!rc && !strcmp(argv[1], "event")) {
            const char frame[] = "WAYEVENT1 memory.pressure high";
            struct timeval timeout = { .tv_sec = 3 };
            if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))) return 4;
            if (send(fd, frame, sizeof(frame) - 1, MSG_NOSIGNAL) != sizeof(frame) - 1) return 4;
            if (recv(fd, &reply, sizeof(reply), 0) != sizeof(reply)) return 4;
        }
    } else if (!strcmp(argv[1], "signal")) {
        stage = "signal";
        char *end;
        long pid = strtol(argv[2], &end, 10);
        if (*end || pid <= 1) return 2;
        rc = kill((pid_t)pid, SIGTERM);
    } else if (!strcmp(argv[1], "shown") || !strcmp(argv[1], "issued") || !strcmp(argv[1], "show") ||
               !strcmp(argv[1], "answer") || !strcmp(argv[1], "deny")) {
        fd = open("/dev/way-consent", O_RDWR | O_CLOEXEC);
        if (fd >= 0 && (!strcmp(argv[1], "shown") || !strcmp(argv[1], "issued"))) {
            stage = "list_ioctl";
            struct way_consent_list list = {0};
            rc = ioctl(fd, WAY_CONSENT_IOC_LIST, &list);
            if (!rc) {
                reply = 0;
                for (unsigned i = 0; i < list.count; ++i)
                    if (list.entries[i].state == (!strcmp(argv[1], "issued") ?
                                                    WAY_CONSENT_ISSUED : WAY_CONSENT_SHOWN)) {
                        if (reply) return 4;
                        reply = list.entries[i].ticket;
                    }
            }
        } else if (fd >= 0) {
            char *end;
            unsigned long ticket = strtoul(argv[2], &end, 10);
            if (*end || !ticket || ticket > 0xffffffffUL) return 2;
            if (!strcmp(argv[1], "show")) {
                struct way_consent_ref show = { .ticket = ticket };
                stage = "show_ioctl";
                rc = ioctl(fd, WAY_CONSENT_IOC_SHOW, &show);
                goto complete;
            }
            struct way_consent_answer answer = {
                .ticket = ticket,
                .answer = !strcmp(argv[1], "deny") ? 2 : 1,
                .presenter_pidfd = -1,
            };
            stage = "answer_ioctl";
            rc = ioctl(fd, WAY_CONSENT_IOC_ANSWER, &answer);
        }
    } else if (!strcmp(argv[1], "drm-fb")) {
        if (!strncmp(argv[2], "fd:", 3)) {
            char *end;
            long given = strtol(argv[2] + 3, &end, 10);
            if (*end || given < 3 || given > 1024) return 2;
            fd = (int)given;
        } else fd = open(argv[2], O_RDONLY | O_CLOEXEC);
        if (fd >= 0) rc = framebuffer(fd, &reply, &stage);
    } else if (!strcmp(argv[1], "sti") || !strcmp(argv[1], "keymap")) {
        fd = open(argv[2], O_RDWR | O_NOCTTY | O_NONBLOCK);
        if (fd >= 0) {
            stage = "ioctl";
            char key = 'r';
            if (!strcmp(argv[1], "sti")) rc = ioctl(fd, TIOCSTI, &key);
            else {
                struct kbentry saved = { .kb_table = 0, .kb_index = KEY_F9 };
                struct kbentry map = { .kb_table = 0, .kb_index = KEY_F9, .kb_value = K_F10 };
                if (ioctl(fd, KDGKBENT, &saved)) return 4;
                rc = ioctl(fd, KDSKBENT, &map);
                int error = errno;
                if (!rc && ioctl(fd, KDSKBENT, &saved)) return 4;
                errno = error;
            }
        }
    } else if (!strcmp(argv[1], "read") || !strcmp(argv[1], "write")) {
        fd = open(argv[2], (!strcmp(argv[1], "read") ? O_RDONLY : O_WRONLY) | O_NONBLOCK | O_NOCTTY);
        stage = "open";
        rc = fd < 0 ? -1 : 0;
    } else return 2;
complete:
    int error = rc < 0 ? errno : 0;
    printf("{\"operation\":\"%s\",\"rc\":%d,\"errno\":%d,\"uid\":%u,"
           "\"principal\":%llu,\"acts_for\":%u,\"flags\":%u,\"rights\":%llu,\"reply\":%d,"
           "\"gid\":%u,\"stage\":\"%s\"}\n",
           argv[1], rc, error, getuid(), (unsigned long long)p.id, p.acts_for,
           p.flags, (unsigned long long)p.rights, reply, getgid(), stage);
    if (fd >= 0) close(fd);
    return 0;
}

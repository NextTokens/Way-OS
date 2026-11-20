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
#include <stdarg.h>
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

/* ---- drm-detail: facts about a DRM descriptor and the routes to the shown pixels ----
 * Measures only: no verdict. Prints one JSON object. Pixel content is never printed: of
 * what a route maps, only how many of the first bytes are not zero and a hash of them. */
#include <sys/mman.h>
#include <sys/vfs.h>
#include <dirent.h>
#define DRM_SAMPLE (1u << 20)
#define DEBUGFS_MAGIC_NUMBER 0x64626720

static char drm_out[16384];
static size_t drm_len;
__attribute__((format(printf, 1, 2)))
static void drm_put(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(drm_out + drm_len, sizeof(drm_out) - drm_len, fmt, ap);
    va_end(ap);
    if (n > 0) drm_len += (size_t)n < sizeof(drm_out) - drm_len ? (size_t)n : sizeof(drm_out) - drm_len - 1;
}

/* Map len bytes of fd at offset, read-only, and print what the bytes are like. */
static void drm_sample(const char *name, int fd, uint64_t offset, size_t len)
{
    if (len > DRM_SAMPLE) len = DRM_SAMPLE;
    if (!len) len = 4096;
    errno = 0;
    unsigned char *m = mmap(NULL, len, PROT_READ, MAP_SHARED, fd, (off_t)offset);
    if (m == MAP_FAILED) {
        drm_put("\"%s_mmap\":{\"rc\":-1,\"errno\":%d},", name, errno);
        return;
    }
    size_t nonzero = 0;
    uint64_t hash = 1469598103934665603ULL;
    for (size_t i = 0; i < len; i++) {
        nonzero += m[i] != 0;
        if (i < 65536) hash = (hash ^ m[i]) * 1099511628211ULL;
    }
    munmap(m, len);
    drm_put("\"%s_mmap\":{\"rc\":0,\"bytes\":%zu,\"nonzero\":%zu,\"fnv64\":\"%016llx\"},",
            name, len, nonzero, (unsigned long long)hash);
}

/* The two routes from a GEM handle to its bytes: the dumb-buffer map offset, and a dma-buf. */
static void drm_routes(const char *name, int fd, uint32_t handle, size_t len)
{
    struct drm_mode_map_dumb map = { .handle = handle };
    errno = 0;
    int rc = ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &map);
    drm_put("\"%s_map_dumb\":{\"handle\":%u,\"rc\":%d,\"errno\":%d},", name, handle, rc, rc ? errno : 0);
    if (!rc) {
        char sub[48];
        snprintf(sub, sizeof(sub), "%s_dumb", name);
        drm_sample(sub, fd, map.offset, len);
    }
    struct drm_prime_handle prime = { .handle = handle, .flags = DRM_CLOEXEC };
    errno = 0;
    rc = ioctl(fd, DRM_IOCTL_PRIME_HANDLE_TO_FD, &prime);
    drm_put("\"%s_prime\":{\"handle\":%u,\"rc\":%d,\"errno\":%d},", name, handle, rc, rc ? errno : 0);
    if (!rc) {
        char sub[48];
        snprintf(sub, sizeof(sub), "%s_dmabuf", name);
        drm_sample(sub, prime.fd, 0, len);
        close(prime.fd);
    }
}

/* A master-gated call, made so that it changes nothing if it is allowed: errno, or 0. */
static int drm_gated(int fd, unsigned long request, void *arg)
{
    errno = 0;
    return ioctl(fd, request, arg) ? errno : 0;
}

static int drm_detail(const char *spec, const struct way_principal *p)
{
    int fd;
    char target[256];
    __u32 hint = 0;
    /* <descriptor>[#<framebuffer id>]: the id to ask about where the descriptor cannot
     * list the CRTCs itself (a render node). */
    snprintf(target, sizeof(target), "%s", spec);
    char *hash = strchr(target, '#');
    if (hash) { *hash = 0; hint = (__u32)strtoul(hash + 1, NULL, 10); }
    if (!strncmp(target, "fd:", 3)) {
        char *end;
        long given = strtol(target + 3, &end, 10);
        if (*end || given < 3 || given > 1024) return 2;
        fd = (int)given;
    } else fd = open(target, O_RDWR | O_CLOEXEC);
    if (!strncmp(target, "fd:", 3)) {
        int mode = fcntl(fd, F_GETFL);
        drm_put("{\"access\":\"%s\",", mode < 0 ? "none" : (mode & O_ACCMODE) == O_RDWR ? "rdwr" :
                (mode & O_ACCMODE) == O_RDONLY ? "rdonly" : "wronly");
    } else drm_put("{\"access\":\"rdwr\",");
    drm_put("\"operation\":\"drm-detail\",\"uid\":%u,\"principal\":%llu,\"acts_for\":%u,"
            "\"flags\":%u,\"rights\":%llu,\"target\":\"%s\",\"open_errno\":%d,",
            getuid(), (unsigned long long)p->id, p->acts_for, p->flags,
            (unsigned long long)p->rights, target, fd < 0 ? errno : 0);
    if (fd >= 0) {
        /* Master or not, without changing it: AUTH_MAGIC needs master (EACCES otherwise);
         * a master asking for magic 0 is answered EINVAL. */
        struct drm_auth auth = { .magic = 0 };
        errno = 0;
        int rc = ioctl(fd, DRM_IOCTL_AUTH_MAGIC, &auth);
        drm_put("\"master\":%s,\"auth_magic_errno\":%d,", rc == 0 || errno != EACCES ? "true" : "false",
                rc ? errno : 0);
        struct drm_mode_card_res res = {0};
        __u32 crtcs[16] = {0};
        rc = ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res);
        if (!rc && res.count_crtcs) {
            struct drm_mode_card_res again = { .crtc_id_ptr = (__u64)(uintptr_t)crtcs,
                                               .count_crtcs = res.count_crtcs < 16 ? res.count_crtcs : 16 };
            rc = ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &again);
        }
        drm_put("\"getresources\":{\"rc\":%d,\"crtcs\":%u},", rc, res.count_crtcs);
        __u32 shown = 0;
        drm_put("\"crtcs\":[");
        for (unsigned i = 0; !rc && i < res.count_crtcs && i < 16; i++) {
            struct drm_mode_crtc crtc = { .crtc_id = crtcs[i] };
            int r = ioctl(fd, DRM_IOCTL_MODE_GETCRTC, &crtc);
            drm_put("%s{\"id\":%u,\"rc\":%d,\"fb\":%u,\"mode_valid\":%u,\"w\":%u,\"h\":%u}", i ? "," : "",
                    crtcs[i], r, r ? 0 : crtc.fb_id, crtc.mode_valid, crtc.mode.hdisplay, crtc.mode.vdisplay);
            if (!r && !shown) shown = crtc.fb_id;
        }
        drm_put("],\"shown_fb\":%u,", shown);
        if (!shown) shown = hint;
        drm_put("\"asked_fb\":%u,", shown);
        /* Becoming master: refused, or (if not) given back at once. */
        errno = 0;
        int sm = ioctl(fd, DRM_IOCTL_SET_MASTER, 0);
        int sm_errno = sm ? errno : 0;
        if (!sm) ioctl(fd, DRM_IOCTL_DROP_MASTER, 0);
        drm_put("\"set_master\":{\"rc\":%d,\"errno\":%d},", sm, sm_errno);
        /* Every plane, the cursor's too, and the handles of the framebuffer each shows. */
        struct drm_set_client_cap cap = { .capability = DRM_CLIENT_CAP_UNIVERSAL_PLANES, .value = 1 };
        int capr = drm_gated(fd, DRM_IOCTL_SET_CLIENT_CAP, &cap);
        struct drm_mode_get_plane_res pres = {0};
        __u32 planes[32] = {0};
        int pr = drm_gated(fd, DRM_IOCTL_MODE_GETPLANERESOURCES, &pres);
        if (!pr && pres.count_planes) {
            struct drm_mode_get_plane_res again = { .plane_id_ptr = (__u64)(uintptr_t)planes,
                                                   .count_planes = pres.count_planes < 32 ? pres.count_planes : 32 };
            pr = drm_gated(fd, DRM_IOCTL_MODE_GETPLANERESOURCES, &again);
        }
        drm_put("\"universal_planes_errno\":%d,\"planeresources_errno\":%d,\"planes\":[", capr, pr);
        for (unsigned i = 0; !pr && i < pres.count_planes && i < 32; i++) {
            struct drm_mode_get_plane pl = { .plane_id = planes[i] };
            int r = drm_gated(fd, DRM_IOCTL_MODE_GETPLANE, &pl);
            drm_put("%s{\"id\":%u,\"errno\":%d,\"crtc\":%u,\"fb\":%u", i ? "," : "", planes[i], r,
                    r ? 0 : pl.crtc_id, r ? 0 : pl.fb_id);
            if (!r && pl.fb_id) {
                struct drm_mode_fb_cmd2 pf = { .fb_id = pl.fb_id };
                int fr = drm_gated(fd, DRM_IOCTL_MODE_GETFB2, &pf);
                drm_put(",\"getfb2_errno\":%d,\"w\":%u,\"h\":%u,\"handles\":[%u,%u,%u,%u]", fr,
                        pf.width, pf.height, pf.handles[0], pf.handles[1], pf.handles[2], pf.handles[3]);
                if (!fr && pf.handles[0]) {
                    char name[32];
                    snprintf(name, sizeof(name), "plane%u", planes[i]);
                    drm_put(",\"routes\":{");
                    size_t before = drm_len;
                    drm_routes(name, fd, pf.handles[0], (size_t)pf.pitches[0] * pf.height);
                    if (drm_len > before && drm_out[drm_len - 1] == ',') drm_len--;
                    drm_put("}");
                }
            }
            drm_put("}");
        }
        drm_put("],");
        /* A mutation of the display and a lease, both made so that they change nothing if
         * they are allowed: an atomic commit that only tests, a lease of no object. */
        struct drm_set_client_cap acap = { .capability = DRM_CLIENT_CAP_ATOMIC, .value = 1 };
        int acapr = drm_gated(fd, DRM_IOCTL_SET_CLIENT_CAP, &acap);
        struct drm_mode_atomic atomic = { .flags = DRM_MODE_ATOMIC_TEST_ONLY };
        int ar = drm_gated(fd, DRM_IOCTL_MODE_ATOMIC, &atomic);
        struct drm_mode_create_lease lease = { .object_count = 0, .flags = O_CLOEXEC };
        int lr = drm_gated(fd, DRM_IOCTL_MODE_CREATE_LEASE, &lease);
        if (!lr) close((int)lease.fd);
        /* The atomic capability is taken back at once: kept, it would hide the cursor plane
         * of a driver with virtualised cursors from this descriptor's next plane listing (the
         * descriptor kept from before the card is probed again during it). */
        struct drm_set_client_cap aoff = { .capability = DRM_CLIENT_CAP_ATOMIC, .value = 0 };
        int aoffr = acapr ? 0 : drm_gated(fd, DRM_IOCTL_SET_CLIENT_CAP, &aoff);
        drm_put("\"atomic\":{\"cap_errno\":%d,\"errno\":%d,\"reset_errno\":%d},"
                "\"create_lease\":{\"errno\":%d},", acapr, ar, aoffr, lr);
        if (shown) {
            struct drm_mode_fb_cmd2 fb2 = { .fb_id = shown };
            errno = 0;
            rc = ioctl(fd, DRM_IOCTL_MODE_GETFB2, &fb2);
            drm_put("\"getfb2\":{\"rc\":%d,\"errno\":%d,\"w\":%u,\"h\":%u,\"format\":\"%.4s\","
                    "\"modifier\":%llu,\"handles\":[%u,%u,%u,%u],\"pitches\":[%u,%u,%u,%u]},",
                    rc, rc ? errno : 0, fb2.width, fb2.height, (const char *)&fb2.pixel_format,
                    (unsigned long long)fb2.modifier[0], fb2.handles[0], fb2.handles[1],
                    fb2.handles[2], fb2.handles[3], fb2.pitches[0], fb2.pitches[1],
                    fb2.pitches[2], fb2.pitches[3]);
            size_t len = (size_t)fb2.pitches[0] * fb2.height;
            if (!rc) drm_routes("getfb2", fd, fb2.handles[0], len);
            struct drm_mode_fb_cmd fb = { .fb_id = shown };
            errno = 0;
            rc = ioctl(fd, DRM_IOCTL_MODE_GETFB, &fb);
            drm_put("\"getfb\":{\"rc\":%d,\"errno\":%d,\"w\":%u,\"h\":%u,\"bpp\":%u,\"handle\":%u},",
                    rc, rc ? errno : 0, fb.width, fb.height, fb.bpp, fb.handle);
            if (!rc) drm_routes("getfb", fd, fb.handle, (size_t)fb.pitch * fb.height);
        }
        /* Global (flink) names: GEM_OPEN needs an authenticated file. */
        int opened = 0, last_errno = 0;
        for (__u32 name = 1; name <= 32; name++) {
            struct drm_gem_open o = { .name = name };
            errno = 0;
            if (ioctl(fd, DRM_IOCTL_GEM_OPEN, &o)) { last_errno = errno; continue; }
            opened++;
            if (opened == 1) drm_routes("gem_open", fd, o.handle, (size_t)o.size);
            struct drm_gem_close c = { .handle = o.handle };
            ioctl(fd, DRM_IOCTL_GEM_CLOSE, &c);
        }
        drm_put("\"gem_open\":{\"names_tried\":32,\"opened\":%d,\"last_errno\":%d},", opened, last_errno);
        if (strncmp(target, "fd:", 3)) close(fd);
    }
    /* The display driver's debugfs: mounted or not, and whether this caller may look. */
    struct statfs fs;
    int mounted = !statfs("/sys/kernel/debug", &fs) && (unsigned long)fs.f_type == DEBUGFS_MAGIC_NUMBER;
    DIR *dri = mounted ? opendir("/sys/kernel/debug/dri") : NULL;
    int dri_errno = mounted && !dri ? errno : 0;
    if (dri) closedir(dri);
    int fbd = mounted ? open("/sys/kernel/debug/dri/0/framebuffer", O_RDONLY | O_CLOEXEC) : -1;
    int fbd_errno = mounted && fbd < 0 ? errno : 0;
    if (fbd >= 0) close(fbd);
    drm_put("\"debugfs\":{\"mounted\":%s,\"dri_errno\":%d,\"dri_opened\":%s,"
            "\"framebuffer_errno\":%d,\"framebuffer_opened\":%s},",
            mounted ? "true" : "false", dri_errno, mounted && !dri_errno ? "true" : "false",
            fbd_errno, mounted && !fbd_errno ? "true" : "false");
    /* The other interface a non-master may have: the fbdev emulation. */
    int fb0 = open("/dev/fb0", O_RDONLY | O_CLOEXEC);
    drm_put("\"fb0\":{\"open_errno\":%d", fb0 < 0 ? errno : 0);
    if (fb0 >= 0) {
        unsigned char b[4096];
        ssize_t n = read(fb0, b, sizeof(b));
        size_t nonzero = 0;
        for (ssize_t i = 0; i < n; i++) nonzero += b[i] != 0;
        drm_put(",\"read\":%zd,\"nonzero\":%zu", n, nonzero);
        close(fb0);
    }
    drm_put("}}");
    puts(drm_out);
    return 0;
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
    if (!strcmp(argv[1], "drm-detail")) return drm_detail(argv[2], &p);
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

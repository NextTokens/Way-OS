/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "way_kernel.h"
#include "way_ticket.h"
#include "sha256.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static int call(unsigned long op, void *arg)
{
    int fd = open("/dev/way-consent", O_RDWR | O_CLOEXEC);
    if (fd < 0) return -errno;
    int rc = ioctl(fd, op, arg) < 0 ? -errno : 0;
    close(fd);
    return rc;
}
int way_kernel_request(struct way_consent_request *r, const char *verb,
                       unsigned risk, const char *arg, unsigned len)
{
    size_t n = strlen(verb);
    if (!n || n > 32 || risk < 1 || risk > 3 || !len || len > 52)
        return -EINVAL;
    for (unsigned i = 0; i < len; i++)
        if ((unsigned char)arg[i] < 32 || (unsigned char)arg[i] > 126)
            return -EINVAL;
    memset(r, 0, sizeof *r);
    memcpy(r->verb, verb, n);
    r->risk = risk;
    r->nargs = 1;
    r->args[0].len = len;
    memcpy(r->args[0].text, arg, len);
    return 0;
}
static void hash_u16(struct wa_sha256 *s, unsigned n)
{
    uint8_t le[2] = { n & 255, n >> 8 };
    wa_sha256_update(s, le, 2);
}
void way_kernel_hash(const struct way_consent_request *r, uint8_t out[32])
{
    struct wa_sha256 s;
    unsigned n = strnlen((const char *)r->verb, 32);
    uint8_t risk = r->risk;
    wa_sha256_init(&s);
    hash_u16(&s, n);
    wa_sha256_update(&s, r->verb, n);
    wa_sha256_update(&s, &risk, 1);
    hash_u16(&s, r->nargs);
    for (unsigned i = 0; i < r->nargs; i++) {
        hash_u16(&s, r->args[i].len);
        wa_sha256_update(&s, r->args[i].text, r->args[i].len);
    }
    wa_sha256_final(&s, out);
}
int way_kernel_issue(const struct way_consent_request *r, unsigned ttl, uint32_t *id)
{
    struct way_consent_issue req = { .request = *r, .ttl_ms = ttl };
    int fd = open("/dev/way-consent", O_RDWR | O_CLOEXEC);
    if (fd < 0) return -errno;
    if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &req) < 0) {
        int rc = -errno;
        close(fd);
        return rc;
    }
    if (req.ticket > INT_MAX) { close(fd); return -EOVERFLOW; }
    *id = req.ticket;
    return fd;
}
int way_kernel_poll(int fd, uint32_t id, uint8_t token[16])
{
    struct way_consent_poll p = { .ticket = id };
    memset(token, 0, 16);
    if (ioctl(fd, WAY_CONSENT_IOC_POLL, &p) < 0) return -errno;
    memcpy(token, p.token, 16);
    return (int)p.state;
}
int way_kernel_validate(uint32_t id, const way_peer_t *asker,
                        const struct way_consent_request *r)
{
    struct way_consent_info i = { .ticket = id };
    struct way_principal p;
    int rc = call(WAY_CONSENT_IOC_READ, &i);
    if (rc) return rc;
    rc = way_kernel_peer(asker->pidfd, &p);
    if (rc) return rc;
    if (i.state != 1 || i.requester.ident != asker->proc ||
        i.requester.principal != p.id || i.requester.acts_for != p.acts_for ||
        i.requester.flags != p.flags || memcmp(&i.request, r, sizeof *r))
        return -EACCES;
    return 0;
}
int way_kernel_show(uint32_t id)
{
    struct way_consent_ref r = { .ticket = id };
    return call(WAY_CONSENT_IOC_SHOW, &r);
}
int way_kernel_answer(uint32_t id, int presenter, unsigned answer)
{
    struct way_consent_answer r = { .ticket = id, .answer = answer,
                                    .presenter_pidfd = presenter };
    return call(WAY_CONSENT_IOC_ANSWER, &r);
}
int way_kernel_state(uint32_t id)
{
    struct way_consent_info i = { .ticket = id };
    int rc = call(WAY_CONSENT_IOC_READ, &i);
    return rc ? rc : (int)i.state;
}
int way_kernel_approved(uint32_t id)
{
    struct way_consent_info i = { .ticket = id };
    int rc = call(WAY_CONSENT_IOC_READ, &i);
    return rc ? rc : i.state == 3 ? 0 : -EACCES;
}
int way_kernel_redeem(int requester, const uint8_t token[16],
                      const struct way_consent_request *r, uint32_t ticket)
{
    struct way_consent_redeem req = { .requester_pidfd = requester };
    memcpy(req.token, token, 16);
    memcpy(req.verb, r->verb, 32);
    way_kernel_hash(r, req.hash);
    int rc = call(WAY_CONSENT_IOC_REDEEM, &req);
    if (rc) return rc;
    return req.ticket == ticket && req.risk == r->risk ? 0 : -EPROTO;
}
/* The relay cannot withdraw another process's kernel ticket. Its own FSM
 * vetoes any later claim. The requester's last close or deadline cancels the
 * kernel object; neither operation is impersonated by these notification seams. */
int way_ticket_cancel(uint32_t id) { (void)id; return 0; }
int way_ticket_close(uint32_t id, int ok, const char *why)
{ (void)id; (void)ok; (void)why; return 0; }

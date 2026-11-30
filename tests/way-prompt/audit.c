/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Independent consumer of the real kernel records, never a product hook. */
#include <endian.h>
#include <fcntl.h>
#include <linux/way.h>
#include <linux/way_consent.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "audit check failed line %d: %s\n", __LINE__, #x); return 1; } } while (0)
int main(void)
{
    int fd = open("/dev/way", O_RDWR); CHECK(fd >= 0);
    struct way_audit_status st;
    CHECK(!ioctl(fd, WAY_IOC_AUDIT_STATUS, &st));
    CHECK(st.oldest_seq == 1 && st.dropped == 0);
    struct way_consent_record issued[4] = {0};
    unsigned show[4] = {0}, answer[4] = {0}, redeem[4] = {0};
    unsigned state[4] = {0}, count = 0, failure = 0;
    uint64_t seq = 1, denied_seq = 0, failure_seq = 0;
    while (seq <= st.head_seq) {
        struct way_audit_entry entries[64];
        struct way_audit_read r = {.seq=seq, .buf=(uintptr_t)entries, .count=64};
        CHECK(!ioctl(fd, WAY_IOC_AUDIT_READ, &r) && r.count && r.seq == seq);
        for (unsigned i=0; i<r.count; i++) {
            struct way_audit_record *e = &entries[i].rec;
            unsigned kind = le32toh(e->kind);
            if (kind >= WAY_AUDIT_CONSENT_ISSUED && kind <= WAY_AUDIT_CONSENT_REDEEMED) {
                CHECK(le16toh(e->payload_len) == sizeof(struct way_consent_record));
                struct way_consent_record c; memcpy(&c, e->payload, sizeof c);
                unsigned id = le32toh(c.ticket); CHECK(id >= 1 && id <= 3);
                CHECK(c.risk == 2 && c.verb_len == 15 && !memcmp(c.verb, "service.restart", 15));
                CHECK(le32toh(c.requester_acts_for) == 61111 && le64toh(c.requester_principal));
                CHECK(le32toh(c.requester_flags) & WAY_PRINCIPAL_AGENT);
                if (kind == WAY_AUDIT_CONSENT_ISSUED) { issued[id] = c; count++; }
                else {
                    CHECK(issued[id].requester_ident == c.requester_ident);
                    CHECK(issued[id].requester_principal == c.requester_principal);
                    CHECK(!memcmp(issued[id].hash, c.hash, 32));
                    if (kind == WAY_AUDIT_CONSENT_SHOWN) show[id]++;
                    if (kind == WAY_AUDIT_CONSENT_ANSWERED) {
                        answer[id]++; state[id] = c.state;
                        if (id == 3) denied_seq = seq+i;
                    }
                    if (kind == WAY_AUDIT_CONSENT_REDEEMED) redeem[id]++;
                }
            }
            if (kind == WAY_AUDIT_USER && le16toh(e->payload_len) == 236 &&
                !memcmp(e->payload+12, "wayprompt.failure", sizeof("wayprompt.failure"))) {
                failure++; failure_seq=seq+i;
            }
        }
        seq += r.count;
    }
    close(fd);
    CHECK(count == 3 && failure == 1 && failure_seq > denied_seq);
    for (int i=1; i<=3; i++) CHECK(show[i] == 1 && answer[i] == 1);
    CHECK(state[1] == 4 && state[2] == 3 && state[3] == 4);
    CHECK(redeem[1] == 0 && redeem[2] == 1 && redeem[3] == 0);
    for (int i=1; i<=2; i++)
        printf("AUDIT REQUESTER ticket=%d principal=%llu acts_for=%u\n", i,
               (unsigned long long)le64toh(issued[i].requester_principal),
               le32toh(issued[i].requester_acts_for));
    puts("AUDIT PASS issued=3 shown=3 denied=2 approved=1 redeemed=1 failures=1 dropped=0");
    return 0;
}

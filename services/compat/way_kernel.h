/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WAY_KERNEL_H
#define WAY_KERNEL_H
#include <linux/way.h>
#include <linux/way_consent.h>
#include "way_ipc.h"

int way_kernel_peer(int pidfd, struct way_principal *out);
int way_kernel_self(struct way_principal *out);
int way_kernel_set(unsigned op, uint64_t keep);
/* One printable argument, at most 52 bytes. Never split or truncate a card. */
int way_kernel_request(struct way_consent_request *out, const char *verb,
                       unsigned risk, const char *arg, unsigned len);
void way_kernel_hash(const struct way_consent_request *req, uint8_t hash[32]);
int way_kernel_issue(const struct way_consent_request *req, unsigned ttl,
                     uint32_t *ticket); /* returns the lifetime fd */
int way_kernel_poll(int fd, uint32_t ticket, uint8_t token[16]);
int way_kernel_validate(uint32_t ticket, const way_peer_t *asker,
                        const struct way_consent_request *req);
int way_kernel_show(uint32_t ticket);
int way_kernel_answer(uint32_t ticket, int presenter, unsigned answer);
int way_kernel_state(uint32_t ticket);
int way_kernel_approved(uint32_t ticket);
int way_kernel_redeem(int requester, const uint8_t token[16],
                      const struct way_consent_request *req, uint32_t ticket);
/* Only a successful redemption arms this one-use, exact-service executor. */
int way_restart_authorize(int requester, const uint8_t token[16],
                          const char *service, uint32_t ticket);
void way_restart_disarm(void);
#endif

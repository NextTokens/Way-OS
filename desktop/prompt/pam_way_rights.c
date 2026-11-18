/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Keep only the rights needed to request consent and mint a user agent. */
#define _GNU_SOURCE
#include <security/pam_modules.h>
#include <linux/lsm.h>
#include <linux/way.h>
#include <pwd.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

PAM_EXTERN int pam_sm_open_session(pam_handle_t *pamh, int flags,
                                    int argc, const char **argv)
{
    const char *name;
    struct passwd account, *found = NULL;
    char buffer[16384];
    struct {
        struct lsm_ctx ctx;
        struct way_op op;
    } request = {
        .ctx = { .id = LSM_ID_WAY, .ctx_len = sizeof(struct way_op) },
        .op = { .op = WAY_OP_DROP,
                .rights = WAY_RIGHT_MINT | WAY_RIGHT_CONSENT_ISSUE },
    };
    (void)flags;
    (void)argc;
    (void)argv;

    if (pam_get_user(pamh, &name, NULL) != PAM_SUCCESS || !name ||
        getpwnam_r(name, &account, buffer, sizeof(buffer), &found) || !found)
        return PAM_SESSION_ERR;
    if (found->pw_uid < 1000 || found->pw_uid > 60000)
        return PAM_SUCCESS;
    /* The image keeps a distribution recovery kernel without the Way LSM. */
    if (access("/dev/way-consent", F_OK) != 0)
        return PAM_SUCCESS;
    request.ctx.len = sizeof(request);
    if (syscall(__NR_lsm_set_self_attr, LSM_ATTR_CURRENT, &request,
                sizeof(request), 0) != 0)
        return PAM_SESSION_ERR;
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_close_session(pam_handle_t *pamh, int flags,
                                     int argc, const char **argv)
{
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}

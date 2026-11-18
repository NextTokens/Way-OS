/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Cage 0.2.1 always calls this wlroots entry point when X support is built in.
 * A null result is nonfatal to Cage and prevents wlroots from allocating any
 * X listener, including its abstract socket. The fixed kiosk command loads
 * this interposer before Cage and does not accept a caller-supplied setting.
 */
#include <stdbool.h>

__attribute__((visibility("default"))) void *
wlr_xwayland_create(void *display, void *compositor, bool lazy)
{
    (void)display;
    (void)compositor;
    (void)lazy;
    return 0;
}

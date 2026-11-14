/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WA_DUMP_H
#define WA_DUMP_H

struct wa_view;

/* Print every record of the view, one line each, oldest first. */
void wa_dump(const struct wa_view *view);

#endif /* WA_DUMP_H */

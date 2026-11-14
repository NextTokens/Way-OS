/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "../../services/compat/way_audit.h"
int main(void)
{
    return way_audit_emit(1, 2, "wayprompt.failure",
        "prompt session unavailable or lost; approval refused") > 0 ? 0 : 1;
}

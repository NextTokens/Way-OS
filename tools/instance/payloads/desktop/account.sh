# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY. Sourced by the desktop layer (this folder) and the payloads on it (way-desktop,
# way-prompt, way-sak: their build.sh copies it) from the payload
# disk: the base the instance is made from and its desktop account, by the base's own name, so no
# payload names an account. Sets
#   WAY_DIST      the base named by .way-base (tools/instance/run-instance.sh writes it)
#   WAY_USER      the account named by .way-base
#   WAY_UID       its uid, WAY_RUNTIME its runtime directory, WAY_BUS its session bus address
#   WAY_GDM_CONF  the file Debian's GDM reads
[ -f /way/payload/.way-base ] || { echo "WAY-ACCOUNT FAILED no base record" >&2; exit 1; }
unset WL_INSTANCE_DIST WL_INSTANCE_USER
. /way/payload/.way-base
[ "${WL_INSTANCE_DIST:-}" = debian ] || { echo "WAY-ACCOUNT FAILED unsupported base" >&2; exit 1; }
WAY_DIST=debian
WAY_USER=${WL_INSTANCE_USER:-}
[ -n "$WAY_USER" ] || { echo "WAY-ACCOUNT FAILED no desktop account for the base $WAY_DIST" >&2; exit 1; }
WAY_UID=$(id -u "$WAY_USER")
[ -n "$WAY_USER" ] && [ "$WAY_UID" -ge 1000 ] && [ "$WAY_UID" -le 60000 ] || {
    echo "WAY-ACCOUNT FAILED no desktop account for the base $WAY_DIST" >&2
    exit 1
}
WAY_RUNTIME=/run/user/$WAY_UID
WAY_BUS=unix:path=$WAY_RUNTIME/bus
WAY_GDM_CONF=/etc/gdm3/daemon.conf

# way_overview: whether the account's Shell shows the Overview (true or false), as the Shell's
# own D-Bus property OverviewActive reports it (the same on Shell 48 and 50).
way_overview() {
    runuser -u "$WAY_USER" -- env XDG_RUNTIME_DIR="$WAY_RUNTIME" DBUS_SESSION_BUS_ADDRESS="$WAY_BUS" \
        gdbus call --session --dest org.gnome.Shell --object-path /org/gnome/Shell \
        --method org.freedesktop.DBus.Properties.Get org.gnome.Shell OverviewActive |
        sed -n 's/^(<\(true\|false\)>,)$/\1/p'
}
# way_leave_overview: hides the Overview through that property and waits until the Shell says
# it is hidden (its animation ended); fails when the Shell does not.
way_leave_overview() {
    [ "$(way_overview)" != false ] || return 0
    runuser -u "$WAY_USER" -- env XDG_RUNTIME_DIR="$WAY_RUNTIME" DBUS_SESSION_BUS_ADDRESS="$WAY_BUS" \
        gdbus call --session --dest org.gnome.Shell --object-path /org/gnome/Shell \
        --method org.freedesktop.DBus.Properties.Set org.gnome.Shell OverviewActive '<false>' \
        > /dev/null || return 1
    _n=0
    until [ "$(way_overview)" = false ]; do
        _n=$((_n + 1)); [ "$_n" -lt 100 ] || return 1
        sleep .05
    done
}

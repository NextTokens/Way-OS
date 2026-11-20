# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY. Sourced by the desktop layer (this folder) and the payloads on it (way-desktop,
# way-prompt, way-sak: their build.sh copies it) from the payload
# disk: the base the instance is made from and its desktop account, by the base's own name, so no
# payload names an account. Sets
#   WAY_DIST      the base: what .way-base names (tools/instance/run-instance.sh writes it on a
#                 payload disk of every base but the default), else the default base, ubuntu
#   WAY_USER      the account: .way-base's WL_INSTANCE_USER, else the default user of the base's
#                 own cloud-init configuration (the account cloud-init made on the first boot)
#   WAY_UID       its uid, WAY_RUNTIME its runtime directory, WAY_BUS its session bus address
#   WAY_GDM_CONF  the file the base's login manager reads (Debian's GDM: daemon.conf; Ubuntu's
#                 patched GDM: custom.conf)
WAY_DIST=ubuntu
WL_INSTANCE_USER=
if [ -f /way/payload/.way-base ]; then
    . /way/payload/.way-base
    WAY_DIST=$WL_INSTANCE_DIST
fi
WAY_USER=${WL_INSTANCE_USER:-$(python3 -c 'import yaml
print(yaml.safe_load(open("/etc/cloud/cloud.cfg"))["system_info"]["default_user"]["name"])')}
WAY_UID=$(id -u "$WAY_USER")
[ -n "$WAY_USER" ] && [ "$WAY_UID" -ge 1000 ] && [ "$WAY_UID" -le 60000 ] || {
    echo "WAY-ACCOUNT FAILED no desktop account for the base $WAY_DIST" >&2
    exit 1
}
WAY_RUNTIME=/run/user/$WAY_UID
WAY_BUS=unix:path=$WAY_RUNTIME/bus
case "$WAY_DIST" in
debian) WAY_GDM_CONF=/etc/gdm3/daemon.conf ;;
*) WAY_GDM_CONF=/etc/gdm3/custom.conf ;;
esac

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

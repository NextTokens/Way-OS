#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reusable signed-installer Layer 1 Debian 13 builder preparation and verification helpers.

Reuses unmodified tools/instance/guest/{way-payload,way-payload.service,way-modules.service,
itables.sh}, tools/instance/base.sh, tools/instance/debian/{image.env,archive-pins,
apt-snapshot.sh,keyring.py}, tools/guest/handover.c, tools/builder_guest.py,
tools/builder-guest.sh, image/guest/scheduler.sh, tools/readback.py, and
tools/signed-installer/readback_check.py without modifying the default cloud builder path.
Never reads /etc/shadow or /etc/gshadow and never accesses or recovers prior passwords.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any
import uuid

_HERE = Path(__file__).resolve().parent
_TOOLS_DIR = _HERE.parent
for _p in (str(_TOOLS_DIR), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import iso as iso_mod  # noqa: E402
import readback  # noqa: E402
import readback_check as rb_mod  # noqa: E402

SCHEMA_VERSION = 1
PREPARED_RECORD_KIND = 'prepared-freshroot-builder-intermediate'
PRISTINE_RECORD_KIND = rb_mod.PRISTINE_RECORD_KIND

TRACKED_GUEST_FILES = (
    'way-payload',
    'way-payload.service',
    'way-modules.service',
    'itables.sh',
)

MEDIA_TRUST_CONF_PATH = '/etc/apt/apt.conf.d/99way-builder-media-trust'
MEDIA_TRUST_CONF_CONTENT = 'APT::Authentication::TrustCDROM "false";\n'

# Exact unit mask set from unmodified tools/instance/boot.sh (WL_INSTANCE_NO_SCHEDULER=1)
# plus tools/instance/debian/image.env (WL_INSTANCE_MASKED) and non-console serial-getty mask.
WAY_BUILDER_MASKED_UNITS = (
    'snapd.service',
    'snapd.socket',
    'snapd.seeded.service',
    'apt-daily.timer',
    'apt-daily-upgrade.timer',
    'unattended-upgrades.service',
    'motd-news.timer',
    'update-notifier-download.timer',
    'fwupd-refresh.timer',
    'systemd-timesyncd.service',
    'chrony.service',
    'timers.target',
    'cron.service',
    'anacron.service',
    'atd.service',
    'sysstat.service',
    'serial-getty@ttyS0.service',
)

WAY_BUILDER_NET_SH = """#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Conditional DHCPv4 setup for WayLinux fresh-root builder runs when a virtio-net
# interface is attached (WL_INSTANCE_NET=1). Exits 0 immediately when offline (-nic none).
set -eu

iface=""
for path in /sys/class/net/*; do
    [ -e "$path" ] || continue
    name=${path##*/}
    case "$name" in
        lo) continue ;;
        en*|eth*) iface=$name; break ;;
    esac
done

[ -n "$iface" ] || exit 0

# Acquire one IPv4 lease and write /etc/resolv.conf via dhcpcd-base's 20-resolv.conf hook,
# keeping address/route/DNS persistent (-p) after dhcpcd exits (-1).
exec /usr/sbin/dhcpcd -1 -4 -p --waitip=4 -t 30 "$iface"
"""

WAY_BUILDER_NET_SERVICE = """# SPDX-License-Identifier: GPL-3.0-or-later
[Unit]
Description=waylinux: conditional DHCP for fresh-root builder when NIC attached
ConditionKernelCommandLine=way.payload
After=systemd-udev-settle.service network-pre.target
Before=way-payload.service network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/way-builder-net

[Install]
WantedBy=multi-user.target
"""

PREPARE_FRESH_BUILDER_SH = """#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs once inside the Layer 1 thin overlay of a verified pristine Debian 13 builder disk
# on an offline (-nic none) boot via systemd-run-generator. Installs verbatim tracked
# WayLinux payload/module units plus conditional DHCP helper and APT media-trust hardening
# without touching credentials, without passwordless serial autologin, zeroes ext4 inode
# tables, and prints WAY-PREPARED.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_PREFIX="${WAY_PREP_ROOT:-}"
say() {
    if [ -z "$ROOT_PREFIX" ] && [ -w /dev/console ]; then
        printf '\\nWAY-%s\\n' "$*" > /dev/console
    else
        printf '\\nWAY-%s\\n' "$*"
    fi
}
trap 'say "PREPARE FAILED prepare-fresh-builder.sh stopped early"' EXIT

# Verify SHA-256 manifest of every staged file before copying a single byte.
(cd "$HERE" && sha256sum -c manifest.sha256) >/dev/null

install -d -m 755 "$ROOT_PREFIX/usr/local/sbin" "$ROOT_PREFIX/etc/systemd/system"
install -d -m 755 "$ROOT_PREFIX/etc/systemd/system/multi-user.target.wants"
install -d -m 755 "$ROOT_PREFIX/etc/systemd/system/sysinit.target.wants"

install -m 755 "$HERE/way-payload" "$ROOT_PREFIX/usr/local/sbin/way-payload"
install -m 644 "$HERE/way-payload.service" "$ROOT_PREFIX/etc/systemd/system/way-payload.service"
install -m 644 "$HERE/way-modules.service" "$ROOT_PREFIX/etc/systemd/system/way-modules.service"
install -m 755 "$HERE/way-builder-net" "$ROOT_PREFIX/usr/local/sbin/way-builder-net"
install -m 644 "$HERE/way-builder-net.service" "$ROOT_PREFIX/etc/systemd/system/way-builder-net.service"

if [ -z "$ROOT_PREFIX" ]; then
    systemctl enable way-payload.service way-modules.service way-builder-net.service
else
    ln -sfn /etc/systemd/system/way-payload.service "$ROOT_PREFIX/etc/systemd/system/multi-user.target.wants/way-payload.service"
    ln -sfn /etc/systemd/system/way-builder-net.service "$ROOT_PREFIX/etc/systemd/system/multi-user.target.wants/way-builder-net.service"
    ln -sfn /etc/systemd/system/way-modules.service "$ROOT_PREFIX/etc/systemd/system/sysinit.target.wants/way-modules.service"
fi

# The installer used CD media; future archive operations require signatures.
install -d -m 755 "$ROOT_PREFIX/etc/apt/apt.conf.d"
install -m 644 "$HERE/99way-builder-media-trust" "$ROOT_PREFIX/etc/apt/apt.conf.d/99way-builder-media-trust"
if [ -z "$ROOT_PREFIX" ]; then
    apt-config dump > /run/way-apt-config
    grep -Fqx 'APT::Authentication::TrustCDROM "false";' /run/way-apt-config
    loose=$(awk '
        BEGIN { split("allowinsecurerepositories allowweakrepositories allowdowngradetoinsecurerepositories allowunauthenticated trusted trustcdrom", k, " ")
                for (i in k) switch_name[k[i]] = 1
                split("0 no false without off disable", f, " "); for (i in f) plainly_false[f[i]] = 1 }
        {
            key = $1; value = $0; sub(/^[^ ]* */, "", value); sub(/;$/, "", value); gsub(/^"|"$/, "", value)
            last = key; sub(/::$/, "", last); sub(/.*::/, "", last)
            if (tolower(last) in switch_name && !(tolower(value) in plainly_false)) print key " " value
        }' /run/way-apt-config)
    [ -z "$loose" ] || { say "PREPARE FAILED loose APT setting: $loose"; exit 1; }
    rm -f /run/way-apt-config
fi

# Explicitly guarantee NO passwordless serial root autologin drop-in exists.
rm -rf "$ROOT_PREFIX/etc/systemd/system/serial-getty@ttyS0.service.d"

# Zero ext4 inode tables on live guest boot (reusing verbatim tools/instance/guest/itables.sh).
if [ -z "$ROOT_PREFIX" ]; then
    . "$HERE/itables.sh"
    findmnt -rn -t ext4 -O rw -o TARGET,SOURCE > /run/way-ext4-mounts
    zero_inode_tables /run/way-ext4-mounts 600 || exit 1
    rm -f /run/way-ext4-mounts
    sync
    read -r uptime _ < /proc/uptime
    say "PREPARE kernel=$(uname -r) uptime=$uptime"
    say "PREPARE root $(df -h --output=size,used,avail / | tail -1)"
fi

trap - EXIT
say "PREPARED"
"""

LAYER_PROBE_RUN_SH = r"""#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, offline returning validation probe for a prepared Debian 13 builder layer.
# Runs via way-payload.service + tools/guest/handover.c on a throwaway Layer 2 overlay.
set -eu

OUT="${WAY_RESULTS:-/way/results}"
mkdir -p "$OUT"

# 1. Verify tools/builder-guest.sh and tools/builder_guest.py --inside.
builder_sh_rc=0
( . /way/payload/builder-guest.sh && builder_guest_inside /way/payload ) || builder_sh_rc=$?
builder_py_rc=0
/usr/bin/python3 -I -S -B /way/payload/builder_guest.py --inside || builder_py_rc=$?

# 2. Verify unmodified image/guest/scheduler.sh stop / check / masks.
sched_stop_rc=0
sh /way/payload/scheduler.sh stop "$OUT" > "$OUT/scheduler-stop.log" 2>&1 || sched_stop_rc=$?
sched_check_rc=0
sh /way/payload/scheduler.sh check "$OUT" > "$OUT/scheduler-check.log" 2>&1 || sched_check_rc=$?
sched_masks_rc=0
sh /way/payload/scheduler.sh masks "$OUT" > "$OUT/scheduler-masks.log" 2>&1 || sched_masks_rc=$?

# 3. Verify offline archive keyring extraction via unmodified .way-apt-keyring.py.
. /way/payload/.way-archive
mkdir -p /run/way-probe-keyrings
kr_archive_rc=0
kr_archive_out=$(python3 -I /way/payload/.way-apt-keyring.py "$WL_ARCHIVE_KEY" /run/way-probe-keyrings/archive.pgp /usr/share/keyrings/debian-archive-keyring.pgp 2>&1) || kr_archive_rc=$?
kr_security_rc=0
kr_security_out=$(python3 -I /way/payload/.way-apt-keyring.py "$WL_ARCHIVE_SECURITY_KEY" /run/way-probe-keyrings/security.pgp /usr/share/keyrings/debian-archive-keyring.pgp 2>&1) || kr_security_rc=$?
rm -rf /run/way-probe-keyrings

# 4. Collect structured toolchain, APT policy, network policy, identity, and health facts.
export PROBE_OUT="$OUT/builder-probe.json"
export PROBE_BUILDER_SH_RC="$builder_sh_rc"
export PROBE_BUILDER_PY_RC="$builder_py_rc"
export PROBE_SCHED_STOP_RC="$sched_stop_rc"
export PROBE_SCHED_CHECK_RC="$sched_check_rc"
export PROBE_SCHED_MASKS_RC="$sched_masks_rc"
export PROBE_KR_ARCHIVE_RC="$kr_archive_rc"
export PROBE_KR_ARCHIVE_OUT="$kr_archive_out"
export PROBE_KR_SECURITY_RC="$kr_security_rc"
export PROBE_KR_SECURITY_OUT="$kr_security_out"
export PROBE_SNAPSHOT="$WL_ARCHIVE_SNAPSHOT"
export PROBE_ARCHIVE_KEY="$WL_ARCHIVE_KEY"
export PROBE_SECURITY_KEY="$WL_ARCHIVE_SECURITY_KEY"

python3 -I - <<'PY'
import hashlib, json, os, pwd, grp, re, shutil, stat, subprocess, sys
from pathlib import Path

def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return p.returncode, p.stdout, p.stderr

def sha256_path(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        while True:
            b = fh.read(65536)
            if not b:
                break
            h.update(b)
    return h.hexdigest()

errors = []
env = os.environ

builder_sh_rc = int(env['PROBE_BUILDER_SH_RC'])
builder_py_rc = int(env['PROBE_BUILDER_PY_RC'])
sched_stop_rc = int(env['PROBE_SCHED_STOP_RC'])
sched_check_rc = int(env['PROBE_SCHED_CHECK_RC'])
sched_masks_rc = int(env['PROBE_SCHED_MASKS_RC'])
kr_archive_rc = int(env['PROBE_KR_ARCHIVE_RC'])
kr_security_rc = int(env['PROBE_KR_SECURITY_RC'])

if builder_sh_rc != 0 or builder_py_rc != 0:
    errors.append(f'builder_guest_inside failed: sh={builder_sh_rc} py={builder_py_rc}')
if sched_stop_rc != 0 or sched_check_rc != 0 or sched_masks_rc != 0:
    errors.append(f'scheduler.sh failed: stop={sched_stop_rc} check={sched_check_rc} masks={sched_masks_rc}')
if kr_archive_rc != 0 or kr_security_rc != 0:
    errors.append(f'keyring.py extraction failed: archive={kr_archive_rc} security={kr_security_rc}')

# Toolchain checks
required_bins = [
    'python3', 'sqv', 'dpkg', 'dpkg-query', 'apt-get', 'apt-config',
    'apparmor_parser', 'mkfs.ext4', 'dumpe2fs', 'mkfs.vfat', 'blkid',
    'blockdev', 'udevadm', 'flock', 'tar', 'gzip', 'zstd', 'cpio',
    'mount', 'findmnt', 'ip', 'dhcpcd', 'sudo', 'systemctl', 'sed', 'awk', 'sha256sum',
]
bin_paths = {}
missing_bins = []
search_path = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
for b in required_bins:
    found = shutil.which(b, path=search_path)
    bin_paths[b] = found
    if not found:
        missing_bins.append(b)
if missing_bins:
    errors.append(f'missing required builder binaries: {missing_bins}')

def first_line(cmd):
    rc, out, err = run(cmd)
    txt = (out or err).strip().splitlines()
    return txt[0] if txt else ''

tool_versions = {
    'python3': first_line(['python3', '--version']),
    'sqv': first_line(['sqv', '--version']),
    'dpkg': first_line(['dpkg', '--version']),
    'apt_get': first_line(['apt-get', '--version']),
    'dhcpcd': first_line(['/usr/sbin/dhcpcd', '--version']),
    'mke2fs': first_line(['/usr/sbin/mkfs.ext4', '-V']),
}

# binfmt_misc check
binfmt_entry = Path('/proc/sys/fs/binfmt_misc/python3.13')
binfmt_present = binfmt_entry.is_file()
binfmt_enabled = False
if binfmt_present:
    binfmt_enabled = 'enabled' in binfmt_entry.read_text(encoding='utf-8', errors='replace').splitlines()
if not (binfmt_present and binfmt_enabled):
    errors.append('python3.13 binfmt_misc rule not active')

# APT configuration, sources, and security switches
rc_dump, dump_out, _ = run(['apt-config', 'dump'])
if rc_dump != 0:
    errors.append('apt-config dump failed')
trust_cdrom_false = 'APT::Authentication::TrustCDROM "false";' in dump_out.splitlines()
if not trust_cdrom_false:
    errors.append('APT::Authentication::TrustCDROM "false"; missing from apt-config dump')

switch_names = {
    'allowinsecurerepositories',
    'allowweakrepositories',
    'allowdowngradetoinsecurerepositories',
    'allowunauthenticated',
    'trusted',
    'trustcdrom',
}
plainly_false = {'0', 'no', 'false', 'without', 'off', 'disable'}
loose_switches = []
for line in dump_out.splitlines():
    parts = line.split(None, 1)
    if len(parts) != 2:
        continue
    key, val = parts[0], parts[1].rstrip(';').strip().strip('"')
    last = key.rstrip(':').split('::')[-1].lower()
    if last in switch_names and val.lower() not in plainly_false:
        loose_switches.append(f'{key} {val}')
if loose_switches:
    errors.append(f'loose APT settings detected: {loose_switches}')

rc_sh, sh_out, _ = run([
    'apt-config', 'shell',
    'way_parts', 'Dir::Etc::sourceparts/d',
    'way_list', 'Dir::Etc::sourcelist/f',
    'way_lists', 'Dir::State::lists/d',
    'way_cache', 'Dir::Cache/d',
    'way_archives', 'Dir::Cache::archives/d',
    'way_pkgcache', 'Dir::Cache::pkgcache/f',
    'way_srcpkgcache', 'Dir::Cache::srcpkgcache/f',
])
apt_dirs = {}
for line in sh_out.splitlines():
    m = re.match(r"^([a-z_]+)='([^']*)'$", line.strip())
    if m:
        apt_dirs[m.group(1)] = m.group(2)
expected_apt_dirs = {
    'way_parts': '/etc/apt/sources.list.d/',
    'way_list': '/etc/apt/sources.list',
    'way_lists': '/var/lib/apt/lists/',
    'way_cache': '/var/cache/apt/',
    'way_archives': '/var/cache/apt/archives/',
    'way_pkgcache': '/var/cache/apt/pkgcache.bin',
    'way_srcpkgcache': '/var/cache/apt/srcpkgcache.bin',
}
if rc_sh != 0 or apt_dirs != expected_apt_dirs:
    errors.append(f'unexpected APT directory config: {apt_dirs}')

active_sources = []
src_list = Path('/etc/apt/sources.list')
if src_list.is_file():
    for ln in src_list.read_text(encoding='utf-8', errors='replace').splitlines():
        s = ln.strip()
        if s and not s.startswith('#'):
            active_sources.append(f'/etc/apt/sources.list:{s}')
src_d = Path('/etc/apt/sources.list.d')
if src_d.is_dir():
    for f in sorted(src_d.iterdir()):
        if f.is_file():
            for ln in f.read_text(encoding='utf-8', errors='replace').splitlines():
                s = ln.strip()
                if s and not s.startswith('#'):
                    active_sources.append(f'{f}:{s}')
if active_sources:
    errors.append(f'unexpected active APT sources: {active_sources}')

keyring_path = Path('/usr/share/keyrings/debian-archive-keyring.pgp')
keyring_sha256 = sha256_path(keyring_path) if keyring_path.is_file() else None

# Installed package inventory
rc_dpkg, dpkg_out, _ = run(['dpkg-query', '-W', '-f=${Status}\t${Package}\t${Version}\t${Architecture}\n'])
pkg_rows = []
for ln in dpkg_out.splitlines():
    parts = ln.split('\t')
    if len(parts) == 4 and parts[0] == 'install ok installed':
        pkg_rows.append(f'{parts[1]}\t{parts[2]}\t{parts[3]}\n')
pkg_rows.sort()
installed_count = len(pkg_rows)
installed_manifest_sha256 = hashlib.sha256(''.join(pkg_rows).encode('utf-8')).hexdigest()

# Network policy
def unit_props(unit):
    rc, out, _ = run(['systemctl', 'show', '-p', 'LoadState', '-p', 'ActiveState', '-p', 'SubState', '-p', 'Result', '-p', 'ExecMainStatus', '-p', 'UnitFileState', unit])
    res = {}
    for ln in out.splitlines():
        if '=' in ln:
            k, v = ln.split('=', 1)
            res[k] = v
    return res

net_unit = unit_props('way-builder-net.service')
payload_unit = unit_props('way-payload.service')
modules_unit = unit_props('way-modules.service')
if net_unit.get('ActiveState') != 'active' or net_unit.get('Result') != 'success' or net_unit.get('ExecMainStatus') != '0':
    errors.append(f'way-builder-net.service unhealthy offline: {net_unit}')
if payload_unit.get('UnitFileState') != 'enabled':
    errors.append(f'way-payload.service not enabled: {payload_unit}')
if modules_unit.get('UnitFileState') != 'enabled':
    errors.append(f'way-modules.service not enabled: {modules_unit}')
if net_unit.get('UnitFileState') != 'enabled':
    errors.append(f'way-builder-net.service not enabled: {net_unit}')

_, link_out, _ = run(['ip', '-o', 'link', 'show'])
links = []
non_lo_links = []
for ln in link_out.splitlines():
    m = re.match(r'^\d+:\s+([^:@]+)', ln)
    if m:
        name = m.group(1)
        links.append(name)
        if name != 'lo':
            non_lo_links.append(name)
if non_lo_links:
    errors.append(f'unexpected non-lo network links offline: {non_lo_links}')

_, route_out, _ = run(['ip', 'route'])
routes = [ln.strip() for ln in route_out.splitlines() if ln.strip()]
if routes:
    errors.append(f'unexpected network routes offline: {routes}')

# Stable builder identity and health
cmdline = Path('/proc/cmdline').read_text(encoding='utf-8', errors='replace').strip()
cmdline_words = cmdline.split()
has_way_modules_arg = 'way.modules' in cmdline_words
uname = os.uname()
modules_dir = Path(f'/lib/modules/{uname.release}')
_, mod_src_out, _ = run(['findmnt', '-n', '-o', 'SOURCE,OPTIONS', str(modules_dir)])
if has_way_modules_arg:
    if modules_unit.get('ActiveState') != 'active' or modules_unit.get('Result') != 'success':
        errors.append(f'way-modules.service did not activate under way.modules: {modules_unit}')
    if not mod_src_out.strip():
        errors.append(f'{modules_dir} is not mounted under way.modules')

_, root_src, _ = run(['findmnt', '-n', '-o', 'SOURCE', '/'])
_, root_fstype, _ = run(['findmnt', '-n', '-o', 'FSTYPE', '/'])
_, root_uuid, _ = run(['blkid', '-s', 'UUID', '-o', 'value', '/dev/vda1'])
_, root_partuuid, _ = run(['blkid', '-s', 'PARTUUID', '-o', 'value', '/dev/vda1'])
if root_src.strip() != '/dev/vda1' or root_fstype.strip() != 'ext4':
    errors.append(f'unexpected root mount: {root_src.strip()} {root_fstype.strip()}')

_, failed_out, _ = run(['systemctl', 'list-units', '--failed', '--plain', '--no-legend'])
failed_units = [ln.split()[0] for ln in failed_out.splitlines() if ln.strip()]
if failed_units:
    errors.append(f'failed systemd units: {failed_units}')

_, sys_state_out, _ = run(['systemctl', 'is-system-running'])
sys_state = sys_state_out.strip()
if sys_state not in ('running', 'starting'):
    errors.append(f'unexpected systemd state: {sys_state}')

# Check ext4 inode table zeroing
rc_dump2, dump2_out, _ = run(['/usr/sbin/dumpe2fs', '/dev/vda1'])
group_lines = [ln for ln in dump2_out.splitlines() if re.match(r'^Group \d+', ln)]
unzeroed_groups = [ln for ln in group_lines if 'ITABLE_ZEROED' not in ln]
if rc_dump2 != 0 or not group_lines or unzeroed_groups:
    errors.append(f'ext4 inode tables not all zeroed: rc={rc_dump2} total={len(group_lines)} unzeroed={len(unzeroed_groups)}')

os_rel = {}
for ln in Path('/usr/lib/os-release').read_text(encoding='utf-8').splitlines():
    if '=' in ln and not ln.startswith('#'):
        k, v = ln.split('=', 1)
        os_rel[k] = v.strip().strip('"')

hostname = Path('/etc/hostname').read_text(encoding='utf-8').strip()
if hostname != 'way-instance':
    errors.append(f'unexpected hostname: {hostname!r}')

serial_dropin_dir = Path('/etc/systemd/system/serial-getty@ttyS0.service.d')
serial_autologin_present = serial_dropin_dir.exists()
if serial_autologin_present:
    errors.append('serial-getty@ttyS0.service.d unexpectedly exists')

ssh_dir = Path('/etc/ssh')
ssh_host_keys = sorted(
    p.name for p in ssh_dir.iterdir()
    if p.name.startswith('ssh_host_') and p.name.endswith('_key')
) if ssh_dir.is_dir() else []
if ssh_host_keys:
    errors.append(f'unexpected SSH host keys: {ssh_host_keys}')

debian_pw = pwd.getpwnam('debian')
sudo_gr = grp.getgrnam('sudo')
debian_in_sudo = 'debian' in sudo_gr.gr_mem
if debian_pw.pw_uid != 1000 or not debian_in_sudo:
    errors.append(f'unexpected debian user state: uid={debian_pw.pw_uid} in_sudo={debian_in_sudo}')

apparmor_enabled = Path('/sys/module/apparmor/parameters/enabled').read_text(encoding='utf-8').strip() if Path('/sys/module/apparmor/parameters/enabled').is_file() else 'N'
lsm = Path('/sys/kernel/security/lsm').read_text(encoding='utf-8').strip() if Path('/sys/kernel/security/lsm').is_file() else ''
way_consent_present = Path('/dev/way-consent').exists() and stat.S_ISCHR(Path('/dev/way-consent').stat().st_mode)

report = {
    'schema_version': 1,
    'ok': not errors,
    'errors': errors,
    'shadow_read_performed': False,
    'builder_guest_contract': {
        'builder_guest_sh_rc': builder_sh_rc,
        'builder_guest_py_rc': builder_py_rc,
        'scheduler_stop_rc': sched_stop_rc,
        'scheduler_check_rc': sched_check_rc,
        'scheduler_masks_rc': sched_masks_rc,
        'way_consent_char_device_present': way_consent_present,
    },
    'toolchain': {
        'required_bins_present': not missing_bins,
        'missing_bins': missing_bins,
        'bin_count': len(bin_paths),
        'versions': tool_versions,
        'binfmt_python313_present': binfmt_present,
        'binfmt_python313_enabled': binfmt_enabled,
    },
    'offline_package_policy_and_keyring': {
        'apt_trust_cdrom_false': trust_cdrom_false,
        'loose_apt_switches': loose_switches,
        'apt_dirs': apt_dirs,
        'apt_dirs_standard': apt_dirs == expected_apt_dirs,
        'active_sources': active_sources,
        'active_sources_count': len(active_sources),
        'debian_archive_keyring_sha256': keyring_sha256,
        'keyring_py_archive_rc': kr_archive_rc,
        'keyring_py_archive_output': env['PROBE_KR_ARCHIVE_OUT'].strip(),
        'keyring_py_security_rc': kr_security_rc,
        'keyring_py_security_output': env['PROBE_KR_SECURITY_OUT'].strip(),
        'pinned_snapshot': env['PROBE_SNAPSHOT'],
        'installed_package_count': installed_count,
        'installed_manifest_sha256': installed_manifest_sha256,
    },
    'network_policy': {
        'way_builder_net_service': net_unit,
        'interfaces': links,
        'non_lo_interfaces': non_lo_links,
        'routes': routes,
    },
    'units': {
        'way_payload_service': payload_unit,
        'way_modules_service': modules_unit,
        'way_builder_net_service': net_unit,
        'way_modules_requested': has_way_modules_arg,
        'modules_mount': mod_src_out.strip(),
    },
    'stable_builder_identity': {
        'hostname': hostname,
        'machine': uname.machine,
        'kernel_release': uname.release,
        'os_release': os_rel,
        'etc_os_release_is_symlink': Path('/etc/os-release').is_symlink(),
        'root_source': root_src.strip(),
        'root_fstype': root_fstype.strip(),
        'root_uuid': root_uuid.strip(),
        'root_partuuid': root_partuuid.strip(),
        'systemd_state': sys_state,
        'failed_units': failed_units,
        'apparmor_enabled': apparmor_enabled,
        'lsm': lsm,
        'ext4_groups_total': len(group_lines),
        'ext4_groups_unzeroed': len(unzeroed_groups),
        'passwordless_serial_autologin_present': serial_autologin_present,
        'ssh_host_private_keys': ssh_host_keys,
        'debian_uid': debian_pw.pw_uid,
        'debian_in_sudo': debian_in_sudo,
    },
}

out_path = Path(env['PROBE_OUT'])
out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
print(f"WAY-LAYER-PROBE ok={report['ok']} kernel={uname.release} pkgs={installed_count} unzeroed={len(unzeroed_groups)} failed_units={len(failed_units)}")
if errors:
    for e in errors:
        print(f"WAY-LAYER-PROBE ERROR {e}")
    sys.exit(1)
PY
"""


class LayerError(RuntimeError):
    """Fail-closed error on Layer 1 preparation, backing chain, or readback verification."""


def sha256_and_sha512_file(path: Path) -> tuple[str, str, int]:
    """Stream regular non-symlink file to compute (sha256, sha512, byte_count)."""
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise LayerError(f'not a regular file: {path}')
        h256 = hashlib.sha256()
        h512 = hashlib.sha512()
        total = 0
        while True:
            chunk = os.read(fd, 4 * 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            h256.update(chunk)
            h512.update(chunk)
        return h256.hexdigest(), h512.hexdigest(), total
    finally:
        os.close(fd)


def stat_snapshot(path: Path) -> dict[str, Any]:
    """Capture immutable integrity snapshot (stat + SHA-256 + SHA-512) of a regular file."""
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise LayerError(f'expected regular non-symlink file: {path}')
    s256, s512, nbytes = sha256_and_sha512_file(path)
    return {
        'path': str(path),
        'bytes': nbytes,
        'mode': f'{stat.S_IMODE(st.st_mode):04o}',
        'ino': st.st_ino,
        'dev': st.st_dev,
        'nlink': st.st_nlink,
        'mtime_ns': st.st_mtime_ns,
        'sha256': s256,
        'sha512': s512,
    }


def tracked_guest_file_digests(repo_root: Path) -> dict[str, str]:
    """Compute SHA-256 digests of every tracked WayLinux guest file and Layer 1 unit."""
    guest_dir = repo_root / 'tools/instance/guest'
    out: dict[str, str] = {}
    for name in TRACKED_GUEST_FILES:
        p = guest_dir / name
        if p.is_symlink() or not p.is_file():
            raise LayerError(f'missing or non-regular tracked guest file: {p}')
        out[name] = iso_mod.sha256_bytes(p.read_bytes())
    out['way-builder-net'] = iso_mod.sha256_bytes(WAY_BUILDER_NET_SH.encode('utf-8'))
    out['way-builder-net.service'] = iso_mod.sha256_bytes(WAY_BUILDER_NET_SERVICE.encode('utf-8'))
    out['99way-builder-media-trust'] = iso_mod.sha256_bytes(MEDIA_TRUST_CONF_CONTENT.encode('utf-8'))
    out['prepare-fresh-builder.sh'] = iso_mod.sha256_bytes(PREPARE_FRESH_BUILDER_SH.encode('utf-8'))
    return out


def compute_prepared_layer_tag(pristine_sha256: str, repo_root: Path) -> str:
    """Deterministic 12-hex-char tag binding pristine disk SHA-256 and tracked Layer 1 inputs."""
    h = hashlib.sha256()
    h.update(f'pristine={pristine_sha256}\n'.encode('ascii'))
    for k, v in sorted(tracked_guest_file_digests(repo_root).items()):
        h.update(f'{k}={v}\n'.encode('ascii'))
    return h.hexdigest()[:12]


def _check_regular_no_symlink(path: Path, label: str) -> os.stat_result:
    if path.is_symlink():
        raise LayerError(f'{label} must not be a symlink: {path}')
    if not path.is_file():
        raise LayerError(f'{label} missing or not a regular file: {path}')
    return path.lstat()


def read_qcow2_backing_chain(
    disk_path: Path,
    *,
    qemu_img: Path,
    env: dict[str, str],
) -> list[dict[str, Any]]:
    """Run pinned qemu-img info -U --backing-chain --output=json."""
    _check_regular_no_symlink(disk_path, 'qcow2 disk')
    proc = subprocess.run(
        [str(qemu_img), 'info', '-U', '--backing-chain', '--output=json', str(disk_path)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise LayerError(f'qemu-img info failed on {disk_path}: {proc.stderr.strip()}')
    data = json.loads(proc.stdout)
    if not isinstance(data, list) or not data:
        raise LayerError(f'unexpected qemu-img backing-chain output for {disk_path}')
    return data


def check_qcow2_integrity(
    disk_path: Path,
    *,
    qemu_img: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    """Run pinned qemu-img check --output=json and fail closed on any error."""
    _check_regular_no_symlink(disk_path, 'qcow2 disk')
    proc = subprocess.run(
        [str(qemu_img), 'check', '--output=json', str(disk_path)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f'exit {proc.returncode}'
        raise LayerError(f'qemu-img check failed on {disk_path}: {detail}')
    report = json.loads(proc.stdout)
    corruptions = int(report.get('corruptions', 0) or 0)
    leaks = int(report.get('leaks', 0) or 0)
    check_errors = int(report.get('check-errors', 0) or 0)
    if corruptions or leaks or check_errors:
        raise LayerError(
            f'qemu-img check reported errors on {disk_path}: '
            f'corruptions={corruptions} leaks={leaks} check_errors={check_errors}'
        )
    return {
        'ok': True,
        'corruptions': corruptions,
        'leaks': leaks,
        'check_errors': check_errors,
        'allocated_clusters': report.get('allocated-clusters'),
        'total_clusters': report.get('total-clusters'),
        'fragmented_clusters': report.get('fragmented-clusters'),
        'image_end_offset': report.get('image-end-offset'),
    }


def validate_pristine_input(
    pristine_path: Path,
    *,
    qemu_img: Path,
    env: dict[str, str],
    expected_sha256: str | None = None,
    pristine_record_path: Path | None = None,
    require_readonly: bool = True,
) -> dict[str, Any]:
    """Verify the pristine Layer 0 disk and its optional .record sidecar without mutating it."""
    st = _check_regular_no_symlink(pristine_path, 'pristine disk')
    if require_readonly and (stat.S_IMODE(st.st_mode) & 0o222) != 0:
        raise LayerError(
            f'pristine disk must be read-only (0400), got mode {stat.S_IMODE(st.st_mode):04o}: {pristine_path}'
        )
    chain = read_qcow2_backing_chain(pristine_path, qemu_img=qemu_img, env=env)
    if len(chain) != 1 or chain[0].get('backing-filename'):
        raise LayerError(f'pristine disk must be standalone (chain len 1), got len={len(chain)}')
    if chain[0].get('format') != 'qcow2':
        raise LayerError(f'pristine disk format must be qcow2, got {chain[0].get("format")!r}')
    qcow2_check = check_qcow2_integrity(pristine_path, qemu_img=qemu_img, env=env)
    snap = stat_snapshot(pristine_path)

    if expected_sha256 is not None and snap['sha256'] != expected_sha256:
        raise LayerError(
            f'pristine disk SHA-256 {snap["sha256"]} != expected {expected_sha256}'
        )

    rec_path = pristine_record_path or pristine_path.with_name(pristine_path.name + '.record')
    rec_data: dict[str, Any] | None = None
    rec_snap: dict[str, Any] | None = None
    if rec_path.exists() or rec_path.is_symlink():
        _check_regular_no_symlink(rec_path, 'pristine record')
        rec_snap = stat_snapshot(rec_path)
        rec_data = json.loads(rec_path.read_text(encoding='utf-8'))
        if rec_data.get('kind') != PRISTINE_RECORD_KIND:
            raise LayerError(f'unexpected pristine record kind: {rec_data.get("kind")!r}')
        if rec_data.get('bytes') != snap['bytes']:
            raise LayerError('pristine record bytes mismatch')
        if rec_data.get('sha256') != snap['sha256']:
            raise LayerError('pristine record sha256 mismatch')
        if rec_data.get('sha512') != snap['sha512']:
            raise LayerError('pristine record sha512 mismatch')
        if rec_data.get('backing_chain_length') != 1:
            raise LayerError('pristine record backing_chain_length != 1')
    elif pristine_record_path is not None:
        raise LayerError(f'specified pristine record not found: {pristine_record_path}')

    return {
        'ok': True,
        'snapshot': snap,
        'virtual_size': chain[0].get('virtual-size'),
        'qcow2_check': qcow2_check,
        'record_path': str(rec_path) if rec_data is not None else None,
        'record_snapshot': rec_snap,
        'record': rec_data,
    }


def _extract_sealed_memfd(name: str, data: bytes) -> int:
    fd = os.memfd_create(name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.lseek(fd, 0, os.SEEK_SET)
        os.fchmod(fd, 0o400)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, iso_mod.REQUIRED_MEMFD_SEALS)
        iso_mod.verify_sealed_fd(fd, require_sealed=True)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _verify_ext4_keyring_bytes(
    keyring_bytes: bytes,
    *,
    repo_root: Path,
    archive_policy: dict[str, Any],
    tmp_dir: Path,
) -> dict[str, str]:
    kr_tool = repo_root / 'tools/instance/debian/keyring.py'
    if not kr_tool.is_file() or kr_tool.is_symlink():
        raise LayerError(f'missing keyring tool: {kr_tool}')
    extracted: dict[str, str] = {}
    with tempfile.TemporaryDirectory(dir=str(tmp_dir), prefix='way-kr-') as td_s:
        td = Path(td_s)
        kr_in = td / 'debian-archive-keyring.pgp'
        kr_in.write_bytes(keyring_bytes)
        for label, fp_key in (('archive', 'archive_key_fingerprint'), ('security', 'archive_security_key_fingerprint')):
            fp = archive_policy[fp_key]
            out_pgp = td / f'{label}.pgp'
            proc = subprocess.run(
                [sys.executable, '-I', '-B', str(kr_tool), fp, str(out_pgp), str(kr_in)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or not out_pgp.is_file() or out_pgp.stat().st_size == 0:
                detail = proc.stderr.strip() or proc.stdout.strip() or f'exit {proc.returncode}'
                raise LayerError(f'keyring.py failed extracting {label} key {fp}: {detail}')
            extracted[label] = proc.stdout.strip()
    return extracted


def _parse_installed_manifest(img: readback.Image) -> tuple[dict[str, dict[str, str]], str, int]:
    status_b = rb_mod._read_regular_file(img, '/var/lib/dpkg/status', limit=16 * 1024 * 1024)
    installed = rb_mod.parse_dpkg_installed_packages(status_b.decode('utf-8', 'replace'))
    rows = sorted(
        f'{pkg}\t{meta["version"]}\t{meta["architecture"]}\n'
        for pkg, meta in installed.items()
    )
    return installed, iso_mod.sha256_bytes(''.join(rows).encode('utf-8')), len(installed)


def extract_pristine_boot_artifacts_and_facts(
    pristine_path: Path,
    *,
    repo_root: Path,
    qemu_img: Path,
    env: dict[str, str],
    tmp_dir: Path,
    expected_vmlinuz_sha256: str | None = None,
    expected_manifest_sha256: str | None = None,
    expected_package_count: int | None = None,
    expected_root_partuuid: str | None = None,
) -> tuple[int, int, dict[str, Any]]:
    """Read pristine disk into sealed memfd, verify readiness, and extract sealed (vmlinuz_fd, initrd_fd)."""
    archive_policy = iso_mod.load_archive_policy(repo_root)
    raw_fd = os.memfd_create('way-pristine-layer-readback', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    vmlinuz_fd = -1
    initrd_fd = -1
    try:
        raw_path = f'/proc/{os.getpid()}/fd/{raw_fd}'
        proc = subprocess.run(
            [str(qemu_img), 'convert', '-U', '-f', 'qcow2', '-O', 'raw', '-S', '4k', str(pristine_path), raw_path],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise LayerError(f'qemu-img convert failed on {pristine_path}: {proc.stderr.strip()}')
        os.lseek(raw_fd, 0, os.SEEK_SET)
        os.fchmod(raw_fd, 0o400)
        fcntl.fcntl(raw_fd, fcntl.F_ADD_SEALS, iso_mod.REQUIRED_MEMFD_SEALS)
        iso_mod.verify_sealed_fd(raw_fd, require_sealed=True)

        partitions = rb_mod.parse_gpt_from_fd(raw_fd, require_sealed=True)
        part_by_num = {p['number']: p for p in partitions}
        if 1 not in part_by_num:
            raise LayerError('GPT partition 1 (/dev/vda1) missing in pristine disk')
        root_part = part_by_num[1]
        if uuid.UUID(root_part['type_guid']) not in rb_mod.ALLOWED_ROOT_GPT_TYPES:
            raise LayerError(f'unexpected GPT partition 1 type GUID: {root_part["type_guid"]}')
        if not any(uuid.UUID(p['type_guid']) == rb_mod.BIOS_GRUB_TYPE_UUID for p in partitions):
            raise LayerError('missing GPT bios_grub partition in pristine disk')
        if expected_root_partuuid and root_part['part_guid'] != expected_root_partuuid:
            raise LayerError(
                f'pristine root PARTUUID {root_part["part_guid"]} != expected {expected_root_partuuid}'
            )

        dup_fd = os.dup(raw_fd)
        try:
            with readback.guarded():
                img = readback.Image(dup_fd, root_part['offset_bytes'], rb_mod.BUILDER_READBACK_BOUNDS)
                dup_fd = -1
                try:
                    if img.unfinished:
                        raise LayerError('pristine disk ext4 journal was not clean')
                    os_rel_b = rb_mod._read_regular_file(img, '/usr/lib/os-release', limit=65536)
                    if b'ID=debian' not in os_rel_b or b'VERSION_ID="13"' not in os_rel_b:
                        raise LayerError('pristine disk is not Debian 13')
                    hostname = rb_mod._read_regular_file(img, '/etc/hostname', limit=4096).decode('utf-8', 'replace').strip()
                    if hostname != 'way-instance':
                        raise LayerError(f'unexpected pristine hostname: {hostname!r}')

                    fstab_text = rb_mod._read_regular_file(img, '/etc/fstab', limit=65536).decode('utf-8', 'replace')
                    fs_uuid_m = re.search(r'^UUID=([0-9a-fA-F-]{36})\s+/\s+ext4\b', fstab_text, re.M)
                    root_fs_uuid = fs_uuid_m.group(1) if fs_uuid_m else None

                    installed, manifest_sha256, pkg_count = _parse_installed_manifest(img)
                    if expected_package_count is not None and pkg_count != expected_package_count:
                        raise LayerError(f'pristine package count {pkg_count} != expected {expected_package_count}')
                    if expected_manifest_sha256 and manifest_sha256 != expected_manifest_sha256:
                        raise LayerError(
                            f'pristine installed manifest {manifest_sha256} != expected {expected_manifest_sha256}'
                        )

                    kpkg, krel, kerr = rb_mod._resolve_installed_kernel(
                        installed,
                        arch='amd64',
                        expected_kernel_package=None,
                        expected_kernel_release=None,
                    )
                    if kerr or not kpkg or not krel:
                        raise LayerError(f'cannot resolve pristine installed kernel: {kerr}')

                    vmlinuz_bytes = rb_mod._read_regular_file(img, f'/boot/vmlinuz-{krel}', limit=64 * 1024 * 1024)
                    initrd_bytes = rb_mod._read_regular_file(img, f'/boot/initrd.img-{krel}', limit=64 * 1024 * 1024)
                    vmlinuz_sha256 = iso_mod.sha256_bytes(vmlinuz_bytes)
                    initrd_sha256 = iso_mod.sha256_bytes(initrd_bytes)
                    vmlinuz_md5 = hashlib.md5(vmlinuz_bytes).hexdigest()

                    md5sums_b = rb_mod._read_regular_file(
                        img, f'/var/lib/dpkg/info/{kpkg}.md5sums', limit=4 * 1024 * 1024
                    ).decode('utf-8', 'replace')
                    listed_md5 = None
                    for line in md5sums_b.splitlines():
                        parts = line.split()
                        if len(parts) == 2 and parts[1] == f'boot/vmlinuz-{krel}':
                            listed_md5 = parts[0]
                            break
                    if listed_md5 != vmlinuz_md5:
                        raise LayerError(f'pristine vmlinuz MD5 {vmlinuz_md5} != dpkg md5sums {listed_md5!r}')
                    if expected_vmlinuz_sha256 and vmlinuz_sha256 != expected_vmlinuz_sha256:
                        raise LayerError(f'pristine vmlinuz SHA-256 {vmlinuz_sha256} != expected {expected_vmlinuz_sha256}')

                    if rb_mod._inspect_inode_kind(img, '/usr/lib/systemd/system-generators/systemd-run-generator') != 'regular':
                        raise LayerError('pristine disk missing systemd-run-generator')
                    if rb_mod._inspect_inode_kind(img, '/usr/lib/binfmt.d/python3.13.conf') != 'regular':
                        raise LayerError('pristine disk missing /usr/lib/binfmt.d/python3.13.conf')

                    keyring_bytes = rb_mod._read_regular_file(
                        img, '/usr/share/keyrings/debian-archive-keyring.pgp', limit=4 * 1024 * 1024
                    )
                    keyring_sha256 = iso_mod.sha256_bytes(keyring_bytes)
                    extracted_keys = _verify_ext4_keyring_bytes(
                        keyring_bytes,
                        repo_root=repo_root,
                        archive_policy=archive_policy,
                        tmp_dir=tmp_dir,
                    )

                    sources_list = (rb_mod._read_optional_file(img, '/etc/apt/sources.list', limit=262144) or b'').decode(
                        'utf-8', 'replace'
                    )
                    sources_d: dict[str, str] = {}
                    for fname in rb_mod._list_optional_dir(img, '/etc/apt/sources.list.d') or []:
                        fb = rb_mod._read_optional_file(img, f'/etc/apt/sources.list.d/{fname}', limit=262144)
                        if fb is not None:
                            sources_d[fname] = fb.decode('utf-8', 'replace')
                    pkg_sources = rb_mod.check_package_sources_clean(sources_list, sources_d)
                    if not pkg_sources['ok'] or pkg_sources['active_line_count'] != 0:
                        raise LayerError(f'pristine disk has active APT sources: {pkg_sources}')

                    vmlinuz_fd = _extract_sealed_memfd('way-pristine-vmlinuz', vmlinuz_bytes)
                    initrd_fd = _extract_sealed_memfd('way-pristine-initrd', initrd_bytes)

                    facts = {
                        'ext4_journal_clean': True,
                        'shadow_read_performed': False,
                        'raw_memfd_sealed': True,
                        'root_partuuid': root_part['part_guid'],
                        'root_fs_uuid': root_fs_uuid,
                        'hostname': hostname,
                        'installed_package_count': pkg_count,
                        'installed_manifest_sha256': manifest_sha256,
                        'kernel_package': kpkg,
                        'kernel_release': krel,
                        'vmlinuz_bytes': len(vmlinuz_bytes),
                        'vmlinuz_sha256': vmlinuz_sha256,
                        'vmlinuz_md5': vmlinuz_md5,
                        'initrd_bytes': len(initrd_bytes),
                        'initrd_sha256': initrd_sha256,
                        'debian_archive_keyring_pgp_sha256': keyring_sha256,
                        'keyring_py_extracted_keys': extracted_keys,
                        'systemd_run_generator_present': True,
                        'python313_binfmt_rule_present': True,
                        'package_sources_active_count': pkg_sources['active_line_count'],
                    }
                    return vmlinuz_fd, initrd_fd, facts
                finally:
                    img.close()
        finally:
            if dup_fd >= 0:
                os.close(dup_fd)
    except BaseException:
        if vmlinuz_fd >= 0:
            os.close(vmlinuz_fd)
        if initrd_fd >= 0:
            os.close(initrd_fd)
        raise
    finally:
        os.close(raw_fd)


def _pack_ext4_from_dir(
    stage_dir: Path,
    out_img: Path,
    *,
    label: str,
    size_spec: str,
    mke2fs: Path,
    env: dict[str, str],
    normalize_modes: bool = False,
) -> None:
    out_img.parent.mkdir(parents=True, exist_ok=True)
    if out_img.exists():
        os.chmod(out_img, 0o600)
        out_img.unlink()
    tar_cmd = ['tar', '--owner=0', '--group=0', '--numeric-owner']
    if normalize_modes:
        tar_cmd.append('--mode=u+rwX,go+rX,go-w')
    tar_cmd.extend(['-cf', '-', '-C', str(stage_dir), '.'])

    tar_proc = subprocess.Popen(tar_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    mkfs_proc = subprocess.Popen(
        [str(mke2fs), '-t', 'ext4', '-q', '-F', '-d', '-', '-L', label, '-O', '^has_journal', str(out_img), size_spec],
        stdin=tar_proc.stdout,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert tar_proc.stdout is not None
    tar_proc.stdout.close()
    _mk_out, mk_err = mkfs_proc.communicate()
    _tar_out, tar_err = tar_proc.communicate()
    if tar_proc.returncode != 0:
        raise LayerError(f'tar failed packing {label}: {tar_err.decode("utf-8", "replace")}')
    if mkfs_proc.returncode != 0:
        raise LayerError(f'mke2fs failed packing {label}: {mk_err.decode("utf-8", "replace")}')
    os.chmod(out_img, 0o400)


def build_prepare_seed_ext4(
    out_img: Path,
    *,
    repo_root: Path,
    mke2fs: Path,
    env: dict[str, str],
    tmp_dir: Path,
) -> dict[str, Any]:
    """Pack read-only LABEL=way-prep ext4 seed with verbatim tracked WayLinux guest units."""
    guest_dir = repo_root / 'tools/instance/guest'
    digests = tracked_guest_file_digests(repo_root)
    with tempfile.TemporaryDirectory(dir=str(tmp_dir), prefix='way-prep-seed-') as td_s:
        stage = Path(td_s) / 'seed'
        stage.mkdir(mode=0o755)
        for name in TRACKED_GUEST_FILES:
            dst = stage / name
            shutil.copyfile(guest_dir / name, dst)
            os.chmod(dst, 0o755 if name == 'way-payload' else 0o644)

        (stage / 'way-builder-net').write_text(WAY_BUILDER_NET_SH, encoding='utf-8')
        os.chmod(stage / 'way-builder-net', 0o755)
        (stage / 'way-builder-net.service').write_text(WAY_BUILDER_NET_SERVICE, encoding='utf-8')
        os.chmod(stage / 'way-builder-net.service', 0o644)
        (stage / '99way-builder-media-trust').write_text(MEDIA_TRUST_CONF_CONTENT, encoding='utf-8')
        os.chmod(stage / '99way-builder-media-trust', 0o644)
        (stage / 'prepare-fresh-builder.sh').write_text(PREPARE_FRESH_BUILDER_SH, encoding='utf-8')
        os.chmod(stage / 'prepare-fresh-builder.sh', 0o755)

        manifest_lines = [f'{digests[name]}  {name}\n' for name in sorted(digests)]
        (stage / 'manifest.sha256').write_text(''.join(manifest_lines), encoding='utf-8')
        os.chmod(stage / 'manifest.sha256', 0o644)

        _pack_ext4_from_dir(stage, out_img, label='way-prep', size_spec='4M', mke2fs=mke2fs, env=env)

    s256, _s512, nbytes = sha256_and_sha512_file(out_img)
    return {
        'path': str(out_img),
        'bytes': nbytes,
        'sha256': s256,
        'guest_files_sha256': digests,
    }


def build_probe_payload_ext4(
    out_img: Path,
    *,
    repo_root: Path,
    cc_bin: Path,
    mke2fs: Path,
    env: dict[str, str],
    tmp_dir: Path,
) -> dict[str, Any]:
    """Pack an offline WayLinux LABEL=way-payload ext4 probe mirroring tools/instance/run-instance.sh."""
    base_dump = subprocess.check_output(
        [
            'sh',
            '-eu',
            '-c',
            (
                'WL="$1"; WL_INSTANCE_DIST=debian; . "$WL/tools/instance/base.sh"; '
                'for name in $INSTANCE_ARCHIVE_VARIABLES; do '
                '  eval "value=\\${$name:-}"; '
                '  printf \'%s="%s"\\n\' "$name" "$(printf \'%s\' "$value" | sed \'s/[\\\\"$`]/\\\\&/g\')"; '
                'done'
            ),
            'sh',
            str(repo_root),
        ],
        env=env,
        text=True,
    )
    cc_resolved = subprocess.check_output(['sh', str(cc_bin), '--way-resolve'], env=env, text=True).strip()
    cc_sha256 = sha256_and_sha512_file(Path(cc_resolved))[0]

    with tempfile.TemporaryDirectory(dir=str(tmp_dir), prefix='way-probe-payload-') as td_s:
        staged = Path(td_s) / 'payload'
        staged.mkdir(mode=0o755)
        (staged / '.way-run.sh').write_text(LAYER_PROBE_RUN_SH, encoding='utf-8')
        os.chmod(staged / '.way-run.sh', 0o755)
        (staged / '.way-archive').write_text(base_dump, encoding='utf-8')
        os.chmod(staged / '.way-archive', 0o644)
        shutil.copyfile(repo_root / 'tools/instance/debian/apt-snapshot.sh', staged / '.way-apt-snapshot.sh')
        os.chmod(staged / '.way-apt-snapshot.sh', 0o644)
        shutil.copyfile(repo_root / 'tools/instance/debian/keyring.py', staged / '.way-apt-keyring.py')
        os.chmod(staged / '.way-apt-keyring.py', 0o644)
        (staged / '.way-base').write_text('WL_INSTANCE_DIST=debian\nWL_INSTANCE_USER=debian\n', encoding='utf-8')
        os.chmod(staged / '.way-base', 0o644)

        shutil.copyfile(repo_root / 'tools/builder-guest.sh', staged / 'builder-guest.sh')
        os.chmod(staged / 'builder-guest.sh', 0o644)
        shutil.copyfile(repo_root / 'tools/builder_guest.py', staged / 'builder_guest.py')
        os.chmod(staged / 'builder_guest.py', 0o644)
        shutil.copyfile(repo_root / 'image/guest/scheduler.sh', staged / 'scheduler.sh')
        os.chmod(staged / 'scheduler.sh', 0o755)

        subprocess.run(
            [
                'sh',
                str(cc_bin),
                '-static',
                '-O2',
                '-Wall',
                '-Wextra',
                '-Werror',
                '-o',
                str(staged / 'run.sh'),
                str(repo_root / 'tools/guest/handover.c'),
            ],
            env=env,
            check=True,
        )
        os.chmod(staged / 'run.sh', 0o755)
        subprocess.run(['chmod', '-R', 'go-w', str(staged)], env=env, check=True)
        os.chmod(staged, 0o755)
        handover_sha256 = sha256_and_sha512_file(staged / 'run.sh')[0]

        _pack_ext4_from_dir(staged, out_img, label='way-payload', size_spec='16M', mke2fs=mke2fs, env=env)

    s256, _s512, nbytes = sha256_and_sha512_file(out_img)
    return {
        'path': str(out_img),
        'bytes': nbytes,
        'sha256': s256,
        'handover_cc': cc_resolved,
        'handover_cc_sha256': cc_sha256,
        'handover_binary_sha256': handover_sha256,
    }


def build_probe_modules_ext4(
    out_img: Path,
    *,
    kernel_out: Path,
    mke2fs: Path,
    env: dict[str, str],
    tmp_dir: Path,
) -> dict[str, Any]:
    """Pack a throwaway read-only LABEL=way-modules ext4 image from a verified guest-built kernel."""
    rel_file = kernel_out / 'include/config/kernel.release'
    order_file = kernel_out / 'modules.order'
    if not rel_file.is_file() or not order_file.is_file():
        raise LayerError(f'kernel_out missing kernel.release or modules.order: {kernel_out}')
    release = rel_file.read_text(encoding='utf-8').strip()
    if not re.fullmatch(r'[A-Za-z0-9._+-]+', release):
        raise LayerError(f'invalid kernel release string: {release!r}')

    depmod = shutil.which('depmod', path='/usr/sbin:/sbin:/usr/bin:/bin')
    if not depmod:
        raise LayerError('depmod binary not found on host')

    with tempfile.TemporaryDirectory(dir=str(tmp_dir), prefix='way-probe-modules-') as td_s:
        stage = Path(td_s) / 'stage'
        tree = stage / 'lib/modules' / release
        (tree / 'kernel').mkdir(parents=True, mode=0o755)
        mod_order_lines: list[str] = []
        count = 0
        for raw_line in order_file.read_text(encoding='utf-8').splitlines():
            obj = raw_line.strip()
            if not obj:
                continue
            mod_rel = obj[:-2] + '.ko' if obj.endswith('.o') else obj
            src_mod = kernel_out / mod_rel
            if not src_mod.is_file():
                raise LayerError(f'missing built module {src_mod}')
            dst_mod = tree / 'kernel' / mod_rel
            dst_mod.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src_mod, dst_mod)
            mod_order_lines.append(f'kernel/{mod_rel}\n')
            count += 1
        (tree / 'modules.order').write_text(''.join(mod_order_lines), encoding='utf-8')
        for meta_name in ('modules.builtin', 'modules.builtin.modinfo'):
            shutil.copyfile(kernel_out / meta_name, tree / meta_name)
        subprocess.run([depmod, '-b', str(stage), release], env=env, check=True)
        du_mb = int(subprocess.check_output(['du', '-sm', str(tree)], env=env, text=True).split()[0])
        size_mb = max(12, du_mb * 5 // 4 + 8)
        _pack_ext4_from_dir(
            tree,
            out_img,
            label='way-modules',
            size_spec=f'{size_mb}M',
            mke2fs=mke2fs,
            env=env,
            normalize_modes=True,
        )
    s256, _s512, nbytes = sha256_and_sha512_file(out_img)
    return {
        'path': str(out_img),
        'bytes': nbytes,
        'sha256': s256,
        'kernel_release': release,
        'module_count': count,
    }


def inspect_prepared_layer_qcow2(
    prepared_qcow2: Path,
    *,
    repo_root: Path,
    qemu_img: Path,
    env: dict[str, str],
    tmp_dir: Path,
    expected_digests: dict[str, str] | None = None,
    expected_pristine_manifest_sha256: str | None = None,
    expected_pristine_package_count: int | None = None,
    expected_root_partuuid: str | None = None,
) -> dict[str, Any]:
    """Independently inspect a stopped Layer 1 overlay via sealed raw memfd + tools/readback.py."""
    digests = expected_digests or tracked_guest_file_digests(repo_root)
    archive_policy = iso_mod.load_archive_policy(repo_root)
    raw_fd = os.memfd_create('way-prepared-layer-readback', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        raw_path = f'/proc/{os.getpid()}/fd/{raw_fd}'
        proc = subprocess.run(
            [str(qemu_img), 'convert', '-f', 'qcow2', '-O', 'raw', '-S', '4k', str(prepared_qcow2), raw_path],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise LayerError(f'qemu-img convert failed on {prepared_qcow2}: {proc.stderr.strip()}')
        os.lseek(raw_fd, 0, os.SEEK_SET)
        os.fchmod(raw_fd, 0o400)
        fcntl.fcntl(raw_fd, fcntl.F_ADD_SEALS, iso_mod.REQUIRED_MEMFD_SEALS)
        iso_mod.verify_sealed_fd(raw_fd, require_sealed=True)

        partitions = rb_mod.parse_gpt_from_fd(raw_fd, require_sealed=True)
        part_by_num = {p['number']: p for p in partitions}
        if 1 not in part_by_num:
            raise readback.Refused('GPT partition 1 (/dev/vda1) missing')
        root_part = part_by_num[1]

        errors: list[str] = []
        if uuid.UUID(root_part['type_guid']) not in rb_mod.ALLOWED_ROOT_GPT_TYPES:
            errors.append(f'unexpected root GPT type GUID: {root_part["type_guid"]}')
        if not any(uuid.UUID(p['type_guid']) == rb_mod.BIOS_GRUB_TYPE_UUID for p in partitions):
            errors.append('missing bios_grub GPT partition')
        if expected_root_partuuid and root_part['part_guid'] != expected_root_partuuid:
            errors.append(f'root PARTUUID {root_part["part_guid"]} != expected {expected_root_partuuid}')

        dup_fd = os.dup(raw_fd)
        try:
            with readback.guarded():
                img = readback.Image(dup_fd, root_part['offset_bytes'], rb_mod.BUILDER_READBACK_BOUNDS)
                dup_fd = -1
                try:
                    journal_clean = not img.unfinished
                    if not journal_clean:
                        errors.append('prepared layer ext4 journal was not clean')

                    os_rel_b = rb_mod._read_regular_file(img, '/usr/lib/os-release', limit=65536)
                    if b'ID=debian' not in os_rel_b or b'VERSION_ID="13"' not in os_rel_b:
                        errors.append('unexpected /usr/lib/os-release in prepared layer')
                    etc_os_kind = rb_mod._inspect_inode_kind(img, '/etc/os-release')
                    if etc_os_kind != 'symlink':
                        errors.append(f'/etc/os-release is {etc_os_kind}, expected symlink')

                    hostname = rb_mod._read_regular_file(img, '/etc/hostname', limit=4096).decode('utf-8', 'replace').strip()
                    if hostname != 'way-instance':
                        errors.append(f'unexpected hostname {hostname!r}')

                    media_config_b = rb_mod._read_optional_file(img, MEDIA_TRUST_CONF_PATH, limit=4096)
                    media_config_ok = media_config_b == MEDIA_TRUST_CONF_CONTENT.encode('utf-8')
                    if not media_config_ok:
                        errors.append(f'{MEDIA_TRUST_CONF_PATH} missing or content mismatch')

                    installed_digests: dict[str, str] = {}
                    expected_paths = {
                        'way-payload': '/usr/local/sbin/way-payload',
                        'way-payload.service': '/etc/systemd/system/way-payload.service',
                        'way-modules.service': '/etc/systemd/system/way-modules.service',
                        'way-builder-net': '/usr/local/sbin/way-builder-net',
                        'way-builder-net.service': '/etc/systemd/system/way-builder-net.service',
                        '99way-builder-media-trust': MEDIA_TRUST_CONF_PATH,
                    }
                    for key, guest_path in expected_paths.items():
                        try:
                            content = rb_mod._read_regular_file(img, guest_path, limit=1024 * 1024)
                            got_sha = iso_mod.sha256_bytes(content)
                            installed_digests[key] = got_sha
                            if got_sha != digests[key]:
                                errors.append(f'{guest_path} sha256 {got_sha} != expected {digests[key]}')
                        except readback.Refused as exc:
                            errors.append(f'missing or invalid {guest_path}: {exc}')

                    enabled_units = {
                        'way-payload.service': rb_mod._inspect_inode_kind(
                            img, '/etc/systemd/system/multi-user.target.wants/way-payload.service'
                        ),
                        'way-builder-net.service': rb_mod._inspect_inode_kind(
                            img, '/etc/systemd/system/multi-user.target.wants/way-builder-net.service'
                        ),
                        'way-modules.service': rb_mod._inspect_inode_kind(
                            img, '/etc/systemd/system/sysinit.target.wants/way-modules.service'
                        ),
                    }
                    for unit_name, kind in enabled_units.items():
                        if kind != 'symlink':
                            errors.append(f'{unit_name} not enabled as symlink (got {kind})')

                    serial_dropin = rb_mod._list_optional_dir(img, '/etc/systemd/system/serial-getty@ttyS0.service.d') or []
                    autologin_present = False
                    for fname in serial_dropin:
                        ep = f'/etc/systemd/system/serial-getty@ttyS0.service.d/{fname}'
                        if rb_mod._inspect_inode_kind(img, ep) != 'regular':
                            autologin_present = True
                            continue
                        b = rb_mod._read_optional_file(img, ep, limit=16384)
                        if b and b'autologin' in b:
                            autologin_present = True
                    if autologin_present:
                        errors.append('passwordless serial autologin drop-in found in prepared layer')

                    ssh_entries = rb_mod._list_optional_dir(img, '/etc/ssh') or []
                    ssh_host_keys = [n for n in ssh_entries if n.startswith('ssh_host_') and n.endswith('_key')]
                    if ssh_host_keys:
                        errors.append(f'SSH host private keys found in prepared layer: {ssh_host_keys}')

                    sources_list = (rb_mod._read_optional_file(img, '/etc/apt/sources.list', limit=262144) or b'').decode(
                        'utf-8', 'replace'
                    )
                    sources_d: dict[str, str] = {}
                    for fname in rb_mod._list_optional_dir(img, '/etc/apt/sources.list.d') or []:
                        fb = rb_mod._read_optional_file(img, f'/etc/apt/sources.list.d/{fname}', limit=262144)
                        if fb is not None:
                            sources_d[fname] = fb.decode('utf-8', 'replace')
                    pkg_sources = rb_mod.check_package_sources_clean(sources_list, sources_d)
                    if not pkg_sources['ok'] or pkg_sources['active_line_count'] != 0:
                        errors.append(f'unexpected active APT sources in prepared layer: {pkg_sources}')

                    _installed, manifest_sha256, pkg_count = _parse_installed_manifest(img)
                    if expected_pristine_package_count is not None and pkg_count != expected_pristine_package_count:
                        errors.append(f'package count changed: {pkg_count} != {expected_pristine_package_count}')
                    if expected_pristine_manifest_sha256 and manifest_sha256 != expected_pristine_manifest_sha256:
                        errors.append(
                            f'installed manifest changed: {manifest_sha256} != {expected_pristine_manifest_sha256}'
                        )

                    binfmt_kind = rb_mod._inspect_inode_kind(img, '/usr/lib/binfmt.d/python3.13.conf')
                    if binfmt_kind != 'regular':
                        errors.append(f'/usr/lib/binfmt.d/python3.13.conf kind is {binfmt_kind}, expected regular')

                    keyring_b = rb_mod._read_regular_file(
                        img, '/usr/share/keyrings/debian-archive-keyring.pgp', limit=4 * 1024 * 1024
                    )
                    keyring_sha256 = iso_mod.sha256_bytes(keyring_b)
                    try:
                        extracted_keys = _verify_ext4_keyring_bytes(
                            keyring_b,
                            repo_root=repo_root,
                            archive_policy=archive_policy,
                            tmp_dir=tmp_dir,
                        )
                    except LayerError as exc:
                        extracted_keys = {}
                        errors.append(str(exc))

                    return {
                        'ok': not errors and journal_clean,
                        'errors': errors,
                        'shadow_read_performed': False,
                        'ext4_journal_clean': journal_clean,
                        'root_partuuid': root_part['part_guid'],
                        'hostname': hostname,
                        'etc_os_release_kind': etc_os_kind,
                        'apt_media_trust_false': media_config_ok,
                        'installed_guest_units_sha256': installed_digests,
                        'enabled_units': enabled_units,
                        'passwordless_serial_autologin_present': autologin_present,
                        'ssh_host_private_keys': ssh_host_keys,
                        'package_sources': pkg_sources,
                        'installed_package_count': pkg_count,
                        'installed_manifest_sha256': manifest_sha256,
                        'python313_binfmt_rule_present': binfmt_kind == 'regular',
                        'debian_archive_keyring_pgp_sha256': keyring_sha256,
                        'keyring_py_extracted_keys': extracted_keys,
                        'raw_memfd_sealed': True,
                        'raw_disk_materialized_on_physical_storage': False,
                    }
                finally:
                    img.close()
        finally:
            if dup_fd >= 0:
                os.close(dup_fd)
    finally:
        os.close(raw_fd)


def build_prepared_record_payload(
    *,
    prepared_qcow2: Path,
    backing_filename_recorded: str,
    pristine_info: dict[str, Any],
    pristine_facts: dict[str, Any],
    guest_digests: dict[str, str],
    run_id: str,
    source_revision: str | None,
) -> dict[str, Any]:
    """Assemble the .record metadata payload for a frozen Layer 1 prepared overlay."""
    prep_snap = stat_snapshot(prepared_qcow2)
    pris_snap = pristine_info['snapshot']
    pris_rec = pristine_info.get('record') or {}
    return {
        'schema_version': SCHEMA_VERSION,
        'kind': PREPARED_RECORD_KIND,
        'filename': prepared_qcow2.name,
        'bytes': prep_snap['bytes'],
        'virtual_size': pristine_info.get('virtual_size'),
        'sha256': prep_snap['sha256'],
        'sha512': prep_snap['sha512'],
        'backing_chain_length': 2,
        'backing_filename': backing_filename_recorded,
        'backing_canonical_filename': Path(pris_snap['path']).name,
        'pristine_bytes': pris_snap['bytes'],
        'pristine_sha256': pris_snap['sha256'],
        'pristine_sha512': pris_snap['sha512'],
        'pristine_record_sha256': (pristine_info.get('record_snapshot') or {}).get('sha256'),
        'iso_sha256': pris_rec.get('iso_sha256'),
        'iso_sha512': pris_rec.get('iso_sha512'),
        'installed_package_count': pristine_facts['installed_package_count'],
        'installed_manifest_sha256': pristine_facts['installed_manifest_sha256'],
        'kernel_release': pristine_facts['kernel_release'],
        'vmlinuz_sha256': pristine_facts['vmlinuz_sha256'],
        'initrd_sha256': pristine_facts['initrd_sha256'],
        'root_partuuid': pristine_facts['root_partuuid'],
        'root_fs_uuid': pristine_facts['root_fs_uuid'],
        'apt_trust_cdrom': False,
        'guest_files_sha256': guest_digests,
        'passwordless_autologin_absent': True,
        'ssh_host_private_keys_absent': True,
        'source_revision': source_revision,
        'run_id': run_id,
    }


def verify_prepared_layer_chain(
    prepared_qcow2: Path,
    *,
    repo_root: Path,
    qemu_img: Path,
    env: dict[str, str],
    tmp_dir: Path,
    record_path: Path | None = None,
    expected_pristine_sha256: str | None = None,
) -> dict[str, Any]:
    """Independently verify a frozen 2-layer (Layer 1 -> Layer 0) prepared builder chain."""
    st = _check_regular_no_symlink(prepared_qcow2, 'prepared layer')
    if (stat.S_IMODE(st.st_mode) & 0o222) != 0:
        raise LayerError(
            f'prepared layer must be read-only (0400), got mode {stat.S_IMODE(st.st_mode):04o}: {prepared_qcow2}'
        )
    rec_path = record_path or prepared_qcow2.with_name(prepared_qcow2.name + '.record')
    _check_regular_no_symlink(rec_path, 'prepared layer record')
    rec = json.loads(rec_path.read_text(encoding='utf-8'))
    if rec.get('kind') != PREPARED_RECORD_KIND:
        raise LayerError(f'unexpected prepared record kind: {rec.get("kind")!r}')
    if rec.get('filename') != prepared_qcow2.name:
        raise LayerError(f'prepared record filename {rec.get("filename")!r} != {prepared_qcow2.name!r}')

    chain = read_qcow2_backing_chain(prepared_qcow2, qemu_img=qemu_img, env=env)
    if len(chain) != 2:
        raise LayerError(f'prepared chain must have length 2, got {len(chain)}')
    recorded_backing = rec.get('backing_filename') or ''
    if chain[0].get('backing-filename') != recorded_backing:
        raise LayerError(
            f'qcow2 backing-filename {chain[0].get("backing-filename")!r} != record {recorded_backing!r}'
        )
    if chain[1].get('backing-filename'):
        raise LayerError('backing pristine layer must not itself have a backing file')

    pristine_path = Path(chain[1]['filename']).resolve()
    pristine_info = validate_pristine_input(
        pristine_path,
        qemu_img=qemu_img,
        env=env,
        expected_sha256=expected_pristine_sha256 or rec.get('pristine_sha256'),
    )
    if (
        pristine_info['snapshot']['sha256'] != rec.get('pristine_sha256')
        or pristine_info['snapshot']['sha512'] != rec.get('pristine_sha512')
        or pristine_info['snapshot']['bytes'] != rec.get('pristine_bytes')
    ):
        raise LayerError('prepared record pristine digest/size disagrees with backing pristine disk')

    overlay_check = check_qcow2_integrity(prepared_qcow2, qemu_img=qemu_img, env=env)
    overlay_snap = stat_snapshot(prepared_qcow2)
    if (
        overlay_snap['bytes'] != rec.get('bytes')
        or overlay_snap['sha256'] != rec.get('sha256')
        or overlay_snap['sha512'] != rec.get('sha512')
    ):
        raise LayerError('prepared overlay digest/size disagrees with its .record')

    expected_digests = tracked_guest_file_digests(repo_root)
    if rec.get('guest_files_sha256') != expected_digests:
        raise LayerError('prepared record guest_files_sha256 differs from tracked WayLinux guest inputs')

    stopped_rb = inspect_prepared_layer_qcow2(
        prepared_qcow2,
        repo_root=repo_root,
        qemu_img=qemu_img,
        env=env,
        tmp_dir=tmp_dir,
        expected_digests=expected_digests,
        expected_pristine_manifest_sha256=rec.get('installed_manifest_sha256'),
        expected_pristine_package_count=rec.get('installed_package_count'),
        expected_root_partuuid=rec.get('root_partuuid'),
    )
    if not stopped_rb['ok']:
        raise LayerError(f'prepared layer stopped-disk readback failed: {stopped_rb["errors"]}')

    return {
        'ok': True,
        'prepared_path': str(prepared_qcow2),
        'prepared_snapshot': overlay_snap,
        'prepared_qcow2_check': overlay_check,
        'prepared_record': rec,
        'pristine_path': str(pristine_path),
        'pristine_snapshot': pristine_info['snapshot'],
        'pristine_qcow2_check': pristine_info['qcow2_check'],
        'pristine_record': pristine_info['record'],
        'stopped_readback': stopped_rb,
        'chain_bytes': overlay_snap['bytes'] + pristine_info['snapshot']['bytes'],
    }

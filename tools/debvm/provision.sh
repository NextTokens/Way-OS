#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY: run A of the clean Debian 13 VM, as the payload's run.sh (tools/debvm/make-vm.sh
# stages it with packages.txt). Runs as root in an instance of the pinned Debian cloud image; its
# disk is kept as the layer the demonstration starts from (WL_INSTANCE_COMMIT).
#   1. the packages of tools/debvm/packages.list, from the pinned snapshot only (the payload's
#      .way-apt-snapshot.sh withdraws every other source and proves the indexes), without
#      recommends, in one transaction;
#   2. the record: every installed package and version, the policy of the listed ones, the
#      release, the kernel, python3; copied into the layer (/etc/way-debvm/) and the results;
#   3. the account the steps run as (run B): one of its own, named here (account_name, below),
#      recorded in the layer (/etc/way-debvm/account); not the base's (WL_INSTANCE_USER, the
#      image's `debian`), whose name is a word of every Debian image, so that the image's leak scan
#      (tests/way-reprobuild/check.py), which refuses an account named by a base, can judge it;
#      in group kvm, lingering (its user manager and bus run without a login), and the KVM module
#      loaded at every boot; the run fails unless /dev/kvm exists and the module offers nested
#      virtualisation here, inside the VM.
# Prints WAY-DEBVM lines; exits non-zero on any failure (the layer is then not kept).
DEBIAN_FRONTEND=noninteractive
export DEBIAN_FRONTEND
say() { echo "WAY-DEBVM $*"; }
die() { echo "WAY-DEBVM FAILED $*"; exit 1; }
[ -f /way/payload/.way-base ] || die "no base record"
. /way/payload/.way-base
[ "${WL_INSTANCE_DIST:-}" = debian ] || die "not the Debian base"
# account_name: the steps' account, `wl` and eight hexadecimal digits of the kernel's random
# source, made for this layer; printed. No file of the project holds it, so the checks that search
# what is published for the account they run as (the export's verifier, tools/sanitize-verify.py,
# matches it as a word anywhere) find no word of the project in it: a fixed name would be a word of
# this very file. Refused: a name not of that form.
account_name() {
    _name=wl$(od -A n -N 4 -t x1 /dev/urandom | tr -d ' \n')
    case "$_name" in
    wl[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) printf '%s\n' "$_name" ;;
    *) return 1 ;;
    esac
}
# The steps' account: no word of the base (its name, its own account's name), and new here.
user=$(account_name) || die "no name for the steps' account"
case "$user" in "$WL_INSTANCE_DIST"|"${WL_INSTANCE_USER:-}") die "the account $user is a name of the base" ;; esac
! getent passwd "$user" > /dev/null || die "the account $user exists already"
out=$WAY_RESULTS
mkdir -p "$out"

n=0
until ip route | grep -q '^default' || [ $n -ge 30 ]; do sleep 1; n=$((n + 1)); done
ip route | grep -q '^default' || die "no network"

packages=$(cat /way/payload/packages.txt) || die "no package list"
[ -n "$packages" ] || die "empty package list"
sh /way/payload/.way-apt-snapshot.sh || die "archive snapshot"
sh /way/payload/.way-apt-snapshot.sh --recheck debvm-install || die "the package indexes in use are not the pinned ones"
start=$(date +%s)
# One package name a word.
# shellcheck disable=SC2086
apt-get install -y --no-install-recommends $packages > "$out/apt-install.log" 2>&1
status=$?
say "install exit=$status seconds=$(( $(date +%s) - start ))"
grep -E '^Need to get|^After this operation|newly installed' "$out/apt-install.log" | sed 's/^/WAY-DEBVM apt: /'
[ "$status" -eq 0 ] || { tail -n 25 "$out/apt-install.log"; die "apt-get install"; }
apt-get clean

# The record, in the layer and on the results disk.
mkdir -p /etc/way-debvm
dpkg-query -W -f '${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n' | LC_ALL=C sort > /etc/way-debvm/packages.tsv
# shellcheck disable=SC2086
apt-cache policy $packages > /etc/way-debvm/policy.txt 2>&1
for p in $packages; do
    v=$(dpkg-query -W -f '${Version}' "$p" 2>/dev/null) || die "the listed package $p is not installed"
    say "package $p $v"
done
{
    echo "debian_version $(cat /etc/debian_version)"
    . /etc/os-release && echo "os $PRETTY_NAME"
    echo "kernel $(uname -r)"
    echo "python3 $(python3 --version 2>&1)"
    echo "packages $(wc -l < /etc/way-debvm/packages.tsv)"
    echo "sources $(ls /etc/apt/sources.list.d/ 2>/dev/null | tr '\n' ' ')"
} > /etc/way-debvm/system.txt
cp /etc/apt/sources.list.d/* "$out/" 2>/dev/null
cp /etc/way-debvm/packages.tsv /etc/way-debvm/policy.txt /etc/way-debvm/system.txt "$out/"
sed 's/^/WAY-DEBVM system /' /etc/way-debvm/system.txt
# Every installed version from the snapshot: apt's policy shows no other source.
grep -E '^ +[0-9]+ https?://' /etc/way-debvm/policy.txt | grep -v 'snapshot\.debian\.org' > "$out/foreign-sources.txt" &&
    die "a listed package has a source outside the snapshot ($out/foreign-sources.txt)"

# The account and KVM.
useradd --create-home --user-group --groups kvm "$user" || die "useradd $user"
uid=$(id -u "$user") || die "no account $user"
[ "$uid" -ge 1000 ] || die "the account $user is not an ordinary user"
printf '%s\n' "$user" > /etc/way-debvm/account
loginctl enable-linger "$user" || die "enable-linger"
if grep -qw svm /proc/cpuinfo; then module=kvm_amd
elif grep -qw vmx /proc/cpuinfo; then module=kvm_intel
else die "the VM's processor offers no virtualisation (svm or vmx)"; fi
printf '%s\n' "$module" > /etc/modules-load.d/way-debvm.conf
modprobe "$module" || die "modprobe $module"
[ -c /dev/kvm ] || die "no /dev/kvm after modprobe $module"
nested=$(cat "/sys/module/$module/parameters/nested" 2>/dev/null)
case "$nested" in 1|Y|y) ;; *) die "$module offers no nested virtualisation (nested=$nested)" ;; esac
say "kvm module=$module nested=$nested dev=$(stat -c '%G %a' /dev/kvm)"
# The device is the group kvm's, readable and writable by it (Debian's udev rule, systemd's group:
# no QEMU package of this machine is here to provide either).
[ "$(stat -c %G /dev/kvm)" = kvm ] || die "/dev/kvm is not the group kvm's ($(stat -c %G /dev/kvm))"
case "$(stat -c %A /dev/kvm)" in ????rw????) ;; *) die "/dev/kvm is not readable and writable by its group ($(stat -c %A /dev/kvm))" ;; esac
id "$user" | grep -q '(kvm)' || die "$user is not in group kvm"
say "account $user groups=$(id -nG "$user" | tr ' ' ,) linger=$(ls /var/lib/systemd/linger 2>/dev/null | tr '\n' ' ')"
df -BM --output=size,used,avail / | awk 'NR == 2 { print "WAY-DEBVM root-disk size=" $1 " used=" $2 " available=" $3 }'
say "PROVISIONED"
exit 0

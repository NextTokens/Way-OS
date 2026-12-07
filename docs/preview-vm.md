# Run the Debian 13 preview in a VM

This recipe starts with the release's `MANIFEST`, `MANIFEST.sig`, image asset (or
split parts), and enrolled `-vars.fd` asset. It uses a Debian 13 KVM-capable x86-64 host
with a graphical session, QEMU (`qemu-system-x86_64`, `qemu-img`, and
`qemu-system-gui` for GTK), OVMF's `OVMF_CODE_4M.secboot.fd`, `swtpm`, OpenSSH,
and this repository. The split asset form also needs `zstd`. Your account
needs read and write access to `/dev/kvm`. The consent walk uses a pointing
device to approve a request in the GTK window. Allow 4 virtual CPUs and 3 GiB
of guest RAM. Keep room for the download, a private copy, and the 12 GiB
virtual disk. The installed disk can occupy more space than the compressed
download and grows as the guest writes to it. Each interactive boot is bounded
to two hours so there is time for an estimated 20–40 minute first-use walk and a clean
guest shutdown. This is a test-key preview, not a release-key image.

Get the signers file and the signing key's expected `SHA256:...` fingerprint
from the release's separately published key information. Pass that independent
fingerprint as the third argument; the script compares it with the key that
actually signed the manifest before it installs or boots anything. The first real download key and
release link are still pending; a test-key bundle needs its matching test public
key. Keep the downloaded release folder unchanged. This recipe neither fetches
files nor installs host packages.

From the repository root, save this block as a shell script and pass the release
folder, signers file, and expected signing-key fingerprint as its three arguments.
Use the directory containing the image `MANIFEST` (the `image/` directory in
the test packet). The paths can be absolute. The script creates a fresh
private run folder under `local/tmp`. It verifies
before copying, checks that changing one asset is refused, then fills a blank
disk with `qemu-img` using the same conversion as the image installer. The VM's writable firmware store and TPM
state stay in the run folder; keep that folder for later boots or recovery.

```sh
#!/bin/sh
set -eu
release_dir=${1:?give the release folder}
signers=${2:?give the published signers file}
expected_fingerprint=${3:?give the independently published SHA256 fingerprint}
code=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.secboot.fd}
test -r "$code"
test -w /dev/kvm
case "$expected_fingerprint" in SHA256:*) ;; *) echo 'Expected a SHA256 fingerprint' >&2; exit 1 ;; esac
mkdir -p local/tmp
work=$(mktemp -d local/tmp/preview-vm.XXXXXX)
work=$(CDPATH= cd -- "$work" && pwd -P)
chmod 700 "$work"
printf 'Keep this run folder: %s\n' "$work"

# Verification covers the manifest signature, every asset, and the final image.
# OUT is used only when the release contains split parts.
if sh tools/preview/verify "$release_dir/MANIFEST" "$signers" "$work/assembled.qcow2" > "$work/verify.log" 2>&1; then
    cat "$work/verify.log"
else
    cat "$work/verify.log" >&2
    exit 1
fi
signed_fingerprint=$(awk '/^verify: Good / { for (i = 1; i <= NF; i++) if ($i ~ /^SHA256:/) print $i }' "$work/verify.log")
if test "$signed_fingerprint" != "$expected_fingerprint"; then
    echo 'The signing key fingerprint differs from the independently published one' >&2
    exit 1
fi
image_name=$(awk '$1 == "image" { print $2; exit }' "$release_dir/MANIFEST")
image_asset=$(awk '$1 == "group" { group = $2 } $1 == "asset" && group == "image" { print $2; exit }' "$release_dir/MANIFEST")
vars_asset=$(awk '$1 == "group" { group = $2 } $1 == "asset" && group == "vars" { print $2; exit }' "$release_dir/MANIFEST")
image_sha=$(awk '$1 == "image" { print $4; exit }' "$release_dir/MANIFEST")
vars_sha=$(awk -v name="$vars_asset" '$1 == "asset" && $2 == name { print $4; exit }' "$release_dir/MANIFEST")
test -n "$image_name"
test -n "$image_asset"
test -n "$vars_asset"
test -n "$image_sha"
test -n "$vars_sha"

# Negative control: damage a private copy of one image asset, never the download.
mkdir "$work/tampered"
cp "$release_dir/MANIFEST" "$release_dir/MANIFEST.sig" "$release_dir/$image_asset" "$work/tampered/"
chmod u+w "$work/tampered/$image_asset"
printf x >> "$work/tampered/$image_asset"
if sh tools/preview/verify "$work/tampered/MANIFEST" "$signers" "$work/tampered-output.qcow2" > "$work/tamper.log" 2>&1; then
    echo 'ERROR: the altered asset verified' >&2
    exit 1
fi
grep -q 'verify: FAIL asset .* has .* bytes' "$work/tamper.log"
rm -rf -- "$work/tampered"
echo 'Tampered asset refused: PASS'

if test -f "$work/assembled.qcow2"; then
    mv "$work/assembled.qcow2" "$work/medium.qcow2"
else
    cp "$release_dir/$image_name" "$work/medium.qcow2"
fi
cp "$release_dir/$vars_asset" "$work/vars.fd"
printf '%s  %s\n' "$image_sha" "$work/medium.qcow2" | sha256sum -c -
printf '%s  %s\n' "$vars_sha" "$work/vars.fd" | sha256sum -c -
chmod u+w "$work/vars.fd"
test -w "$work/vars.fd" || { echo 'Private vars copy is not writable' >&2; exit 1; }
qemu-img check "$work/medium.qcow2"
qemu-img create -f qcow2 "$work/installed.qcow2" 12G
qemu-img convert -n -O qcow2 "$work/medium.qcow2" "$work/installed.qcow2"
qemu-img check "$work/installed.qcow2"
qemu-img compare "$work/medium.qcow2" "$work/installed.qcow2"

mkdir "$work/tpm"
cat > "$work/boot.sh" <<'BOOT'
#!/bin/sh
set -eu
work=${1:?give the printed run folder}
network=${2:-offline}
work=$(CDPATH= cd -- "$work" && pwd -P)
code=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.secboot.fd}
test -r "$code"
test -w /dev/kvm
test -f "$work/installed.qcow2"
test -f "$work/vars.fd"
test -w "$work/vars.fd" || { echo 'Private vars copy is not writable' >&2; exit 1; }
test -d "$work/tpm"
case "$network" in
    offline) nic=none ;;
    online) nic=user,model=virtio-net-pci ;;
    *) echo 'Network mode must be offline or online' >&2; exit 1 ;;
esac
qopt() {
    rest=$1
    qopt_val=
    while :; do
        case "$rest" in
            *,*) qopt_val=$qopt_val${rest%%,*},,; rest=${rest#*,} ;;
            *) qopt_val=$qopt_val$rest; return 0 ;;
        esac
    done
}
socket_root=${XDG_RUNTIME_DIR:-/tmp}
socket_dir=$(mktemp -d "$socket_root/waytpm.XXXXXX")
chmod 700 "$socket_dir"
socket_path=$socket_dir/s
socket_bytes=$(printf %s "$socket_path" | wc -c)
if test "$socket_bytes" -gt 107; then
    echo 'TPM socket path is too long; use a shorter XDG_RUNTIME_DIR or unset it' >&2
    rm -r -- "$socket_dir"
    exit 1
fi
# Pass TPM paths without swtpm's comma-delimited option parser.
(
    CDPATH= cd -- "$socket_dir"
    TPM_PATH=$work/tpm
    export TPM_PATH
    exec swtpm socket --tpm2 --ctrl type=unixio,path=s \
        --flags not-need-init --seccomp action=none
) > "$socket_dir/tpm.log" 2>&1 &
tpm_pid=$!
trap 'kill "$tpm_pid" 2>/dev/null || :; wait "$tpm_pid" 2>/dev/null || :; rm -rf -- "$socket_dir"' EXIT HUP INT TERM
n=0
while test ! -S "$socket_path"; do
    kill -0 "$tpm_pid" || { cat "$socket_dir/tpm.log" >&2; exit 1; }
    n=$((n + 1))
    test "$n" -lt 100 || { echo 'TPM socket did not appear' >&2; exit 1; }
    sleep .05
done

# Escape commas for QEMU option strings; file.filename keeps literal paths.
qopt "$code"; code_opt=$qopt_val
qopt "$work/vars.fd"; vars_opt=$qopt_val
qopt "$work/installed.qcow2"; disk_opt=$qopt_val
qopt "$socket_path"; socket_opt=$qopt_val

# Firmware code is read-only; the verified enrolled variables are a private,
# writable copy. The setup screen uses GTK; serial stays attached as a fallback.
timeout --foreground --kill-after=10s 7200s qemu-system-x86_64 \
    -machine q35,accel=kvm,smm=on -cpu host -smp 4 -m 3072M \
    -nodefaults -no-reboot -global driver=cfi.pflash01,property=secure,value=on \
    -drive "if=pflash,format=raw,unit=0,readonly=on,file.driver=file,file.filename=$code_opt" \
    -drive "if=pflash,format=raw,unit=1,file.driver=file,file.filename=$vars_opt" \
    -drive "if=virtio,format=qcow2,file.driver=file,file.filename=$disk_opt" \
    -chardev "socket,id=waytpm,path=$socket_opt" \
    -tpmdev emulator,id=waytpm,chardev=waytpm -device tpm-tis,tpmdev=waytpm \
    -device virtio-rng-pci -device virtio-vga \
    -device virtio-keyboard-pci -device virtio-tablet-pci \
    -display gtk -serial mon:stdio -nic "$nic"
BOOT
chmod 700 "$work/boot.sh"
sh "$work/boot.sh" "$work" "${WAY_PREVIEW_NET:-offline}"
```

The GTK window shows the first-boot setup screen before GDM. Answer its
questions on the VM's screen, using the virtio keyboard or tablet. The
`-serial mon:stdio` terminal also offers the same questions if the screen is
unavailable; the first complete, valid answers from either place win. After
setup, log in at GDM. A reader completed the single-account setup and GDM
login with the virtio keyboard on the test-signed Secure Boot preview.
The default `offline` mode uses `-nic none` and
blocks all guest network traffic, including automatic time sync. If you set
`WAY_PREVIEW_NET=online` before starting the script, QEMU user-mode networking
allows provider access **and** the image's enabled `systemd-timesyncd` service
can send NTP requests to Debian's public time-server pool without a provider.
It starts at boot and keeps polling while online, initially every 32 seconds
and backing off to about every 34 minutes. Each connection first resolves the
pool names through QEMU's resolver and the host's configured DNS resolver.
Each request carries the NTP version, client mode and a random 64-bit value,
not the guest's clock reading; the server's reply carries timestamps. The NTP
server sees the NATed source address.
The preview has no inbound login service.

Finish the walk and shut down from the guest before the two-hour limit. If the
limit expires, QEMU is forcibly stopped; treat that as an unclean power cut,
not a passing boot. To continue after a clean shutdown, use the **same** disk,
variable file and TPM state with the saved boot script:

```sh
work='/absolute/path/printed/by/the/first/run'
sh "$work/boot.sh" "$work" offline
```

Use `online` instead of `offline` only when you intentionally want network
access, for example to try a configured provider. Shut the guest down before
switching modes. The command has the same two-hour limit and makes a fresh TPM
socket while reusing `tpm/`. To repeat from pristine media instead, run the
first script again for a new folder. Do not boot or edit `medium.qcow2` or the
original downloaded assets.

Continue with the [first-use guide](preview-guide.md). For a broken boot, use
[host-side recovery](preview-recovery.md). The host fixture checks the install
commands through disk comparison. The [project status](STATUS.md) records the
signed VM reader result.

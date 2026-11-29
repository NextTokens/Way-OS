# Run the Debian 13 preview in a VM

This recipe starts with the release's `MANIFEST`, `MANIFEST.sig`, image asset (or
split parts), and enrolled `-vars.fd` asset. It uses a Debian 13 KVM-capable x86-64 host
with a graphical session
with QEMU (`qemu-system-x86_64`, `qemu-img`), OVMF's
`OVMF_CODE_4M.secboot.fd`, `swtpm`, OpenSSH, and this repository. The split
asset form also needs `zstd`. The
host must expose `/dev/kvm` to the tester. Allow 4 virtual CPUs, 3 GiB of guest
RAM, a 12 GiB virtual disk, space for a second image copy, and at most 15 minutes
for this first boot. This is a test-key preview, not a release-key image.

Get the signers file and its expected fingerprint from the release's separately
published key information. Compare the fingerprint printed by the verifier with
that independent value before trusting `PASS`. The first real download key and
release link are still pending; a test-key bundle needs its matching test public
key. Keep the downloaded release folder unchanged. This recipe neither fetches
files nor installs host packages.

From the repository root, save this block as a shell script and pass the release
folder and signers file as its two arguments. Both paths can be absolute. The
script creates a fresh private run folder under `local/tmp`. It verifies
before copying, checks that changing one asset is refused, then fills a blank
disk with `qemu-img` using the same conversion as the image installer. The VM's writable firmware store and TPM
state stay in the run folder; keep that folder for later boots or recovery.

```sh
#!/bin/sh
set -eu
release_dir=${1:?give the release folder}
signers=${2:?give the published signers file}
code=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd
test -r "$code" && test -w /dev/kvm
mkdir -p local/tmp
work=$(mktemp -d local/tmp/preview-vm.XXXXXX)
work=$(cd "$work" && pwd -P)
chmod 700 "$work"
printf 'Keep this run folder: %s\n' "$work"

# Verification covers the manifest signature, every asset, and the final image.
# OUT is used only when the release contains split parts.
sh tools/preview/verify "$release_dir/MANIFEST" "$signers" "$work/assembled.qcow2"
image_name=$(awk '$1 == "image" { print $2; exit }' "$release_dir/MANIFEST")
image_asset=$(awk '$1 == "group" { group = $2 } $1 == "asset" && group == "image" { print $2; exit }' "$release_dir/MANIFEST")
vars_asset=$(awk '$1 == "group" { group = $2 } $1 == "asset" && group == "vars" { print $2; exit }' "$release_dir/MANIFEST")
image_sha=$(awk '$1 == "image" { print $4; exit }' "$release_dir/MANIFEST")
vars_sha=$(awk -v name="$vars_asset" '$1 == "asset" && $2 == name { print $4; exit }' "$release_dir/MANIFEST")
test -n "$image_name" && test -n "$image_asset" && test -n "$vars_asset"
test -n "$image_sha" && test -n "$vars_sha"

# Negative control: damage a private copy of one image asset, never the download.
mkdir "$work/tampered"
cp "$release_dir"/* "$work/tampered/"
printf x >> "$work/tampered/$image_asset"
if sh tools/preview/verify "$work/tampered/MANIFEST" "$signers" "$work/tampered-output.qcow2" > "$work/tamper.log" 2>&1; then
    echo 'ERROR: the altered asset verified' >&2
    exit 1
fi
grep -q 'verify: FAIL asset' "$work/tamper.log"
echo 'Tampered asset refused: PASS'

if test -f "$work/assembled.qcow2"; then
    mv "$work/assembled.qcow2" "$work/medium.qcow2"
else
    cp "$release_dir/$image_name" "$work/medium.qcow2"
fi
cp "$release_dir/$vars_asset" "$work/vars.fd"
printf '%s  %s\n' "$image_sha" "$work/medium.qcow2" | sha256sum -c -
printf '%s  %s\n' "$vars_sha" "$work/vars.fd" | sha256sum -c -
qemu-img check "$work/medium.qcow2"
qemu-img create -f qcow2 "$work/installed.qcow2" 12G
qemu-img convert -n -O qcow2 "$work/medium.qcow2" "$work/installed.qcow2"
qemu-img check "$work/installed.qcow2"
qemu-img compare "$work/medium.qcow2" "$work/installed.qcow2"

mkdir "$work/tpm"
swtpm socket --tpm2 --tpmstate "dir=$work/tpm" \
    --ctrl "type=unixio,path=$work/tpm.sock" --flags not-need-init \
    --seccomp action=none > "$work/tpm.log" 2>&1 &
tpm_pid=$!
trap 'kill "$tpm_pid" 2>/dev/null || :; wait "$tpm_pid" 2>/dev/null || :' EXIT HUP INT TERM
n=0
while test ! -S "$work/tpm.sock"; do
    kill -0 "$tpm_pid" || { cat "$work/tpm.log" >&2; exit 1; }
    n=$((n + 1))
    test "$n" -lt 100 || { echo 'TPM socket did not appear' >&2; exit 1; }
    sleep .05
done

# Firmware code is read-only; the verified enrolled variables are a private,
# writable copy. The serial terminal hosts today's first-boot wizard.
timeout --foreground --kill-after=10s 900s qemu-system-x86_64 \
    -machine q35,accel=kvm,smm=on -cpu host -smp 4 -m 3072M \
    -nodefaults -no-reboot -global driver=cfi.pflash01,property=secure,value=on \
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$code" \
    -drive "if=pflash,format=raw,unit=1,file=$work/vars.fd" \
    -drive "if=virtio,format=qcow2,file=$work/installed.qcow2" \
    -chardev "socket,id=waytpm,path=$work/tpm.sock" \
    -tpmdev emulator,id=waytpm,chardev=waytpm -device tpm-tis,tpmdev=waytpm \
    -device virtio-rng-pci -device virtio-vga \
    -device virtio-keyboard-pci -device virtio-tablet-pci \
    -display gtk -serial mon:stdio -nic user,model=virtio-net-pci
```

The GTK window shows the splash and GDM; answer the current first-boot questions
in the terminal running QEMU. The user-mode NIC permits an explicitly configured
HTTPS provider to work later. Leave it out (`-nic none`) for an offline walk. The
preview has no inbound login service. The 900-second bound ends the attempt; a
timeout is not evidence of a successful boot. Shut down from the guest, then keep
`installed.qcow2`, `vars.fd`, and `tpm/` together for a returning boot. To repeat
the test from pristine media, run the script again for a new folder. Do not boot
or edit `medium.qcow2` or the original downloaded assets.

Continue with the [first-use guide](preview-guide.md). For a broken boot, use
[host-side recovery](preview-recovery.md). This command path has been shell-checked
and exercised with host fixtures; a fresh-reader boot is still a separate VM lane
check.

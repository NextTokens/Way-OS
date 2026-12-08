# Run the Debian 13 preview in a VM

This recipe starts with the release's `MANIFEST`, `MANIFEST.sig`, image asset (or
split parts), and enrolled `-vars.fd` asset. Each interactive boot is bounded
to two hours so there is time for an estimated 20–40 minute first-use walk and a clean
guest shutdown. This is a test-key preview, not a release-key image.

## Debian 13 host prerequisites

The supported host is **Debian 13 (trixie) on x86-64** with KVM enabled, read and
write access to `/dev/kvm` for your account, and a graphical desktop session with
a pointing device (used to approve consent requests in the GTK window). Allow
4 virtual CPUs, 3 GiB of guest RAM, and free disk space for the download, a
private verified copy, and the 12 GiB virtual disk (which can occupy more space
than the compressed download and grows as the guest writes to it). Standard
Debian base utilities (`sh`, `coreutils`, `awk`, `grep`, `diffutils`) are
assumed.

| Task | Debian 13 packages | What the scripts use |
|---|---|---|
| Verify and boot the preview VM (this recipe and `tools/preview/verify`) | `qemu-system-x86`, `qemu-utils`, `qemu-system-gui`, `ovmf`, `swtpm`, `openssh-client` | `qemu-system-x86_64`, `qemu-img`, QEMU GTK display (`-display gtk`), `/usr/share/OVMF/OVMF_CODE_4M.secboot.fd`, `swtpm`, `ssh-keygen` |
| Reassemble a split image packet (`form split`) | `zstd` | `zstd` (unpacks `.qcow2.zst.partNNN` parts in `tools/preview/verify`) |
| Optional full source-bundle check ([`verify-sources --disk`](preview-signing.md#verify-the-matching-source-bundle)) | `python3`, `git`, `zstd`, `openssh-client` (plus the pinned Debian tool root; set `WAY_PREVIEW_WORKDIR` on a read-only checkout) | `python3` (standard library only), `git` (kernel series replay in `tools/check-sources.py`), `zstd`, `ssh-keygen`, and the tool root's `qemu-img` |
| Optional host-side recovery ([recovery guide](preview-recovery.md)) | `python3` (plus a writable checkout with its pinned Debian tool root); `gdisk` only for the manual Level 2 plain-command fallback | `tools/preview-recover.py`, `tools/readback.py`, `image/install.py`, and the tool root's `qemu-img` (`/usr/sbin/sgdisk` only for plain commands) |

Running this VM recipe does **not** require `local/toolroot-debian`. Only the
optional source-bundle `--disk` check and host-side recovery need the pinned
Debian tool root (`ca-certificates` is used only when fetching that tool root
online; assembling the tool root and running Level 3 recovery require a writable
checkout — see [recovery prerequisites](preview-recovery.md#what-you-need) for
offline assembly). None of these recipes fetches release files or installs
host packages; check what is installed on your host before starting (for example
with `dpkg-query -W`).

## Prepare and run the VM recipe

Get the signers file and the signing key's expected `SHA256:...` fingerprint
from the release's separately published key information. Pass that independent
fingerprint as the third argument; the script compares it with the key that
actually signed the manifest before it installs or boots anything. The first real download key and
release link are still pending; a test-key bundle needs its matching test public
key. Keep the downloaded release folder unchanged.

Use the directory containing the image `MANIFEST` (the `image/` directory in
the test packet) as the first argument. The paths can be absolute.

- **Writable checkout (default):** From the repository root, save the script
  block below as a shell script and pass the release folder, signers file, and
  expected signing-key fingerprint as its three arguments. With no extra
  variables set, it runs `./tools/preview/verify` and creates a fresh private
  (`0700`) run folder under `local/tmp`.
- **Read-only checkout (independent work directory, no symlinks needed):** When
  the repository is read-only (or you prefer to keep VM state outside it),
  create a separate private writable work directory outside the repository, save
  the script block below into it as `"$work_root/preview-vm.sh"`, and pass the
  repository in `WAY_PREVIEW_REPO` (defaults to `.`) and the writable work
  directory in `WAY_PREVIEW_WORKDIR` (defaults to `local/tmp`). Both variables
  accept paths containing spaces or commas, and no symlinks into the repository
  are needed.

To prepare an independent work directory (for example under `$HOME/way-preview-work`):

```
work_root='/path/to/writable/work-dir'
mkdir -p -- "$work_root"
chmod 700 -- "$work_root"
```

After saving the script block below to `"$work_root/preview-vm.sh"`, run it from
any directory (if you are already in the read-only repository root, you can omit
`WAY_PREVIEW_REPO`):

```
work_root='/path/to/writable/work-dir'
WAY_PREVIEW_REPO='/path/to/readonly/waylinux' \
WAY_PREVIEW_WORKDIR="$work_root" \
sh "$work_root/preview-vm.sh" \
    '/path/to/release-image-dir' \
    '/path/to/allowed_signers' \
    'SHA256:expected-fingerprint'
```

The script verifies before copying, checks that changing one asset is refused,
then fills a blank disk with `qemu-img` using the same conversion as the image
installer. The VM's writable firmware store and TPM state stay in the printed
run folder; keep that folder for later boots or recovery.

```sh
#!/bin/sh
set -eu
release_dir=${1:?give the release folder}
signers=${2:?give the published signers file}
expected_fingerprint=${3:?give the independently published SHA256 fingerprint}
repo_dir=${WAY_PREVIEW_REPO:-.}
work_root=${WAY_PREVIEW_WORKDIR:-local/tmp}
code=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.secboot.fd}
test -r "$code"
test -w /dev/kvm
case "$expected_fingerprint" in SHA256:*) ;; *) echo 'Expected a SHA256 fingerprint' >&2; exit 1 ;; esac
repo_dir=$(CDPATH= cd -- "$repo_dir" 2>/dev/null && pwd -P) || {
    echo "Repository folder not found: ${WAY_PREVIEW_REPO:-.}; run from the repository root or set WAY_PREVIEW_REPO" >&2
    exit 1
}
verify_tool=${repo_dir%/}/tools/preview/verify
test -r "$verify_tool" || {
    echo "Cannot read $verify_tool; run from the repository root or set WAY_PREVIEW_REPO" >&2
    exit 1
}
mkdir -p -- "$work_root" || {
    echo "Cannot create work directory $work_root; set WAY_PREVIEW_WORKDIR to a writable directory" >&2
    exit 1
}
work_root=$(CDPATH= cd -- "$work_root" && pwd -P)
test -w "$work_root" || {
    echo "Work directory is not writable: $work_root; set WAY_PREVIEW_WORKDIR to a writable directory" >&2
    exit 1
}
work=$(mktemp -d "${work_root%/}/preview-vm.XXXXXX")
work=$(CDPATH= cd -- "$work" && pwd -P)
chmod 700 "$work"
printf 'Keep this run folder: %s\n' "$work"

# Verification covers the manifest signature, every asset, and the final image.
# OUT is used only when the release contains split parts.
if sh "$verify_tool" "$release_dir/MANIFEST" "$signers" "$work/assembled.qcow2" > "$work/verify.log" 2>&1; then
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
if sh "$verify_tool" "$work/tampered/MANIFEST" "$signers" "$work/tampered-output.qcow2" > "$work/tamper.log" 2>&1; then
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

The GTK window shows the first-boot setup screen before GDM (at QEMU's default
640×480 window size, scroll or press Tab to bring the lower questions into view
above **Finish setup**; see the [first-use guide](preview-guide.md#first-boot-and-login)).
Answer its questions on the VM's screen, using the virtio keyboard or tablet. The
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
switching modes. The command has the same two-hour limit, runs directly from any
working directory without writing to the repository, and makes a fresh TPM
socket while reusing `tpm/`. To repeat from pristine media instead, run the
first script again for a new folder. Do not boot or edit `medium.qcow2` or the
original downloaded assets.

Continue with the [first-use guide](preview-guide.md). For a broken boot, use
[host-side recovery](preview-recovery.md) (if `$work` lives outside a writable
checkout's `local/`, such as under `WAY_PREVIEW_WORKDIR`, Level 3 uses the
[two-argument form](preview-recovery.md#level-3-keep-a-copy-of-the-home-folders-then-start-fresh)
in a writable checkout). The host fixture checks the install commands, writable
and read-only checkout paths, and returning-boot invocation without booting a
guest. The [project status](STATUS.md) records the signed VM reader result.

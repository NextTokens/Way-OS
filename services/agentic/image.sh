#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Add this unit's package to the existing image recipe, in private staging.
# No edits to another unit's recipe or installed development host.
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
cd "$WL"
export TMPDIR=$WL/local/tmp/way-agentic/image
export WL_IMAGE_SCRATCH=$TMPDIR WL_IMAGE_OUT=$WL/local/build/way-agentic/image
export WL_KERNEL_SRC=${WL_KERNEL_SRC:-$WL/.worktrees/way-agentic}
export WL_KERNEL_OUT=${WL_KERNEL_OUT:-$WL/local/build/kernel-way-agentic}
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
mkdir -p "$TMPDIR"
sh image/build.sh --stage-only
sh services/agentic/build.sh kernel
payload=$TMPDIR/builder
mkdir -p "$payload/agentic/examples"
home_map=
if [ -n "${HOME:-}" ] && [ "$HOME" != / ]; then
    home_map="-ffile-prefix-map=$HOME=/home/build"
fi
# shellcheck disable=SC2086
cc -static -O2 -Wall -Wextra -Werror $home_map -ffile-prefix-map="$WL=/waylinux" \
    services/agentic/console-drain.c -o "$payload/agentic/console-drain"
cp local/build/way-agentic/kernel/bin/way-agentic "$payload/agentic/"
cp services/agentic/way-action services/agentic/*.service services/agentic/50-way-agentic.rules services/agentic/install-guest.sh "$payload/agentic/"
cp services/agentic/examples/* "$payload/agentic/examples/"
cat >> "$payload/test.sh" <<'GUEST'
sh /way/payload/agentic/install-guest.sh
# Use the already reviewed target's OnFailure event; there is no event socket
# reachable from the confined requester and no way to skip the isolated card.
mkdir -p /etc/systemd/system/way-w1-harmless.service.d
printf '[Unit]\nOnFailure=way-agentic-failed@way-w1-harmless.service\n' > /etc/systemd/system/way-w1-harmless.service.d/agentic.conf
systemctl enable way-loop.service way-agentic-watch.service
cp /way/payload/agentic.manifest /etc/way/agentic-manifest
sync
echo 'WAY-AGENTIC image package installed'
GUEST
(cd "$payload" && sha256sum agentic/*service agentic/way-agentic agentic/way-action agentic/console-drain agentic/examples/*) >"$payload/agentic.manifest"
# Include the modified builder in the original image's exact binary manifest.
sed -i '/  test.sh$/d' "$payload/manifest"
(cd "$payload" && sha256sum test.sh agentic.manifest) >>"$payload/manifest"
name=way-agentic-image-$(date +%Y%m%d-%H%M%S)-$$
WL_INSTANCE_BASE=desktop WL_INSTANCE_COMMIT="$name" WL_INSTANCE_NET=1 WL_VM_MEMORY=3072 WL_VM_SECONDS=900 \
 sh tools/instance/run-instance.sh "$payload" >"$TMPDIR/build-instance.log" 2>&1 || { cat "$TMPDIR/build-instance.log"; exit 1; }
grep '^WAY-\|^run-instance:' "$TMPDIR/build-instance.log"
qemu-img convert -O qcow2 "$WL/local/build/instance/$name.qcow2" "$WL_IMAGE_OUT/way-agentic.new.qcow2"
qemu-img check "$WL_IMAGE_OUT/way-agentic.new.qcow2"
mv "$WL_IMAGE_OUT/way-agentic.new.qcow2" "$WL_IMAGE_OUT/way-agentic.qcow2"
sha256sum "$WL_IMAGE_OUT/way-agentic.qcow2" >"$WL_IMAGE_OUT/SHA256SUMS"
echo "way-agentic image: $WL_IMAGE_OUT/way-agentic.qcow2"

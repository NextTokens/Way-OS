#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY (tests/way-debpin/run.sh install): the gate (tools/instance/payloads/gate/run.sh,
# copied beside this file as gate.sh by the suite), then a few packages installed from the
# pinned snapshot through the package-source step, recorded with what the run must show twice
# alike: each installed package's version and architecture and the SHA-256 of the .deb APT
# fetched for it (packages.txt), beside the step's own record of the indexes.
set -eu
here=$(cd -- "${0%"${0##*/}"}." && pwd && echo .); here=${here%?}; here=${here%?}
results=${WAY_RESULTS:-/way/results}
sh "$here/gate.sh"
# The image's own keyring against the keyring package as the pinned snapshot serves it (the
# file's SHA-256 there is in docs/interfaces/way-instance.md), and dpkg's checksums of it.
echo "WAY-DEBPIN image-keyring sha256=$(sha256sum < /usr/share/keyrings/debian-archive-keyring.pgp | cut -d' ' -f1) package=$(dpkg-query -W -f '${Version}' debian-archive-keyring)"
dpkg --verify debian-archive-keyring && echo "WAY-DEBPIN image-keyring dpkg-verify=clean"
sh /way/payload/.way-apt-snapshot.sh
dpkg-query -W -f '${Package}\n' | LC_ALL=C sort > /run/way-before
apt-get clean
# shellcheck disable=SC2046  # package names, one word each
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $(cat "$here/packages") > "$results/install.log" 2>&1 || {
    tail -n 20 "$results/install.log"; echo "WAY-DEBPIN FAILED the packages did not install"; exit 1;
}
dpkg-query -W -f '${Package}\n' | LC_ALL=C sort > /run/way-after
: > "$results/packages.txt"
for deb in /var/cache/apt/archives/*.deb; do
    [ -f "$deb" ] || continue
    printf '%s %s %s %s\n' "$(dpkg-deb -f "$deb" Package)" "$(dpkg-deb -f "$deb" Version)" \
        "$(dpkg-deb -f "$deb" Architecture)" "$(sha256sum < "$deb" | cut -d' ' -f1)" >> "$results/packages.txt"
done
LC_ALL=C sort -o "$results/packages.txt" "$results/packages.txt"
added=$(LC_ALL=C comm -13 /run/way-before /run/way-after | tr '\n' ' ')
fetched=$(cut -d' ' -f1 "$results/packages.txt" | tr '\n' ' ')
[ "$added" = "$fetched" ] || { echo "WAY-DEBPIN FAILED installed '$added', fetched '$fetched'"; exit 1; }
while read -r name version arch sum; do
    [ "$(dpkg-query -W -f '${Version}' "$name")" = "$version" ] || { echo "WAY-DEBPIN FAILED $name is not $version"; exit 1; }
    echo "WAY-DEBPIN package $name $version $arch sha256=$sum"
done < "$results/packages.txt"
echo "WAY-DEBPIN installed $(wc -l < "$results/packages.txt") packages"

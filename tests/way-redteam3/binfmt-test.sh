#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
cd /way
mkdir -p /sbin
cat > /sbin/modprobe <<'EOF'
#!/bin/sh
for arg; do last=$arg; done
[ "$last" = fs-binfmt_misc ] || exit 1
exec /bin/insmod /way/binfmt_misc.ko
EOF
chmod 755 /sbin/modprobe
./binfmt_request

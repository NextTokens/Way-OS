# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced by the kernel build scripts once WL is the repository root:
#     . "$WL/tools/kernel-builder.sh"
#     kernel_builder || exit 1
#
# The kernel builder (WL_KERNEL_BUILDER), decided here for every script that builds a kernel or
# names its output (tools/build-kernel.sh, tools/kernel-variant.sh, the variant build scripts of
# kernel/variants.conf), so they never disagree:
#   guest             the DEFAULT, also when unset: every variant is built in the Debian builder
#                     guest (tools/build-kernel-guest.sh), which boots the pinned image's own kernel
#                     by default and holds the boot kernel's chain to its allowlist
#                     (WL_KERNEL_REQUIRE_GUEST_BOOT, tools/kernel-guest-verify.sh --chain). An
#                     image, a Secure Boot image, the agentic image and a test all boot outputs
#                     made so: decision 10 refuses a kernel built on the development machine
#                     wherever an artifact depends on it.
#   host-development  the development mode, asked for by name only: the kernel is built on THIS
#                     machine with the toolchain env.sh and kernel/base.env name, for
#                     working on the kernel itself (a quick rebuild, make targets, an external
#                     module with --make). Its output is no guest build: no image builder takes it
#                     (image/build.sh, services/agentic/image.sh, image/secureboot/build-debian.sh
#                     and the release build refuse a kernel that is not a guest build whose chain
#                     passes the allowlist), and nothing boots or packs it: the boot check
#                     (tools/kernel-guest-verify.sh --boot) refuses a kernel built here in every
#                     mode, this one too, so no run of it exists to be taken for evidence.
#   host              refused: the word that once meant the default is not taken for a build on
#                     this machine; the refusal names the development mode.
# kernel_builder
#   Sets and exports WL_KERNEL_BUILDER to guest or host-development, or prints one line why not
#   and returns 1.
kernel_builder() {
    case "${WL_KERNEL_BUILDER:-guest}" in
    guest|host-development)
        WL_KERNEL_BUILDER=${WL_KERNEL_BUILDER:-guest}
        export WL_KERNEL_BUILDER ;;
    host)
        echo "kernel builder: WL_KERNEL_BUILDER=host: refused: a kernel built on this machine is not built where an image or a test boots it (decision 10); unset, every variant is built in the Debian builder guest; for development on this machine only, WL_KERNEL_BUILDER=host-development (tools/kernel-builder.sh)" >&2
        return 1 ;;
    *)
        echo "kernel builder: WL_KERNEL_BUILDER is guest (the default) or host-development, not ${WL_KERNEL_BUILDER:-}" >&2
        return 1 ;;
    esac
}
# kernel_default_out <name>
#   The output a script that boots or packs a kernel takes when WL_KERNEL_OUT is unset (WL set):
#   local/build/kernel-<name>, ending in -guest under the guest builder, as tools/kernel-variant.sh
#   names a guest build's output of linux/. A build on this machine at the bare name is never taken
#   by default; whatever is taken is held to tools/kernel-guest-verify.sh --boot.
kernel_default_out() {
    kernel_builder || return 1
    case "$WL_KERNEL_BUILDER" in
    guest) printf '%s\n' "$WL/local/build/kernel-$1-guest" ;;
    *) printf '%s\n' "$WL/local/build/kernel-$1" ;;
    esac
}

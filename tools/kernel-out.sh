# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced by suite scripts once WL is the repository root:
#     . "$WL/tools/kernel-out.sh"
#     kernel_out <variant>
#
# kernel_out <variant>
#   Without WL_KERNEL_OUT: the variant's output, from tools/kernel-variant.sh, built from
#   WL_KERNEL_SRC (default linux/) when its stamp is stale. With WL_KERNEL_OUT: that build as it
#   is, which must exist, unless WL_KERNEL_BUILD=1 asks to build the variant into it (under the
#   same lock and disk guard). Exports WL_KERNEL_OUT and holds it (kernel_hold).
# kernel_hold <output>
#   Holds <output>.lock shared on the next free of descriptors 6, 5 and 4, until the calling
#   shell and every child that inherited the descriptor have exited. Builds, rebuilds and module
#   re-signing take the lock exclusively, so they wait until no suite uses the output.
#   WL_KERNEL_HELD lists the outputs this run holds; tools/kernel-variant.sh refuses to rebuild
#   one of them under its holder instead of waiting for itself.

kernel_lock_fds=${kernel_lock_fds:-6 5 4}

kernel_hold() {
    _kernel_out=$(cd "$1" && pwd) || return 1
    case ":${WL_KERNEL_HELD:-}:" in *":$_kernel_out:"*) return 0 ;; esac
    set -- $kernel_lock_fds
    if [ $# -eq 0 ]; then
        echo "kernel_hold: no free descriptor to hold $_kernel_out" >&2
        return 1
    fi
    _kernel_fd=$1
    shift
    kernel_lock_fds=$*
    eval "exec $_kernel_fd>>\"\$_kernel_out.lock\""
    flock -s "$_kernel_fd"
    WL_KERNEL_HELD=${WL_KERNEL_HELD:+$WL_KERNEL_HELD:}$_kernel_out
    export WL_KERNEL_HELD
}

kernel_out() {
    if [ -z "${WL_KERNEL_OUT:-}" ]; then
        WL_KERNEL_OUT=$(sh "${WL:?}/tools/kernel-variant.sh" "$1") || return 1
    elif [ "${WL_KERNEL_BUILD:-0}" = 1 ]; then
        WL_KERNEL_OUT=$(sh "${WL:?}/tools/kernel-variant.sh" --into "$WL_KERNEL_OUT" "$1") || return 1
        # Built once; the suites this one starts use it as it is.
        unset WL_KERNEL_BUILD
    elif [ ! -f "$WL_KERNEL_OUT/arch/x86/boot/bzImage" ]; then
        echo "kernel_out: no kernel build at $WL_KERNEL_OUT; unset WL_KERNEL_OUT for the" \
             "$1 variant, or set WL_KERNEL_BUILD=1 to build it there" >&2
        return 1
    fi
    export WL_KERNEL_OUT
    kernel_hold "$WL_KERNEL_OUT"
}

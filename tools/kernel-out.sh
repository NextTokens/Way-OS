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
# kernel_own
#   For a run that changes its output itself (the release build re-signs its modules): holds
#   WL_KERNEL_OUT (which need not exist yet) exclusively for the rest of the run and exports
#   WL_KERNEL_OWNED, so `tools/kernel-variant.sh --into` builds there without locking again,
#   and WL_KERNEL_HELD, so the suites the run starts use it as held. Nothing else can use the
#   output meanwhile.
#
# Outputs are named by their physical path (cd -P), as tools/kernel-variant.sh names them, so one
# output spelled through a link is held under the same lock.
#
# Lock order: outputs before Secure Boot keys (image/secureboot/keys.sh). Asking for an output
# this run does not hold yet, while it holds keys, is refused rather than risking a deadlock
# with a build that holds the output and waits for the keys.

kernel_lock_fds=${kernel_lock_fds:-6 5 4}

kernel_hold() {
    _kernel_out=$(CDPATH= cd -P -- "$1" && pwd -P && echo .) || return 1
    _kernel_out=${_kernel_out%?}; _kernel_out=${_kernel_out%?}
    case ":${WL_KERNEL_HELD:-}:" in *":$_kernel_out:"*) return 0 ;; esac
    kernel_lock_order "$_kernel_out" || return 1
    kernel_lock_open || return 1
    flock -s "$_kernel_fd"
    WL_KERNEL_HELD=${WL_KERNEL_HELD:+$WL_KERNEL_HELD:}$_kernel_out
    export WL_KERNEL_HELD
}

kernel_lock_order() {
    [ -z "${WL_SECUREBOOT_KEYS_HELD:-}" ] && return 0
    echo "kernel_out: lock order: this run holds Secure Boot keys ($WL_SECUREBOOT_KEYS_HELD);" \
         "take $1 before the keys" >&2
    return 1
}

# The next free descriptor of kernel_lock_fds, opened on <output>.lock, in _kernel_fd.
kernel_lock_open() {
    set -- $kernel_lock_fds
    if [ $# -eq 0 ]; then
        echo "kernel_out: no free descriptor to hold $_kernel_out" >&2
        return 1
    fi
    _kernel_fd=$1
    shift
    kernel_lock_fds=$*
    eval "exec $_kernel_fd>>\"\$_kernel_out.lock\""
}

kernel_own() {
    : "${WL_KERNEL_OUT:?kernel_own needs WL_KERNEL_OUT}"
    mkdir -p -- "$WL_KERNEL_OUT"
    _kernel_out=$(CDPATH= cd -P -- "$WL_KERNEL_OUT" && pwd -P && echo .) || return 1
    _kernel_out=${_kernel_out%?}; _kernel_out=${_kernel_out%?}
    kernel_lock_order "$_kernel_out" || return 1
    case ":${WL_KERNEL_HELD:-}:" in
    *":$_kernel_out:"*) echo "kernel_own: $_kernel_out is already held by this run" >&2
                        return 1 ;;
    esac
    kernel_lock_open || return 1
    flock -x "$_kernel_fd"
    WL_KERNEL_OWNED=${WL_KERNEL_OWNED:+$WL_KERNEL_OWNED:}$_kernel_out
    WL_KERNEL_HELD=${WL_KERNEL_HELD:+$WL_KERNEL_HELD:}$_kernel_out
    WL_KERNEL_OUT=$_kernel_out
    export WL_KERNEL_OWNED WL_KERNEL_HELD WL_KERNEL_OUT
}

# kernel_tmpdir: a suite's TMPDIR that does not exist yet (a clean checkout's local/tmp/<suite>) is
# made before the shared check (tools/kernel-guest-verify.sh) makes its scratch in it, when the
# path, resolved physically from its nearest existing folder, lies inside the checkout's
# local/tmp; any other TMPDIR is left as it is (and the check fails as before).
kernel_tmpdir() {
    _kt_dir=${TMPDIR:-}
    case "$_kt_dir" in /*) ;; *) return 0 ;; esac
    case "/$_kt_dir/" in */../*|*/./*) return 0 ;; esac
    [ ! -e "$_kt_dir" ] && [ ! -L "$_kt_dir" ] || return 0
    _kt_wl=$(CDPATH= cd -P -- "${WL:?}" 2> /dev/null && pwd -P && echo .) || return 0
    _kt_wl=${_kt_wl%?}; _kt_wl=${_kt_wl%?}
    _kt_base=$_kt_wl/local/tmp
    # The checkout's own local/tmp only: one that is a link, or resolves anywhere but there, is not.
    [ ! -L "$WL/local/tmp" ] || return 0
    if [ -d "$WL/local/tmp" ]; then
        _kt_base=$(CDPATH= cd -P -- "$WL/local/tmp" && pwd -P && echo .) || return 0
        _kt_base=${_kt_base%?}; _kt_base=${_kt_base%?}
    fi
    [ "$_kt_base" = "$_kt_wl/local/tmp" ] || return 0
    _kt_up=${_kt_dir%/} _kt_rest=
    while [ ! -e "$_kt_up" ] && [ ! -L "$_kt_up" ]; do
        _kt_rest=/${_kt_up##*/}$_kt_rest
        _kt_up=${_kt_up%/*}
        [ -n "$_kt_up" ] || return 0
    done
    _kt_real=$(CDPATH= cd -P -- "$_kt_up" 2> /dev/null && pwd -P && echo .) || return 0
    _kt_real=${_kt_real%?}; _kt_real=${_kt_real%?}
    _kt_real=$_kt_real$_kt_rest
    case "$_kt_real" in "$_kt_base"/?*) mkdir -p -- "$_kt_real" 2> /dev/null || : ;; esac
}

kernel_out() {
    kernel_tmpdir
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
    # Resolved and held first, then checked: the shared check of a guest build's output
    # (tools/kernel-guest-verify.sh, a host build's passes) and every use after it happen under
    # the same hold, so no build changes the output between them.
    kernel_hold "$WL_KERNEL_OUT" || return 1
    _kernel_checked=$(CDPATH= cd -P -- "$WL_KERNEL_OUT" && pwd -P && echo .) || return 1
    _kernel_checked=${_kernel_checked%?}; _kernel_checked=${_kernel_checked%?}
    # The boot check, for an output the caller named as for one kernel-variant.sh chose: the pinned
    # image's own kernel, or a guest build whose whole chain passes the allowlist; a kernel built
    # here is refused in every mode (tools/kernel-guest-verify.sh --boot), before the caller makes
    # any folder or disk.
    if ! sh "${WL:?}/tools/kernel-guest-verify.sh" --boot "$_kernel_checked" > /dev/null; then
        echo "kernel_out: $WL_KERNEL_OUT is refused: it does not pass tools/kernel-guest-verify.sh --boot (the line above names the check)" >&2
        return 1
    fi
}

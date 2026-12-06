# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced by the image builders once WL is the repository root:
#     . "$WL/image/source-inputs.sh"
#     image_source_inputs_check "<caller>" "$WL" "$WL_KERNEL_SRC"
#
# Fail-closed source-input guard for the standard (image/build.sh), Secure Boot
# (image/secureboot/build-debian.sh) and agentic (services/agentic/image.sh) image builds.
#
# An image's manifest records an outer Git commit and a kernel Git commit. Because staging
# reads working-tree files from both repositories, any dirty tracked input (staged, unstaged,
# deleted, mode-changed or symlink-substituted) or untracked file inside the shipped-input
# paths would let working-tree bytes enter a shipped image under a recorded Git commit.
# Legitimate untracked local scratch under local/ lies outside these paths and is unaffected.

IMAGE_SOURCE_INPUT_PATHS="env.sh brand desktop image kernel services tests/way-audit/verify tools"
IMAGE_KERNEL_UAPI_PATHS="include/uapi/linux/way.h include/uapi/linux/way_consent.h include/uapi/linux/lsm.h include/uapi/linux/landlock.h"

_image_source_check_repo() {
    _isi_caller=$1
    _isi_label=$2
    _isi_dir=$3
    _isi_paths=$4
    _isi_require_blobs=${5:-0}

    [ -d "$_isi_dir" ] || {
        echo "$_isi_caller: $_isi_label $_isi_dir does not exist: refused" >&2
        return 1
    }
    _isi_phys=$(CDPATH= cd -P -- "$_isi_dir" 2>/dev/null && pwd -P && echo .) || {
        echo "$_isi_caller: $_isi_label $_isi_dir cannot be resolved: refused" >&2
        return 1
    }
    _isi_phys=${_isi_phys%?}; _isi_phys=${_isi_phys%?}

    _isi_top=$(git --no-optional-locks -C "$_isi_phys" rev-parse --show-toplevel 2>/dev/null) || {
        echo "$_isi_caller: $_isi_label $_isi_dir is not a Git worktree: an image builds from committed Git sources only" >&2
        return 1
    }
    _isi_top_phys=$(CDPATH= cd -P -- "$_isi_top" 2>/dev/null && pwd -P && echo .) || {
        echo "$_isi_caller: $_isi_label Git worktree root $_isi_top cannot be resolved: refused" >&2
        return 1
    }
    _isi_top_phys=${_isi_top_phys%?}; _isi_top_phys=${_isi_top_phys%?}
    if [ "$_isi_phys" != "$_isi_top_phys" ]; then
        echo "$_isi_caller: $_isi_label $_isi_dir is not the root of a Git worktree (root is $_isi_top): refused" >&2
        return 1
    fi

    _isi_head=$(git --no-optional-locks -C "$_isi_phys" rev-parse --verify -q 'HEAD^{commit}' 2>/dev/null) || {
        echo "$_isi_caller: $_isi_label $_isi_dir has no HEAD commit: refused" >&2
        return 1
    }
    case "$_isi_head" in
    [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
    *)
        echo "$_isi_caller: $_isi_label $_isi_dir HEAD is not a commit object: refused" >&2
        return 1 ;;
    esac

    if [ "$_isi_require_blobs" = 1 ]; then
        # shellcheck disable=SC2086  # fixed list of path names without spaces
        for _isi_path in $_isi_paths; do
            _isi_entry=$(git --no-optional-locks -C "$_isi_phys" ls-tree "$_isi_head" -- "$_isi_path" 2>/dev/null | cut -d ' ' -f 1,2) || _isi_entry=
            case "$_isi_entry" in
            '100644 blob'|'100755 blob') ;;
            *)
                echo "$_isi_caller: $_isi_label $_isi_path is not a regular file in HEAD ($_isi_head): refused" >&2
                return 1 ;;
            esac
        done
    fi

    # core.fileMode=true ensures executable-bit changes are never masked by local Git config.
    # shellcheck disable=SC2086  # fixed list of path names without spaces
    _isi_status=$(git --no-optional-locks -C "$_isi_phys" -c core.fileMode=true \
        status --porcelain=v1 --untracked-files=all -- $_isi_paths) || {
        echo "$_isi_caller: cannot read Git status of $_isi_label inputs: refused" >&2
        return 1
    }
    if [ -n "$_isi_status" ]; then
        _isi_first=$(printf '%s\n' "$_isi_status" | head -n 1)
        _isi_count=$(printf '%s\n' "$_isi_status" | wc -l | tr -d ' ')
        echo "$_isi_caller: dirty $_isi_label shipped inputs ($_isi_count entries, first: $_isi_first): commit or revert changes before building (local/ scratch is unaffected)" >&2
        return 1
    fi

    # Catch assume-unchanged or skip-worktree index flags that hide working-tree drift from status.
    # shellcheck disable=SC2086  # fixed list of path names without spaces
    _isi_flags=$(git --no-optional-locks -C "$_isi_phys" ls-files -v -- $_isi_paths |
        awk 'substr($0, 1, 2) != "H " { print; exit }') || {
        echo "$_isi_caller: cannot inspect Git index flags of $_isi_label inputs: refused" >&2
        return 1
    }
    if [ -n "$_isi_flags" ]; then
        echo "$_isi_caller: $_isi_label shipped input has non-standard Git index flag ($_isi_flags): refused" >&2
        return 1
    fi
}

image_source_inputs_check() {
    _isi_require_ksrc=0
    if [ "${1:-}" = --require-kernel-src ]; then
        _isi_require_ksrc=1
        shift
    fi
    if [ $# -ne 3 ]; then
        echo "image_source_inputs_check: expected [--require-kernel-src] <caller> <checkout> <kernel_src>" >&2
        return 1
    fi
    _image_source_check_repo "$1" "checkout" "$2" "$IMAGE_SOURCE_INPUT_PATHS" 0 || return 1
    if [ "$_isi_require_ksrc" = 1 ] || [ -e "$3" ] || [ -L "$3" ]; then
        _image_source_check_repo "$1" "kernel source" "$3" "$IMAGE_KERNEL_UAPI_PATHS" 1 || return 1
    fi
}

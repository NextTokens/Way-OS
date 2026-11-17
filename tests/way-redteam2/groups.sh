# SPDX-License-Identifier: GPL-3.0-or-later
# The groups of the second red-team battery, for the host side. Sourced by run.sh and judge.sh.
# guest/rt2_main.c has the same names in the same order; host-test.sh checks that they agree.

RT2_GROUP_NAMES="pool oracle wedge handoff routes regress"

# rt2_groups <what was asked for>
#   Prints the groups to run on one line, separated by single spaces: "all" for nothing or
#   "all", otherwise the names as given (spaces or commas between them). Fails, saying why on
#   standard error, for a name that is no group, a name given twice, or "all" beside a name.
rt2_groups() {
    _rt2_out=
    for _rt2_name in $(printf '%s' "${1:-all}" | tr ',' ' '); do
        case " $RT2_GROUP_NAMES all " in
        *" $_rt2_name "*) ;;
        *) echo "rt2: unknown group '$_rt2_name' (all, or any of: $RT2_GROUP_NAMES)" >&2; return 1 ;;
        esac
        case " $_rt2_out " in
        *" $_rt2_name "*) echo "rt2: group '$_rt2_name' named twice" >&2; return 1 ;;
        esac
        _rt2_out="${_rt2_out:+$_rt2_out }$_rt2_name"
    done
    case "$_rt2_out" in
    "") _rt2_out=all ;;
    all) ;;
    *all*) case " $_rt2_out " in
           *" all "*) echo "rt2: 'all' beside other groups" >&2; return 1 ;;
           esac ;;
    esac
    printf '%s\n' "$_rt2_out"
}

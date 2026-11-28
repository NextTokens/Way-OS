#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The instance runner hands its caller each console line as the guest prints it
# (tools/instance/run-instance.sh, show). Callers drive a guest by its lines: a step's line makes
# tests/way-desktop/drive.py press keys and take screenshots while the guest waits for them. The
# runner once put `tr -d '\r'` between the console and its reader; GNU tr writes into a pipe in
# blocks of 4 KiB, so on a machine whose tr is GNU's (Debian's) a step's line reached the caller
# only when more output followed, and the guest gave up first (the second targeted run B of the
# clean Debian VM: seven display steps). A uutils tr writes each line at once, which hid it.
# Held here, with GNU's tools first on PATH (the machine's own when they are GNU's, else its
# gnu-prefixed copies): the function as the runner has it hands over a line before the next one is
# written, without its carriage returns, the WAY- lines alone unless verbose; the old form, the
# control, does not (it holds the line until the writer ends). No guest is started.
#   sh tests/way-tools/console_lines_test.sh <scratch folder>
set -eu
HERE=$(cd "$(dirname "$0")/../.." && pwd)
S=$1
rm -rf "$S"
mkdir -p "$S/gnu"
wrong=0 cases=0
expect() { # <label> <true|false>
    cases=$((cases + 1))
    if [ "$2" = true ]; then echo "console-lines: ok $1"; else echo "console-lines: WRONG $1"; wrong=$((wrong + 1)); fi
}
# GNU's tr, sed, grep, awk and cut first on PATH, where this machine has them.
for t in tr sed grep cut; do
    if "$t" --version 2> /dev/null | head -n 1 | grep -q 'GNU'; then
        ln -s "$(command -v "$t")" "$S/gnu/$t"
    elif command -v "gnu$t" > /dev/null 2>&1; then
        ln -s "$(command -v "gnu$t")" "$S/gnu/$t"
    fi
done
PATH=$S/gnu:$PATH
export PATH
gnu_tr=false
tr --version 2> /dev/null | head -n 1 | grep -q 'GNU coreutils' && gnu_tr=true
# The function as the runner has it, and the old form.
{ grep '^CR=' "$HERE/tools/instance/run-instance.sh" || :; sed -n '/^show() {$/,/^}$/p' "$HERE/tools/instance/run-instance.sh"; } > "$S/new.sh"
cat > "$S/old.sh" <<'EOF'
show() {
    tr -d '\r' | while IFS= read -r line; do
        case "$VERBOSE$line" in 1*|0WAY-*) printf '%s\n' "$line" ;; esac
    done
}
EOF
# arrival <function file>: the seconds from the start until the reader had the first line, and that
# line; the writer prints a second line four seconds after the first and then ends.
arrival() {
    start=$(date +%s)
    { printf 'WAY-ONE a\r\n'; printf 'not a WAY line\r\n'; sleep 4; printf 'WAY-TWO b\rc\r\n'; } |
        VERBOSE=0 RUN=$S HERE=$S sh -c '. "$1"; show' show "$1" |
        { IFS= read -r first; echo "$(( $(date +%s) - start )) $first"; cat > "$S/rest"; }
}
got=$(arrival "$S/new.sh")
expect "the runner's console function hands over a line before the next is written (${got%% *} s)" "$([ "${got%% *}" -le 1 ] && echo true || echo false)"
expect "... without its carriage return: '${got#* }'" "$([ "${got#* }" = 'WAY-ONE a' ] && echo true || echo false)"
expect "... the WAY- lines alone, every carriage return dropped: $(tr '\n' '|' < "$S/rest")" "$([ "$(cat "$S/rest")" = 'WAY-TWO bc' ] && echo true || echo false)"
expect "... and no program between the console and the reader" \
    "$(sed -n '/^show() {$/,/^    while IFS= read -r line; do$/p' "$HERE/tools/instance/run-instance.sh" | grep -q -E '\b(tr|sed|grep|awk|cut|stdbuf)\b' && echo false || echo true)"
if [ "$gnu_tr" = true ]; then
    got=$(arrival "$S/old.sh")
    expect "the control: the old form under GNU's tr holds the first line until the writer ends (${got%% *} s)" "$([ "${got%% *}" -ge 3 ] && echo true || echo false)"
else
    echo "console-lines: note: this machine has no GNU tr; the control is not run"
fi
echo "console-lines: $([ "$wrong" -eq 0 ] && echo PASS || echo FAIL) ($cases cases, $wrong wrong)"
[ "$wrong" -eq 0 ]

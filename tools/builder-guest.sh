# SPDX-License-Identifier: GPL-3.0-or-later
# builder_guest_inside <folder>: true only in a Debian builder guest. The rules and the threat they
# answer are tools/builder_guest.py's (its docstring); this is that file's shell form, and runs it:
# a shell reader cannot open a file without following a mount or a bind over it (cat, stat and
# readlink all do), which is what the Python form's openat2 refuses, so the rules live in one place.
# <folder> holds builder_guest.py (tools/ in a tree, the payload in the image builder). Before that
# file is run: the process is root (/usr/bin/id), and the folder and the file, by their real paths,
# are owned by root and writable by no one else, the file a regular file (not a link) with one name.
# Every program is named by its absolute path, so PATH plays no part. The body runs in a subshell:
# nothing of it is left in the shell that sources this file. Sourced, not run.
builder_guest_inside() (
    [ -n "${1:-}" ] || exit 1
    [ "$(/usr/bin/id -u)" = 0 ] && [ "$(/usr/bin/id -ru)" = 0 ] || exit 1
    folder=$(/usr/bin/realpath -e -- "$1" && echo .) || exit 1
    folder=${folder%?}; folder=${folder%?}
    [ -d "$folder" ] || exit 1
    file=$folder/builder_guest.py
    [ -f "$file" ] && [ ! -L "$file" ] || exit 1
    for held in "$folder" "$file"; do
        [ "$(/usr/bin/stat -c %u -- "$held")" = 0 ] || exit 1
        mode=$(/usr/bin/stat -c %a -- "$held") || exit 1
        case "$mode" in '' | *[!0-7]*) exit 1 ;; esac
        [ $(( 0$mode & 022 )) -eq 0 ] || exit 1
    done
    [ "$(/usr/bin/stat -c %h -- "$file")" = 1 ] || exit 1
    /usr/bin/python3 -I -S -B -- "$file" --inside
)

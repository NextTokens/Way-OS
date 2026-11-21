#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Copy standard input to standard output and to a file, byte for byte and as it arrives.

Usage: python3 -I tools/copy-stream.py [--end-line] FILE

In place of tee, on the build machine: reads at most 64 KiB at a time and passes each read on
at once, to the file and onward, so its memory does not grow with the length of a line and an
unfinished line is shown when it arrives. The file is created anew (truncated).

--end-line  when the input did not end with a line end, give the onward copy one, so that what
            is written after it begins a line of its own (the file stays the input byte for byte)

Exit status: 0 when the whole input reached both. A write that fails on either side is said on
standard error (once per side) and that side is written no more; the other side and the reading
go on to the end of the input, so that the program that writes it is not stopped half way; the
status is then 1. A file that cannot be created: its reason, the input passed onward and read to
the end, status 2. Usage: status 2.
"""
import os
import signal
import sys

CHUNK = 65536


def write_all(fd, data):
    view = memoryview(data)
    while view:
        done = os.write(fd, view)
        view = view[done:]


def main(argv):
    end_line = False
    if argv[:1] == ['--end-line']:
        end_line = True
        argv = argv[1:]
    if len(argv) != 1 or not argv[0]:
        print('copy-stream: usage: copy-stream.py [--end-line] FILE', file=sys.stderr)
        return 2
    path = argv[0]
    # A terminal's interrupt ends the copy as it would end tee, without a traceback.
    if signal.getsignal(signal.SIGINT) is signal.default_int_handler:
        signal.signal(signal.SIGINT, signal.SIG_DFL)
    status = 0
    try:
        out = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o666)
    except OSError as error:
        print(f'copy-stream: cannot create {path}: {error.strerror}; the input is passed on and read to its end',
              file=sys.stderr)
        out, status = None, 2
    onward = 1
    last = b''
    while True:
        try:
            data = os.read(0, CHUNK)
        except OSError as error:
            print(f'copy-stream: reading the input failed: {error.strerror}', file=sys.stderr)
            return 1
        if not data:
            break
        if out is not None:
            try:
                write_all(out, data)
            except OSError as error:
                print(f'copy-stream: writing {path} failed: {error.strerror}; it is not the whole input',
                      file=sys.stderr)
                out, status = None, max(status, 1)
        if onward is not None:
            try:
                write_all(onward, data)
                last = data[-1:]
            except OSError as error:
                print(f'copy-stream: writing the output failed: {error.strerror}; it is not the whole input',
                      file=sys.stderr)
                onward, status = None, max(status, 1)
    if end_line and onward is not None and last not in (b'', b'\n'):
        try:
            write_all(onward, b'\n')
        except OSError as error:
            print(f'copy-stream: writing the output failed: {error.strerror}', file=sys.stderr)
            status = max(status, 1)
    if out is not None:
        try:
            os.close(out)
        except OSError as error:
            print(f'copy-stream: closing {path} failed: {error.strerror}; it may not be whole', file=sys.stderr)
            status = max(status, 1)
    return status


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Copy standard input to standard output and to a file, byte for byte and as it arrives.

Usage: python3 -I tools/copy-stream.py [--end-line] [--stall SECONDS] FILE
       python3 -I tools/copy-stream.py --say [--to FD] [--within SECONDS] [--from FILE] [TEXT]

In place of tee, on the build machine: reads at most 64 KiB at a time and passes each read on
at once, to the file and onward, so its memory does not grow with the length of a line and an
unfinished line is shown when it arrives. The file is created anew (truncated).

--end-line  when the input did not end with a line end, give the onward copy one, so that what
            is written after it begins a line of its own (the file stays the input byte for byte)
--stall     an output that takes nothing for this long (default 10 seconds) has failed: a reader
            that keeps it open and does not read cannot hold the copy up past that

Exit status: 0 when the whole input reached both. Otherwise the side that failed: 3 the output
(a write failed, or it took nothing for --stall seconds), 4 the file (a write failed), 5 both,
2 the file could not be created. A side that failed is said on standard error once and written
no more; the other side and the reading go on to the end of the input, so that the program that
writes it is not stopped half way. 1: reading the input failed. 64: called wrongly.

--say writes the file's bytes (--from) and then TEXT with a line end to FD (default 1), at
once and without waiting longer than --within seconds (default 2) for an output that takes
nothing; status 0 when all of it was written, 1 when not (a --from file that cannot be read
is left out, and the line written all the same).
"""
import os
import select
import signal
import stat
import sys
import time

CHUNK = 65536
PIECE = 4096   # a pipe that polls writable takes this much without blocking


class Stalled(Exception):
    pass


def writer(fd, stall):
    """A function that writes all of its data to fd, or raises OSError or Stalled."""
    try:
        mode = os.fstat(fd).st_mode
    except OSError:
        mode = 0
    if stat.S_ISREG(mode) or stat.S_ISBLK(mode):
        def write_all(data):
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
        return write_all
    poll = select.poll()
    poll.register(fd, select.POLLOUT)

    def write_some(data):
        view = memoryview(data)
        last = time.monotonic()
        while view:
            if not poll.poll(max(0, int((last + stall - time.monotonic()) * 1000))):
                if time.monotonic() >= last + stall:
                    raise Stalled()
                continue
            view = view[os.write(fd, view[:PIECE]):]
            last = time.monotonic()
    return write_some


def say(argv):
    fd, within, source, text = 1, 2.0, None, None
    while argv:
        if argv[0] == '--to' and len(argv) > 1 and argv[1].isdigit():
            fd, argv = int(argv[1]), argv[2:]
        elif argv[0] == '--within' and len(argv) > 1:
            within, argv = float(argv[1]), argv[2:]
        elif argv[0] == '--from' and len(argv) > 1:
            source, argv = argv[1], argv[2:]
        elif len(argv) == 1:
            text, argv = argv[0], []
        else:
            return 64
    data, status = b'', 0
    if source is not None:
        try:
            with open(source, 'rb') as f:
                data = f.read()
        except OSError:
            status = 1   # the line is written all the same
    if text is not None:
        data += text.encode() + b'\n'
    try:
        writer(fd, within)(data)
    except (OSError, Stalled):
        return 1
    return status


def main(argv):
    if argv[:1] == ['--say']:
        try:
            return say(argv[1:])
        except ValueError:
            return 64
    end_line, stall = False, 10.0
    while argv[:1] in (['--end-line'], ['--stall']):
        if argv[0] == '--end-line':
            end_line, argv = True, argv[1:]
        elif len(argv) > 1:
            try:
                stall = float(argv[1])
            except ValueError:
                return 64
            argv = argv[2:]
        else:
            return 64
    if len(argv) != 1 or not argv[0]:
        print('copy-stream: usage: copy-stream.py [--end-line] [--stall SECONDS] FILE', file=sys.stderr)
        return 64
    path = argv[0]
    # A terminal's interrupt ends the copy as it would end tee, without a traceback.
    if signal.getsignal(signal.SIGINT) is signal.default_int_handler:
        signal.signal(signal.SIGINT, signal.SIG_DFL)
    created, file_failed, out_failed = True, False, False
    try:
        out = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o666)
        to_file = writer(out, stall)
    except OSError as error:
        print(f'copy-stream: cannot create {path}: {error.strerror}; the input is passed on and read to its end',
              file=sys.stderr)
        out, created = None, False
    onward = writer(1, stall)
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
                to_file(data)
            except (OSError, Stalled) as error:
                print(f'copy-stream: writing {path} failed: {getattr(error, "strerror", "it took nothing")}; '
                      'it is not the whole input', file=sys.stderr)
                out, file_failed = None, True
        if not out_failed:
            try:
                onward(data)
                last = data[-1:]
            except OSError as error:
                print(f'copy-stream: writing the output failed: {error.strerror}; it is not the whole input',
                      file=sys.stderr)
                out_failed = True
            except Stalled:
                print(f'copy-stream: the output took nothing for {stall:g} s; it is not the whole input',
                      file=sys.stderr)
                out_failed = True
    if end_line and not out_failed and last not in (b'', b'\n'):
        try:
            onward(b'\n')
        except (OSError, Stalled):
            print('copy-stream: writing the output failed at its end', file=sys.stderr)
            out_failed = True
    if out is not None:
        try:
            os.close(out)
        except OSError as error:
            print(f'copy-stream: closing {path} failed: {error.strerror}; it may not be whole', file=sys.stderr)
            file_failed = True
    if not created:
        return 2
    if out_failed and file_failed:
        return 5
    if out_failed:
        return 3
    if file_failed:
        return 4
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""A run's private session: start one, look at its members, stop it whole.

Usage: python3 -I tools/run-session.py start -- COMMAND [ARGUMENT...]
       python3 -I tools/run-session.py members SID
       python3 -I tools/run-session.py stop SID [TERM-BOUND [KILL-BOUND]]

start    makes this process the leader of a new session (setsid) and becomes COMMAND (exec), so
         its process id is the session's id. Start it as a child that is no process group leader
         (a job of a shell without job control is none), or setsid refuses: status 125.
members  prints the process ids of the session's members that run (one that ended and was not
         reaped yet does not), one a line.
stop     sends TERM to every member, waits up to TERM-BOUND seconds (default 10) for none to run,
         sends KILL to every member still running, waits up to KILL-BOUND seconds (default 2),
         and prints what still runs. Status 0: the session is empty; 1: members still run.

The rule: every process a run starts is in that run's session, which no process outside the
run can join (setpgid and setsid do not cross sessions), so a signal sent to the session's
members can reach no other process. A member is signalled through a pidfd opened BEFORE its
session is read from /proc, so a process id that is reused meanwhile is never signalled. What
it does not cover: a member that leaves the session on purpose (calls setsid itself), and a
process that is not a descendant of the run but was given the run's session id by nobody
(impossible on Linux). Status 2: called wrongly.
"""
import os
import signal
import sys
import time


def session_of(pid):
    """The session id and state of a process, or None when it is gone."""
    try:
        with open(f'/proc/{pid}/stat', 'rb') as stat:
            fields = stat.read().rsplit(b')', 1)[1].split()
    except (OSError, IndexError):
        return None
    # After the command's name: state, parent, group, session.
    return int(fields[3]), fields[0].decode()


def members(sid):
    """(pid, pidfd) of every member that runs; each pidfd opened before the session is read."""
    found = []
    for name in os.listdir('/proc'):
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            fd = os.pidfd_open(pid)
        except OSError:
            continue
        seen = session_of(pid)
        if seen and seen[0] == sid and seen[1] not in ('Z', 'X'):
            found.append((pid, fd))
        else:
            os.close(fd)
    return found


def signal_all(sid, sig):
    for pid, fd in members(sid):
        try:
            signal.pidfd_send_signal(fd, sig)
        except OSError:
            pass
        os.close(fd)


def running(sid):
    found = members(sid)
    for _, fd in found:
        os.close(fd)
    return [pid for pid, _ in found]


def wait_empty(sid, bound):
    end = time.monotonic() + bound
    while running(sid):
        if time.monotonic() >= end:
            return False
        time.sleep(0.05)
    return True


def main(argv):
    if argv[:2] == ['start', '--'] and len(argv) > 2:
        try:
            os.setsid()
        except OSError as error:
            print(f'run-session: setsid: {error.strerror}', file=sys.stderr)
            return 125
        try:
            os.execvp(argv[2], argv[2:])
        except OSError as error:
            print(f'run-session: {argv[2]}: {error.strerror}', file=sys.stderr)
            return 127
    if len(argv) == 2 and argv[0] == 'members' and argv[1].isdigit():
        for pid in running(int(argv[1])):
            print(pid)
        return 0
    if 2 <= len(argv) <= 4 and argv[0] == 'stop' and argv[1].isdigit():
        try:
            term_bound = float(argv[2]) if len(argv) > 2 else 10.0
            kill_bound = float(argv[3]) if len(argv) > 3 else 2.0
        except ValueError:
            term_bound = -1.0
            kill_bound = -1.0
        if term_bound >= 0 and kill_bound >= 0:
            sid = int(argv[1])
            signal_all(sid, signal.SIGTERM)
            if not wait_empty(sid, term_bound):
                signal_all(sid, signal.SIGKILL)
                wait_empty(sid, kill_bound)
            left = running(sid)
            for pid in left:
                print(pid)
            return 1 if left else 0
    print('run-session: usage: run-session.py start -- COMMAND... | members SID | stop SID [TERM-BOUND [KILL-BOUND]]',
          file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

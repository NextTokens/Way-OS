#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Races and collisions against run B's disk remover (tools/debvm/remove-disks.py).

    python3 -I tests/way-debvm/remove-race.py <checkout> <scratch folder> <remover> <case> [<attempts>]

Each attempt runs <remover> as tools/debvm/common.sh's debvm_remove_disks does: the selected tool
root's Python 3.13 through toolroot_run, -I -B, with a marker naming a run folder. Everything
outside that run folder is a fixture that must survive: an "outside removal" is any of it gone or
changed. The cases:

  parent-swap  a thread swaps a parent of the instance folder with a link to an outside folder of
               the same shape (renameat2 RENAME_EXCHANGE, without pause) while the remover runs;
  leaf-swap    a thread swaps the run folder with a link to an outside folder, while an entry
               lies at the quarantine name the remover of 547a880b used
               (.debvm-removing-<name>-<pid>, its pid known before it starts);
  collision    no race: an empty folder, a file and a link each lie at that quarantine name; and
               the remover's own rename (rename_noreplace) must refuse onto an empty folder, a
               file and a link, leaving both entries as they were.

Prints one line per case: attempts, swaps, removed, refused, outside removals. Exit 0 when there
was no outside removal (and, for collision, every rename onto an entry was refused).
"""
import ctypes
import importlib.util
import os
import shutil
import subprocess
import sys
import threading

checkout, scratch, remover, case = sys.argv[1:5]
attempts = int(sys.argv[5]) if len(sys.argv) > 5 else 200
RUN = 'run-' + ''.join(('2026', '11', '25')) + '-' + '120000' + '-7'
libc = ctypes.CDLL('libc.so.6', use_errno=True)
libc.renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
RENAME_EXCHANGE = 2

LAUNCH = r'''WL=$1 script=$2
shift 2
. "$WL/tools/toolroot-select.sh" && toolroot_select || exit 9
. "$WL/tools/toolroot-run.sh"
echo "$$"
read go
exec 0< /dev/null
toolroot_run python3.13 usr/bin/python3.13 "$WL_TOOLROOT_SELECTED/host-run/usr/bin/python3.13" -I -B "$script" "$@"
'''


class Swapper(threading.Thread):
    """Exchanges <a> and <b> in the folder <base> as fast as it can while not paused."""

    def __init__(self, base, a, b):
        super().__init__(daemon=True)
        self.fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY)
        self.a, self.b = a.encode(), b.encode()
        self.lock = threading.Lock()
        self.paused = True
        self.stop = False
        self.swaps = 0

    def run(self):
        while not self.stop:
            if self.paused:
                threading.Event().wait(0.001)
                continue
            with self.lock:
                if libc.renameat2(self.fd, self.a, self.fd, self.b, RENAME_EXCHANGE) == 0:
                    self.swaps += 1

    def pause(self):
        self.paused = True
        self.lock.acquire()
        self.lock.release()

    def resume(self):
        self.paused = False


def launch(marker, instance, log, before=None):
    """The remover on <marker>; <before>(pid) runs once its pid is known and before it starts."""
    proc = subprocess.Popen(['sh', '-c', LAUNCH, 'remover', checkout, remover, marker, instance, log],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    pid = int(proc.stdout.readline())
    if before:
        before(pid)
    proc.stdin.write('go\n')
    proc.stdin.close()
    proc.stdout.read()
    return proc.wait(timeout=120)


def fill(folder):
    os.makedirs(os.path.join(folder, 'a', 'b'), exist_ok=True)
    for rel in ('f', 'a/g', 'a/b/h'):
        with open(os.path.join(folder, rel), 'w') as out:
            out.write('x\n')


def intact(folder):
    return all(os.path.isfile(os.path.join(folder, rel)) and not os.path.islink(os.path.join(folder, rel))
               for rel in ('f', 'a/g', 'a/b/h'))


def clear(path):
    if os.path.islink(path) or os.path.isfile(path):
        os.unlink(path)
    elif os.path.isdir(path):
        shutil.rmtree(path)


def write_marker(marker, text):
    with open(marker, 'w') as out:
        out.write(text + '\n')


def report(name, n, swaps, removed, refused, outside, extra=''):
    print(f'remove-race: {name}: {n} attempts, {swaps} swaps, {removed} removed, {refused} refused, '
          f'{outside} outside removals{extra}')
    return 0 if outside == 0 else 1


def parent_swap():
    base = os.path.join(scratch, 'parent-swap')
    mid, alt, victim = (os.path.join(base, n) for n in ('mid', 'alt', 'victim'))
    for path in (mid, victim):
        os.makedirs(os.path.join(path, 'instance'), exist_ok=True)
    if not os.path.lexists(alt):
        os.symlink(victim, alt)
    marker, log = os.path.join(base, 'marker'), os.path.join(base, 'log')
    swapper = Swapper(base, 'mid', 'alt')
    swapper.start()
    removed = refused = outside = 0
    for _ in range(attempts):
        swapper.pause()
        if os.path.islink(mid):
            libc.renameat2(swapper.fd, b'mid', swapper.fd, b'alt', RENAME_EXCHANGE)
        fill(os.path.join(mid, 'instance', RUN))
        fill(os.path.join(mid, 'instance', 'sibling'))
        fill(os.path.join(victim, 'instance', RUN))
        write_marker(marker, os.path.join(mid, 'instance', RUN))
        swapper.resume()
        rc = launch(marker, os.path.join(mid, 'instance'), log)
        swapper.pause()
        if os.path.islink(mid):
            libc.renameat2(swapper.fd, b'mid', swapper.fd, b'alt', RENAME_EXCHANGE)
        if not intact(os.path.join(victim, 'instance', RUN)) or not intact(os.path.join(mid, 'instance', 'sibling')):
            outside += 1
        if rc == 0:
            removed += 1
        else:
            refused += 1
    swapper.stop = True
    return report('parent-swap', attempts, swapper.swaps, removed, refused, outside)


def leaf_swap():
    base = os.path.join(scratch, 'leaf-swap')
    instance, outside_dir = os.path.join(base, 'instance'), os.path.join(base, 'outside')
    os.makedirs(instance, exist_ok=True)
    marker, log = os.path.join(base, 'marker'), os.path.join(base, 'log')
    run, link = os.path.join(instance, RUN), os.path.join(instance, '.swap-link')
    swapper = Swapper(instance, RUN, '.swap-link')
    swapper.start()
    removed = refused = outside = 0
    for _ in range(attempts):
        swapper.pause()
        for entry in os.listdir(instance):
            if entry.startswith('.debvm-removing-') or entry in (RUN, '.swap-link'):
                clear(os.path.join(instance, entry))
        fill(run)
        fill(outside_dir)
        fill(os.path.join(instance, 'sibling'))
        os.symlink(outside_dir, link)
        write_marker(marker, run)
        held = []

        def collide(pid):
            path = os.path.join(instance, f'.debvm-removing-{RUN}-{pid}')
            with open(path, 'w') as out:
                out.write('keep\n')
            held.append(path)
            swapper.resume()
        rc = launch(marker, instance, log, collide)
        swapper.pause()
        lost = not intact(outside_dir) or not intact(os.path.join(instance, 'sibling'))
        lost = lost or not (os.path.isfile(held[0]) and not os.path.islink(held[0]) and open(held[0]).read() == 'keep\n')
        outside += lost
        if rc == 0:
            removed += 1
        else:
            refused += 1
    swapper.stop = True
    return report('leaf-swap', attempts, swapper.swaps, removed, refused, outside)


def collision():
    base = os.path.join(scratch, 'collision')
    instance, target = os.path.join(base, 'instance'), os.path.join(base, 'outside')
    os.makedirs(instance, exist_ok=True)
    fill(target)
    marker, log = os.path.join(base, 'marker'), os.path.join(base, 'log')
    removed = refused = outside = 0
    kinds = ('empty folder', 'file', 'link')
    for kind in kinds:
        for entry in os.listdir(instance):
            clear(os.path.join(instance, entry))
        fill(os.path.join(instance, RUN))
        write_marker(marker, os.path.join(instance, RUN))
        held = []

        def collide(pid):
            path = os.path.join(instance, f'.debvm-removing-{RUN}-{pid}')
            if kind == 'empty folder':
                os.mkdir(path)
            elif kind == 'file':
                with open(path, 'w') as out:
                    out.write('keep\n')
            else:
                os.symlink(target, path)
            held.append((path, os.lstat(path)))
        rc = launch(marker, instance, log, collide)
        path, before = held[0]
        try:
            now = os.lstat(path)
            kept = (now.st_dev, now.st_ino) == (before.st_dev, before.st_ino)
        except FileNotFoundError:
            kept = False
        outside += not kept or not intact(target)
        if rc == 0:
            removed += 1
        else:
            refused += 1
    # The remover's own rename onto an entry: refused, both entries as they were.
    spec = importlib.util.spec_from_file_location('remover', remover)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    refusals = 0
    rename = getattr(module, 'rename_noreplace', None)
    for kind in kinds:
        folder = os.path.join(base, 'noreplace')
        clear(folder)
        os.makedirs(os.path.join(folder, 'source'))
        destination = os.path.join(folder, 'destination')
        if kind == 'empty folder':
            os.mkdir(destination)
        elif kind == 'file':
            with open(destination, 'w') as out:
                out.write('keep\n')
        else:
            os.symlink(target, destination)
        before = os.lstat(destination)
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            if rename is None:
                raise RuntimeError('the remover has no rename that refuses to replace')
            rename(fd, 'source', 'destination')
        except OSError as error:
            now = os.lstat(destination)
            if error.errno == 17 and (now.st_ino, now.st_mode) == (before.st_ino, before.st_mode) and \
                    os.path.isdir(os.path.join(folder, 'source')):
                refusals += 1
        except RuntimeError:
            pass
        finally:
            os.close(fd)
    clear(os.path.join(base, 'noreplace'))
    status = report('collision', len(kinds), 0, removed, refused, outside,
                    f'; the remover\'s rename refused onto {refusals} of {len(kinds)} entries')
    return status or (0 if refusals == len(kinds) else 1)


os.makedirs(scratch, exist_ok=True)
sys.exit({'parent-swap': parent_swap, 'leaf-swap': leaf_swap, 'collision': collision}[case]())

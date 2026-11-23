#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""A display instance's sockets work from a run folder of any depth, and are private
(tools/instance/boot.sh).

A Unix socket's address holds at most 107 bytes, and a run folder's own path depends on the
checkout's depth: boot.sh starts QEMU from inside the run folder with the relative addresses
vnc.sock and qmp.sock, and the clients connect from inside it the same way (tests/way-desktop/
drive.py QMP, tools/instance/screenshot.sh). Here a stand-in QEMU binds the two addresses it is
given, relative to its working folder, and answers on qmp.sock: from a run folder whose absolute
path is 200 bytes long, a client connecting as desktop.QMP does reads QEMU's greeting; under an
inherited umask of 000 the sockets are private; a socket folder that is not this user's private
one (mode 0755, or a link) is refused before QEMU starts. A display instance's extra QEMU
arguments are closed: the options the tracked callers pass (the Secure Boot boot's whole set)
start QEMU; any other option (-object with a mem-path, -blockdev with a filename, -incoming
file:, relative or absolute) is refused by its name, and a relative path inside an allowed one
(filename=, file=, path=) is refused, each before QEMU starts. Nothing is booted.
Run: WL_TOOLS_TEST_SCRATCH=<folder> python3 -B tests/way-tools/display_sockets_test.py
"""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/t')) / 'display-sockets'
GREETING = b'{"QMP": {"version": {}, "capabilities": []}}\r\n'

# The stand-in: binds every unix: address of -vnc and -qmp (as QEMU would, refusing an address
# longer than a socket holds), records them, answers one client on the control socket.
STANDIN = r'''#!/usr/bin/env python3
import socket, sys
addresses = []
arguments = sys.argv[1:]
for flag, value in zip(arguments, arguments[1:]):
    if flag in ('-vnc', '-qmp') and value.startswith('unix:'):
        addresses.append((flag, value[len('unix:'):].split(',')[0]))
import os
open(sys.argv[0] + '.addresses', 'w').write(''.join(f'{f} {a}\n' for f, a in addresses) + 'cwd ' + os.getcwd() + '\n')
listeners = {}
for flag, address in addresses:
    if len(address.encode()) > 107:
        sys.exit(f'qemu-system-x86_64: UNIX socket path {address!r} is too long')
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(address)
    listener.listen(1)
    listeners[flag] = listener
control = listeners['-qmp']
control.settimeout(20)
client, _ = control.accept()
client.sendall(b'{"QMP": {"version": {}, "capabilities": []}}\r\n')
stream = client.makefile('rb')
stream.readline()
client.sendall(b'{"return": {}}\r\n')
stream.readline()
client.close()
'''


def boot(run, disk, standin, umask=None, extra=(), cwd=None):
    """boot.sh with the stand-in, its run folder run; (status, output, greeting read through
    desktop.QMP's way of connecting)."""
    sys.path.insert(0, str(ROOT / 'tests/way-desktop'))
    import drive  # pylint: disable=import-outside-toplevel
    env = dict(os.environ, PATH=f'{standin.parent}:{os.environ["PATH"]}', WL=str(ROOT),
               WL_INSTANCE_DISK_BOOT='1', WL_INSTANCE_DISPLAY='1', WL_VM_SECONDS='30',
               WL_VM_MEMORY='256')
    out_path = SCRATCH / 'boot.out'
    with out_path.open('wb') as output:
        process = subprocess.Popen(['sh', str(ROOT / 'tools/instance/boot.sh'), 'display-sockets', str(disk),
                                    str(run / 'serial.log'), *extra], env=env, stdin=subprocess.DEVNULL,
                                   stdout=output, stderr=subprocess.STDOUT, cwd=cwd,
                                   preexec_fn=(lambda: os.umask(umask)) if umask is not None else None)
        deadline = time.monotonic() + 20
        while not (run / 'qmp.sock').exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.1)
        greeting = b''
        if (run / 'qmp.sock').exists():
            qmp = drive.QMP(run / 'qmp.sock')  # reads the greeting, negotiates capabilities
            greeting = GREETING
            qmp.file.close()
            qmp.sock.close()
        try:
            status = process.wait(30)
        except subprocess.TimeoutExpired:
            process.kill()
            status = 'killed'
    return status, out_path.read_text(errors='replace'), greeting


# The tracked files that put a display instance and tools/instance/boot.sh together, and what each
# does: one that starts boot.sh with a display folder of its own makes that folder private (the
# text named here must be in it); the others only reach the sockets, or are boot.sh and this test.
DISPLAY_CALLERS = {
    'tools/instance/run-instance.sh': 'mkdir -m 700 "$RUN"',
    'tests/way-image/walk.py': 'run.mkdir(mode=0o700)',
    'tests/way-secureboot/walk.py': 'run.mkdir(mode=0o700)',
    'tests/way-desktop/drive.py': None,
    'tools/instance/boot.sh': None,
    'tests/way-tools/display_sockets_test.py': None,
}


def callers():
    """Every tracked file naming both a display instance and boot.sh is one of DISPLAY_CALLERS, and
    each that starts boot.sh with a folder of its own makes it private: a new caller, or one that
    stops making its folder 0700, fails here on the host, not in a guest."""
    listed = subprocess.run(['git', '-C', str(ROOT), 'grep', '-l', '-e', 'WL_INSTANCE_DISPLAY', '--',
                             '*.sh', '*.py'], capture_output=True, text=True, check=True).stdout.split()
    failures = []
    for name in listed:
        text = (ROOT / name).read_text(errors='replace')
        if 'boot.sh' not in text:
            continue
        if name not in DISPLAY_CALLERS:
            failures.append(f'{name}: a display caller of boot.sh not in DISPLAY_CALLERS: make its folder 0700 and list it')
        elif DISPLAY_CALLERS[name] and DISPLAY_CALLERS[name] not in text:
            failures.append(f'{name}: no longer makes its display folder private ({DISPLAY_CALLERS[name]!r})')
    for name in DISPLAY_CALLERS:
        if name not in listed:
            failures.append(f'{name}: listed in DISPLAY_CALLERS but no longer a display caller of boot.sh')
    return failures


def main():
    shutil.rmtree(SCRATCH, ignore_errors=True)
    (SCRATCH / 'bin').mkdir(parents=True)
    standin = SCRATCH / 'bin/qemu-system-x86_64'
    standin.write_text(STANDIN)
    standin.chmod(0o755)
    disk = SCRATCH / 'disk.qcow2'
    disk.write_bytes(b'')
    failures = callers()
    run = SCRATCH / 'run'
    pad = 200 - len(os.fsencode(run)) - 1
    if pad < 1:
        sys.exit('display-sockets-test: the scratch folder is already longer than 200 bytes')
    run = run / ('d' * pad)
    run.mkdir(parents=True)
    os.chmod(run, 0o700)
    assert len(os.fsencode(run)) == 200, len(os.fsencode(run))
    status, out, greeting = boot(run, disk, standin, umask=0)
    addresses = Path(str(standin) + '.addresses')
    given = addresses.read_text() if addresses.exists() else ''
    for name in ('vnc.sock', 'qmp.sock'):
        if not (run / name).is_socket():
            failures.append(f'no {name} socket in the run folder of 200 bytes')
        elif (run / name).stat().st_mode & 0o077:
            failures.append(f'{name} is open to others under an umask of 000: {oct((run / name).stat().st_mode)}')
        if f' {name}\n' not in given:
            failures.append(f'QEMU was not given {name} by its relative name: {given!r}')
    if f'cwd {run}\n' not in given:
        failures.append(f'QEMU was not started from inside the run folder: {given!r}')
    if greeting != GREETING:
        failures.append(f'no greeting on qmp.sock, connecting as desktop.QMP does: {greeting!r}')
    if status != 0:
        failures.append(f'boot.sh ended with {status}: {out[-300:]!r}')
    if run.stat().st_mode & 0o077:
        failures.append(f'the run folder is open to others: {oct(run.stat().st_mode)}')
    # A socket folder that is not this user's private one: refused before QEMU starts.
    for name, make in (('open to others (0755)', lambda folder: (folder.mkdir(), os.chmod(folder, 0o755))),
                       ('a link to a private folder', lambda folder: (
                           (folder.parent / 'real').mkdir(mode=0o700), folder.symlink_to(folder.parent / 'real')))):
        case = SCRATCH / 'case' / 'run'
        shutil.rmtree(SCRATCH / 'case', ignore_errors=True)
        case.parent.mkdir()
        make(case)
        addresses.unlink(missing_ok=True)
        status, out, _ = boot(case, disk, standin)
        if status == 0 or 'is not a private folder of this user' not in out or addresses.exists():
            failures.append(f'a socket folder {name} was not refused before QEMU: {status} {out[-200:]!r}')
    # The caller's extra QEMU arguments on a display run: closed to the tracked callers' options.
    private = SCRATCH / 'options'
    absolute = SCRATCH / 'abs'
    tracked = ['-machine', 'smm=on', '-global', 'driver=cfi.pflash01,property=secure,value=on',
               '-drive', f'if=pflash,format=raw,unit=0,readonly=on,file={absolute}/code.fd',
               '-drive', f'if=pflash,format=raw,unit=1,file={absolute}/vars.fd',
               '-chardev', f'socket,id=waytpm,path={absolute}/tpm.sock',
               '-tpmdev', 'emulator,id=waytpm,chardev=waytpm', '-device', 'tpm-tis,tpmdev=waytpm']
    # The runner's own drives, as tools/instance/run-instance.sh passes them, and a state drive as
    # the Secure Boot tests pass it.
    runner = ['-drive', f'file={absolute}/payload.img,if=virtio,format=raw,readonly=on',
              '-drive', f'file={absolute}/results.img,if=virtio,format=raw',
              '-drive', f'file={absolute}/scratch.img,if=virtio,format=raw,cache=none,aio=threads,discard=unmap',
              '-drive', f'file={absolute}/state.raw,if=virtio,format=raw,cache=writeback']
    # From a caller's folder that holds an entry named 'existing' and a folder 'sub'.
    caller = SCRATCH / 'caller'
    (caller / 'sub').mkdir(parents=True)
    (caller / 'existing').write_text('x\n')
    no_option = 'takes no QEMU option'
    refused = [
        # Options no tracked caller passes, relative or absolute.
        ('-object with a mem-path', ['-object', 'memory-backend-file,id=m,size=64M,mem-path=memory'], no_option),
        ('-blockdev with a filename', ['-blockdev', f'driver=file,node-name=d,filename={absolute}/d'], no_option),
        ('-incoming file:', ['-incoming', 'file:state'], no_option),
        ('an option without its value', ['-device'], 'without its value'),
        # Review round 1 of the closed rule (Antigravity, runfix2 264beff0):
        # (a) the -global shorthand, which QEMU does not split on commas.
        ('(a) -global shorthand', ['-global', 'virtio-net-pci.romfile=efi.rom'], 'takes -global only as a tracked caller gives it'),
        ('(a) -global shorthand with a comma', ['-global', 'cfi.pflash01.secure=on,romfile=x'], 'takes -global only as'),
        ('(a) -global with value= before property=', ['-global', 'driver=cfi.pflash01,value=on,property=secure'], 'takes -global only as'),
        ('(a) -global with another property', ['-global', 'driver=virtio-net-pci,property=romfile,value=/x/efi.rom'], 'takes -global only as'),
        # (b) output paths that do not exist yet, on keys no tracked caller uses.
        ('(b) -machine dumpdtb=', ['-machine', 'dumpdtb=machine.dtb'], 'takes no key dumpdtb in -machine'),
        ('(b) -device pcap=', ['-device', 'tpm-tis,tpmdev=t,pcap=out.pcap'], 'takes no key pcap in -device'),
        ('(b) -drive jsonfile=', ['-drive', f'file={absolute}/d,jsonfile=out.json'], 'takes no key jsonfile in -drive'),
        # (c) bare relative names absent from the caller's folder that resolve in the run folder.
        ('(c) file=vars.fd', ['-drive', 'if=pflash,format=raw,unit=1,file=vars.fd'], 'takes -drive file= only as path'),
        ('(c) file=serial.log', ['-drive', 'file=serial.log,if=virtio,format=raw'], 'takes -drive file= only as path'),
        ('(c) path=tpm', ['-chardev', 'socket,id=t,path=tpm'], 'takes -chardev path= only as path'),
        ('(c) file=qemu.stderr', ['-drive', 'file=qemu.stderr,if=virtio,format=raw'], 'takes -drive file= only as path'),
        # The escapes of the round before, and other values not of their key's type.
        ('-device in its JSON form', ['-device', '{"driver":"virtio-net-pci","romfile":"existing"}'], 'in its JSON form'),
        ('an escaped comma', ['-device', 'tpm-tis,tpmdev=x,,y'], 'escaped comma'),
        ('-device romfile=', ['-device', f'virtio-rng-pci,romfile={absolute}/r.rom'], 'takes no -device virtio-rng-pci'),
        ('-device loader,file=', ['-device', 'loader,file=existing'], 'takes no -device loader'),
        ('-chardev tls-creds=', ['-chardev', 'socket,id=c,tls-creds=existing'], 'takes no key tls-creds in -chardev'),
        ('-tpmdev chardev= not an id', ['-tpmdev', 'emulator,id=t,chardev=sub/x'], 'takes -tpmdev chardev= only as id'),
        ('-drive file.filename=', ['-drive', 'driver=raw,file.filename=existing,if=none,id=d'], 'takes no key driver in -drive'),
        ('-drive if= not of its enum', ['-drive', f'file={absolute}/d,if=ide'], 'takes -drive if= only as virtio|pflash'),
        ('-drive if= with the enum itself', ['-drive', f'file={absolute}/d,if=virtio|pflash'], 'takes -drive if= only as'),
        ('-drive file= with a .. component', ['-drive', f'file={absolute}/../d,if=virtio'], 'takes -drive file= only as path'),
        ('-drive unit= not a number', ['-drive', f'file={absolute}/d,unit=1a'], 'takes -drive unit= only as number'),
        ('-chardev of another backend', ['-chardev', f'file,id=c,path={absolute}/log'], 'takes no -chardev file'),
        ('a bare word after the first', ['-device', 'tpm-tis,extra'], 'takes no -device extra'),
    ]
    accepted = [('the Secure Boot callers\' options', tracked, None),
                ('the Secure Boot callers\' options from a folder with entries of other names', tracked, None, caller),
                ('the runner\'s and the Secure Boot tests\' drives', runner, None)]
    escapes = []
    for name, extra, words, *where in accepted + refused + [escape + (caller,) for escape in escapes]:
        shutil.rmtree(private, ignore_errors=True)
        private.mkdir(mode=0o700)
        os.chmod(private, 0o700)
        addresses.unlink(missing_ok=True)
        status, out, greeting = boot(private, disk, standin, extra=extra, cwd=where[0] if where else None)
        if words is None:
            if status != 0 or greeting != GREETING:
                failures.append(f'{name}: not started: {status} {out[-200:]!r}')
        elif status == 0 or words not in out or addresses.exists():
            failures.append(f'{name}: not refused before QEMU ({status}): {out[-200:]!r}')
    shutil.rmtree(SCRATCH, ignore_errors=True)
    for failure in failures:
        print(f'display-sockets-test: FAIL {failure}')
    if failures:
        sys.exit(1)
    print(f'display-sockets-test: PASS ({len(DISPLAY_CALLERS)} tracked display callers of boot.sh, each starting one with '
          'a private folder; a run folder of 200 bytes: vnc.sock and qmp.sock bound by their relative '
          'names from inside it, private under an umask of 000, the control socket answering a client that '
          'connects as desktop.QMP does; a socket folder open to others, or a link, refused before QEMU; the '
          f'tracked callers\' exact options accepted; {len(refused)} others refused before QEMU, among them the '
          'review\'s -global shorthand, output paths on unlisted keys and bare names that would resolve in the run '
          'folder)')


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The one check of an installed image's whole shutdown, kernel messages included.

The walks of installed images judge a boot's kernel log from its journal, which stops before
the kernel does; and an installed system's console takes errors only, so a warning in the last
part of a shutdown is on neither. The walks say so and do not judge it. This check does, once:
it installs the standard image to a disk of its own and, on that copy only, adds
`ignore_loglevel` to the kernel command line of the boot loader's configuration (the image that
is built and shipped is not touched). The copy then boots as the product does, with every kernel
message on the serial console; the check sets the system up, logs in, powers it off, and has
tools/judge-boot.sh judge the journal of the boot (read from the disk) and the console from the
power-off request to the kernel's last line.

Usage: python3 tests/way-tools/image-shutdown.py [image.qcow2]   (a heavy guest: one boot)
  WL_TOOLS_TEST_SCRATCH  scratch folder (default local/tmp/way-tools-test)
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('image_walk', ROOT / 'tests/way-image/walk.py')
walk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(walk)
PATH = os.environ['PATH'] + ':/usr/sbin:/sbin'


def run(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, env=dict(os.environ, PATH=PATH), **kwargs)


def open_console(disk, work):
    """Add ignore_loglevel and console_msg_format=syslog to every kernel line of the boot
    loader's configuration on `disk`: the console then shows every kernel message, each with
    its priority and facility in front ("<6>"), which is what gives the lines of the shutdown
    their priority after the journal has stopped."""
    raw = work / 'disk.raw'
    run('qemu-img', 'convert', '-O', 'raw', disk, raw)
    table = json.loads(run('sfdisk', '-J', raw, capture_output=True, text=True).stdout)
    for part in table['partitiontable']['partitions']:
        image = f'{raw}?offset={part["start"] * 512}'
        for path in ('/grub/grub.cfg', '/boot/grub/grub.cfg'):
            found = subprocess.run(['debugfs', '-R', f'cat {path}', image], capture_output=True, text=True,
                                   env=dict(os.environ, PATH=PATH))
            if found.returncode or 'linux' not in found.stdout:
                continue
            config, lines = found.stdout, 0
            def opened(match):
                nonlocal lines
                lines += 1
                return re.sub(r'\s+quiet\b', '', match[0]) + ' ignore_loglevel console_msg_format=syslog'
            config = re.sub(r'(?m)^\s*linux\s.*$', opened, config)
            assert lines, f'no kernel line in {path}'
            (work / 'grub.cfg').write_text(config)
            run('debugfs', '-w', '-R', f'rm {path}', image, capture_output=True)
            run('debugfs', '-w', '-R', f'write {work / "grub.cfg"} {path}', image, capture_output=True)
            run('qemu-img', 'convert', '-O', 'qcow2', raw, disk)
            raw.unlink()
            return path, lines
    raise AssertionError('no boot loader configuration with a kernel line on the installed disk')


def main():
    base = os.environ.get('WL_INSTANCE_DIST', 'debian')
    if base != 'debian':
        raise SystemExit(f'image-shutdown: no image for WL_INSTANCE_DIST={base}')
    medium = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / 'local/build/way-image-debian/way-test.qcow2'
    if not medium.is_file():
        raise SystemExit(f'image-shutdown: no installed image at {medium}: image/build.sh makes it (in the heavy lane), '
                         'or name one as the first argument')
    work = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-tools-test')) / ('shutdown-' + secrets.token_hex(3))
    work.mkdir(parents=True)
    print(f'image-shutdown evidence: {work}', flush=True)
    disk = work / 'installed.qcow2'
    walk.install(medium, disk)
    path, lines = open_console(disk, work)
    print(f'image-shutdown: ignore_loglevel and console_msg_format=syslog on {lines} kernel line(s) of {path}, '
          'on the test copy only', flush=True)
    password = 'walk' + secrets.token_hex(8)
    boot = walk.Boot(disk, work / 'boot')
    try:
        boot.setup(password, 'yes', 'yes')
        boot.login(password)
        assert 'ignore_loglevel console_msg_format=syslog' in boot.command('cat /proc/cmdline'), \
            'the copy did not boot with its console open and showing priorities'
        boot.logged_in = False
        start = boot.log.stat().st_size
        boot.send('systemctl poweroff')
        assert boot.process.wait(timeout=60) == 0, 'the guest did not power itself off'
    finally:
        boot.close()
    journal, tail = work / 'kernel.log', work / 'power-off.log'
    tail.write_bytes(boot.log.read_bytes()[start:])
    run('sh', ROOT / 'tools/boot-journal.sh', disk, journal)
    disk.unlink()
    run('sh', ROOT / 'tools/judge-boot.sh', '--name', 'image-shutdown', '--scope', 'guest:image',
        '--scope', 'walk:image-shutdown', '--console', boot.log, '--before-test', str(boot.acted or 0),
        '--journal', journal, '--powered-off', '--tail', tail)
    print(f'image-shutdown: PASS (the boot\'s journal and every kernel message of the shutdown judged; {work})')


if __name__ == '__main__':
    main()

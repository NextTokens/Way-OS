#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test: no tracked test script on the Debian path fetches packages or signs on this machine.

Every tracked script under tests/ (shell and Python) is read, except the host unit tests (their
fixtures are signed with throwaway keys and never boot: *_test.*, *-test.*, selftest.*,
fixtures.py) and the scripts that run only inside a guest (their first lines say GUEST ONLY, or
"Runs only as root inside"). A line that calls the package downloader (apt-get or apt, download or source;
an install runs only in a guest, which is refused one elsewhere) or the signer (sbsign) fails the test, unless it lies in a region marked
`<earlier-base>` ... `</earlier-base>` (the earlier base's own steps, removed with it by unit B10)
or the script is in OUTSTANDING below, each named with its reason; a listed script with no such
line any more fails too, so the list only shrinks. Comment lines are skipped. And: the refusal
walk (tests/way-secureboot/refusals.sh) fails loudly, with the probe build's own error and a
verdict line, when that build fails.
"""
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
DOWNLOAD = re.compile(r'\bapt-get\s+(download|source)\b|\bapt\s+(download|source)\b')
SIGN = re.compile(r"(^|[\s;&|(`$])sbsign(\s|$)|['\"]sbsign['\"]")
# Host steps on the Debian path that remain, under owner decision 10, until they move into a
# builder guest. Each is reported as OUTSTANDING by name.
OUTSTANDING = {
    'tests/way-auditquote/secureboot.sh': 'the audit quote Secure Boot walk assembles its test UKI and signs it '
                                          'with the project test key here; it downloads ukify when the tool root lacks it',
    'tests/way-auditquote/secureboot.py': 'signs its test UKI with the project test key here',
    'tests/way-auditquote/secureboot-replay.py': 'signs its replay UKIs with the project test key here',
    'tests/way-release/host.py': 'the release suite signs its refusal fixtures with the release roles here (unit B7.4)',
}
HOST_TEST = re.compile(r'(_test|-test)\.(py|sh)$|(^|/)selftest\.(py|sh)$|(^|/)fixtures\.py$')


def tracked():
    out = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z', 'tests'], capture_output=True, check=True).stdout
    return [name for name in out.decode().split('\0') if name.endswith(('.sh', '.py'))]


def hits(text):
    found, earlier = [], False
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if '<earlier-base>' in stripped:
            earlier = True
        if '</earlier-base>' in stripped:
            earlier = False
            continue
        if earlier or stripped.startswith('#'):
            continue
        for kind, pattern in (('package download', DOWNLOAD), ('host signing', SIGN)):
            if pattern.search(line):
                found.append(f'{number}: {kind}: {stripped[:100]}')
    return found


def scan(files=None):
    faults, seen = [], set()
    for name in (files if files is not None else tracked()):
        path = ROOT / name if files is None else Path(name)
        text = path.read_text(errors='replace')
        rel = name
        if HOST_TEST.search(rel) or 'GUEST ONLY' in text[:400] or 'Runs only as root inside' in text[:400]:
            continue
        found = hits(text)
        if not found:
            continue
        if rel in OUTSTANDING:
            seen.add(rel)
            continue
        faults += [f'{rel}:{hit}' for hit in found]
    return faults, seen


def main():
    failures = 0

    def check(label, good, detail=''):
        nonlocal failures
        failures += not good
        print(f"host-steps test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail}'))

    faults, seen = scan()
    check('no Debian-path test script fetches packages or signs on this machine outside the named list',
          not faults, '; '.join(faults[:5]))
    stale = sorted(set(OUTSTANDING) - seen)
    check('every listed outstanding host step is still there (the list only shrinks)', not stale, ', '.join(stale))
    for line in ('apt-get download systemd-ukify', 'sbsign --key k --cert c --output o i',
                 "subprocess.run(['sbsign', '--key', key])", 'x=$(sbsign --key k)'):
        check(f'a script with "{line[:30]}" is found', hits(line + '\n') != [])
    check('a marked earlier-base region is not', hits('# <earlier-base>\nsbsign --key k\n# </earlier-base>\n') == [])
    check('a comment is not', hits('# sbsign --key k\n') == [])
    # tests/way-secureboot/refusals.sh with a probe build that fails: the walk fails loudly, with
    # the build's own error and a verdict line (a copy with stand-ins, so nothing is built).
    import tempfile
    with tempfile.TemporaryDirectory(dir=ROOT / 'local/tmp') as folder:
        copy = Path(folder)
        for sub in ('tests/way-secureboot', 'tools', 'image/secureboot'):
            (copy / sub).mkdir(parents=True)
        (copy / 'tests/way-secureboot/refusals.sh').write_text((ROOT / 'tests/way-secureboot/refusals.sh').read_text())
        (copy / 'tools/kernel-out.sh').write_text('kernel_out() { WL_KERNEL_OUT=/nonexistent; }\n')
        (copy / 'image/secureboot/keys.sh').write_text('secureboot_keys() { :; }\n')
        (copy / 'tests/way-secureboot/build-probes.sh').write_text(
            "echo 'ModuleNotFoundError: the probe stand-in failed' >&2\nexit 1\n")
        (copy / 'tests/way-secureboot/refusals.py').write_text("raise SystemExit('reached the walk')\n")
        env = {'PATH': '/usr/bin:/bin', 'HOME': folder, 'WL_INSTANCE_DIST': 'debian',
               'WL_SECUREBOOT_SCRATCH': str(copy / 'local/tmp/sb'), 'WL_SECUREBOOT_OUT': str(copy / 'local/build/sb')}
        done = subprocess.run(['sh', str(copy / 'tests/way-secureboot/refusals.sh')], env=env,
                              capture_output=True, text=True, timeout=60)
        check('a failed probe build fails the refusal walk loudly with its own error and a verdict line',
              done.returncode == 1 and 'ModuleNotFoundError: the probe stand-in failed' in done.stderr and
              'way-secureboot refusal judge: FAIL the probe build failed' in done.stderr and
              'reached the walk' not in done.stderr, f'{done.returncode} {done.stderr[-300:]}')
    print('host-steps test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())

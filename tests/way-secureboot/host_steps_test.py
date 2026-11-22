#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test: no tracked test script on the Debian path fetches packages, signs or assembles a UKI on this machine.

Every tracked script under tests/ (shell and Python) is read, except the host unit tests (their
fixtures are signed with throwaway keys and never boot: *_test.*, *-test.*, selftest.*,
fixtures.py) and the scripts that run only inside a guest (their first lines say GUEST ONLY, or
"Runs only as root inside"). A line that calls the package downloader (apt-get or apt, download or source;
an install runs only in a guest, which is refused one elsewhere), the signer (sbsign), the UKI
assembler (ukify, called or named by its path) or the variable store tool (virt-fw-vars) fails the
test, unless it lies in a region marked `<earlier-base>` ... `</earlier-base>` (the earlier base's
own steps, removed with it by unit B10), or `<in-guest>` ... `</in-guest>` (the text of a step the
script hands to a builder guest, tools/release/guest-step-run.sh)
or the script is in OUTSTANDING below, each named with its reason; a listed script with no such
line any more fails too, so the list only shrinks. Comment lines are skipped. And: the refusal
walk (tests/way-secureboot/refusals.sh) fails loudly, with the probe build's own error and a
verdict line, when that build fails; the audit-quote and release-quote walks take their UKIs from
the builder guest's step (tests/way-auditquote/guest-ukis.sh), which keeps the project key on a
tmpfs and removes it before it writes its digests, and whose host side checks digests, signer and
key absence and fails loudly, naming the tool, when this machine lacks one it needs.
"""
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DOWNLOAD = re.compile(r'\bapt-get\s+(download|source)\b|\bapt\s+(download|source)\b')
SIGN = re.compile(r"(^|[\s;&|(`$])sbsign(\s|$)|['\"]sbsign['\"]")
UKIFY = re.compile(r"systemd/ukify\b|(^|[\s;&|(`$])ukify\s+build\b|['\"]ukify['\"]")
# The variable store tool, which finalises firmware variables (an enrolment, a revocation).
VARS = re.compile(r"\bvirt-fw-vars\b")
# tools/release/release.py's subcommands that sign or finalise: called by name from a test script.
RELEASE = re.compile(r"(['\"]|\s)(sign-efi|sign-module|sign-model|manifest-create|record-guest-modules|revoke|"
                     r"embed-kernel|sbat-set)(['\"]|\s|$)")
# Host steps on the Debian path that remain, under owner decision 10, until they move into a
# builder guest. Each is reported as OUTSTANDING by name.
OUTSTANDING = {}
# A script that re-runs itself whole in a builder guest on Debian says so in its first lines, and
# its entry hands itself to the guest step (in_builder_guest(), through tools/release/guest_step.py).
WHOLE = 'RUNS IN A BUILDER GUEST ON DEBIAN'
HOST_TEST = re.compile(r'(_test|-test)\.(py|sh)$|(^|/)selftest\.(py|sh)$|(^|/)fixtures\.py$')


def tracked():
    out = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z', 'tests'], capture_output=True, check=True).stdout
    return [name for name in out.decode().split('\0') if name.endswith(('.sh', '.py'))]


def hits(text):
    found, earlier = [], False
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if '<earlier-base>' in stripped or '<in-guest>' in stripped:
            earlier = True
        if '</earlier-base>' in stripped or '</in-guest>' in stripped:
            earlier = False
            continue
        if earlier or stripped.startswith('#'):
            continue
        for kind, pattern in (('package download', DOWNLOAD), ('host signing', SIGN), ('host UKI assembly', UKIFY),
                              ('variable store', VARS), ('release signing', RELEASE)):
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
        if WHOLE in text[:600]:
            entry = text[text.find("if __name__ == '__main__':"):] if "if __name__ == '__main__':" in text else ''
            if 'guest_step.run(' in text and 'in_builder_guest()' in entry:
                continue
            faults.append(f'{rel}: says it runs in a builder guest on Debian but hands nothing to the guest step')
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
    check('no Debian-path test script fetches packages, signs or assembles a UKI on this machine outside the named list',
          not faults, '; '.join(faults[:5]))
    stale = sorted(set(OUTSTANDING) - seen)
    check('every listed outstanding host step is still there (the list only shrinks)', not stale, ', '.join(stale))
    for line in ('apt-get download systemd-ukify', 'sbsign --key k --cert c --output o i',
                 "subprocess.run(['sbsign', '--key', key])", 'x=$(sbsign --key k)',
                 'python3 "$TOOLS/usr/lib/systemd/ukify" build \\', "command('python3', tr_root / 'usr/lib/systemd/ukify', 'build',",
                 'ukify build --linux=k', "subprocess.run(['ukify', 'build'])"):
        check(f'a script with "{line[:30]}" is found', hits(line + '\n') != [])
    check('a marked earlier-base region is not', hits('# <earlier-base>\nsbsign --key k\n# </earlier-base>\n') == [])
    check('a release.py signing subcommand called here is found',
          hits("command('python3', ROOT / 'tools/release/release.py', 'sign-efi', keys)\n") != [] and
          hits('python3 tools/release/release.py manifest-create "$K" m f\n') != [])
    check('a marked guest step is not', hits('# <in-guest>\nX = "virt-fw-vars -i v"\n# </in-guest>\n') == [])
    check('a host call of the variable store tool is found', hits('python3 "$S/tools/usr/bin/virt-fw-vars" -i v\n') != [])
    check('a comment is not', hits('# sbsign --key k\n') == [])
    check('a name that only mentions the package is not', hits("tools='systemd-ukify systemd-boot-efi'\n") == [])
    # tests/way-secureboot/refusals.sh with a probe build that fails: the walk fails loudly, with
    # the build's own error and a verdict line (a copy with stand-ins, so nothing is built).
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
    # The audit-quote and release-quote UKIs: made in the builder guest, the key on its tmpfs.
    guest = (ROOT / 'tests/way-auditquote/guest-ukis.sh').read_text()
    runner = (ROOT / 'tests/way-auditquote/guest-ukis-run.sh').read_text()
    for name in ('tests/way-auditquote/secureboot.sh', 'tests/way-release/quote.sh'):
        check(f'{name} takes its UKIs from the builder guest step',
              'sh tests/way-auditquote/guest-ukis-run.sh "$stage"' in (ROOT / name).read_text())
    check('the guest UKI step refuses outside the builder guest and installs Debian\'s tools there',
          'refusing to run outside the builder guest' in guest and 'GUEST ONLY' in guest[:400] and
          'apt-get install -y --no-install-recommends $tools' in guest)
    try:
        order = [guest.index(step) for step in (
            '[ "$(findmnt -n -o FSTYPE /run)" = tmpfs ]', 'install -m 600 "$here/keys/project.key" "$keys/"',
            'sbsign --key "$keys/project.key"', 'rm -rf -- "$keys"\n', '> "$WAY_RESULTS/ukis.sha256"')]
    except ValueError:
        order = []
    check('the guest UKI step keeps the key on a tmpfs and removes it before it writes its digests',
          bool(order) and order == sorted(order))
    check('the host side of the UKI step checks digests, signer and key absence, and signs nothing',
          all(step in runner for step in ('sha256sum --quiet --strict -c ukis.sha256', 'tools/key-absent.py',
                                          'sbverify --cert "$cert"', "grep -q '^signature [0-9]'")) and
          not hits(runner))
    with tempfile.TemporaryDirectory(dir=ROOT / 'local/tmp') as folder:
        stage = Path(folder) / 'stage'
        stage.mkdir()
        for name in ('ukis.tsv', 'bzImage', 'kernel.release'):
            (stage / name).write_text('')
        tools = Path(folder) / 'bin'
        tools.mkdir()
        for name in ('sh', 'dirname', 'printf'):
            (tools / name).symlink_to(subprocess.run(['sh', '-c', f'command -v {name}'], capture_output=True,
                                                    text=True).stdout.strip() or f'/bin/{name}')
        done = subprocess.run(['sh', str(ROOT / 'tests/way-auditquote/guest-ukis-run.sh'), str(stage),
                               str(Path(folder) / 'out')], env={'PATH': str(tools), 'HOME': folder},
                              capture_output=True, text=True, timeout=60)
        check('the UKI step fails loudly, naming the tool, when this machine lacks sbverify',
              done.returncode == 1 and 'no sbverify on this machine' in done.stderr and
              not (Path(folder) / 'out').exists(), f'{done.returncode} {done.stderr[-300:]}')
    print('host-steps test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())

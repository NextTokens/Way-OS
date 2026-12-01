#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases of the brand's gates on the Debian image path, run from the tracked scripts' own text:

  - image/build.sh, services/agentic/image.sh and image/secureboot/build-debian.sh accept the
    strict brand check's verdict only as a pass (exit 0) for the Debian base, run with the base's
    rules: "not run" (exit 3), a failure or a refusal stops the build;
  - image/debian/builder.sh's two marked places of the brand (brand_build, brand) call the
    staged brand script with the builder's target root and package folder, and stop the build
    when it is not staged (no fallback that builds the image without the brand).

    python3 tests/way-brand/gate_test.py

The scripts' blocks are cut out of the files and run in a POSIX shell with the brand check or the
brand script replaced by a stand-in; no image, no guest.
"""
from pathlib import Path
import json
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
FAILED = []


def result(name, good, detail=''):
    print(f"gate test: {'ok' if good else 'FAIL'} {name}" + ('' if good else f' ({detail.strip()[-300:]})'))
    if not good:
        FAILED.append(name)


def verdict_block(path):
    """The lines from brand_status=0 to the esac of the verdict's case."""
    text = path.read_text()
    match = re.search(r'^brand_status=0\n.*?^esac\n', text, re.M | re.S)
    return match[0] if match else None


def verdict_cases():
    # Each builder's verdict block, the brand check's call it must make, and the bases it builds.
    for script, call_prefix, dists in (
            ('image/build.sh', 'toolroot_python --site image/brand-check.py --base "$DIST" ', ('debian',)),
            ('services/agentic/image.sh', 'toolroot_python --site image/brand-check.py --base "$DIST" ', ('debian',)),
            ('image/secureboot/build-debian.sh', 'toolroot_python --site image/brand-check.py --base debian ', ('debian',))):
        block = verdict_block(ROOT / script)
        result(f'{script}: one verdict block (brand_status=0 to its esac)', block is not None, script)
        if block is None:
            continue
        call = block.splitlines()[1]
        result(f'{script}: the brand check runs with the base\'s rules', call.startswith(call_prefix), call)
        stub = re.sub(r'^toolroot_python --site image/brand-check\.py .*\|\| brand_status=\$\?$',
                      'sh -c "exit $STUB_STATUS" || brand_status=$?', block, flags=re.M)
        if stub == block:
            raise SystemExit(f'gate test: the brand check call of {script} has changed its form')
        for dist, status, good in (('debian', 0, True), ('debian', 3, False), ('debian', 1, False),
                                   ('debian', 2, False)):
            if dist not in dists:
                continue
            done = subprocess.run(['sh', '-c', 'set -eu\n' + stub + 'echo accepted\n'],
                                  env={'PATH': '/usr/bin:/bin', 'DIST': dist, 'STUB_STATUS': str(status),
                                       'TMPDIR': '/nonexistent'},
                                  capture_output=True, text=True)
            accepted = done.returncode == 0 and done.stdout.strip() == 'accepted'
            what = {0: 'a pass', 3: '"not run"', 1: 'a failure', 2: 'a refusal'}[status]
            result(f'{script}: {what} of the brand check on the {dist} image is '
                   + ('accepted' if good else 'refused'), accepted == good, done.stdout + done.stderr)
    # No builder keeps a second way past the verdict: no "not run" accepted anywhere on the path.
    for script in ('image/build.sh', 'services/agentic/image.sh', 'image/secureboot/build-debian.sh'):
        text = (ROOT / script).read_text()
        block = verdict_block(ROOT / script) or ''
        result(f'{script}: one brand check call, no "NOT RUN" branch',
               text.count('toolroot_python --site image/brand-check.py') == 1 and 'NOT RUN' not in block, script)


def real_brand_reader_case():
    """Run the builder's actual brand call on a bad disk, through the selected root."""
    block = verdict_block(ROOT / 'image/build.sh')
    if block is None:
        result('image/build.sh: real brand call on a fixture', False, 'no verdict block')
        return
    with tempfile.TemporaryDirectory(prefix='brand-reader-', dir=ROOT / 'local/tmp') as work:
        work = Path(work)
        (work / 'canonical.raw').write_bytes(b'not a disk')
        shell = ('set -eu\nWL=$1\nTMPDIR=$2\nDIST=debian\nexport TMPDIR\n'
                 '. "$WL/env.sh"\n. "$WL/tools/toolroot-select.sh"\n'
                 'toolroot_select && toolroot_python_prepare\ncd "$WL"\nbrand_status=0\n'
                 + block.splitlines()[1] + '\nexit "$brand_status"\n')
        done = subprocess.run(['sh', '-c', shell, 'brand-reader', str(ROOT), str(work)],
                              capture_output=True, text=True)
        verdict = json.loads((work / 'brand-check.json').read_text()) if (work / 'brand-check.json').exists() else {}
        output = done.stdout + done.stderr
        result('image/build.sh: real brand call imports its site packages and refuses a bad disk',
               done.returncode == 1 and verdict.get('verdict') == 'fail'
               and 'brand-check: FAIL (refused:' in output and 'Traceback' not in output,
               output)


def function(text, name):
    match = re.search(rf'^{name}\(\) \{{\n.*?^\}}\n', text, re.M | re.S)
    if not match:
        raise SystemExit(f'gate test: no function {name} in image/debian/builder.sh')
    return match[0]


def builder_cases():
    text = (ROOT / 'image/debian/builder.sh').read_text()
    fail = re.search(r'^fail\(\) \{ .* \}\n', text, re.M)
    if not fail:
        raise SystemExit('gate test: no fail() in image/debian/builder.sh')
    head = fail[0] + function(text, 'brand_build') + function(text, 'brand')
    values = dict(re.findall(r'^(TARGET|BRAND_DEBS)=(\S+)$', text, re.M))
    result('image/debian/builder.sh: the target root and the brand\'s package folder are named',
           set(values) == {'TARGET', 'BRAND_DEBS'}, str(values))
    preamble = ''.join(f'{key}={value}\n' for key, value in values.items())
    with tempfile.TemporaryDirectory(prefix='gate-test-', dir=ROOT / 'local/tmp') as work:
        work = Path(work)
        for step in ('brand_build', 'brand'):
            done = subprocess.run(['sh', '-c', 'set -eu\n' + preamble + head + step + '\necho went-on\n'],
                                  cwd=work, env={'PATH': '/usr/bin:/bin'}, capture_output=True, text=True)
            result(f'image/debian/builder.sh: {step} without the staged brand script stops the build',
                   done.returncode == 1 and 'went-on' not in done.stdout
                   and 'WAY-IMAGE FAILED the brand step (debian-brand.sh) is not staged' in done.stdout,
                   done.stdout + done.stderr)
        (work / 'debian-brand.sh').write_text('printf "%s\\n" "$*" >> calls\n')
        for step, expected in (('brand_build', f'build {values.get("TARGET")} {values.get("BRAND_DEBS")}'),
                               ('brand', f'check {values.get("TARGET")}')):
            (work / 'calls').unlink(missing_ok=True)
            done = subprocess.run(['sh', '-c', 'set -eu\n' + preamble + head + step + '\n'],
                                  cwd=work, env={'PATH': '/usr/bin:/bin'}, capture_output=True, text=True)
            calls = (work / 'calls').read_text() if (work / 'calls').exists() else ''
            result(f'image/debian/builder.sh: {step} calls the brand script as "{expected}"',
                   done.returncode == 0 and calls == expected + '\n', done.stdout + done.stderr + calls)
        (work / 'debian-brand.sh').write_text('exit 1\n')
        for step in ('brand_build', 'brand'):
            done = subprocess.run(['sh', '-c', 'set -eu\n' + preamble + head + step + '\necho went-on\n'],
                                  cwd=work, env={'PATH': '/usr/bin:/bin'}, capture_output=True, text=True)
            result(f'image/debian/builder.sh: a failing brand script stops the build at {step}',
                   done.returncode != 0 and 'went-on' not in done.stdout, done.stdout + done.stderr)
    # The calls run in that order, the build before the bootstrap, the check after the package step.
    order = [line for line in text.splitlines() if line in
             ('target_disk', 'brand_build', 'bootstrap_root', 'root_packages', 'brand', 'root_configure')]
    result('image/debian/builder.sh: brand_build before the bootstrap, brand after the package step',
           order == ['target_disk', 'brand_build', 'bootstrap_root', 'root_packages', 'brand', 'root_configure'],
           str(order))


def main():
    (ROOT / 'local/tmp').mkdir(parents=True, exist_ok=True)
    verdict_cases()
    real_brand_reader_case()
    builder_cases()
    print('gate test: ' + ('PASS' if not FAILED else f'FAIL ({len(FAILED)}: {", ".join(FAILED)})'))
    sys.exit(1 if FAILED else 0)


if __name__ == '__main__':
    main()

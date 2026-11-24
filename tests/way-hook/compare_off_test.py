#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of tests/way-hook/compare-off.py's judge of a GUEST-built tree, and of the guest build
that runs the comparison (tools/build-kernel-guest.sh stages it; tools/guest/build-kernel.sh runs
it with --tree in the build tree and gives its report back in the results, in the manifest).

The judge (compare-off.py with no argument) reads the builder guest's report, compare-off.txt, in
a guest build's output. Stand-in outputs, shaped as guest builds (tests/way-tools/standin-kernel.sh):
a whole report passes; one with a FAIL, one without a PASS for a compared function, one whose run
did not end with exit 0, and an output without a report fail; a report changed after the manifest
was written, a build made on this machine (no guest record), and a guest build whose builder guest
booted a kernel built on this machine (a host-built link in its boot kernel chain; with
WL_KERNEL_REQUIRE_GUEST_BOOT=0 asked by the caller too) are refused by the shared check.
The guest side, read as text (it runs only in the guest): the payload carries the tool, the guest
runs it with --tree for a configuration with CONFIG_WAY_HOOK and installs the report into the
results before their manifest is written, and the tool is an input of a guest build's stamp.
Nothing is built or booted. Run: python3 -I tests/way-hook/compare_off_test.py
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / 'tests/way-hook/compare-off.py'
WHOLE = """oom_evaluate_task: PASS (412 identical instruction bytes in .text, 9 equivalent relocations)
oom_evaluate_task.cold: no split cold body
out_of_memory: PASS (1033 identical instruction bytes in .text, 41 equivalent relocations)
out_of_memory.cold: PASS (61 identical instruction bytes in .text.unlikely, 3 equivalent relocations)
compare-off: exit 0
"""


def output(folder, report):
    """A stand-in guest build's output, holding the given report (or none)."""
    (folder / 'arch/x86/boot').mkdir(parents=True)
    (folder / 'arch/x86/boot/bzImage').write_bytes(b'a stand-in kernel')
    (folder / '.config').write_text('CONFIG_WAY_HOOK=m\n')
    if report is not None:
        (folder / 'compare-off.txt').write_text(report)
    subprocess.run(['sh', str(ROOT / 'tests/way-tools/standin-kernel.sh'), str(folder)],
                   env=dict(os.environ, WL=str(ROOT)), check=True)
    return folder


def main():
    failures, passed = [], []

    def case(name, ok, detail):
        (passed if ok else failures).append(name if ok else f'{name}: {detail}')

    base = ROOT / 'local/tmp'
    base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='compare-off-test-', dir=base) as scratch:
        scratch = Path(scratch)
        env = {k: v for k, v in os.environ.items() if not k.startswith('WL_')}
        env['TMPDIR'] = str(scratch)

        def judge(folder):
            result = subprocess.run([sys.executable, '-I', str(TOOL)], env=dict(env, WL_KERNEL_OUT=str(folder)),
                                    capture_output=True, text=True)
            return result.returncode, result.stdout + result.stderr

        code, out = judge(output(scratch / 'whole', WHOLE))
        case('a whole report of the guest passes', code == 0 and 'compare-off: PASS (the builder guest' in out, f'{code} {out[-300:]!r}')
        for name, report, why in (
                ('a report with a FAIL', WHOLE.replace('out_of_memory: PASS (1033', 'out_of_memory: FAIL: instructions or relocation targets differ\n#'),
                 'compare-off: FAIL'),
                ('a report without a PASS for a compared function', ''.join(l + '\n' for l in WHOLE.splitlines() if not l.startswith('oom_evaluate_task: ')),
                 'no PASS for oom_evaluate_task'),
                ('a report without a cold body line', ''.join(l + '\n' for l in WHOLE.splitlines() if not l.startswith('out_of_memory.cold')),
                 'no PASS for out_of_memory.cold'),
                ('a report whose run ended with another status', WHOLE.replace('compare-off: exit 0', 'compare-off: exit 1'),
                 'did not end with exit 0'),
                ('a report cut short', WHOLE.rsplit('compare-off: exit 0', 1)[0], 'did not end with exit 0'),
                ('an output without a report', None, 'ran no comparison')):
            code, out = judge(output(scratch / name.replace(' ', '-'), report))
            case(f'{name} fails', code != 0 and why in out and 'compare-off: PASS' not in out, f'{code} {out[-300:]!r}')
        tampered = output(scratch / 'tampered', WHOLE.replace('compare-off: exit 0', 'compare-off: exit 1'))
        (tampered / 'compare-off.txt').write_text(WHOLE)
        code, out = judge(tampered)
        case('a report changed after its manifest is refused by the shared check',
             code != 0 and 'that passes the shared check' in out and 'compare-off: PASS' not in out, f'{code} {out[-300:]!r}')
        # A guest build whose builder guest booted a kernel built on this machine: its record's
        # boot-kernel chain holds a host-built link (the manifest and its digest whole). The judge
        # holds the chain to the allowlist whatever its caller's WL_KERNEL_REQUIRE_GUEST_BOOT says.
        tainted = output(scratch / 'tainted-chain', WHOLE)
        record = (tainted / '.way-guest-built').read_text().splitlines(keepends=True)
        record = [f'boot-kernel guest manifest={"9" * 64} via=(host-built-bootstrap bzImage={"4" * 64})\n'
                  if line.startswith('boot-kernel ') else line for line in record]
        (tainted / '.way-guest-built').write_text(''.join(record))
        for require in (None, '0'):
            extra = {} if require is None else {'WL_KERNEL_REQUIRE_GUEST_BOOT': require}
            result = subprocess.run([sys.executable, '-I', str(TOOL)], env=dict(env, WL_KERNEL_OUT=str(tainted), **extra),
                                    capture_output=True, text=True)
            out = result.stdout + result.stderr
            case(f'a guest build whose builder booted a host-built kernel is refused '
                 f'(WL_KERNEL_REQUIRE_GUEST_BOOT {"unset" if require is None else require})',
                 result.returncode != 0 and 'host-built' in out and 'compare-off: PASS' not in out,
                 f'{result.returncode} {out[-300:]!r}')
        host = scratch / 'host'
        (host / 'mm').mkdir(parents=True)
        (host / 'mm/.oom_kill.o.cmd').write_text('savedcmd_mm/oom_kill.o := gcc -c -o mm/oom_kill.o mm/oom_kill.c\n')
        (host / 'compare-off.txt').write_text(WHOLE)
        code, out = judge(host)
        case('a build made on this machine is refused: the judge takes a guest-built tree only',
             code != 0 and 'is not a guest build' in out and 'compare-off: PASS' not in out, f'{code} {out[-300:]!r}')
        result = subprocess.run([sys.executable, '-I', str(TOOL), '--other'], env=env, capture_output=True, text=True)
        case('an unknown argument is refused', result.returncode != 0 and 'usage' in result.stderr, result.stderr[-200:])
    # The guest side, as text: staged, run with --tree for a hook configuration, its report in the
    # results before their manifest, and an input of the guest build's stamp.
    host_side = (ROOT / 'tools/build-kernel-guest.sh').read_text()
    case('the guest payload carries tests/way-hook/compare-off.py',
         'install -m 644 "$WL/tests/way-hook/compare-off.py" "$payload/compare-off.py"' in host_side, 'no staging line')
    guest = (ROOT / 'tools/guest/build-kernel.sh').read_text()
    run_at = guest.find('python3 -I "$here/compare-off.py" --tree')
    gate_at = guest.find("grep -Eq '^CONFIG_WAY_HOOK=[ym]$' \"$w/out/.config\"")
    install_at = guest.find('install -m 644 "$w/compare-off.txt" "$res/compare-off.txt"')
    manifest_at = guest.find('> "$WAY_RESULTS/MANIFEST"')
    case('the guest runs the comparison in its build tree for a hook configuration, its report in the results before the manifest',
         0 <= gate_at < run_at < install_at < manifest_at, f'at {gate_at} {run_at} {install_at} {manifest_at}')
    stamp = (ROOT / 'tools/kernel-variant.sh').read_text()
    case('the tool is an input of a guest build\'s stamp', 'tests/way-hook/compare-off.py' in stamp, 'not in tools/kernel-variant.sh')
    for line in passed:
        print(f'compare-off test: ok {line}')
    for line in failures:
        print(f'compare-off test: FAIL {line}')
    if failures:
        print(f'compare-off test: FAIL ({len(failures)} of {len(passed) + len(failures)} cases)')
        return 1
    print(f'compare-off test: PASS ({len(passed)} cases)')
    return 0


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    sys.exit(main())

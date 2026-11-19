#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Every boot name a suite's guest test runs under is covered by the entries meant for it.

An entry of tools/kernel-log.allow that is scoped to a suite's boots by name (vm:<name>, the
name the small guest is given, tools/run-vm.sh) applies only to boots of that name. Some suites
run other suites' guest tests again under names of their own: a regression harness
(tests/<suite>/regressions.sh) copies another suite's run.sh and build.sh, rewrites the boot
name in its copy with an embedded Python step, and runs the copy. A message the test provokes
on purpose is then excused under the first name and not under the second, and nothing shows it
until a guest runs the harness (wave 13: the decide probe's taint notice in way-store-decide).

This check derives the names from the scripts themselves, without a guest and without a build:
  1. For each harness with an embedded Python step (python3 - ... <<'PY'), it runs that step on
     a copy of the repository's tests/ and hosttests/ scripts in a scratch folder (the step only
     reads those scripts and writes the rewritten copies under the root it is given).
  2. It reads which suite and mode the harness runs ("for entry in <suite>:<mode> ..." or
     sh ".../<suite>/run.sh" <mode>), and dry-runs the original run.sh and the harness's copy
     for that mode, with tools/run-vm.sh replaced by a stub that records the name it is given
     and exits 0, and the kernel output, build, initramfs and objdump steps by stubs. That gives
     the suite's own boot name and the harness's name for the same test.
  3. An entry whose vm: words fit the suite's own boot name for that mode is meant for that
     test; each of its harness names must then be fitted by one of its vm: words too.
Entries scoped otherwise (config:, suite:, payload:, probe:, walk:, all) do not depend on the
boot's name and are not looked at. A harness that copies a suite without rewriting it keeps the
suite's names, and is not a harness here. Instance payloads take their suite: word from the
scratch folder they are built in (tools/instance/run-instance.sh); no harness rebuilds one in
another folder today, and this check does not derive those.

Usage: python3 tests/way-tools/boot-names.py <repository> <scratch folder> [<allow-list>]
Exit status: 0 when every harness name is covered, 1 when one is not (each is named), 2 when a
name cannot be derived (a harness whose step or calls are not understood fails the check, it is
never skipped).
"""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


def fail(text):
    print(f'boot-names: {text}', file=sys.stderr)
    sys.exit(2)


def entries(allow):
    """(name, [vm words]) of each entry, read as tools/judge-log.sh reads the list."""
    found, name, scope = [], None, None
    for line in allow.read_text().splitlines() + ['']:
        if line.startswith('#'):
            continue
        if not line.strip():
            if name is not None:
                found.append((name, [w for w in (scope or '').split() if w.startswith('vm:')]))
            name, scope = None, None
        elif line.startswith('entry: '):
            name = line[len('entry: '):]
        elif line.startswith('scope: '):
            scope = line[len('scope: '):]
    return found


def fits(word, boot):
    """Does the scope word fit the boot's vm: word (tools/judge-log.sh, applies)."""
    if word.endswith('*'):
        return boot.startswith(word[:-1])
    return word == boot


STUB_RUN_VM = '#!/bin/sh\nprintf "%s\\n" "$1" >> "$WL_BOOT_NAMES"\nexit 0\n'
STUB_KERNEL_OUT = '''kernel_out() {
    WL_KERNEL_OUT=$WL_BOOT_NAMES_ROOT/local/build/kernel-stub
    mkdir -p "$WL_KERNEL_OUT/drivers/way/engine" "$WL_KERNEL_OUT/drivers/way/decide"
    : > "$WL_KERNEL_OUT/drivers/way/engine/way_engine.ko"
}
kernel_hold() { :; }
kernel_own() { :; }
'''
STUB_EXIT = '#!/bin/sh\nexit 0\n'
STUB_BUILD = '#!/bin/sh\nmkdir -p "$TMPDIR/stub-payload"\necho "$TMPDIR/stub-payload"\n'


def sandbox(repo, at):
    """A copy of the repository's suite scripts, with the boot and build steps stubbed."""
    if at.exists():
        shutil.rmtree(at)
    for folder in ('tests', 'hosttests'):
        for path in (repo / folder).glob('*/*'):
            if path.is_file() and path.suffix in ('.sh', '.py', '.md'):
                copy = at / path.relative_to(repo)
                copy.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, copy)
    tools = at / 'tools'
    (tools / 'instance').mkdir(parents=True)
    (tools / 'run-vm.sh').write_text(STUB_RUN_VM)
    (tools / 'kernel-out.sh').write_text(STUB_KERNEL_OUT)
    for name in ('mk-initramfs.sh', 'kernel-variant.sh', 'build-kernel.sh', 'instance/run-instance.sh'):
        (tools / name).write_text(STUB_EXIT)
    path = at / 'bin'
    path.mkdir()
    for name in ('objdump', 'qemu-system-x86_64', 'swtpm', 'cargo', 'systemd-run'):
        (path / name).write_text(STUB_EXIT)
        (path / name).chmod(0o755)
    (at / 'tmp').mkdir()
    return at


def stub_builds(at):
    for path in at.rglob('build.sh'):
        path.write_text(STUB_BUILD)


def env_for(at, names):
    env = dict(os.environ)
    env.update({
        'PATH': f'{at / "bin"}:{os.environ.get("PATH", "/usr/bin:/bin")}',
        'TMPDIR': str(at / 'tmp'),
        'WL_PROJECT_ROOT': str(at),
        'WAY_ASK_ROOT': str(at),
        'WL_BOOT_NAMES_ROOT': str(at),
        'WL_BOOT_NAMES': str(names),
        'WL_KERNEL_SRC': str(at / 'linux'),
    })
    for name in ('WL_KERNEL_OUT', 'WL_KERNEL_HELD', 'WL_KERNEL_OWNED', 'WL_VM_APPEND'):
        env.pop(name, None)
    return env


def dry_run(at, script, mode):
    """The boot names a run.sh gives tools/run-vm.sh for one mode."""
    names = at / 'tmp' / 'boot-names'
    if names.exists():
        names.unlink()
    subprocess.run(['sh', str(script), mode], env=env_for(at, names), cwd=at,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, check=False)
    return names.read_text().split() if names.exists() else []


def harness_step(text):
    """The embedded Python step of a harness and how many arguments it is given, or None."""
    match = re.search(r"^python3 -((?: +\"[^\"]*\")*) *<<'PY'\n(.*?)^PY$", text, re.M | re.S)
    if not match:
        return None
    return match.group(2), len(re.findall(r'"[^"]*"', match.group(1)))


def harness_calls(text):
    """(suite, mode) pairs a harness runs, in its order."""
    calls = []
    for match in re.finditer(r'^for entry in ([^;]+); do', text, re.M):
        for word in match.group(1).split():
            suite, _, mode = word.partition(':')
            calls.append((suite, mode))
    for match in re.finditer(r'^\s*sh "[^"]*/(way-[a-z0-9-]+)/run\.sh" ([a-z0-9-]+)\s*$', text, re.M):
        calls.append((match.group(1), match.group(2)))
    return calls


def main():
    if len(sys.argv) not in (3, 4):
        fail('usage: boot-names.py <repository> <scratch folder> [<allow-list>]')
    repo, scratch = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    allow = Path(sys.argv[3]) if len(sys.argv) == 4 else repo / 'tools/kernel-log.allow'
    if not allow.is_file():
        fail(f'no allow-list at {allow}')
    listed = entries(allow)
    gaps, pairs = [], 0
    for harness in sorted(repo.glob('tests/*/regressions.sh')):
        text = harness.read_text()
        step = harness_step(text)
        if step is None:
            continue
        code, arguments = step
        at = sandbox(repo, scratch / harness.parent.name)
        work = at / 'local/tmp/boot-names-work'
        work.mkdir(parents=True)  # the harnesses make their folders before the step runs
        args = [str(at)] + [str(work)] * max(arguments - 1, 0)
        done = subprocess.run([sys.executable, '-I', '-', *args], input=code, text=True, cwd=at,
                              env=env_for(at, at / 'tmp/unused'), capture_output=True, timeout=120)
        if done.returncode != 0:
            fail(f'{harness.relative_to(repo)}: its Python step failed in the scratch copy: {done.stderr.strip()[-300:]}')
        stub_builds(at)
        calls = harness_calls(text)
        if not calls:
            fail(f'{harness.relative_to(repo)}: no "<suite>:<mode>" or "sh .../<suite>/run.sh <mode>" call is understood')
        for suite, mode in calls:
            copies = [p for p in (at / 'local').rglob('run.sh') if p.parent.name == suite]
            if len(copies) != 1:
                fail(f'{harness.relative_to(repo)}: {len(copies)} rewritten copies of {suite}/run.sh, not one')
            own = dry_run(at, at / 'tests' / suite / 'run.sh', mode)
            theirs = dry_run(at, copies[0], mode)
            if not own or not theirs:
                fail(f'{harness.relative_to(repo)}: no boot name derived for {suite} {mode} (own {own}, harness {theirs})')
            pairs += 1
            print(f'boot-names: {harness.relative_to(repo)} runs {suite} {mode}: its own boot {" ".join(own)}, '
                  f'the harness\'s {" ".join(theirs)}')
            for entry, words in listed:
                if not any(fits(w, 'vm:' + n) for w in words for n in own):
                    continue
                for name in theirs:
                    covered = any(fits(w, 'vm:' + name) for w in words)
                    print(f'boot-names: {entry} ({" ".join(words)}): {suite} {mode} as {" ".join(own)} '
                          f'and, by {harness.relative_to(repo)}, as {name}: {"covered" if covered else "NOT COVERED"}')
                    if not covered:
                        gaps.append((entry, name, harness.relative_to(repo)))
    if pairs == 0:
        fail('no harness that renames another suite\'s boot was found: nothing was derived')
    for entry, name, harness in gaps:
        print(f'boot-names: entry {entry} does not apply to vm:{name}, the name {harness} gives the test it is meant for',
              file=sys.stderr)
    print(f'boot-names: {pairs} renamed runs derived, {len(gaps)} not covered')
    sys.exit(1 if gaps else 0)


if __name__ == '__main__':
    main()

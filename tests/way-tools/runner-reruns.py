#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Checked runner-change map and commit-range guest rerun command.

Usage: python3 -I -B tests/way-tools/runner-reruns.py --check|--list|BASE..TIP
The range prints one suite name per line; an unmapped path makes every mode fail.
"""
import importlib.util
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('boot_names', Path(__file__).with_name('boot-names.py'))
boot_names = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot_names)

# A new runner/judge path must be reviewed and added here. Every path maps to the full,
# tree-checked cross-suite set; a harness path maps to the suite that owns that harness.
SHARED_PATHS = frozenset({
    'tools/instance/boot.sh',
    'tools/instance/guest-lines.sh',
    'tools/instance/run-instance.sh',
    'tools/judge-boot.sh',
    'tools/judge-log.sh',
    'tools/run-reasons.sh',
    'tools/run-session.py',
    'tools/run-session.sh',
    'tools/run-vm-verdict.sh',
    'tools/run-vm.sh',
})
HARNESS_PATHS = frozenset({
    'tests/way-agentic/regressions.sh',
    'tests/way-agentic/w1.sh',
    'tests/way-ask/regressions.sh',
    'tests/way-auditlog/regressions.sh',
    'tests/way-decide/regressions.sh',
    'tests/way-desktop/regressions.sh',
    'tests/way-image/regressions.sh',
    'tests/way-image/services.sh',
    'tests/way-phrase/run.sh',
    'tests/way-prompt/desktop-regression.sh',
    'tests/way-prompt/regressions.sh',
    'tests/way-redteam/run.sh',
    'tests/way-redteam5/regressions.py',
    'tests/way-sak/regressions.sh',
    'tests/way-secureboot/build-probes.sh',
    'tests/way-secureboot/regressions.sh',
    'tests/way-store/regressions.sh',
    'tests/way-w1/regressions.sh',
})


def shared_paths(repo):
    """Runner and judge entry points and helpers, including newly added paths."""
    found = set()
    for folder in ('tools', 'tools/instance'):
        for path in (repo / folder).iterdir():
            if not path.is_file() or path.suffix not in ('.sh', '.py'):
                continue
            if path.name.startswith(('run-', 'judge-')) or 'runner' in path.name:
                found.add(str(path.relative_to(repo)))
    for name in ('tools/instance/boot.sh', 'tools/instance/guest-lines.sh'):
        if (repo / name).is_file():
            found.add(name)
    return found


def differences(repo, declared_shared=SHARED_PATHS, declared_harnesses=HARNESS_PATHS):
    """Compare the declared map with the current tree, including boot-names' discovery."""
    actual_shared = shared_paths(repo)
    actual_harnesses = boot_names.cross_suite_harnesses(repo)
    errors = []
    for label, actual, declared in (
        ('runner/judge', actual_shared, declared_shared),
        ('cross-suite harness', set(actual_harnesses), declared_harnesses),
    ):
        for path in sorted(actual - set(declared)):
            errors.append(f'{path}: {label} has no rerun mapping')
        for path in sorted(set(declared) - actual):
            errors.append(f'{path}: mapped {label} is absent from the tree inventory')
    return errors, actual_harnesses


def mapping(repo, declared_shared=SHARED_PATHS, declared_harnesses=HARNESS_PATHS):
    errors, harnesses = differences(repo, declared_shared, declared_harnesses)
    if errors:
        raise ValueError('\n'.join(errors))
    suites = frozenset(harnesses.values())
    result = {path: suites for path in declared_shared}
    result.update({path: frozenset({harnesses[path]}) for path in declared_harnesses})
    return result


def changed_paths(repo, commit_range):
    base, sep, tip = commit_range.partition('..')
    if not sep or not base or not tip or '..' in tip:
        raise ValueError('expected commit range BASE..TIP')
    result = subprocess.run(['git', '-C', str(repo), 'diff', '--name-only', '-z', base, tip, '--'],
                            capture_output=True, check=False)
    if result.returncode:
        raise ValueError(result.stderr.decode(errors='replace').strip() or 'git diff failed')
    return {path.decode(errors='replace') for path in result.stdout.split(b'\0') if path}


def main(argv):
    if len(argv) != 1:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    try:
        reruns = mapping(ROOT)
        if argv[0] == '--check':
            print(f'runner-reruns: {len(SHARED_PATHS)} shared paths, {len(HARNESS_PATHS)} harnesses, '
                  f'{len(set().union(*reruns.values()))} guest suites mapped')
        elif argv[0] == '--list':
            for path, suites in sorted(reruns.items()):
                print(f'{path}\t{",".join(sorted(suites))}')
        else:
            changed = changed_paths(ROOT, argv[0])
            for suite in sorted(set().union(*(reruns[path] for path in changed & reruns.keys()))):
                print(suite)
    except (OSError, ValueError, boot_names.Underived) as error:
        print(f'runner-reruns: FAIL: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host mutation cases for the checked cross-suite rerun map; boots no guest."""
import importlib.util
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('runner_reruns', Path(__file__).with_name('runner-reruns.py'))
reruns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reruns)


def main():
    scratch = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-tools-test'))
    scratch.mkdir(parents=True, exist_ok=True)
    checks = 0

    missing = 'tests/way-store/regressions.sh'
    errors, _ = reruns.differences(ROOT, declared_harnesses=reruns.HARNESS_PATHS - {missing})
    assert errors == [f'{missing}: cross-suite harness has no rerun mapping'], errors
    checks += 1

    with tempfile.TemporaryDirectory(prefix='runner-reruns-', dir=scratch) as folder:
        fake = Path(folder)
        (fake / 'tests').mkdir()
        for suite in (ROOT / 'tests').iterdir():
            if suite.is_dir():
                (fake / 'tests' / suite.name).symlink_to(suite, target_is_directory=True)
        for rel in reruns.SHARED_PATHS:
            target = fake / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.touch()
        new_runner = fake / 'tools/instance/run-new-instance.sh'
        new_runner.touch()
        errors, _ = reruns.differences(fake)
        assert errors == ['tools/instance/run-new-instance.sh: runner/judge has no rerun mapping'], errors
        checks += 1

        new_runner.unlink()
        added = fake / 'tests/way-added/regressions.sh'
        added.parent.mkdir()
        shutil.copy2(ROOT / missing, added)
        errors, _ = reruns.differences(fake)
        assert errors == ['tests/way-added/regressions.sh: cross-suite harness has no rerun mapping'], errors
        checks += 1

    mapped = reruns.mapping(ROOT)
    assert mapped['tools/instance/run-instance.sh'] == frozenset(
        path.split('/')[1] for path in reruns.HARNESS_PATHS)
    assert mapped[missing] == frozenset({'way-store'})
    checks += 1
    print(f'runner-reruns-test: {checks} host cases passed')


if __name__ == '__main__':
    try:
        main()
    except (AssertionError, OSError, ValueError) as error:
        print(f'runner-reruns-test: FAIL: {error}', file=sys.stderr)
        sys.exit(1)

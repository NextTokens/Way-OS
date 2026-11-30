#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host mutation and Git tree cases for cross-suite reruns; boots no guest."""
import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('runner_reruns', Path(__file__).with_name('runner-reruns.py'))
reruns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reruns)


def git(repo, *args):
    done = subprocess.run(['git', '-C', str(repo), *args], capture_output=True, text=True, check=False)
    if done.returncode:
        raise AssertionError(f'git {args}: {done.stderr}')
    return done.stdout.strip()


def commit(repo, message):
    git(repo, 'add', '-A')
    git(repo, '-c', 'user.name=Way test', '-c', 'user.email=way@example.invalid',
        'commit', '-qm', message)
    return git(repo, 'rev-parse', 'HEAD')


def put(repo, path, content):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)


def assert_all(repo, base, tip, suites):
    got = reruns.range_suites(repo, base, tip)
    assert got == suites, (base, tip, got, suites)


def fixture(repo, full=False):
    git(repo, 'init', '-q')
    if full:
        paths = reruns.shared_paths(reruns.Tree(ROOT))[0]
        paths |= reruns.HARNESS_PATHS | {reruns.MANIFEST, reruns.EXCLUSIONS,
                                         'tests/way-tools/boot-names.py'}
        for path in paths:
            dest = repo / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / path, dest)
    else:
        for path in reruns.ENTRY_PATHS:
            put(repo, path, '#!/bin/sh\n')
        put(repo, 'tools/instance/run-instance.sh', '. "$WL/tools/instance/helper.sh"\n')
        put(repo, 'tools/instance/helper.sh', '#!/bin/sh\n')
        for path in reruns.HARNESS_PATHS:
            dest = repo / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / path, dest)
        dest = repo / 'tests/way-tools/boot-names.py'
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / 'tests/way-tools/boot-names.py', dest)
    return commit(repo, 'base')


def main():
    scratch = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-tools-test'))
    scratch.mkdir(parents=True, exist_ok=True)
    suites = sorted({path.split('/')[1] for path in reruns.HARNESS_PATHS})
    checks = 0

    tree = reruns.Tree(ROOT)
    missing = 'tests/way-store/regressions.sh'
    errors, _ = reruns.differences(tree, declared_harnesses=reruns.HARNESS_PATHS - {missing})
    assert errors == [f'{missing}: cross-suite harness has no rerun mapping'], errors
    checks += 1

    stale = 'tools/instance/stale-runner.sh'
    errors, _ = reruns.differences(tree, declared_shared=reruns.declared_paths(tree) | {stale})
    assert errors == [f'{stale}: mapped runner dependency is absent from the derived closure'], errors
    checks += 1

    with tempfile.TemporaryDirectory(prefix='runner-map-', dir=scratch) as folder:
        fake = Path(folder)
        fixture(fake, full=True)
        runner = fake / 'tools/instance/run-instance.sh'
        runner.write_text(runner.read_text() + '\n. "$WL/tools/instance/lane.sh"\n')
        put(fake, 'tools/instance/lane.sh', '#!/bin/sh\n')
        errors, _ = reruns.differences(reruns.Tree(fake))
        assert 'tools/instance/lane.sh: runner dependency has no rerun mapping' in errors, errors
        checks += 1

        runner.write_text(runner.read_text().replace('\n. "$WL/tools/instance/lane.sh"\n', '\n'))
        (fake / 'tools/instance/lane.sh').unlink()
        runner.write_text(runner.read_text() + '\n. "$HERE/$helper.sh"\n')
        errors, _ = reruns.differences(reruns.Tree(fake))
        assert any('unclassified path-like reference $HERE/$helper.sh' in error for error in errors), errors
        checks += 1
        runner.write_text(runner.read_text().replace('\n. "$HERE/$helper.sh"\n', '\n'))
        added = fake / 'tests/way-added/regressions.sh'
        added.parent.mkdir()
        shutil.copy2(ROOT / missing, added)
        errors, _ = reruns.differences(reruns.Tree(fake))
        assert errors == ['tests/way-added/regressions.sh: cross-suite harness has no rerun mapping'], errors
        checks += 1

    mapped = reruns.mapping(tree, check=True)
    assert mapped['tools/instance/run-instance.sh'] == frozenset(suites)
    assert mapped[missing] == frozenset({'way-store'})
    required_inputs = {
        'tools/kernel-log.allow', 'tools/instance/base.sh', 'tools/copy-stream.py',
        'tools/copy-stream.sh', 'tools/guest/handover.c', 'tools/guest/init',
        'tools/mk-initramfs.sh', 'tools/instance/mk-modules.sh', 'tools/kernel-out.sh',
        'tools/readback.py', 'tools/toolroot-path.sh', 'tools/instance/guest/way-payload',
        'tools/instance/debian/image.env', 'tools/toolroot-select.sh',
        'tools/instance/screenshot.sh', 'tools/kernel-builder.sh',
        'tools/kernel-guest-verify.sh',
    }
    assert required_inputs <= mapped.keys(), required_inputs - mapped.keys()
    checks += 1

    with tempfile.TemporaryDirectory(prefix='runner-range-', dir=scratch) as folder:
        repo = Path(folder)
        base = fixture(repo)
        helper = repo / 'tools/instance/helper.sh'
        helper.write_text('#!/bin/sh\n# changed helper\n')
        helper_tip = commit(repo, 'transitive helper')
        assert_all(repo, base, helper_tip, suites)
        saved_root = reruns.ROOT
        output = io.StringIO()
        try:
            reruns.ROOT = repo
            with redirect_stdout(output):
                assert reruns.main([f'{base}..{helper_tip}']) == 0
        finally:
            reruns.ROOT = saved_root
        assert output.getvalue().splitlines() == suites
        checks += 1

        git(repo, 'mv', 'tools/instance/helper.sh', 'tools/instance/renamed-helper.sh')
        runner = repo / 'tools/instance/run-instance.sh'
        runner.write_text(runner.read_text().replace('helper.sh', 'renamed-helper.sh'))
        rename_tip = commit(repo, 'rename helper')
        assert 'tools/instance/helper.sh' in reruns.changed_paths(repo, helper_tip, rename_tip)
        assert_all(repo, helper_tip, rename_tip, suites)
        checks += 1

        runner.write_text(runner.read_text() + '. "$WL/tools/instance/lane.sh"\n')
        put(repo, 'tools/instance/lane.sh', '#!/bin/sh\n')
        new_tip = commit(repo, 'add sourced runner')
        git(repo, 'switch', '--detach', '-q', rename_tip)
        assert_all(repo, rename_tip, new_tip, suites)
        checks += 1

        git(repo, 'switch', '-c', 'side', '-q', new_tip)
        put(repo, 'tools/instance/renamed-helper.sh', '#!/bin/sh\n# side change\n')
        side_tip = commit(repo, 'side runner helper')
        git(repo, 'switch', '-c', 'main-test', '-q', new_tip)
        put(repo, 'tools/judge-log.sh', '#!/bin/sh\n# main change\n')
        main_tip = commit(repo, 'main judge')
        git(repo, '-c', 'user.name=Way test', '-c', 'user.email=way@example.invalid',
            'merge', '--no-ff', '-qm', 'merge side', 'side')
        merge_tip = git(repo, 'rev-parse', 'HEAD')
        assert_all(repo, main_tip, merge_tip, suites)
        checks += 1
        assert_all(repo, side_tip, merge_tip, suites)
        checks += 1

    print(f'runner-reruns-test: {checks} host cases passed')


if __name__ == '__main__':
    try:
        main()
    except (AssertionError, OSError, ValueError) as error:
        print(f'runner-reruns-test: FAIL: {error}', file=sys.stderr)
        sys.exit(1)

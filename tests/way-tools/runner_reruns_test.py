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
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VM_RUNNER = 'tools/run-' + 'vm.sh'
spec = importlib.util.spec_from_file_location('runner_reruns', Path(__file__).with_name('runner-reruns.py'))
reruns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reruns)


def git(repo, *args):
    done = subprocess.run(['git', '-C', str(repo), *args], capture_output=True, text=True, check=False)
    if done.returncode:
        raise AssertionError(f'git {args}: {done.stderr}')
    return done.stdout.strip()


def commit(repo, message, refresh=False):
    if refresh:
        reruns.write_manifest(repo)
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
    reruns.write_manifest(repo)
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

    assert reruns.exclusion_matches('$OUT/lane.sh', '$OUT/*')
    assert not reruns.exclusion_matches('$OUT/tools/lane.sh', '$OUT/*')
    assert not reruns.exclusion_matches('$OUT/../tools/lane.sh', '$OUT/*')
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

    plants = [
        ('dot', 'tools/instance/run-instance.sh', '. ./lane.sh', 'tools/instance/lane.sh'),
        ('dirname', 'tools/instance/run-instance.sh', '. "$(dirname -- "$0")/lane.sh"', 'tools/instance/lane.sh'),
        ('zero-dir', 'tools/instance/run-instance.sh', '. "${0%/*}/lane.sh"', 'tools/instance/lane.sh'),
        ('unknown-variable', 'tools/instance/run-instance.sh', '. "$INSTANCE_DIR/lane.sh"', 'tools/instance/lane.sh'),
        ('path-command', 'tools/instance/run-instance.sh', 'PATH="$HERE:$PATH" lane.sh', 'tools/instance/lane.sh'),
        ('python-search', 'tools/run-session.py',
         "sys.path.insert(0, str(Path(__file__).resolve().parent / 'runner_w24_helpers'))\nimport x_w24",
         'tools/runner_w24_helpers/x_w24.py'),
        ('python-with-name', 'tools/run-session.py', "Path(__file__).with_name('runner_w24_name.py')",
         'tools/runner_w24_name.py'),
        ('python-parent', 'tools/run-session.py', "Path(__file__).parent / 'runner_w24_parent.rules'",
         'tools/runner_w24_parent.rules'),
        ('python-importlib', 'tools/run-session.py', 'importlib.import_module(module_name)',
         'tools/runner_w24_importlib.py'),
        ('python-spec', 'tools/run-session.py', "importlib.util.spec_from_file_location('w24', path)",
         'tools/runner_w24_spec.py'),
        ('redirect-after-cd', 'tools/instance/run-instance.sh', '(cd "$HERE" && cat < x_w24.rules)',
         'tools/instance/x_w24.rules'),
        ('heredoc-source', 'tools/instance/run-instance.sh', "sh <<'W24'\n. ./x_w24.sh\nW24",
         'tools/instance/x_w24.sh'),
        ('echo-substitution', VM_RUNNER, 'echo "$(cat "$WL/tools/runner-w24-echo.rules")"',
         'tools/runner-w24-echo.rules'),
        ('printf-substitution', VM_RUNNER, 'printf "%s" "$(sh "$WL/tools/runner-w24-printf.sh")"',
         'tools/runner-w24-printf.sh'),
        ('fail-substitution', VM_RUNNER, 'fail "$(cat "$WL/tools/runner-w24-fail.rules")"',
         'tools/runner-w24-fail.rules'),
        ('die-backticks', VM_RUNNER, 'die "`sh "$WL/tools/runner-w24-die.sh"`"',
         'tools/runner-w24-die.sh'),
        ('bare-substitution', VM_RUNNER, 'echo "$(sh runner-w24-bare.sh)"',
         'tools/runner-w24-bare.sh'),
        ('checkout-root-variable', VM_RUNNER, '. "$_kt_wl/tools/lane-w24.sh"',
         'tools/lane-w24.sh'),
        ('repo-variable', 'tools/kernel-variant.sh', '. "$repo/tools/lane-w24.sh"',
         'tools/lane-w24.sh'),
        ('tools-variable', 'tools/build-kernel.sh', '. "$script_dir/lane-w24.sh"',
         'tools/lane-w24.sh'),
        ('pwd-variable', 'tools/instance/screenshot.sh', '. "$PWD/lane-w24.sh"',
         'tools/lane-w24.sh'),
    ]
    with tempfile.TemporaryDirectory(prefix='runner-plants-', dir=scratch) as folder:
        fake = Path(folder)
        fixture(fake, full=True)
        for name, host, line, helper in plants:
            target = fake / host
            original = target.read_text()
            put(fake, helper, '#!/bin/sh\n')
            target.write_text(original + '\n' + line + '\n')
            errors, _ = reruns.differences(reruns.Tree(fake))
            assert any(helper in error or 'unclassified path-like reference' in error for error in errors), (name, errors)
            if name == 'unknown-variable' or name in ('checkout-root-variable', 'repo-variable',
                                                        'tools-variable', 'pwd-variable'):
                assert any(line.strip('. "') in error and 'unclassified' in error for error in errors), errors
            if name in ('checkout-root-variable', 'repo-variable', 'tools-variable', 'pwd-variable'):
                saved_root = reruns.ROOT
                output = io.StringIO()
                try:
                    reruns.ROOT = fake
                    with redirect_stderr(output):
                        assert reruns.main(['--check']) == 1
                finally:
                    reruns.ROOT = saved_root
                assert line.strip('. "') in output.getvalue(), (name, output.getvalue())
            target.write_text(original)
            (fake / helper).unlink()
            checks += 1

        exclusions = fake / reruns.EXCLUSIONS
        original = exclusions.read_text()
        for name, source, pattern in (
                ('checkout-root-variable', VM_RUNNER, '$_kt_wl/*'),
                ('repo-variable', 'tools/kernel-variant.sh', '$repo/*'),
                ('tools-variable', 'tools/build-kernel.sh', '$script_dir/*'),
                ('pwd-variable', 'tools/instance/screenshot.sh', '$PWD/*')):
            exclusions.write_text(original + f'{source}\t{pattern}\tBroad root plant.\n')
            try:
                reruns.differences(reruns.Tree(fake))
            except ValueError as error:
                assert 'wildcard outside runtime output' in str(error), (name, error)
            else:
                raise AssertionError(f'{name}: broad exclusion was accepted')
            checks += 1
        exclusions.write_text(original)

        exclusions.write_text(original + f'{VM_RUNNER}\t$OUT/../tools/*\tTraversal plant.\n')
        try:
            reruns.differences(reruns.Tree(fake))
        except ValueError as error:
            assert 'unsafe exclusion path' in str(error), error
        else:
            raise AssertionError('traversal exclusion was accepted')
        exclusions.write_text(original)
        checks += 1

        for name, pattern, line in (
                ('any-path', '*', '. "$_kt_wl/tools/lane-w24.sh"'),
                ('dollar-any', '$*', '. "$_kt_wl/tools/lane-w24.sh"'),
                ('dollar-underscore', '$_*', '. "$_kt_wl/tools/lane-w24.sh"'),
                ('braced-root', '${_kt_wl}/*', '. "${_kt_wl}/tools/lane-w24.sh"'),
                ('aliased-root', '$top/*', 'top=$_kt_wl\n. "$top/tools/lane-w24.sh"'),
                ('single-character', '$_kt_wl/?ools/lane-w24.sh', '. "$_kt_wl/tools/lane-w24.sh"')):
            host = fake / VM_RUNNER
            original_host = host.read_text()
            put(fake, 'tools/lane-w24.sh', '#!/bin/sh\n')
            host.write_text(original_host + '\n' + line + '\n')
            exclusions.write_text(original + f'{VM_RUNNER}\t{pattern}\tBroad root plant.\n')
            output = io.StringIO()
            saved_root = reruns.ROOT
            try:
                reruns.ROOT = fake
                with redirect_stderr(output):
                    assert reruns.main(['--check']) == 1
            finally:
                reruns.ROOT = saved_root
                host.write_text(original_host)
                exclusions.write_text(original)
                (fake / 'tools/lane-w24.sh').unlink()
            assert 'unsafe exclusion path' in output.getvalue() or 'wildcard outside runtime output' in output.getvalue(), (name, output.getvalue())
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

    assert 'tools/release/ext4.py' in mapped
    assert 'tools/release/release.py' not in mapped
    assert 'tests/way-hook/compare-off.py' in mapped
    assert 'tests/way-hook/run.sh' not in mapped
    assert 'kernel/README.md' not in mapped
    checks += 1

    variant_inputs = (
        'image/secureboot/build-kernel.sh', 'image/secureboot/kernel.config',
        'image/kernel.config', 'tests/way-decide/guest/decide.c',
        'tests/way-tools/late-warn/late_warn.c', 'tests/way-sak/kernel.config',
        'tests/way-lsm/build.sh',
    )
    assert set(variant_inputs) <= mapped.keys(), set(variant_inputs) - mapped.keys()
    with tempfile.TemporaryDirectory(prefix='runner-variants-', dir=scratch) as folder:
        repo = Path(folder)
        base = fixture(repo, full=True)
        for path in variant_inputs:
            target = repo / path
            target.write_text(target.read_text() + '\n# range input mutation\n')
            tip = commit(repo, 'variant input mutation')
            assert_all(repo, base, tip, suites)
            base = tip
            checks += 1

    with tempfile.TemporaryDirectory(prefix='runner-range-', dir=scratch) as folder:
        repo = Path(folder)
        base = fixture(repo)
        saved_root = reruns.ROOT
        output = io.StringIO()
        try:
            reruns.ROOT = repo
            with redirect_stdout(output):
                assert reruns.main(['--write-manifest']) == 0
        finally:
            reruns.ROOT = saved_root
        assert '--write-manifest' in (repo / reruns.MANIFEST).read_text().splitlines()[1]
        assert output.getvalue().startswith('runner-reruns: wrote ')
        checks += 1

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
        rename_tip = commit(repo, 'rename helper', refresh=True)
        assert 'tools/instance/helper.sh' in reruns.changed_paths(repo, helper_tip, rename_tip)
        assert_all(repo, helper_tip, rename_tip, suites)
        checks += 1

        runner.write_text(runner.read_text() + '. "$WL/tools/instance/lane.sh"\n')
        put(repo, 'tools/instance/lane.sh', '#!/bin/sh\n')
        new_tip = commit(repo, 'add sourced runner', refresh=True)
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

        put(repo, 'tools/instance/unmapped-w24.sh', '#!/bin/sh\n')
        stale_tip = commit(repo, 'unmapped same-folder helper')
        errors, _ = reruns.differences(reruns.Tree(repo, stale_tip))
        assert any('unmapped-w24.sh: runner dependency has no rerun mapping' in error for error in errors), errors
        put(repo, 'tools/instance/unmapped-w24.sh', '#!/bin/sh\n# helper-only change\n')
        changed_tip = commit(repo, 'change unmapped helper')
        try:
            reruns.range_suites(repo, stale_tip, changed_tip)
        except ValueError as error:
            assert 'TIP rerun mapping check failed' in str(error), error
        else:
            raise AssertionError('range printed from a TIP with a stale manifest')
        output = io.StringIO()
        saved_root = reruns.ROOT
        try:
            reruns.ROOT = repo
            with redirect_stderr(output):
                assert reruns.main([f'{stale_tip}..{changed_tip}']) == 1
        finally:
            reruns.ROOT = saved_root
        assert 'TIP rerun mapping check failed' in output.getvalue(), output.getvalue()
        checks += 1

    print(f'runner-reruns-test: {checks} host cases passed')


if __name__ == '__main__':
    try:
        main()
    except (AssertionError, OSError, ValueError) as error:
        print(f'runner-reruns-test: FAIL: {error}', file=sys.stderr)
        sys.exit(1)

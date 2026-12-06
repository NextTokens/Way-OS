#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host regression tests for the image builders' fail-closed source-input guard.

Proves across all three supported image variants (standard: image/build.sh,
Secure Boot: image/secureboot/build.sh -> image/secureboot/build-debian.sh,
agentic: services/agentic/image.sh) that:

  1. Any dirty tracked shipped input (unstaged edit, staged edit, unstaged or
     staged deletion, executable-mode change even with core.fileMode=false,
     symlink substitution with identical bytes, assume-unchanged index flag,
     untracked file inside a shipped-input folder, or a dirty kernel UAPI
     header in WL_KERNEL_SRC) is refused fail-closed before toolroot selection,
     kernel builds, scratch/output creation, or locks.
  2. A non-Git directory is refused fail-closed.
  3. Legitimate untracked local scratch under local/ is out of scope and allowed.
  4. A clean detached Git checkout proceeds past the guard for all three variants,
     and refuses as soon as a shipped input is modified in that detached checkout.
"""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
BUILDERS = (
    ('standard', 'image/build.sh'),
    ('secureboot', 'image/secureboot/build.sh'),
    ('agentic', 'services/agentic/image.sh'),
)
SENTINEL_CODE = 42
SENTINEL_LINE = 'SENTINEL: reached toolroot_select'

GIT_ENV = {
    'GIT_AUTHOR_NAME': 'Test',
    'GIT_AUTHOR_EMAIL': 'test@example.invalid',
    'GIT_COMMITTER_NAME': 'Test',
    'GIT_COMMITTER_EMAIL': 'test@example.invalid',
}


def git(repo, *args, check=True):
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update(GIT_ENV)
    return subprocess.run(
        ['git', '-C', str(repo), *args],
        env=env,
        capture_output=True,
        text=True,
        check=check,
    )


def build_fixture(scratch):
    """Create minimal real Git repos for outer checkout and kernel UAPI headers."""
    repo = scratch / 'repo'
    repo.mkdir()
    git(repo, 'init', '-q', '-b', 'main')

    for rel in (
        'env.sh',
        'image/source-inputs.sh',
        'image/build.sh',
        'image/secureboot/build.sh',
        'image/secureboot/build-debian.sh',
        'services/agentic/image.sh',
        'tools/toolroot-path.sh',
    ):
        dst = repo / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, dst)

    (repo / '.gitignore').write_text('/local/\n/.worktrees/\n/linux/\n')
    (repo / 'README.md').write_text('fixture readme\n')
    (repo / 'brand').mkdir(parents=True, exist_ok=True)
    (repo / 'brand/brand.conf').write_text('NAME=WayLinux\n')
    (repo / 'desktop/extension').mkdir(parents=True, exist_ok=True)
    (repo / 'desktop/extension/metadata.json').write_text('{}\n')
    (repo / 'image/guest').mkdir(parents=True, exist_ok=True)
    (repo / 'image/guest/way-action').write_text('#!/bin/sh\necho ok\n')
    (repo / 'image/guest/way-action').chmod(0o755)
    (repo / 'kernel').mkdir(parents=True, exist_ok=True)
    (repo / 'kernel/base.env').write_text('WL_RUST_TOOLCHAIN=1.80.0\n')
    (repo / 'services/tools').mkdir(parents=True, exist_ok=True)
    (repo / 'services/tools/way-agent-run').write_text('#!/bin/sh\nexit 0\n')
    (repo / 'services/tools/way-agent-run').chmod(0o755)
    (repo / 'tests/way-audit/verify').mkdir(parents=True, exist_ok=True)
    (repo / 'tests/way-audit/verify/main.c').write_text('int main(void) { return 0; }\n')

    # Stand-in toolroot-select.sh: if execution reaches here, the source-input guard passed.
    (repo / 'tools/toolroot-select.sh').write_text(
        '#!/bin/sh\n'
        'toolroot_select() {\n'
        '    [ -n "${WAY_GUARD_SENTINEL:-}" ] && printf "reached\\n" > "$WAY_GUARD_SENTINEL"\n'
        f'    echo "{SENTINEL_LINE}" >&2\n'
        f'    exit {SENTINEL_CODE}\n'
        '}\n'
        'toolroot_python_prepare() { return 0; }\n'
    )

    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'Initial fixture')

    ksrc = scratch / 'ksrc'
    ksrc.mkdir()
    git(ksrc, 'init', '-q', '-b', 'main')
    uapi = ksrc / 'include/uapi/linux'
    uapi.mkdir(parents=True)
    for name in ('way.h', 'way_consent.h', 'lsm.h', 'landlock.h'):
        (uapi / name).write_text(f'/* {name} */\n')
    git(ksrc, 'add', '-A')
    git(ksrc, 'commit', '-q', '-m', 'Initial UAPI headers')

    return repo, ksrc


def run_builder(repo, ksrc, scratch, rel):
    run_dir = Path(tempfile.mkdtemp(prefix='run-', dir=scratch))
    sentinel = run_dir / 'sentinel'
    img_scratch = run_dir / 'scratch'
    img_out = run_dir / 'out'
    env = {
        k: v for k, v in os.environ.items()
        if not k.startswith(('WL_', 'GIT_'))
    }
    env.update(
        WL_INSTANCE_DIST='debian',
        WL_KERNEL_BUILDER='guest',
        WL_KERNEL_SRC=str(ksrc),
        WL_IMAGE_SCRATCH=str(img_scratch),
        WL_IMAGE_OUT=str(img_out),
        WL_SECUREBOOT_SCRATCH=str(img_scratch),
        WL_SECUREBOOT_OUT=str(img_out),
        WL_AGENTIC_IMAGE_SCRATCH=str(img_scratch),
        WL_AGENTIC_IMAGE_OUT=str(img_out),
        WAY_GUARD_SENTINEL=str(sentinel),
    )
    res = subprocess.run(
        ['sh', str(repo / rel)],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return res, sentinel.exists(), img_scratch.exists(), img_out.exists()


def static_wiring_check(check):
    for rel in ('image/build.sh', 'image/secureboot/build-debian.sh', 'services/agentic/image.sh'):
        text = (ROOT / rel).read_text()
        guard_pos = text.find('image_source_inputs_check')
        kernel_pos = text.find('kernel_out')
        flock_pos = text.find('flock')
        check(
            f'static wiring: {rel} invokes image_source_inputs_check before kernel_out and locks',
            guard_pos != -1 and kernel_pos != -1 and guard_pos < kernel_pos
            and (flock_pos == -1 or guard_pos < flock_pos),
            f'guard={guard_pos} kernel_out={kernel_pos} flock={flock_pos}',
        )


def assert_refused(check, label, repo, ksrc, scratch, needle=''):
    for variant, rel in BUILDERS:
        res, reached, made_scratch, made_out = run_builder(repo, ksrc, scratch, rel)
        out = res.stdout + res.stderr
        ok = (
            res.returncode == 1
            and not reached
            and not made_scratch
            and not made_out
            and SENTINEL_LINE not in out
            and (not needle or needle in out)
        )
        check(
            f'{label} refused before building ({variant})',
            ok,
            f'rc={res.returncode} reached={reached} scratch={made_scratch} out={made_out} text={out.strip()[-240:]!r}',
        )


def assert_allowed(check, label, repo, ksrc, scratch):
    for variant, rel in BUILDERS:
        res, reached, made_scratch, made_out = run_builder(repo, ksrc, scratch, rel)
        out = res.stdout + res.stderr
        ok = res.returncode == SENTINEL_CODE and reached and SENTINEL_LINE in out
        check(
            f'{label} proceeds past guard ({variant})',
            ok,
            f'rc={res.returncode} reached={reached} text={out.strip()[-240:]!r}',
        )


def main():
    failures = 0

    def check(label, good, detail=''):
        nonlocal failures
        if not good:
            failures += 1
        print(f"source-inputs test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail}'))

    static_wiring_check(check)

    base = ROOT / 'local/tmp'
    base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='source-inputs-', dir=base) as tmp:
        scratch = Path(tmp)
        repo, ksrc = build_fixture(scratch)

        # 1. Clean checkout with untracked local/ scratch and unrelated README edit proceeds.
        (repo / 'local/tmp').mkdir(parents=True)
        (repo / 'local/tmp/scratch.txt').write_text('legitimate local scratch\n')
        (repo / 'local/build').mkdir(parents=True)
        (repo / 'local/build/cache.bin').write_text('scratch\n')
        (repo / 'README.md').write_text('non-shipped doc edit\n')
        assert_allowed(check, 'clean checkout with local/ scratch', repo, ksrc, scratch)
        git(repo, 'checkout', '--', 'README.md')

        # 2. Unstaged modification to a shipped tracked file.
        target = repo / 'image/guest/way-action'
        orig = target.read_text()
        target.write_text(orig + '# unstaged change\n')
        assert_refused(check, 'unstaged shipped input edit', repo, ksrc, scratch, 'dirty checkout shipped inputs')
        target.write_text(orig)

        # 3. Staged modification to a shipped tracked file.
        brand = repo / 'brand/brand.conf'
        brand.write_text('NAME=DirtyBrand\n')
        git(repo, 'add', 'brand/brand.conf')
        assert_refused(check, 'staged shipped input edit', repo, ksrc, scratch, 'dirty checkout shipped inputs')
        git(repo, 'reset', '-q', '--hard', 'HEAD')

        # 4. Deleted tracked file (unstaged and staged).
        agent_run = repo / 'services/tools/way-agent-run'
        agent_run.unlink()
        assert_refused(check, 'unstaged deleted shipped input', repo, ksrc, scratch, 'dirty checkout shipped inputs')
        git(repo, 'rm', '-q', 'services/tools/way-agent-run')
        assert_refused(check, 'staged deleted shipped input', repo, ksrc, scratch, 'dirty checkout shipped inputs')
        git(repo, 'reset', '-q', '--hard', 'HEAD')

        # 5. Mode-changed tracked file (even with core.fileMode=false).
        git(repo, 'config', 'core.fileMode', 'false')
        brand.chmod(0o755)
        assert_refused(check, 'mode-changed shipped input with core.fileMode=false', repo, ksrc, scratch, 'dirty checkout shipped inputs')
        brand.chmod(0o644)
        git(repo, 'config', 'core.fileMode', 'true')

        # 6. Symlink substitution (pointing to identical bytes), unstaged and staged.
        same_bytes = repo / 'local/tmp/way-action-copy'
        same_bytes.write_text(orig)
        same_bytes.chmod(0o755)
        target.unlink()
        target.symlink_to(same_bytes)
        assert_refused(check, 'unstaged symlink substitution', repo, ksrc, scratch, 'dirty checkout shipped inputs')
        git(repo, 'add', 'image/guest/way-action')
        assert_refused(check, 'staged symlink substitution', repo, ksrc, scratch, 'dirty checkout shipped inputs')
        git(repo, 'reset', '-q', '--hard', 'HEAD')

        # 7. Untracked file inside shipped-input directory.
        injected = repo / 'image/guest/injected.sh'
        injected.write_text('#!/bin/sh\n')
        assert_refused(check, 'untracked file in shipped-input directory', repo, ksrc, scratch, 'dirty checkout shipped inputs')
        injected.unlink()

        # 8. Assume-unchanged index flag hiding a working-tree edit.
        git(repo, 'update-index', '--assume-unchanged', 'image/guest/way-action')
        target.write_text(orig + '# hidden edit\n')
        assert_refused(check, 'assume-unchanged hidden edit', repo, ksrc, scratch, 'non-standard Git index flag')
        git(repo, 'update-index', '--no-assume-unchanged', 'image/guest/way-action')
        git(repo, 'checkout', '--', 'image/guest/way-action')

        # 9. Dirty kernel UAPI header in WL_KERNEL_SRC (edit and symlink substitution).
        way_h = ksrc / 'include/uapi/linux/way.h'
        way_h_orig = way_h.read_text()
        way_h.write_text(way_h_orig + '#define DIRTY 1\n')
        assert_refused(check, 'dirty kernel UAPI header', repo, ksrc, scratch, 'dirty kernel source shipped inputs')
        way_h_copy = scratch / 'way-h-copy.h'
        way_h_copy.write_text(way_h_orig)
        way_h.unlink()
        way_h.symlink_to(way_h_copy)
        assert_refused(check, 'symlinked kernel UAPI header', repo, ksrc, scratch, 'dirty kernel source shipped inputs')
        way_h.unlink()
        way_h.write_text(way_h_orig)

        # 10. Non-Git checkout directory is refused fail-closed.
        non_git = scratch / 'non-git'
        shutil.copytree(repo, non_git, ignore=shutil.ignore_patterns('.git', 'local'))
        assert_refused(check, 'non-Git directory', non_git, ksrc, scratch, 'Git worktree')

        # 11. Clean detached checkout proceeds; dirtying a shipped input in it is refused.
        detached = scratch / 'detached'
        detached_ksrc = scratch / 'detached-ksrc'
        git(repo, 'worktree', 'add', '-q', '--detach', str(detached), 'HEAD')
        git(ksrc, 'worktree', 'add', '-q', '--detach', str(detached_ksrc), 'HEAD')
        (detached / 'local/tmp').mkdir(parents=True)
        (detached / 'local/tmp/note.txt').write_text('detached scratch\n')
        assert_allowed(check, 'clean detached checkout', detached, detached_ksrc, scratch)
        (detached / 'image/guest/way-action').write_text(orig + '# detached dirty\n')
        assert_refused(check, 'dirty detached checkout', detached, detached_ksrc, scratch, 'dirty checkout shipped inputs')

    print(f"source-inputs test: {'PASS' if not failures else 'FAIL'} ({failures} failed)")
    return 1 if failures else 0


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    sys.exit(main())

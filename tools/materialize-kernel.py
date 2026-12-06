#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Recreate the release kernel Git checkout from its public, pinned inputs."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def replay_environment(epoch, template):
    # An inherited worktree, object store, config injection or template must not
    # participate in a clean release import. Keep normal download/proxy settings.
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update(LC_ALL='C', TZ='UTC', GIT_CONFIG_NOSYSTEM='1',
               GIT_CONFIG_GLOBAL=os.devnull, GIT_ATTR_NOSYSTEM='1',
               GIT_DEFAULT_HASH='sha1', GIT_TEMPLATE_DIR=str(template),
               GIT_AUTHOR_DATE=f'@{epoch} +0000', GIT_COMMITTER_DATE=f'@{epoch} +0000',
               GIT_CONFIG_COUNT='2', GIT_CONFIG_KEY_0='core.excludesFile',
               GIT_CONFIG_VALUE_0=os.devnull, GIT_CONFIG_KEY_1='core.attributesFile',
               GIT_CONFIG_VALUE_1=os.devnull)
    return env


def materialize(destination):
    destination = destination.absolute()
    if destination.is_symlink() or (destination.exists() and (
            not destination.is_dir() or any(destination.iterdir()))):
        raise ValueError(f'destination must be absent or an empty directory: {destination}')
    epoch = (ROOT / 'kernel/series.epoch').read_text().strip()
    expected = (ROOT / 'kernel/series.commit').read_text().strip()
    if not re.fullmatch('[0-9]{1,12}', epoch) or not re.fullmatch('[0-9a-f]{40}', expected):
        raise ValueError('invalid kernel/series.epoch or kernel/series.commit')
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Keep failed imports away from the requested path. Rename on the same
    # filesystem after verification; a competing nonempty destination survives.
    with tempfile.TemporaryDirectory(prefix='.kernel-replay-', dir=destination.parent) as tmp:
        directory = Path(tmp)
        tree = directory / 'linux'
        template = directory / 'template'
        template.mkdir()
        env = replay_environment(epoch, template)
        subprocess.run(['sh', ROOT / 'tools/check-series.sh', '--into', tree], env=env, check=True)
        git = ['git', '-C', tree]
        commit = subprocess.check_output([*git, 'rev-parse', 'HEAD'], env=env, text=True).strip()
        if commit != expected:
            raise ValueError(f'kernel commit {commit} differs from pinned {expected}')
        # The original release tar contains a few ignored generated files.
        # The build requires the checkout to contain only its committed files.
        subprocess.run([*git, 'clean', '-q', '-fdx'], env=env, check=True)
        tree.rename(destination)
    print(f'materialize-kernel: {commit} at {destination}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--into', type=Path, default=ROOT / 'linux', metavar='DIR',
                        help='absent or empty output directory (default: linux in the checkout)')
    args = parser.parse_args()
    # Preserve the upstream owner-execute bits regardless of the caller's umask.
    os.umask(0o077)
    try:
        materialize(args.into)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f'materialize-kernel: {error}')

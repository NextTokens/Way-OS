# SPDX-License-Identifier: GPL-3.0-or-later
"""Run a release step that signs or finalises in a Debian builder guest, from Python.

    out = guest_step.run(name, folder, steps, inputs, keys=None, scratch=None, results=None, out_disk=False)

`folder` is a new folder below the checkout's local/tmp; `steps` the shell text the guest runs
from the tree's root (with IN, KEYS, WORK and OUT set: tools/release/guest-step.sh); `inputs`
maps a name in IN to a file or folder here; `keys` is a folder whose files (the private keys and their
certificates the step uses) go to the guest's tmpfs; `scratch` and `results` the sizes of
the guest's scratch and results disks (e.g. '24G'); `out_disk` puts the guest's OUT on its
disk instead of its tmpfs, for a step that returns a whole image (refused with keys). tools/release/guest-step-run.sh runs it and
checks what comes back; the returned folder holds the step's results.
"""
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def run(name, folder, steps, inputs, keys=None, scratch=None, results=None, out_disk=False):
    folder = Path(folder)
    folder.mkdir(mode=0o700, parents=True)
    (folder / 'steps.sh').write_text(steps)
    (folder / 'in').mkdir()
    for label, path in inputs.items():
        if Path(path).is_dir():
            shutil.copytree(path, folder / 'in' / label, symlinks=True)
        else:
            shutil.copyfile(path, folder / 'in' / label)
    if keys is not None:
        (folder / 'keys').mkdir(mode=0o700)
        for path in sorted(Path(keys).iterdir()):
            if path.is_file() and not path.is_symlink() and path.suffix in ('.key', '.crt'):
                shutil.copyfile(path, folder / 'keys' / path.name)
                if path.suffix == '.key':
                    (folder / 'keys' / path.name).chmod(0o600)
    try:
        env = dict(os.environ, **({'WL_GUEST_STEP_SCRATCH_SIZE': scratch} if scratch else {}),
                   **({'WL_GUEST_STEP_RESULTS_SIZE': results} if results else {}),
                   **({'WL_GUEST_STEP_OUT_DISK': '1'} if out_disk else {}))
        done = subprocess.run(['sh', str(ROOT / 'tools/release/guest-step-run.sh'), name, str(folder)],
                              cwd=ROOT, capture_output=True, text=True, env=env)
    finally:
        if (folder / 'keys').exists():
            shutil.rmtree(folder / 'keys')
    if done.returncode:
        raise AssertionError(f'the guest step {name} failed: {done.stderr[-2000:]}')
    print(done.stderr.strip().splitlines()[-1], flush=True)
    return folder / 'out'

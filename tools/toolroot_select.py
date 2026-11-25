# SPDX-License-Identifier: GPL-3.0-or-later
"""Which tool root is selected, for Python scripts that run its programs by path: the rule of
tools/toolroot-select.sh, with nothing done on import (tools/toolroot_path.py is the selection
by name, through PATH).

  selected()                the selected tool root by physical path: WL_TOOLROOT (relative:
                            under the checkout); unset or empty, the guest's own system (/) in a
                            Debian builder guest (tools/builder_guest.py's test, when the tree
                            has it), else local/toolroot-debian. Missing: the line names the fetcher.
  program(relative, what)   that root's <relative> file, a program resolving physically inside
                            the root (the path is kept, so a multi-call program sees its name);
                            Missing with the fetcher's line otherwise. Never the machine's PATH.
  library(relative, what)   the physical path of a folder of that root (a library folder a
                            program is run with), lying inside it; Missing otherwise.
  host_run(package, relative, name)
                            the argv that runs <root>/host-run/<relative>, a program of the
                            [host-run] section's <package>, through tools/toolroot-run.sh (the
                            section's own loader and C library, its MANIFEST and library list
                            checked), after program() has checked it; it starts /bin/sh by path
                            and names the selected root, so it runs the same in a caller's short
                            environment, and leaves no Debian GCONV_PATH or LOCPATH to what the
                            program starts.
  host_env(env=None)        a copy of <env> (default: os.environ) for a run of the selected root's
                            host programs alone (mtools, dosfstools), as tools/toolroot-select.sh's
                            toolroot_host_env: GCONV_PATH names <root>/host-loader's gconv folder.
                            Without it the root's C library takes the machine's modules (its built-in
                            folder is Debian's, the machine's), mtools' codepage 850 among them; a root
                            of / is left alone.
As tools/toolroot-select.sh's toolroot_program and toolroot_library: every link followed, the
result under the resolved root, a program an executable regular file.
"""
import importlib.util
import os
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


class Missing(ValueError):
    """The selected tool root, or the program asked of it, is not there."""


def in_builder_guest():
    """tools/builder_guest.py's test, beside this file (absent: no builder guest)."""
    path = Path(__file__).resolve().parent / 'builder_guest.py'
    if not path.is_file():
        return False
    spec = importlib.util.spec_from_file_location('builder_guest', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return bool(module.inside())


def selected():
    value = os.environ.get('WL_TOOLROOT') or ('/' if in_builder_guest() else str(REPO / 'local/toolroot-debian'))
    root = Path(value) if os.path.isabs(value) else REPO / value
    real = os.path.realpath(root)
    if not os.path.isdir(real):
        raise Missing(f'the selected tool root {root} is not a folder: run sh tools/fetch-toolroot.sh')
    return Path(real)


def program(relative, what):
    root = selected()
    path = root / relative
    real = os.path.realpath(path)
    if not (os.path.isfile(real) and os.access(real, os.X_OK)):
        raise Missing(f'the selected tool root {root} has no {what} ({relative}): run sh tools/fetch-toolroot.sh')
    if os.path.commonpath([str(root), real]) != str(root):
        raise Missing(f'the {what} {path} resolves to {real}, outside the selected tool root {root}: refused')
    return str(path)


def library(relative, what):
    root = selected()
    path = root / relative
    real = os.path.realpath(path)
    if not os.path.isdir(real):
        raise Missing(f'the selected tool root {root} has no {what} ({relative}): run sh tools/fetch-toolroot.sh')
    if os.path.commonpath([str(root), real]) != str(root):
        raise Missing(f'the {what} {path} resolves to {real}, outside the selected tool root {root}: refused')
    return real


def host_env(env=None):
    env = dict(os.environ if env is None else env)
    root = selected()
    gconv = root / 'host-loader/usr/lib/x86_64-linux-gnu/gconv'
    if str(root) != '/' and gconv.is_dir() and not gconv.is_symlink():
        env['GCONV_PATH'] = str(gconv)
    return env


HOST_RUN = ('WL=$1 WL_TOOLROOT=$2; shift 2; . "$WL/tools/toolroot-select.sh"; toolroot_select || exit 1; '
            '. "$WL/tools/toolroot-run.sh"; TOOLROOT_RUN_KEEP_DATA_ENV=1; toolroot_run "$@"')


def host_run(package, relative, name):
    program(f'host-run/{relative}', name)
    return ['/bin/sh', '-c', HOST_RUN, 'toolroot-run', str(REPO), str(selected()), package, relative, name]

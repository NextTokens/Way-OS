#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The checks that search for this machine's names refuse a machine named as the project names its
own guests (tools/machine-names.py; tools/publish-check.py, tools/sanitize-verify.py,
tools/sanitize-dryrun.py, tools/check-sources.py).

Found by the second run B of the clean Debian VM: its host was way-instance and its account debian,
as on every instance, and the publish check found 91 "leaks" of this machine's host name in the
tree's own words. Held here, without a guest:
  1. GUEST_NAMES is exactly the names the tree gives its guests where it defines them: the seed's
     host name (tools/instance/mk-seed.sh, each base's seed), each base's name and its image's
     account (tools/instance/<base>/image.env);
  2. such a name is refused, as a host name or an account, whatever its case; the clean VM's own
     account, a host name as run B makes one, and longer or shorter words are not;
  3. each tool as the account debian prints one REFUSED line on its error stream, nothing else, and
     exits 2 before it reads anything (what it is given does not exist; the dry run's work folder
     is not made); as an account of run A's form it is not refused;
  4. a copy of the publish check without machine-names.py beside it, or with one that does not
     load, refuses as well (it cannot judge the names without it);
  5. the other way: as such an account the publish check passes a tree that holds the guests' names, and
     still finds this machine's own host name in a file.
Run: WL_TOOLS_TEST_SCRATCH=<folder> python3 -B tests/way-tools/machine_names_test.py
"""
import importlib.util
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / 'tools'
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-tools-test')) / 'machine-names'
cases = wrong = 0
ACCOUNT = 'wl' + secrets.token_hex(4)  # the form run A gives the clean VM's account (tools/debvm/provision.sh)


def expect(label, ok, detail=''):
    global cases, wrong
    cases += 1
    wrong += not ok
    print(f"machine-names-test: {'ok' if ok else 'WRONG'} {label}" + (f' ({detail})' if detail and not ok else ''))


def tool(script, *args, account):
    env = dict(os.environ, LOGNAME=account, USER=account, PYTHONDONTWRITEBYTECODE='1')
    done = subprocess.run([sys.executable, '-I', '-B', str(script), *map(str, args)], env=env,
                          capture_output=True, text=True, timeout=600)
    return done.returncode, done.stdout, done.stderr


def repository(name, files):
    repo = SCRATCH / name
    for path, text in {'tools/publish-allow.txt': '# nothing allowed\n', **files}.items():
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        (repo / path).write_text(text)
    for args in (('init', '-q', '-b', 'main'), ('add', '-A'), ('commit', '-q', '-m', 'A fixture')):
        subprocess.run(['git', '-C', str(repo), '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', *args],
                       check=True, capture_output=True)
    return repo


def defined_names():
    """The names the tree gives its guests, read where it defines them."""
    instance = TOOLS / 'instance'
    found = set(re.findall(r'local-hostname: ([A-Za-z0-9_.-]+)', (instance / 'mk-seed.sh').read_text()))
    for env in sorted(instance.glob('*/image.env')):
        found.add(env.parent.name)
        found.update(re.findall(r'^WL_INSTANCE_USER="?([A-Za-z0-9_.-]+)"?\s*$', env.read_text(), re.M))
        seed = env.parent / 'seed/user-data'
        if seed.is_file():
            found.update(re.findall(r'^hostname: ([A-Za-z0-9_.-]+)\s*$', seed.read_text(), re.M))
    return {name.lower() for name in found}


def main():
    if SCRATCH.exists():
        shutil.rmtree(SCRATCH)
    SCRATCH.mkdir(parents=True)
    spec = importlib.util.spec_from_file_location('machine_names', TOOLS / 'machine-names.py')
    names = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(names)

    # 1. The list and the definitions agree.
    defined = defined_names()
    expect('GUEST_NAMES is exactly the names tools/instance gives its guests', set(names.GUEST_NAMES) == defined,
           f'list {sorted(names.GUEST_NAMES)}, defined {sorted(defined)}')
    expect('the definitions name the instance host name and the base and its account', {'way-instance', 'debian'} <= defined,
           sorted(defined))

    # 2. What is refused, and what is not.
    for what, name in (('host name', 'way-instance'), ('host name', 'WAY-Instance'), ('user name', 'debian'),
                       ('user name', 'Debian'), ('host name', 'debian')):
        why = names.refusal([(what, name)])
        expect(f'a {what} {name} is refused, saying where the name is given', bool(why) and
               why.startswith(f"this machine's {what} is {name}, a name the project gives its own guests (")
               and 'tools/instance/' in why, why)
    for what, name in (('user name', ACCOUNT), ('host name', 'wlvm-' + secrets.token_hex(4)), ('host name', 'way-instance2'),
                       ('host name', 'instance'), ('user name', 'debian13'), ('user name', 'deb')):
        expect(f'a {what} {name} is not refused', names.refusal([(what, name)]) is None)
    expect("a machine's second name is judged as its first",
           bool(names.refusal([('host name', 'buildhost'), ('user name', 'debian')])))
    expect('this machine and this account are not refused (the cases below need that)', names.refusal() is None,
           'run this test on a machine, and as an account, of another name')

    # 3. Each tool refuses the account debian before it reads anything; run A's form is not refused.
    missing, work = SCRATCH / 'not-there', SCRATCH / 'dry-work'
    calls = (('publish-check', ('--repo', missing, '--rev', 'HEAD')),
             ('sanitize-verify', ('--source', missing, '--export', missing, '--map', missing)),
             ('sanitize-dryrun', ('--source', missing, '--work', work, '--private', missing, '--kernel', missing)))
    for label, args in calls:
        status, out, err = tool(TOOLS / f'{label}.py', *args, account='debian')
        expect(f'{label}.py as the account debian: one REFUSED line, status 2, nothing read',
               status == 2 and out == '' and len(err.splitlines()) == 1 and
               err.startswith(f"{label}: REFUSED this machine's user name is debian, a name the project gives its own guests"),
               f'exit {status}: {err[-300:]!r}')
        if label == 'sanitize-dryrun':
            expect('the refused dry run made no work folder', not work.exists())
        status, out, err = tool(TOOLS / f'{label}.py', *args, account=ACCOUNT)
        expect(f"{label}.py as an account of run A's form is not refused (it fails on its missing inputs)",
               status != 0 and 'REFUSED' not in out + err, f'exit {status}: {err[-200:]!r}')
    source = (TOOLS / 'check-sources.py').read_text()
    expect("check-sources.py's R5 rule asks the publish check for its refusal before it searches for the machine",
           0 < source.find("require(publish.machine_refusal() is None, 'R5 machine named as one of the project guests')")
           < source.find('machine = publish.Machine(root)'))

    # 4. A copy without machine-names.py, or with one that does not load, refuses too.
    words = repository('words', {'docs/instance.md': 'The instance is way-instance; its account is debian.\n'})
    for label, text in (('without', None), ('with a broken', 'this is not ( python\n'), ('with an empty', '')):
        alone = SCRATCH / f'copy-{label.split()[-1]}'
        alone.mkdir()
        for name in ('publish-check.py', 'redact-streams.py', 'sanitize-export.py'):
            shutil.copy(TOOLS / name, alone / name)
        if text is not None:
            (alone / 'machine-names.py').write_text(text)
        status, out, err = tool(alone / 'publish-check.py', '--repo', words, '--rev', 'HEAD', account=ACCOUNT)
        expect(f'a copy of the publish check {label} machine-names.py beside it refuses, status 2',
               status == 2 and out == '' and err.startswith('publish-check: REFUSED machine-names.py is not beside this tool or cannot be loaded'),
               f'exit {status}: {err[-200:]!r}')

    # 5. The other way: the names are words of the tree, judged as before on a machine of another name.
    status, out, err = tool(TOOLS / 'publish-check.py', '--repo', words, '--rev', 'HEAD', account=ACCOUNT)
    expect("as an account of run A's form the publish check passes a tree that holds the guests' names",
           status == 0 and 'publish-check: PASS' in out, f'exit {status}: {out[-200:]}{err[-200:]}')
    host = socket.gethostname().split('.')[0]
    spec = importlib.util.spec_from_file_location('publish_check', TOOLS / 'publish-check.py')
    publish = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(publish)
    if any(kind == 'host-name' for kind, _ in publish.Machine(str(ROOT)).patterns):  # its own rule for which names it searches
        leak = repository('leak', {'notes.txt': f'built on {host} last night\n'})
        status, out, err = tool(TOOLS / 'publish-check.py', '--repo', leak, '--rev', 'HEAD', account=ACCOUNT)
        expect("this machine's own host name in a file is still found", status == 1 and 'host-name notes.txt:1: ' in out,
               f'exit {status}')
    else:
        print("machine-names-test: note: this machine's host name is one the publish check does not search for "
              '(short, or a common default): the case of a leaked host name is not run')

    print(f"machine-names-test: {'PASS' if not wrong else 'FAIL'} ({cases} cases" + (f', {wrong} wrong)' if wrong else ')'))
    return 1 if wrong else 0


if __name__ == '__main__':
    sys.exit(main())

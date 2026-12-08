#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of the route of ai's one exact request (`ai restart way-w1-harmless`) on the images.

    python3 tests/way-image/action_route_test.py

ai (services/ask/ai.c) execs an action client with three fixed arguments. Before the base client
existed, the standard and Secure Boot previews had none (the agentic image's, ai's default, is
only in the agentic image) and a reader's preview printed "action client unavailable". Here:

  - the base client (image/guest/way-action) with stand-ins for id and systemctl, by rewriting
    its one PATH line to a folder of them: the exact argument vector starts the caller's own
    fixed request unit (way-image-restart.service for the image owner, way-seats-restart@USER
    for another account), with --no-ask-password, and its exit status is the unit's (an
    approval 0, a denial or the agents-disabled refusal not 0); any other argument vector,
    service name or account name is refused with 2 before systemctl runs; the caller's PATH and
    WAY_ACTION_CLIENT choose nothing;
  - image/debian/root.sh's own wrapper lines, run in a stand-in root for a standard payload and
    for an agentic one (its agentic/ folder, its package's client installed as its installer
    does, and its manifest), each judged by rule R1's module (image/packages/action_route.py) by
    the builder's word for its kind: the standard one writes the client and ai's whole wrapper that names
    it, the bytes R1 requires; the agentic one keeps ai's default route and gains neither the
    base client nor a name for it; R1 refuses the standard root as root.sh made it before the
    base client;
  - the routes that bypass the request, planted in either root: a wrapper that names the client
    and then runs anything but ai (`exec /bin/true`, a line before or after, ai without the
    launcher or with other arguments, a later override of the client), the wrapper or a client as
    a link, a second name, a writable or non-executable mode, a changed desktop Ask entry, an
    `ai` ahead in PATH: each is refused by R1;
  - each route file's owner: root's (0:0) on the image root.sh runs in as root; a file with the
    project's bytes and mode 0755 owned by an ordinary account, by root with another group, by an
    id whose low 16 bits are 0, or whose owner the disk's entry() does not give, is refused (the
    ext4 disks themselves: tests/way-image/shipguard_test.py and tests/way-packages/selftest.py);
  - the folders on the way to each route file (the root, /usr, /usr/local, /usr/local/bin, /usr/lib
    and each route file's own folder; /usr/local/sbin and the other image's client folder when
    there): each must be a real folder owned by 0:0 that neither its group nor others may write;
    one owned by an ordinary account or group, writable by its group or others (sticky or not), a
    link or a kind the disk's entry() does not agree on, or whose owner it does not give, is
    refused once, the folders under a link not judged again; tree_entry gives the root (inode 2)
    and the inode's own kind;
  - the image's kind: never judged without the builder's word, which must agree with the agentic
    manifest on the disk; a standard root swapped whole to the agentic route (with or without the
    manifest) is refused by the standard word; the agentic client is judged by its expected bytes,
    so one replaced by `exit 0` or changed in any way is refused, and the agentic kind without
    those bytes is refused;
  - the agentic image's route is unchanged: ai's built-in default is its package's client,
    which its installer puts there.
No guest is started and nothing outside a scratch folder is written.
"""
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT / 'image'), str(ROOT / 'image/packages')]
import check  # noqa: E402  pylint: disable=wrong-import-position
route = check.action_route

CLIENT = ROOT / 'image/guest/way-action'
# The agentic package's client as the image check expects it on the agentic image: the commit's
# bytes of services/agentic/way-action (here the checkout's, which the test runs in).
AGENTIC_CLIENT = (ROOT / 'services/agentic/way-action').read_bytes()
ARGS = ('action', 'service.restart', 'way-w1-harmless')
PASSED = []


def ok(condition, name, detail=''):
    if not condition:
        raise SystemExit(f'action-route: FAIL {name}{": " + str(detail) if detail else ""}')
    PASSED.append(name)


def stand_ins(folder, label):
    """id and systemctl stand-ins: id prints the account given; systemctl records its arguments
    and exits with the status given."""
    folder.mkdir()
    (folder / 'id').write_text('#!/bin/sh\n[ "$*" = -un ] || exit 9\nprintf \'%s\\n\' "$WAY_TEST_USER"\n')
    (folder / 'systemctl').write_text(
        '#!/bin/sh\nprintf \'%s %s\\n\' ' + label + ' "$*" >> "$WAY_TEST_RECORD"\nexit "${WAY_TEST_RC:-0}"\n')
    for name in ('id', 'systemctl'):
        (folder / name).chmod(0o755)


def client_copy(work):
    text = CLIENT.read_text()
    ok(text.count('PATH=/usr/bin:/bin\n') == 1 and text.count('PATH=') == 1,
       'the client sets its own PATH once, which this test rewrites')
    bins = work / 'bin'
    stand_ins(bins, 'image')
    copy = work / 'way-action'
    copy.write_text(text.replace('PATH=/usr/bin:/bin\n', f'PATH={bins}\n'))
    copy.chmod(0o755)
    # A hostile systemctl first in the caller's PATH: the client's own PATH must win.
    stand_ins(work / 'caller', 'caller')
    return copy


def run_client(work, copy, argv, user='wayuser', rc=0, env=None):
    record = work / 'record'
    record.write_text('')
    environment = {'PATH': f'{work / "caller"}:/usr/bin:/bin', 'WAY_TEST_USER': user,
                   'WAY_TEST_RECORD': str(record), 'WAY_TEST_RC': str(rc), **(env or {})}
    done = subprocess.run(['/bin/sh', str(copy), *argv], env=environment, capture_output=True,
                          text=True, timeout=10, check=False)
    return done.returncode, record.read_text().splitlines()


def client_cases(work):
    copy = client_copy(work)
    code, calls = run_client(work, copy, ARGS)
    ok(code == 0 and calls == ['image --no-ask-password start way-image-restart.service'],
       "the image owner's exact request starts way-image-restart.service, once", (code, calls))
    code, calls = run_client(work, copy, ARGS, user='seat2')
    ok(code == 0 and calls == ['image --no-ask-password start way-seats-restart@seat2.service'],
       "another account's exact request starts its own way-seats-restart@ unit", (code, calls))
    for status in (1, 3):
        code, calls = run_client(work, copy, ARGS, rc=status)
        ok(code == status and len(calls) == 1,
           f'a request unit that fails ({status}: a denial, a refusal with agents disabled) fails the client',
           (code, calls))
    code, calls = run_client(work, copy, ARGS, env={'WAY_ACTION_CLIENT': '/bin/true',
                                                    'SYSTEMD_UNIT': 'other.service'})
    ok(code == 0 and calls == ['image --no-ask-password start way-image-restart.service'],
       "the caller's environment chooses neither the program nor the unit", (code, calls))
    refused_argv = [
        (), ARGS[:2], ARGS + ('extra',), ('action', 'service.restart', 'sshd'),
        ('action', 'service.stop', 'way-w1-harmless'), ('act', 'service.restart', 'way-w1-harmless'),
        ('action', 'service.restart', 'way-w1-harmless.service'),
        ('action', 'service.restart', 'way-w1-harmless;reboot'),
        ('action', 'service.restart', 'way-w1-harmless '), ('action', 'service.restart', ''),
        ('action', 'service.restart', '../way-w1-harmless'),
        ('action', 'service.restart way-w1-harmless'), ('action service.restart way-w1-harmless',),
    ]
    for argv in refused_argv:
        code, calls = run_client(work, copy, argv)
        ok(code == 2 and calls == [], f'refused before systemctl: {argv!r}', (code, calls))
    for user in ('', 'Root', 'seat 2', '-x', 'a/b', 'x@y', 'way-w1-harmless.service', 'a\nb'):
        code, calls = run_client(work, copy, ARGS, user=user)
        ok(code == 2 and calls == [], f'refused for the account name {user!r}', (code, calls))


def entry_of(folder, owners=None, modes=None):
    """action_route's entry() over a folder: (kind, permission bits, names, user id, group id),
    links not followed ('' is the folder itself, the root). The folder stands for a root root.sh
    made running as root (umask 022), so each path's owner is root's (0:0) unless owners gives it
    another, and its permission bits are the folder's unless modes gives others."""
    def entry(path):
        try:
            found = os.lstat(folder / path)
        except FileNotFoundError:
            return None
        return (stat.S_IFMT(found.st_mode), (modes or {}).get(path, stat.S_IMODE(found.st_mode)), found.st_nlink,
                *(owners or {}).get(path, (0, 0)))
    return entry


def judged(folder, agentic, client=AGENTIC_CLIENT):
    """Rule R1's findings by the builder's word (agentic True or False; None: not given) and, on
    the agentic image, the agentic client's expected bytes."""
    return route.findings(entry_of(folder), lambda path: (folder / path).read_bytes(), agentic,
                          client if agentic is True else None)


def wrapper_lines():
    """root.sh's lines from ai's wrapper to its route, each machine path moved under $R."""
    text = (ROOT / 'image/debian/root.sh').read_text()
    found = re.search(r'^    for name in wayllm-broker way-askd ai; do\n.*?^    if \[ ! -d agentic \]; then\n.*?^    fi\n'
                      r'^    cat > /usr/lib/way-desktop/ask <<.*?^    chmod 755 /usr/lib/way-desktop/ask\n',
                      text, re.M | re.S)
    ok(found, "root.sh writes ai's wrapper, then its route, then the desktop's Ask entry")
    lines = found[0]
    for old, new, count in (('> "/usr/local/bin/$name"', '> "$R/usr/local/bin/$name"', 1),
                            ('chmod 755 "/usr/local/bin/$name"', 'chmod 755 "$R/usr/local/bin/$name"', 1),
                            ('guest/way-action /usr/lib/way-image/way-action',
                             'guest/way-action "$R/usr/lib/way-image/way-action"', 1),
                            ("cat > /usr/local/bin/ai <<'WRAPPER'", "cat > \"$R/usr/local/bin/ai\" <<'WRAPPER'", 1),
                            ("cat > /usr/lib/way-desktop/ask <<'WRAPPER'",
                             "cat > \"$R/usr/lib/way-desktop/ask\" <<'WRAPPER'", 1),
                            ('chmod 755 /usr/lib/way-desktop/ask', 'chmod 755 "$R/usr/lib/way-desktop/ask"', 1)):
        ok(lines.count(old) == count, f'root.sh names {old!r} where this test expects it', lines)
        lines = lines.replace(old, new)
    return 'set -eu\nfail() { echo "FAILED $*"; exit 1; }\n' + lines


def made_root(work, name, lines, agentic):
    payload, target = work / f'{name}-payload', work / f'{name}-root'
    (payload / 'guest').mkdir(parents=True)
    shutil.copyfile(CLIENT, payload / 'guest/way-action')
    if agentic:
        (payload / 'agentic').mkdir()
    for folder in ('usr/local/bin', 'usr/lib/way-image', 'usr/lib/way-desktop'):
        (target / folder).mkdir(parents=True)
    if agentic:
        # The agentic package's client at ai's default, as its installer puts it there
        # (services/agentic/install-guest.sh: install -m 755).
        (target / 'usr/lib/way-agentic').mkdir(parents=True)
        shutil.copyfile(ROOT / 'services/agentic/way-action', target / route.AGENTIC_ACTION)
        (target / route.AGENTIC_ACTION).chmod(0o755)
        # The agentic package's manifest (its contents are rule A1's subject; here only that it is
        # there, as the image's kind).
        (target / 'etc/way').mkdir(parents=True)
        (target / route.AGENTIC_RECORD).write_bytes(b'# the agentic package manifest\n')
    done = subprocess.run(['/bin/sh', '-c', lines], cwd=payload, capture_output=True, text=True,
                          env={'PATH': '/usr/bin:/bin', 'R': str(target)}, timeout=20, check=False)
    ok(done.returncode == 0, f"root.sh's wrapper lines run for the {name} payload", done.stdout + done.stderr)
    return target


def root_cases(work):
    # The build runs as root with umask 022: the roots' folders are 0755, as on an image.
    os.umask(0o022)
    lines = wrapper_lines()
    standard = made_root(work, 'standard', lines, agentic=False)
    ok((standard / route.AI_WRAPPER).read_bytes() == route.STANDARD_WRAPPER,
       "root.sh writes the standard wrapper R1 requires, byte for byte")
    ok((standard / route.ASK_WRAPPER).read_bytes() == route.ASK, "root.sh writes the Ask entry R1 requires")
    ok(judged(standard, False) == [], 'R1 passes the standard root as root.sh makes it', judged(standard, False))
    ok(os.access(standard / route.BASE_ACTION, os.X_OK), 'the base client is installed executable')
    agentic = made_root(work, 'agentic', lines, agentic=True)
    ok((agentic / route.AI_WRAPPER).read_bytes() == route.AGENTIC_WRAPPER,
       "root.sh writes the agentic wrapper R1 requires, byte for byte")
    ok(judged(agentic, True) == [], 'R1 passes the agentic root as root.sh makes it', judged(agentic, True))
    ok(not (agentic / route.BASE_ACTION).exists() and b'WAY_ACTION_CLIENT' not in
       (agentic / route.AI_WRAPPER).read_bytes(), 'the agentic root gains no base route')
    for name in ('wayllm-broker', 'way-askd'):
        ok((standard / 'usr/local/bin' / name).read_bytes() == (agentic / 'usr/local/bin' / name).read_bytes()
           and 'WAY_ACTION_CLIENT' not in (standard / 'usr/local/bin' / name).read_text(),
           f'the {name} wrapper is the same on both and names no action client')
    # The standard root as root.sh made it before the base client: ai's wrapper as the agentic
    # one, no client and no agentic package. R1 refuses it, as the image check refuses such an
    # image.
    before = work / 'before-root'
    shutil.copytree(agentic, before, symlinks=True)
    shutil.rmtree(before / 'usr/lib/way-agentic')
    (before / route.AGENTIC_RECORD).unlink()
    failures = judged(before, agentic=False)
    ok(any("ai's wrapper names the base action client" in failure for failure in failures) and
       any(f'/{route.BASE_ACTION}: missing' in failure for failure in failures),
       'R1 refuses the standard root without the base client (the preview a reader saw fail)', failures)
    ok(any(f'/{route.AI_WRAPPER}: not the project' in failure for failure in judged(standard, agentic=True)),
       'R1 refuses the standard root checked as the agentic image')
    ok(any(f'/{route.AI_WRAPPER}: not the project' in failure for failure in judged(agentic, agentic=False)),
       'R1 refuses the agentic root checked as a standard image')
    bypass_cases(work, standard, agentic)
    owner_cases(standard, agentic)
    folder_cases(work, standard, agentic)
    kind_cases(work, standard, agentic)


def planted(work, name, source, change):
    """A copy of a root with one change; links stay links."""
    target = work / f'bypass-{name}'
    shutil.copytree(source, target, symlinks=True)
    change(target)
    return target


def write(path, data, mode=0o755):
    def change(root):
        (root / path).unlink(missing_ok=True)
        (root / path).write_bytes(data)
        (root / path).chmod(mode)
    return change


def bypass_cases(work, standard, agentic):
    """Each route that would answer ai's exact request without its card, or by another route,
    planted alone in a root root.sh made: refused by R1 by the root's own kind."""
    head = b'#!/bin/sh\nexport WAY_RUNTIME_DIR=${WAY_RUNTIME_DIR:-/run/way-ask}\n'
    run = b'exec /usr/lib/way-w1/way-launch ordinary /opt/way-ask/bin/ai "$@"\n'
    named = head + route.BASE_ACTION_LINE
    ok(route.STANDARD_WRAPPER == named + run and route.AGENTIC_WRAPPER == head + run,
       "this test's pieces are the wrappers R1 requires")
    standard_wrappers = {
        'names the client, then exec /bin/true': named + b'exec /bin/true\n',
        'names the client, then exec /bin/true "$@"': named + b'exec /bin/true "$@"\n',
        'exits before it runs ai': named + b'exit 0\n' + run,
        'a line before ai': named + b'true\n' + run,
        'a line after ai': named + run + b'exit 0\n',
        'runs ai without the launcher': named + b'exec /opt/way-ask/bin/ai "$@"\n',
        'runs ai with fixed arguments': named + run.replace(b'"$@"', b'restart way-w1-harmless'),
        'runs another launcher mode': named + run.replace(b' ordinary ', b' trusted '),
        'overrides the client for ai': named + b'WAY_ACTION_CLIENT=/bin/true ' + run,
        'names /bin/true as the client': head + b'export WAY_ACTION_CLIENT=/bin/true\n' + run,
        'names the client twice': named + route.BASE_ACTION_LINE + run,
        'names the client after ai': head + run + route.BASE_ACTION_LINE,
        'CRLF line ends': route.STANDARD_WRAPPER.replace(b'\n', b'\r\n'),
        'no final newline': route.STANDARD_WRAPPER[:-1],
        'the agentic wrapper and /bin/true': head + b'exec /bin/true\n',
        'empty': b'',
    }
    for index, (name, data) in enumerate(standard_wrappers.items()):
        root = planted(work, f's{index}', standard, write(route.AI_WRAPPER, data))
        failures = judged(root, False)
        ok(any(route.AI_WRAPPER in failure for failure in failures),
           f'refused: standard ai wrapper that {name}', failures)
    agentic_wrappers = {
        'exec /bin/true': head + b'exec /bin/true\n',
        'overrides the client': head + b'WAY_ACTION_CLIENT=/bin/true ' + run,
        'names the base client': route.STANDARD_WRAPPER,
        'a line before ai': head + b'true\n' + run,
    }
    for index, (name, data) in enumerate(agentic_wrappers.items()):
        root = planted(work, f'a{index}', agentic, write(route.AI_WRAPPER, data))
        failures = judged(root, True)
        ok(any(route.AI_WRAPPER in failure for failure in failures),
           f'refused (True): agentic ai wrapper that {name}', failures)
    others = {
        'ai wrapper a link to ai': (standard, lambda root: ((root / route.AI_WRAPPER).unlink(),
                                                             (root / route.AI_WRAPPER).symlink_to('/opt/way-ask/bin/ai')),
                                    route.AI_WRAPPER),
        'ai wrapper missing': (standard, lambda root: (root / route.AI_WRAPPER).unlink(), route.AI_WRAPPER),
        'ai wrapper group-writable': (standard, lambda root: (root / route.AI_WRAPPER).chmod(0o775), route.AI_WRAPPER),
        'ai wrapper set-user-id': (standard, lambda root: (root / route.AI_WRAPPER).chmod(0o4755), route.AI_WRAPPER),
        'base client changed to /bin/true': (standard, write(route.BASE_ACTION, b'#!/bin/sh\nexec /bin/true\n'),
                                             route.BASE_ACTION),
        'base client a link to /bin/true': (standard, lambda root: ((root / route.BASE_ACTION).unlink(),
                                                                    (root / route.BASE_ACTION).symlink_to('/bin/true')),
                                            route.BASE_ACTION),
        'base client not executable': (standard, lambda root: (root / route.BASE_ACTION).chmod(0o644), route.BASE_ACTION),
        'base client writable by others': (standard, lambda root: (root / route.BASE_ACTION).chmod(0o757), route.BASE_ACTION),
        'Ask entry runs /bin/true': (standard, write(route.ASK_WRAPPER, b'#!/bin/sh\nexec /bin/true\n'), route.ASK_WRAPPER),
        'Ask entry a link to ai': (standard, lambda root: ((root / route.ASK_WRAPPER).unlink(),
                                                           (root / route.ASK_WRAPPER).symlink_to('/opt/way-ask/bin/ai')),
                                   route.ASK_WRAPPER),
        'an ai in /usr/local/sbin': (standard, lambda root: ((root / 'usr/local/sbin').mkdir(),
                                                             (root / 'usr/local/sbin/ai').write_bytes(b'#!/bin/sh\nexit 0\n')),
                                     'usr/local/sbin/ai'),
        'agentic: base client beside it': (agentic, write(route.BASE_ACTION, route.base_client()), route.BASE_ACTION),
        'agentic: its client missing': (agentic, lambda root: (root / route.AGENTIC_ACTION).unlink(), route.AGENTIC_ACTION),
        'agentic: its client a link to /bin/true': (agentic, lambda root: ((root / route.AGENTIC_ACTION).unlink(),
                                                                           (root / route.AGENTIC_ACTION).symlink_to('/bin/true')),
                                                    route.AGENTIC_ACTION),
        'agentic: an ai in /usr/local/sbin': (agentic, lambda root: ((root / 'usr/local/sbin').mkdir(),
                                                                     (root / 'usr/local/sbin/ai').symlink_to('/bin/true')),
                                              'usr/local/sbin/ai'),
    }
    for index, (name, (source, change, path)) in enumerate(others.items()):
        root = planted(work, f'o{index}', source, change)
        failures = judged(root, source is agentic)
        ok(any(f'/{path}:' in failure for failure in failures), f'refused: {name}', failures)
    # A route file with a second name: the disk's entry() reports the link count as ext4 gives
    # it. Tests never make hard links (the project's rule, tests/way-tools/toolroot_test.py), so
    # the count is reported here, on the standard root root.sh made.
    for path in (route.AI_WRAPPER, route.BASE_ACTION, route.ASK_WRAPPER):
        real = entry_of(standard)

        def entry(asked, path=path, real=real):
            found = real(asked)
            return (found[0], found[1], 2, *found[3:]) if asked == path and found else found
        failures = route.findings(entry, lambda asked: (standard / asked).read_bytes(), False)
        ok(any(f'/{path}: 2 names, not one' in failure for failure in failures),
           f'refused: {path} with a second name', failures)


def owner_cases(standard, agentic):
    """Each route file, with the project's bytes and mode 0755, refused when it is not root's
    (0:0), or when the disk's entry() gives no owner for it (an owner not known is never a pass)."""
    def read(folder):
        return lambda path: (folder / path).read_bytes()
    for root, word, names in ((standard, False, (route.AI_WRAPPER, route.ASK_WRAPPER, route.BASE_ACTION)),
                              (agentic, True, (route.AI_WRAPPER, route.ASK_WRAPPER, route.AGENTIC_ACTION))):
        client = AGENTIC_CLIENT if word else None
        for name in names:
            for owner in ((1000, 1000), (0, 1000), (1000, 0), (65536, 0), (0, 65536)):
                failures = route.findings(entry_of(root, {name: owner}), read(root), word, client)
                ok(len(failures) == 1 and failures[0].startswith(f'/{name}: owner {owner[0]}:{owner[1]}, not 0:0 ('),
                   f'refused ({word}): {name} owned by {owner[0]}:{owner[1]}, and for that alone', failures)
            real = entry_of(root)
            for label, cut in (('no owner', lambda found: found[:3]), ('no group', lambda found: found[:4]),
                               ('an owner that is not a number', lambda found: (*found[:3], None, 0)),
                               ('an owner that is not an int', lambda found: (*found[:3], 0.0, 0)),
                               ('a true for root', lambda found: (*found[:3], False, False))):
                def entry(asked, name=name, cut=cut, real=real):
                    found = real(asked)
                    return cut(found) if asked == name and found else found
                failures = route.findings(entry, read(root), word, client)
                ok(len(failures) == 1 and failures[0].startswith(f'/{name}: owner not known'),
                   f'refused ({word}): {name} whose entry gives {label}', failures)
    ok(judged(standard, False) == [] and judged(agentic, True) == [],
       'the standard and agentic roots owned by root pass')


def folder_cases(work, standard, agentic):
    """The folders on the way to the route's files: each must be a real folder, owned by 0:0, that
    neither its group nor others may write; refused once each, never a pass when not known."""
    def read(folder):
        return lambda path: (folder / path).read_bytes()
    folder_note = " (a folder on the way to ai's restart route)"
    for root, word, client, other in ((standard, False, 'usr/lib/way-image', 'usr/lib/way-agentic'),
                                      (agentic, True, 'usr/lib/way-agentic', 'usr/lib/way-image')):
        bytes_ = AGENTIC_CLIENT if word else None
        on_way = ('', 'usr', 'usr/local', 'usr/local/bin', 'usr/lib', client, 'usr/lib/way-desktop')
        ok(all(folder in route.FOLDERS for folder in on_way) and all((root / folder).is_dir() for folder in on_way)
           and not (root / 'usr/local/sbin').exists(),
           f'the folders on the way to the route ({word}) are the ones the rule judges')
        ok(route.findings(entry_of(root), read(root), word, bytes_) == [],
           f'the route\'s folders as root makes them pass ({word})')
        for folder in on_way:
            shown = '/' + folder
            for owner in ((1000, 1000), (0, 1000), (1000, 0), (65536, 0)):
                failures = route.findings(entry_of(root, {folder: owner}), read(root), word, bytes_)
                ok(failures == [f'{shown}: owner {owner[0]}:{owner[1]}, not 0:0' + folder_note],
                   f'refused ({word}): {shown} owned by {owner[0]}:{owner[1]}, and once', failures)
            for mode in (0o775, 0o757, 0o777, 0o1777, 0o2775, 0o765, 0o756):
                failures = route.findings(entry_of(root, modes={folder: mode}), read(root), word, bytes_)
                ok(failures == [f'{shown}: mode {mode:04o}, writable by its group or others' + folder_note],
                   f'refused ({word}): {shown} with mode {mode:04o}, and once', failures)
            failures = route.findings(entry_of(root, {folder: (1000, 1000)}, {folder: 0o777}), read(root), word, bytes_)
            ok(len(failures) == 2 and all(failure.startswith(shown + ': ') for failure in failures),
               f'refused ({word}): {shown} an ordinary account\'s and writable by all: both, once each', failures)
            for mode in (0o755, 0o700, 0o555, 0o1755):
                ok(route.findings(entry_of(root, modes={folder: mode}), read(root), word, bytes_) == [],
                   f'{shown} with mode {mode:04o} (no group or other write) passes ({word})')
            real = entry_of(root)
            for label, cut in (('no owner', lambda found: found[:3]), ('no group', lambda found: found[:4]),
                               ('an owner that is None', lambda found: (*found[:3], None, 0)),
                               ('a group that is a bool', lambda found: (*found[:4], False))):
                def entry(asked, folder=folder, cut=cut, real=real):
                    found = real(asked)
                    return cut(found) if asked == folder and found else found
                failures = route.findings(entry, read(root), word, bytes_)
                ok(failures == [f'{shown}: owner not known, not judged as 0:0' + folder_note],
                   f'refused ({word}): {shown} whose entry gives {label}', failures)
            # Another kind than a folder (a link, a file, the kind entry() gives when the folder's
            # entry and its inode disagree): refused once; nothing under it judged again.
            for kind in (stat.S_IFLNK, stat.S_IFREG, 0):
                def entry(asked, folder=folder, kind=kind, real=real):
                    found = real(asked)
                    return (kind, *found[1:]) if asked == folder and found else found
                failures = [failure for failure in route.findings(entry, read(root), word, bytes_)
                            if failure.endswith(folder_note)]
                ok(failures == [f'{shown}: not a real folder' + folder_note],
                   f'refused ({word}): {shown} of kind {kind:o}, once, and none under it', failures)
        # PATH's folder ahead of the wrapper's (not there on either image) and the other image's
        # client folder (made here, as on the agentic image, where the image's own files keep it):
        # their parent keeps them from being made; there and root's they pass, another account's
        # or writable they are refused.
        for folder in ('usr/local/sbin', other):
            made = planted(work, f'f{int(word)}-{folder.replace("/", "-")}', root,
                           lambda target, folder=folder: (target / folder).mkdir(exist_ok=True))
            ok(route.findings(entry_of(made), read(made), word, bytes_) == [],
               f'/{folder} there, empty, 0755 and root\'s, passes ({word})')
            for owners, modes, wanted in (({folder: (1000, 1000)}, None, f'/{folder}: owner 1000:1000'),
                                          (None, {folder: 0o777}, f'/{folder}: mode 0777')):
                failures = route.findings(entry_of(made, owners, modes), read(made), word, bytes_)
                ok(len(failures) == 1 and failures[0].startswith(wanted),
                   f'refused ({word}): {wanted}', failures)
        # A folder on the way swapped for a real link to a folder holding the same files: the
        # route file is not reached (links are not followed) and the folder is refused, once.
        for folder in ('usr/local/bin', client, 'usr/local'):
            def swap(target, folder=folder):
                (target / folder).rename(target / (folder + '.real'))
                (target / folder).symlink_to(folder.rsplit('/', 1)[-1] + '.real')
            made = planted(work, f'l{int(word)}-{folder.replace("/", "-")}', root, swap)
            failures = route.findings(entry_of(made), read(made), word, bytes_)
            ok([failure for failure in failures if failure.endswith(folder_note)] ==
               [f'/{folder}: not a real folder' + folder_note]
               and all(': missing (' in failure for failure in failures if not failure.endswith(folder_note)),
               f'refused ({word}): /{folder} a link to a folder with the same files', failures)
    tree_entry_cases()


def tree_entry_cases():
    """tree_entry over an ext4 reader: the root is inode 2 (lookup is not asked for ''); the kind is
    the inode's own, so a folder entry that names another kind gives kind 0; an inode without a
    mode gives kind 0; the owner is the inode's whole user and group ids, or None."""
    class Inode:
        def __init__(self, mode, uid=0, gid=0, links=1):
            self.mode, self.uid, self.gid, self.links = mode, uid, gid, links

    class System:
        def __init__(self, inodes):
            self.inodes = inodes

        def inode(self, number):
            return self.inodes[number]
    system = System({2: Inode(stat.S_IFDIR | 0o755, links=20), 11: Inode(stat.S_IFREG | 0o755, 65536, 7),
                     12: Inode(stat.S_IFDIR | 0o755), 13: Inode(None)})
    table = {'f': (11, stat.S_IFREG), 'liar': (11, stat.S_IFDIR), 'd': (12, stat.S_IFDIR),
             'other': (12, stat.S_IFLNK), 'nomode': (13, stat.S_IFDIR)}
    asked = []

    def lookup(_, path):
        asked.append(path)
        return table.get(path)
    entry = route.tree_entry(system, lookup)
    ok(entry('') == (stat.S_IFDIR, 0o755, 20, 0, 0) and '' not in asked, 'tree_entry gives the root, inode 2')
    ok(entry('f') == (stat.S_IFREG, 0o755, 1, 65536, 7), "tree_entry gives the inode's kind, mode and owner")
    ok(entry('liar')[0] == 0 and entry('other')[0] == 0,
       "tree_entry gives kind 0 when the folder entry's kind is not the inode's")
    ok(entry('nomode')[0] == 0 and entry('missing') is None, 'tree_entry: no mode gives kind 0; no path gives None')
    del system.inodes[12].uid
    ok(entry('d')[3] is None, 'tree_entry gives None for an owner the inode does not hold')


def kind_cases(work, standard, agentic):
    """The image's kind comes from the builder's word, never from the route on the disk, and must
    agree with the agentic manifest; the agentic client is judged by its expected bytes."""
    for word in (None, 'agentic', 1):
        for root in (standard, agentic):
            failures = judged(root, word)
            ok(len(failures) == 1 and 'kind is not given' in failures[0],
               f'no pass without the builder\'s word ({word!r}, {root.name})', failures)
    ok(any(f'/{route.AGENTIC_ACTION}: no expected bytes' in failure for failure in judged(agentic, True, None)),
       'the agentic kind without the client\'s expected bytes is refused', judged(agentic, True, None))
    # The agentic client changed, each executable with mode 0755 and one name.
    for index, data in enumerate((b'#!/bin/sh\nexit 0\n', b'#!/bin/sh\nexec /bin/true "$@"\n',
                                  route.base_client(), AGENTIC_CLIENT + b'exit 0\n',
                                  AGENTIC_CLIENT.replace(b'way-agentic-restart.service', b'way-w1-harmless.service'))):
        root = planted(work, f'k-client{index}', agentic, write(route.AGENTIC_ACTION, data))
        failures = judged(root, True)
        ok(any(f"/{route.AGENTIC_ACTION}: not the project's bytes" in failure for failure in failures),
           f'refused: agentic client changed ({index})', failures)
    ok(AGENTIC_CLIENT.count(b'way-agentic-restart.service') >= 1, 'the agentic client names its request unit')
    # A standard image swapped whole to the agentic route: its wrapper, its client, then also the
    # agentic manifest. The builder's word (standard) refuses each.
    def swap(with_record):
        def change(root):
            write(route.AI_WRAPPER, route.AGENTIC_WRAPPER)(root)
            (root / route.BASE_ACTION).unlink()
            (root / 'usr/lib/way-agentic').mkdir(parents=True)
            write(route.AGENTIC_ACTION, AGENTIC_CLIENT)(root)
            if with_record:
                (root / 'etc/way').mkdir(parents=True, exist_ok=True)
                (root / route.AGENTIC_RECORD).write_bytes(b'# the agentic package manifest\n')
        return change
    for with_record in (False, True):
        root = planted(work, f'k-swap{int(with_record)}', standard, swap(with_record))
        failures = judged(root, False)
        ok(any(f"/{route.AI_WRAPPER}: not the project's bytes" in failure for failure in failures)
           and any(f'/{route.BASE_ACTION}: missing' in failure for failure in failures)
           and (not with_record or any(f'/{route.AGENTIC_RECORD}: on an image that is not the agentic one'
                                       in failure for failure in failures)),
           f'refused: a standard image swapped to the agentic route (manifest: {with_record})', failures)
        ok(judged(root, None) == [judged(root, None)[0]] and 'kind is not given' in judged(root, None)[0],
           f'the swapped standard image is not judged without the word (manifest: {with_record})')
    # The word and the disk disagree: the agentic word on a disk without the manifest, the standard
    # word on a disk with it.
    root = planted(work, 'k-norecord', agentic, lambda root: (root / route.AGENTIC_RECORD).unlink())
    ok(any(f'/{route.AGENTIC_RECORD}: missing on the agentic image' in failure for failure in judged(root, True)),
       'refused: the agentic word on a disk without the agentic manifest', judged(root, True))
    def record(root):
        (root / 'etc/way').mkdir(parents=True, exist_ok=True)
        (root / route.AGENTIC_RECORD).write_bytes(b'# the agentic package manifest\n')
    root = planted(work, 'k-record', standard, record)
    ok(any(f'/{route.AGENTIC_RECORD}: on an image that is not the agentic one' in failure
           for failure in judged(root, False)),
       'refused: the standard word on a disk with the agentic manifest', judged(root, False))


def agentic_route_case():
    ai = (ROOT / 'services/ask/ai.c').read_text()
    ok(ai.count('if (!client) client = "/usr/lib/way-agentic/way-action";') == 1,
       "ai's built-in default is still the agentic package's client")
    installer = (ROOT / 'services/agentic/install-guest.sh').read_text()
    ok('install -m 755 "$base/way-action" /usr/lib/way-agentic/' in installer,
       "the agentic package still installs its client at ai's default")
    ok('way-image' not in (ROOT / 'services/agentic/way-action').read_text(),
       "the agentic package's client names nothing of the base route")


def _unit_service_entries(path):
    """[Service] key=value lines of a tracked systemd unit, comments skipped."""
    entries = {}
    section = None
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith(('#', ';')):
            continue
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1]
            continue
        if section == 'Service' and '=' in line:
            key, value = line.split('=', 1)
            entries.setdefault(key.strip(), []).append(value.strip())
    return entries


def request_unit_timing_case():
    """The oneshot restart request units must cover the full 120 s consent decision window plus
    startup/restart/repoll headroom without loosening confinement or carrying an inert
    RuntimeMaxSec= on Type=oneshot, and the documented no-card attention screen dwell stays in
    sync with session-control and way-sak-kiosk.service."""
    cli = (ROOT / 'services/gate/wayagent_cli.c').read_text()
    consent = (ROOT / 'services/consent/agentd_consent.h').read_text()
    ticket_m = re.search(r'way_kernel_issue\(&request,\s*(\d+),', cli)
    poll_m = re.search(r'#define\s+POLL_FOR_MS\s+(\d+)u\b', cli)
    wait_m = re.search(r'#define\s+CONSENT_WAIT_MS_MAX\s+(\d+)u\b', consent)
    ok(bool(ticket_m and poll_m and wait_m), 'consent ticket, plane wait, and CLI poll constants are readable')
    ticket_s = int(ticket_m[1]) // 1000
    poll_s = int(poll_m[1]) // 1000
    wait_s = int(wait_m[1]) // 1000
    kiosk = _unit_service_entries(ROOT / 'desktop/prompt/way-prompt-kiosk.service')
    kiosk_s = int(kiosk['RuntimeMaxSec'][0])
    ok(ticket_s == 120 and wait_s == 120 and ticket_s < poll_s < kiosk_s,
       'consent decision deadline is 120 s, inside CLI poll (150 s) and card kiosk RuntimeMaxSec (180 s)',
       (ticket_s, wait_s, poll_s, kiosk_s))
    shared_confinement = {
        'Type': 'oneshot',
        'MemoryMax': '48M',
        'MemorySwapMax': '0',
        'TasksMax': '12',
        'CPUQuota': '20%',
        'NoNewPrivileges': 'yes',
        'RestrictAddressFamilies': 'AF_UNIX',
        'RestrictNamespaces': 'yes',
        'ProtectControlGroups': 'yes',
        'ProtectKernelTunables': 'yes',
        'ProtectKernelModules': 'yes',
    }
    base_extra = {
        'ProtectClock': 'yes',
        'RestrictSUIDSGID': 'yes',
        'ExecStopPost': '/usr/lib/way-w1/way-launch monitor /usr/lib/way-w1/way-quota-record',
    }
    seats_extra = {
        'ProtectHome': 'yes',
        'PrivateTmp': 'yes',
        'InaccessiblePaths': '/run/user',
    }
    units = (
        ('image/guest/way-image-restart.service', {**shared_confinement, **base_extra}),
        ('image/guest/way-seats-restart@.service', {**shared_confinement, **base_extra, **seats_extra}),
        ('services/agentic/way-agentic-restart.service', shared_confinement),
        ('services/agentic/way-agentic-restart@.service', shared_confinement),
    )
    for rel, required in units:
        svc = _unit_service_entries(ROOT / rel)
        ok('RuntimeMaxSec' not in svc, f'{rel}: omits inert RuntimeMaxSec= on Type=oneshot', svc.get('RuntimeMaxSec'))
        timeout_vals = svc.get('TimeoutStartSec', [])
        ok(len(timeout_vals) == 1 and timeout_vals[0].isdigit(), f'{rel}: explicit integer TimeoutStartSec', timeout_vals)
        timeout_s = int(timeout_vals[0])
        ok(timeout_s == 130 and ticket_s < timeout_s <= poll_s and timeout_s < kiosk_s,
           f'{rel}: TimeoutStartSec={timeout_s} aligns with 120 s consent deadline + headroom', timeout_s)
        for key, want in required.items():
            ok(svc.get(key) == [want], f'{rel}: preserves {key}={want}', svc.get(key))
    control = (ROOT / 'desktop/prompt/session-control').read_text()
    ok('HAND_BACK_NOTICE_SECONDS=1.5' in control and
       re.search(r'\n    sleep 5\n    if \[ -f "\$state/phrase-active" \]', control) is not None,
       'session-control keeps the documented 5 s no-card display + 1.5 s hand-back notice')
    sak_kiosk = _unit_service_entries(ROOT / 'desktop/prompt/way-sak-kiosk.service')
    ok(sak_kiosk.get('RuntimeMaxSec') == ['60'],
       'way-sak-kiosk.service keeps its documented 60 s runtime limit', sak_kiosk.get('RuntimeMaxSec'))


def main():
    scratch = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp/way-image-action'))
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='action-route-', dir=scratch) as temporary:
        work = Path(temporary)
        (work / 'client').mkdir()
        client_cases(work / 'client')
        (work / 'root').mkdir()
        root_cases(work / 'root')
    agentic_route_case()
    request_unit_timing_case()
    print(f'action-route: PASS {len(PASSED)} checks')


if __name__ == '__main__':
    main()

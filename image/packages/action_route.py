# SPDX-License-Identifier: GPL-3.0-or-later
"""The route of ai's one exact request (`ai restart way-w1-harmless`) as an image must carry it.

ai (services/ask/ai.c) execs an action client with three fixed arguments: the client named by
WAY_ACTION_CLIENT, else its built-in default, the agentic package's client. Each image has one
route and no fallback:

  - every image but the agentic one: ai's wrapper (/usr/local/bin/ai) is STANDARD_WRAPPER, which
    names the base client (image/guest/way-action, its tracked bytes) and then runs ai through
    the ordinary launcher;
  - the agentic image: the wrapper is AGENTIC_WRAPPER, which names no client (ai's default, the
    agentic package's client, is the route), and the base client is not on the disk.

The wrapper is judged by its whole bytes, never by a line in it: a wrapper that names the client
and then runs anything but ai (`exec /bin/true`, another program, an extra line, another argument
vector) is not either wrapper and is refused. The launcher and ai are held programs (rule P of
image/packages/check.py, image/programs.policy); the client runs systemctl and id from Debian's
packages, whose bytes are checked against their packages' records. The desktop's Ask entry
(/usr/lib/way-desktop/ask) is judged by its whole bytes too, as it runs ai's wrapper. Each of
these files must be a regular file of one name with mode 0755 (no group or other write, no
set-id bit), owned by root (user and group 0:0: an owner who is not root could rewrite the bytes
judged here on the running system, whatever the mode), and no `ai` may stand ahead of the
wrapper in a PATH that systemd or root's shell uses (/usr/local/sbin).

A file is only as fixed as the folders it is reached through: whoever may write a folder may
rename a judged file away and put another in its place, or make a folder that is not yet there
(an /usr/local/sbin for an `ai` ahead in PATH, the other image's client folder). So the root (/)
and every folder on the way to a route file of either image (FOLDERS: each judged once, the
nearer first) must be a real folder (not a link), owned by root (0:0), that neither its group
nor others may write; /usr/local/sbin, PATH's folder ahead of the wrapper's, is judged too when
it is there (when it is not, /usr/local, judged, keeps it from being made). A folder that is not
there is no finding of its own (a route file under it is missing, and its parent, judged, keeps
it from being made); the folders under one that is not a real folder are not judged again.

The image's kind is never taken from the route being judged (a standard image swapped whole to
the agentic route would otherwise pass): the caller gives it, from the builder's word (the image
check's --agentic, which services/agentic/image.sh alone passes), and it must agree with the
agentic package's manifest on the disk (/etc/way/agentic-manifest on the agentic image, on no
other). The agentic client is judged by its expected bytes, which the caller gives: those of the
commit the image's manifests name (the agentic package's file, as rule A1 reads it). A kind not
given, or the agentic kind without the client's expected bytes, is a finding: never a pass.

Callers give two functions over the disk: entry(path), the (kind, permission bits, link count,
owner's user id, owner's group id) of the path without following links, or None; and read(path),
the bytes of a regular file. An entry without both owner ids is a finding (the owner is not
known), never a pass.
image/packages/check.py (rule R1) and image/packages/shipguard.py (called by the image check's
shipment rule with the same kind and bytes) judge through findings(). No guest, no network.
"""
from pathlib import Path
import stat

ROOT = Path(__file__).resolve().parents[2]
AI_WRAPPER = 'usr/local/bin/ai'
ASK_WRAPPER = 'usr/lib/way-desktop/ask'
BASE_ACTION = 'usr/lib/way-image/way-action'
BASE_ACTION_SOURCE = ROOT / 'image/guest/way-action'
AGENTIC_ACTION = 'usr/lib/way-agentic/way-action'
# The agentic package's manifest: on the agentic image, on no other (image/packages/check.py).
AGENTIC_RECORD = 'etc/way/agentic-manifest'
# Ahead of /usr/local/bin in systemd's default PATH and in root's (Debian's /etc/profile, merged /usr).
SHADOWS = ('usr/local/sbin/ai',)
MODE = 0o755
OWNER = (0, 0)
# Group and other write: refused on every folder on a route file's way.
FOLDER_WRITE = 0o022


def _folders(paths):
    """'' (the root) and every distinct folder prefix of paths, the nearer to the root first."""
    found = ['']
    for path in paths:
        parts = path.split('/')[:-1]
        for depth in range(1, len(parts) + 1):
            folder = '/'.join(parts[:depth])
            if folder not in found:
                found.append(folder)
    return tuple(found)

_HEAD = b'#!/bin/sh\nexport WAY_RUNTIME_DIR=${WAY_RUNTIME_DIR:-/run/way-ask}\n'
_RUN = b'exec /usr/lib/way-w1/way-launch ordinary /opt/way-ask/bin/ai "$@"\n'
BASE_ACTION_LINE = b'export WAY_ACTION_CLIENT=/' + BASE_ACTION.encode() + b'\n'
# image/debian/root.sh writes both: the loop of the three Ask wrappers, then (not agentic) this one.
AGENTIC_WRAPPER = _HEAD + _RUN
STANDARD_WRAPPER = _HEAD + BASE_ACTION_LINE + _RUN
ASK = b'#!/bin/sh\nexec /usr/local/bin/ai "$@"\n'
# The folders on the way to each route file of either image, and PATH's folder ahead of the
# wrapper's: the root first, each once.
FOLDERS = _folders((AI_WRAPPER, BASE_ACTION, AGENTIC_ACTION, ASK_WRAPPER) + SHADOWS)


def base_client():
    return BASE_ACTION_SOURCE.read_bytes()


def _file(entry, read, path, expected, what):
    """Findings for one route file: a regular file of one name, mode 0755, owned by 0:0, the
    expected bytes."""
    found = entry(path)
    if found is None:
        return [f'/{path}: missing ({what})']
    kind, mode, links = found[:3]
    if kind != stat.S_IFREG:
        return [f'/{path}: not a regular file ({what})']
    problems = []
    if mode != MODE:
        problems.append(f'/{path}: mode {mode:04o}, not {MODE:04o} ({what})')
    owner = _owner(found)
    if owner is None:
        problems.append(f'/{path}: owner not known, not judged as {OWNER[0]}:{OWNER[1]} ({what})')
    elif owner != OWNER:
        problems.append(f'/{path}: owner {owner[0]}:{owner[1]}, not {OWNER[0]}:{OWNER[1]} ({what})')
    if links != 1:
        problems.append(f'/{path}: {links} names, not one ({what})')
    if expected is not None and read(path) != expected:
        problems.append(f'/{path}: not the project\'s bytes ({what})')
    return problems


def _owner(found):
    """The (uid, gid) an entry gives, or None when it gives no whole owner."""
    owner = tuple(found[3:])
    if len(owner) != 2 or not all(type(number) is int for number in owner):
        return None
    return owner


def folder_findings(entry):
    """Findings for the folders on the way to the route's files: each a real folder, owned by
    0:0, not writable by its group or others; one not there is skipped, and so is all under a
    path that is not a real folder (it is reported once)."""
    problems, broken = [], []
    for folder in FOLDERS:
        if any(prefix == '' or folder.startswith(prefix + '/') for prefix in broken):
            continue
        shown = '/' + folder
        found = entry(folder)
        if found is None:
            broken.append(folder)
            continue
        kind, mode = found[:2]
        if kind != stat.S_IFDIR:
            problems.append(f'{shown}: not a real folder (a folder on the way to ai\'s restart route)')
            broken.append(folder)
            continue
        if mode & FOLDER_WRITE:
            problems.append(f'{shown}: mode {mode:04o}, writable by its group or others (a folder on the way '
                            'to ai\'s restart route)')
        owner = _owner(found)
        if owner is None:
            problems.append(f'{shown}: owner not known, not judged as {OWNER[0]}:{OWNER[1]} (a folder on the way '
                            'to ai\'s restart route)')
        elif owner != OWNER:
            problems.append(f'{shown}: owner {owner[0]}:{owner[1]}, not {OWNER[0]}:{OWNER[1]} (a folder on the way '
                            'to ai\'s restart route)')
    return problems


def findings(entry, read, agentic, agentic_client=None):
    """The route's findings. agentic: True or False, the builder's word (never inferred from the
    disk); agentic_client: on the agentic image, the bytes its package's client must have."""
    if agentic is not True and agentic is not False:
        return [f'/{AI_WRAPPER}: the image\'s kind is not given (the builder\'s word): the route of '
                'ai\'s exact restart request is not judged']
    problems = []
    record = entry(AGENTIC_RECORD)
    if agentic and record is None:
        problems.append(f'/{AGENTIC_RECORD}: missing on the agentic image: its kind is not the disk\'s')
    elif not agentic and record is not None:
        problems.append(f'/{AGENTIC_RECORD}: on an image that is not the agentic one: its kind is not the disk\'s')
    problems += folder_findings(entry)
    for path in SHADOWS:
        if entry(path) is not None:
            problems.append(f'/{path}: an `ai` ahead of /{AI_WRAPPER} in PATH')
    problems += _file(entry, read, ASK_WRAPPER, ASK, 'the desktop\'s Ask entry runs ai\'s wrapper')
    if agentic:
        problems += _file(entry, read, AI_WRAPPER, AGENTIC_WRAPPER,
                          'ai\'s wrapper on the agentic image names no client: ai\'s default is its route')
        if entry(BASE_ACTION) is not None:
            problems.append(f'/{BASE_ACTION}: the base action client on the agentic image')
        if not isinstance(agentic_client, bytes):
            problems.append(f'/{AGENTIC_ACTION}: no expected bytes for the agentic package\'s client: '
                            'it is not judged')
        problems += _file(entry, read, AGENTIC_ACTION, agentic_client if isinstance(agentic_client, bytes) else None,
                          'the agentic package\'s client, ai\'s default, its one route')
    else:
        problems += _file(entry, read, AI_WRAPPER, STANDARD_WRAPPER,
                          'ai\'s wrapper names the base action client, then runs ai')
        problems += _file(entry, read, BASE_ACTION, base_client(),
                          'the base action client: ai\'s exact restart request has no other route')
    return problems


def tree_entry(system, lookup):
    """entry() over an ext4 file system, given a lookup(system, path) -> (inode or its number,
    kind) or None that does not follow links: the inode's kind, permission bits, link count and
    owner (its whole 32-bit user and group ids, as tools/release/ext4.py reads them). The path ''
    is the root (inode 2). The kind is the inode's own; a folder entry that names another kind
    gives kind 0 (neither a file nor a folder: refused)."""
    def entry(path):
        if path == '':
            inode, kind = system.inode(2), stat.S_IFDIR
        else:
            found = lookup(system, path)
            if found is None:
                return None
            inode, kind = found
            if isinstance(inode, int):
                inode = system.inode(inode)
        mode = getattr(inode, 'mode', None)
        if type(mode) is not int:
            return 0, 0, 0
        if stat.S_IFMT(mode) != kind:
            kind = 0
        return (kind, stat.S_IMODE(mode), inode.links, getattr(inode, 'uid', None),
                getattr(inode, 'gid', None))
    return entry

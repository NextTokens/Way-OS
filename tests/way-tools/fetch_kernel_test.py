#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases of tools/fetch-kernel.sh: the pinned digest alone decides, and nothing but the
pinned release is fetched (no checksum list: no pin covers it).

    python3 -B tests/way-tools/fetch_kernel_test.py

The script runs from a scratch copy with a kernel/base.env of its own (a made-up release
0.0.1, a small .tar.xz made here) and a stand-in fetcher first on PATH, named as the script
calls it, that records every request and serves only that release. Cases:
  1. online, nothing cached: one request, for the release; the tree is made and tagged;
  2. online, the release cached: no request at all;
  3. offline, the release cached, no checksum list anywhere: passes;
  4. a download that is not the pinned release: refused, nothing kept under the release's
     name (nor a partial file), no further request;
  5. no pin, or a malformed one: refused before any request;
  6. offline with nothing cached: refused, no request;
  7. the tracked script names the checksum list only in comments.
Boots nothing, fetches nothing; one line per case and a last PASS or FAIL line.
"""
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / 'tools/fetch-kernel.sh'
VERSION = '0.0.1'
NAME = f'linux-{VERSION}.tar.xz'
failures = 0


def report(ok, what):
    global failures
    print(f'fetch-kernel-test: {"PASS" if ok else "FAIL"} {what}')
    if not ok:
        failures += 1


def release(text):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w:xz') as archive:
        for path, body in ((f'linux-{VERSION}/Makefile', text), (f'linux-{VERSION}/README', b'stand-in\n')):
            info = tarfile.TarInfo(path)
            info.size = len(body)
            info.mtime = 0
            archive.addfile(info, io.BytesIO(body))
    return data.getvalue()


STANDIN = '''#!/bin/sh
# Stand-in fetcher: records the request, serves the one release it was given.
printf '%s\\n' "$*" >> "$STANDIN_LOG"
out=""; url=""
while [ $# -gt 0 ]; do
    case "$1" in
    -o) out=$2; shift 2 ;;
    -*) shift ;;
    *) url=$1; shift ;;
    esac
done
case "$url" in
*/linux-0.0.1.tar.xz) cp "$STANDIN_SERVE" "$out" ;;
*sha256sums*) printf 'listed\\n' > "${out:-/dev/null}" ;;
*) exit 22 ;;
esac
'''


def main():
    good = release(b'all:\n')
    bad = release(b'other:\n')
    pin = hashlib.sha256(good).hexdigest()
    parent = os.environ.get('WL_TOOLS_TEST_SCRATCH') or str(REPO / 'local/tmp')
    Path(parent).mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent) as scratch:
        root = Path(scratch)
        (root / 'bin').mkdir()
        fetcher = root / 'bin/curl'
        fetcher.write_text(STANDIN)
        fetcher.chmod(0o755)
        (root / 'good.tar.xz').write_bytes(good)
        (root / 'bad.tar.xz').write_bytes(bad)

        def checkout(name, pinned):
            repo = root / name
            (repo / 'tools').mkdir(parents=True)
            (repo / 'kernel').mkdir()
            shutil.copy(SCRIPT, repo / 'tools/fetch-kernel.sh')
            (repo / 'kernel/base.env').write_text(
                f'WL_KERNEL_VERSION="{VERSION}"\nWL_KERNEL_SHA256="{pinned}"\nWL_RUST_TOOLCHAIN="1.0.0"\n')
            return repo

        def run(repo, serve='good.tar.xz', offline=False):
            log = repo / 'requests.log'
            log.write_text('')
            env = {'PATH': f'{root / "bin"}:{os.environ.get("PATH", "/usr/bin:/bin")}',
                   'STANDIN_LOG': str(log), 'STANDIN_SERVE': str(root / serve),
                   'HOME': str(root), 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_CONFIG_NOSYSTEM': '1',
                   'GIT_AUTHOR_NAME': 'test', 'GIT_AUTHOR_EMAIL': 'test@example.invalid',
                   'GIT_COMMITTER_NAME': 'test', 'GIT_COMMITTER_EMAIL': 'test@example.invalid'}
            if offline:
                env['WL_KERNEL_OFFLINE'] = '1'
            done = subprocess.run(['sh', str(repo / 'tools/fetch-kernel.sh')], env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True, check=False, timeout=120)
            return done.returncode, done.stdout, [line for line in log.read_text().split('\n') if line]

        repo = checkout('online', pin)
        status, out, requests = run(repo)
        tags = subprocess.run(['git', '-C', str(repo / 'linux'), 'tag'], stdout=subprocess.PIPE, text=True,
                              check=False).stdout.split() if (repo / 'linux/.git').is_dir() else []
        report(status == 0 and len(requests) == 1 and requests[0].endswith('/' + NAME)
               and tags == [f'base-v{VERSION}'] and (repo / 'linux/Makefile').is_file(),
               f'online, nothing cached: one request, for the release, and the tagged tree (exit {status}, '
               f'requests {requests})')
        report(not any('sha256sums' in line for line in requests) and
               not (repo / 'local/downloads/sha256sums.asc').exists(),
               'online: no request for the checksum list, and none kept')
        status, out, requests = run(repo)
        report(status == 0 and requests == [] and 'already exists' in out,
               f'online, the release cached: no request at all (exit {status}, requests {requests})')

        repo = checkout('offline', pin)
        (repo / 'local/downloads').mkdir(parents=True)
        shutil.copy(root / 'good.tar.xz', repo / 'local/downloads' / NAME)
        status, out, requests = run(repo, offline=True)
        report(status == 0 and requests == [] and (repo / 'linux/Makefile').is_file(),
               f'offline, the release cached, no checksum list: passes (exit {status}: {out.strip()[-120:]})')

        repo = checkout('wrong', pin)
        status, out, requests = run(repo, serve='bad.tar.xz')
        kept = sorted(p.name for p in (repo / 'local/downloads').iterdir()) if (repo / 'local/downloads').is_dir() else []
        report(status == 1 and 'hash mismatch' in out and len(requests) == 1 and kept == []
               and not (repo / 'linux').exists(),
               f'a download that is not the pinned release: refused, nothing kept (exit {status}, kept {kept}, '
               f'requests {requests})')

        for what, value in (('no pin', ''), ('a short pin', pin[:63]), ('a pin in capitals', pin.upper())):
            repo = checkout('nopin-' + what.replace(' ', '-'), value)
            status, out, requests = run(repo)
            report(status == 1 and requests == [] and ('pins no SHA-256' in out or 'is not a SHA-256' in out),
                   f'{what}: refused before any request (exit {status}: {out.strip()[-100:]})')

        repo = checkout('offline-missing', pin)
        status, out, requests = run(repo, offline=True)
        report(status == 1 and requests == [] and 'offline tarball missing' in out,
               f'offline with nothing cached: refused, no request (exit {status})')

    code = [line.split('#', 1)[0] for line in SCRIPT.read_text().split('\n')]
    report(not any('sha256sums' in line for line in code),
           'tools/fetch-kernel.sh names the checksum list only in comments')
    print(f'fetch-kernel-test: {"FAIL" if failures else "PASS"}: {failures} failed')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())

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
  7. the tracked script names the checksum list only in comments;
  8. public materialization verifies and preserves a fixed Git identity across clocks, user
     settings and destination paths, and failed attempts leave the destination intact;
  9. the publication gate accepts the released commit, refuses a stale pin after a mail
     subject changes, and still verifies the same series for a historical tree-only tip.
Boots nothing, fetches nothing; one line per case and a last PASS or FAIL line.
"""
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace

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


def release(text, extra=()):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w:xz') as archive:
        files = [(f'linux-{VERSION}/Makefile', text, 0o644),
                 (f'linux-{VERSION}/README', b'stand-in\n', 0o644), *extra]
        for path, body, mode in files:
            info = tarfile.TarInfo(path)
            info.mode = mode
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


def publication_gate_cases(root, project, cache, env):
    spec = importlib.util.spec_from_file_location('sanitize_dryrun', REPO / 'tools/sanitize-dryrun.py')
    dryrun = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(dryrun)
    work = root / 'publication gate'
    (work / 'tmp').mkdir(parents=True)
    (work / 'proof').mkdir()
    gate = dryrun.Run(SimpleNamespace(work=work, check_series=cache, series_tree=None))
    gate.co = project
    gate.env = dict(env, TMPDIR=str(work / 'tmp'))
    log = work / 'proof/check-series.txt'
    pins = project / 'kernel'
    commit = (pins / 'series.commit').read_text().strip()
    tree = (pins / 'series.tree').read_text().strip()
    result = gate.check_series()
    report(commit in result and tree in result and log.read_text().count('unpacking (') == 1
           and not any((work / 'tmp').iterdir()),
           'the publication gate verifies both pins in one offline replay and removes its checkout')

    patch = pins / 'series/0001-fixture.patch'
    mail = patch.read_text().replace('Subject: [PATCH] Document this public patch',
                                     'Subject: [PATCH] Describe this public patch')
    assert mail != patch.read_text()
    patch.write_text(mail)
    try:
        gate.check_series()
    except dryrun.Stop:
        proof = log.read_text()
        report('give tree ' + tree in proof and 'differs from pinned ' + commit in proof
               and not any((work / 'tmp').iterdir()),
               'a changed mail subject still yields the same tree but fails the published commit pin')
    else:
        report(False, 'the publication gate accepted a changed mail subject with a stale commit pin')

    (pins / 'series.epoch').unlink()
    try:
        gate.check_series()
    except dryrun.Stop as error:
        report('requires kernel/series.epoch' in str(error), 'an incomplete public identity fails closed')
    else:
        report(False, 'the publication gate accepted an incomplete public identity')
    (pins / 'series.commit').unlink()
    (project / 'tools/materialize-kernel.py').unlink()
    result = gate.check_series()
    proof = log.read_text()
    report('check-series: PASS' in result and 'give tree ' + tree in proof
           and proof.count('unpacking (') == 1 and not (project / 'linux').exists(),
           'an older export without identity files still checks its tree offline')


def materialization_cases(root):
    project = root / 'stock project'
    tools = project / 'tools'
    tools.mkdir(parents=True)
    for script in ('fetch-kernel.sh', 'check-series.sh', 'materialize-kernel.py'):
        shutil.copy(REPO / 'tools' / script, tools / script)
    pins = project / 'kernel'
    series = pins / 'series'
    series.mkdir(parents=True)
    cache = root / 'offline downloads'
    cache.mkdir()
    extra = [(f'linux-{VERSION}/.gitignore', b'generated.tmp\n', 0o644),
             (f'linux-{VERSION}/generated.tmp', b'not a source file\n', 0o644),
             (f'linux-{VERSION}/tool.sh', b'#!/bin/sh\n', 0o755)]
    tarball = release(b'all:\n', extra)
    (cache / NAME).write_bytes(tarball)
    digest = hashlib.sha256(tarball).hexdigest()
    (pins / 'base.env').write_text(f'WL_KERNEL_VERSION={VERSION}\nWL_KERNEL_SHA256={digest}\n')
    epoch = '1700000000'
    (pins / 'series.epoch').write_text(epoch + '\n')

    # Build the expected Git objects directly from the known source files and authored
    # change, independently of fetch-kernel, the patch importer and the materializer.
    reference = root / 'reference'
    reference.mkdir()
    env = {'PATH': os.environ['PATH'], 'GIT_CONFIG_NOSYSTEM': '1',
           'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_AUTHOR_NAME': 'check-series',
           'GIT_AUTHOR_EMAIL': 'check-series@example.invalid', 'GIT_AUTHOR_DATE': f'@{epoch} +0000',
           'GIT_COMMITTER_NAME': 'check-series', 'GIT_COMMITTER_EMAIL': 'check-series@example.invalid',
           'GIT_COMMITTER_DATE': f'@{epoch} +0000'}

    def git(*args):
        return subprocess.check_output(['git', '-C', reference, *args], env=env, text=True)

    git('init', '-q', '-b', 'main')
    (reference / 'Makefile').write_text('all:\n')
    (reference / 'README').write_text('stand-in\n')
    (reference / '.gitignore').write_text('generated.tmp\n')
    (reference / 'tool.sh').write_text('#!/bin/sh\n')
    (reference / 'tool.sh').chmod(0o755)
    git('add', '.')
    git('commit', '-qm', f'Import Linux {VERSION}\n\nUnmodified contents of {NAME} from kernel.org.\nSHA-256: {digest}')
    base = git('rev-parse', 'HEAD').strip()
    env.update(GIT_AUTHOR_NAME='Fixture Author', GIT_AUTHOR_EMAIL='fixture@example.invalid',
               GIT_AUTHOR_DATE='@1600000000 +0530')
    (reference / 'README').write_text('stand-in\npublic patch\n')
    git('commit', '-qam', 'Document this public patch')
    expected = git('rev-parse', 'HEAD').strip()
    (series / '0001-fixture.patch').write_text(git('format-patch', '-1', '--stdout'))
    (pins / 'series.tree').write_text(git('rev-parse', 'HEAD^{tree}'))
    pin = pins / 'series.commit'
    # A real Git commit with the same file tree but a different history.
    drift = git('commit-tree', 'HEAD^{tree}', '-p', 'HEAD', '-m', 'Another import').strip()
    pin.write_text(drift + '\n')
    global_config = root / 'gitconfig'
    global_config.write_text('[commit]\n gpgSign = true\n[core]\n autocrlf = true\n')

    template = root / 'external Git template'
    (template / 'hooks').mkdir(parents=True)
    hook = template / 'hooks/pre-commit'
    hook.write_text('#!/bin/sh\nexit 1\n')
    hook.chmod(0o700)
    xdg = root / 'external config'
    (xdg / 'git').mkdir(parents=True)
    (xdg / 'git/ignore').write_text('README\n')

    def run(into, stamp):
        environment = dict(env, WL_KERNEL_DOWNLOADS=str(cache), WL_KERNEL_OFFLINE='1',
                           GIT_CONFIG_GLOBAL=str(global_config), GIT_INDEX_FILE=str(root / 'outside-index'),
                           GIT_DIR=str(root / 'outside-git'), GIT_AUTHOR_DATE=stamp,
                           GIT_COMMITTER_DATE=stamp, GIT_DEFAULT_HASH='sha256',
                           GIT_TEMPLATE_DIR=str(template), XDG_CONFIG_HOME=str(xdg))
        return subprocess.run([sys.executable, '-B', tools / 'materialize-kernel.py', '--into', into],
                              capture_output=True, text=True, env=environment, timeout=60, umask=0o777)

    first = root / 'path with spaces' / '-line\nbreak'
    first.mkdir(parents=True)
    wrong = run(first, '@1800000000 +0700')
    report(wrong.returncode != 0 and 'differs from pinned' in wrong.stderr and
           not any(first.iterdir()) and not list(first.parent.glob('.kernel-replay-*')),
           'incorrect commit refuses publication and removes failed replay')
    pin.write_text(expected + '\n')
    second = root / 'second stock path'
    for into, stamp in [(first, '@1800000000 +0700'), (second, '@1900000000 -0800')]:
        result = run(into, stamp)
        if result.returncode != 0:
            report(False, f'materialization failed: {result.stderr[-250:]}')
            return
        def read(*args):
            return subprocess.check_output(['git', '-C', into, *args], env=env, text=True).strip()
        report(read('rev-parse', 'HEAD') == expected and read('rev-parse', f'base-v{VERSION}') == base
               and read('show', '-s', '--format=%ae %at %ce %ct', 'HEAD') ==
               'fixture@example.invalid 1600000000 check-series@example.invalid 1700000000'
               and not read('status', '--porcelain', '--ignored') and not (root / 'outside-index').exists(),
               'stock commit, credited patch author, import tag and clean checkout match')
    # Ordinary receipt checking distinguishes a guest that witnessed this HEAD
    # from an earlier tree-only builder, even for another commit of the same tree.
    output = root / 'kernel output'
    output.mkdir()
    (output / 'image').write_bytes(b'fixture')
    manifest = (hashlib.sha256(b'fixture').hexdigest() + '  image\n').encode()
    (output / '.way-guest-manifest').write_bytes(manifest)
    (output / '.way-fragments').touch()
    receipt = output / '.way-guest-built'
    manifest_line = 'manifest ' + hashlib.sha256(manifest).hexdigest() + '\n'
    def verify(*options):
        return subprocess.run(['sh', REPO / 'tools/kernel-guest-verify.sh',
                               '--guest', *options, output], capture_output=True, text=True,
                              env=dict(env, TMPDIR=str(root)), timeout=30)
    receipt.write_text(manifest_line)
    report(verify().returncode == 0 and verify('--commit', expected).returncode != 0,
           'legacy tree-only receipt passes its original check and cannot attest a commit')
    receipt.write_text(manifest_line + f'source-commit {expected}\n')
    report(verify('--commit', expected).returncode == 0 and verify('--commit', drift).returncode != 0,
           'canonical guest receipt distinguishes a different commit of the same tree')
    with receipt.open('a') as stream:
        stream.write(f'source-commit {expected}\n')
    report(verify().returncode != 0 and verify('--commit', expected).returncode != 0,
           'a repeated guest source-commit record is refused')
    protected = second / 'keep.txt'
    protected.write_text('keep\n')
    report(run(second, '@2000000000 +0000').returncode != 0 and protected.read_text() == 'keep\n',
           'a populated destination is preserved')
    publication_gate_cases(root, project, cache, env)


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

        materialization_cases(root)

    code = [line.split('#', 1)[0] for line in SCRIPT.read_text().split('\n')]
    report(not any('sha256sums' in line for line in code),
           'tools/fetch-kernel.sh names the checksum list only in comments')
    print(f'fetch-kernel-test: {"FAIL" if failures else "PASS"}: {failures} failed')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())

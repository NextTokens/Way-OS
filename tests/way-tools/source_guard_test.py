#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases for the source guard's two layers and their stated limit."""

import importlib.util
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / 'tools/check-base-sources.py'
SCRATCH = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH', ROOT / 'local/tmp'))
VENDOR = 'https://cloud-images.ubuntu.com/releases/img'
VENDOR_SSH = 'user@' + 'ubuntu.com'
PINNED = 'https://snapshot.debian.org/archive/debian/20261118T000000Z/dists/trixie/InRelease'
spec = importlib.util.spec_from_file_location('source_guard', GUARD)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

CASES = {
    'wrapper': ('tools/build.sh', 'env -i sudo command curl ' + VENDOR + '\n'),
    'eval': ('tools/build.sh', 'eval "apt-get download pkg"\n'),
    'alias': ('tools/build.sh', 'alias grab=curl\ngrab ' + VENDOR + '\n'),
    'function forwarding arguments': ('tools/build.sh', 'f() { apt-get "$@"; }\nf download pkg\n'),
    'piped here-document': ('tools/build.sh', 'cat <<\'EOF\' | sh\napt-get download pkg\nEOF\n'),
    'escaped program line': ('tools/build.sh', "printf 'echo ok\\ncurl " + VENDOR + "\\n' | sh\n"),
    'inline program': ('tools/build.sh', "python3 -Bc 'import http.client; http.client.HTTPSConnection(\"cloud-images.ubuntu.com\")'\n"),
    'decoy source': ('tools/build.sh', 'echo "deb ' + PINNED + ' trixie main" > /dev/null\napt-get download pkg\n'),
    'several values': ('tools/build.sh', 'SITE=' + PINNED + '\nreadonly SITE=' + VENDOR + '\ncurl "$SITE"\n'),
    'import alias': ('tools/fetch.py', 'from urllib.request import urlopen as u\nu(' + repr(VENDOR) + ')\n'),
    'cloud-init': ('tools/seed/user-data', '#cloud-config\npackages: [curl]\n'),
    'CI': ('.github/workflows/host.yml', 'jobs:\n  build:\n    steps:\n      - uses: canonical/setup@v1\n'),
    'unit file': ('services/fetch.service', '[Service]\nExecStartPost=/usr/bin/curl ' + VENDOR + '\n'),
    'container file': ('image/Dockerfile', 'FROM scratch\nADD ' + VENDOR + ' /tmp/input\n'),
    'build manifest': ('hosttests/Cargo.toml', '[dependencies]\nreqwest = "0.12"\n'),
    'previously skipped type': ('tools/worker.js', 'axios.get("https://example.invalid/item");\n'),
    'native header': ('services/net.h', 'curl_multi_perform(handle);\n'),
    'remote git subcommand': ('tools/build.sh', 'git clone https://example.invalid/source\n'),
    'vendor name case folded': ('tools/build.sh', 'SITE=https://CLOUD-IMAGES.UBUNTU.COM/releases/img\n'),
    'vendor name in SSH address': ('tools/build.sh', 'scp ' + VENDOR_SSH + ':/archive ./archive\n'),
    'internet address family': ('tools/worker.py', 'family = socket.AF_INET\n'),
    'Python URL opener construction': ('tools/worker.py',
        'from urllib import request\nOPENER = request.build_opener()\n'),
    'arithmetic shell': ('tools/build.sh', 'x=$((1 << 2)); curl ' + VENDOR + '\n'),
    'ANSI shell quote': ('tools/build.sh', "x=$'it\\'s'; curl " + VENDOR + '\n'),
    'unclosed Python': ('tools/broken.py', 'def bad(:\ncurl\n'),
}

CONFIG_CASES = {
    'container configuration without a fetch word': ('image/Dockerfile', 'FROM scratch\n'),
    'repository submodule configuration': ('.gitmodules', '[submodule "a"]\n path = a\n url = ../a\n'),
    'package source configuration': ('image/archive.sources', 'Types: deb\nURIs: https://example.invalid/\n'),
    'toolchain configuration': ('rust-toolchain.toml', '[toolchain]\nchannel = "stable"\n'),
    'registry configuration': ('.cargo/config.toml', '[registries.crates-io]\nindex = "sparse+https://example.invalid"\n'),
    'image package selection': ('image/packages/extra/preview.list', 'example-package\n'),
}

# Each of these was accepted by the preceding guard with zero new rows.
REGRESSION_CASES = {
    'command after failure diagnostic': ('tools/build.sh',
        'fail() { exit 1; }\n[ -f x ] || fail "missing"; curl https://example.invalid/item\n'),
    'command after log tag': ('tools/build.sh',
        "apt install -y pkg 2>&1 | sed 's/^/WAY-DESKTOP apt: /'\n"),
    'C preprocessor is not a comment': ('services/net.c',
        '#define MIRROR "https://cloud-images.ubuntu.com/item"\n'),
    'C preprocessor command is not a comment': ('services/net.c',
        '#define FETCH "apt-get download pkg"\n'),
    'package called check is an operand': ('tools/build.sh', 'apt-get install -y check\n'),
    'download of package called check': ('tools/build.sh', 'apt-get download check\n'),
    'simulate switch among package operands': ('tools/build.sh', 'apt-get install -y pkg -s\n'),
    'simulate switch with download': ('tools/build.sh', 'apt-get -s download pkg\n'),
    'simulate switch in Python command list': ('tools/build.py',
        "subprocess.run(['apt-get', '-s', 'download', 'pkg'])\n"),
    'default value tool word': ('tools/build.sh', '"${CURL:-curl}" -o x https://example.invalid/item\n'),
    'default value package word': ('tools/build.sh', '"${APT_GET:-apt-get}" download pkg\n'),
    'default value vendor name': ('tools/build.sh', 'SITE=${SITE:-ubuntu.com}\n'),
    'make ignored-error prefix': ('Makefile', '-apt-get download pkg\n'),
    'default-value remote Git command': ('tools/build.sh',
        'GIT=${GIT:-git}; "$GIT" clone https://example.invalid/repo\n'),
    'make ignored-error remote Git command': ('Makefile',
        '-git clone https://example.invalid/repo\n'),
    'offline with toolchain override': ('tools/build.sh', 'cargo +nightly test --offline\n'),
    'frozen with toolchain override': ('tools/build.sh', 'cargo +nightly test --frozen\n'),
    'vendor installer': ('tools/build.sh', 'snap install pkg\n'),
    'vendor repository command': ('tools/build.sh', 'add-apt-repository ppa:example/team\n'),
    'vendor image command': ('tools/build.sh', 'lxc launch ubuntu:24.04 guest\n'),
    'vendor image sync': ('tools/build.sh', 'uvt-simplestreams-libvirt sync\n'),
    'vendor source pull': ('tools/build.sh', 'pull-lp-source pkg\n'),
    'vendor source branch': ('tools/build.sh', 'bzr branch lp:project\n'),
    'vendor repository domain': ('tools/build.sh', 'MIRROR=https://launchpadlibrarian.net/item\n'),
    'vendor package domain': ('tools/build.sh', 'MIRROR=https://snapcraft.io/item\n'),
    'Debian build tool': ('tools/build.sh', 'sbuild pkg.dsc\n'),
    'Debian chroot tool': ('tools/build.sh', 'mk-sbuild trixie\n'),
    'Debian package builder': ('tools/build.sh', 'pbuilder build pkg.dsc\n'),
    'Debian mirror tool': ('tools/build.sh', 'debmirror mirror\n'),
    'toolchain installer': ('tools/build.sh', 'rustup-init -y\n'),
    'toolchain package installer': ('tools/build.sh', 'cargo-binstall pkg\n'),
    'Rust TCP timeout interface': ('tools/net.rs', 'TcpStream::connect_timeout(&addr, duration);\n'),
    'Python default socket interface': ('tools/net.py', 'socket.socket()\n'),
    'extension setting does not approve address': ('tools/build.sh',
        'disabled-extensions=clock@' + 'ubuntu.com\n'),
    'extension path does not approve address': ('tools/build.sh',
        'LOOKUP=/usr/share/gnome-shell/extensions/clock@' + 'ubuntu.com\n'),
    'docstring can be read by code': ('tools/worker.py',
        '"""from urllib.request import urlopen\nurlopen("https://example.invalid")"""\nexec(__doc__)\n'),
    'vertical tab is not a line ending': ('tools/build.sh',
        'x=1\v# curl https://example.invalid/item\n'),
    'added kernel patch line': ('kernel/series/extra.patch',
        '--- a/x\n+++ b/x\n@@ -0,0 +1 @@\n+curl https://example.invalid/item\n'),
}

CONFIG_REGRESSION_CASES = {
    'action metadata': ('.github/actions/build/action.yml', 'runs:\n  using: composite\n'),
    'compose configuration': ('image/compose.yml', 'services:\n  build:\n    image: example\n'),
    'APT list configuration': ('image/sources.list.d/mirror.list', 'deb https://example.invalid stable main\n'),
    'APT snippet': ('image/apt.conf.d/99source', 'Acquire::Retries "3";\n'),
    'Debian control': ('debian/control', 'Source: example\n'),
    'Dockerfile suffix': ('image/build.dockerfile', 'FROM scratch\n'),
    'Python setup': ('tools/setup.py', 'from setuptools import setup\nsetup()\n'),
    'Python setup config': ('tools/setup.cfg', '[options]\ninstall_requires =\n'),
    'Python constraints': ('tools/constraints.txt', 'example==1\n'),
}

CASES_PASSED = 0
CASES_FAILED = 0


def expect(label, okay):
    global CASES_PASSED, CASES_FAILED
    if okay:
        CASES_PASSED += 1
    else:
        CASES_FAILED += 1
        print(f'source-guard-test: WRONG {label}', file=sys.stderr)


def git(repo, *args):
    return subprocess.run(['git', '-C', str(repo), *args], check=True, capture_output=True)


def put(repo, name, content):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        if name.endswith(('.sh', '.py', '.js', '.h', '.service')) and 'SPDX-License-Identifier:' not in content:
            content = '# SPDX-License-Identifier: GPL-3.0-or-later\n' + content
        path.write_text(content)


def baseline(repo, classifications=None):
    paths = guard.tracked(repo)
    vocabulary = guard.load_vocabulary(repo)
    approved = guard.approved_sources(repo, paths, vocabulary)
    texts = {}
    configs = []
    for path in paths:
        if not guard.selected(path):
            continue
        value = guard.read_bounded(repo / path, repo)
        if guard.config_kind(path, value):
            kind = (classifications or {}).get((path.as_posix(), 'config'), 'config-local')
            digest = hashlib.sha256(value.encode()).hexdigest()
            configs.append((path.as_posix(), digest,
                            kind, 'B10', 'sha256=' + digest[:12] + ' Reviewed scratch config.'))
        else:
            texts[path.as_posix()] = value
    declarations, _, _ = guard.load_helpers(repo, texts, vocabulary)
    scopes = guard.helper_scopes(texts, declarations)
    rows = []
    for file, value in texts.items():
        counts = guard.residual(value, approved, Path(file), vocabulary, scopes[file])
        for word, count in counts.items():
            kind = (classifications or {}).get((file, word), 'mention')
            reason = 'fixture' if kind == 'mention' else 'Reviewed scratch fetch.'
            rows.append((file, word, count, kind, 'B10', reason))
    rows.sort(key=lambda row: '\t'.join((row[0], row[1], str(row[2]), row[3], row[4], row[5])))
    word_text = ''.join('\t'.join((file, word, str(count), kind, owner, reason)) + '\n'
                        for file, word, count, kind, owner, reason in rows)
    put(repo, 'tools/base-sources-baseline.tsv', word_text)
    put(repo, 'tools/base-source-configs.tsv',
        ''.join('\t'.join(row) + '\n' for row in sorted(configs)))
    put(repo, 'tools/base-source-config-classes.tsv',
        ''.join(file + '\t' + kind + '\n' for file, _, kind, _, _ in sorted(configs)))
    git(repo, 'add', '-A')
    return rows


def repository(repo):
    git(repo, 'init', '-q')
    for name in ('tools/instance/debian/image.env', 'tools/instance/debian/archive-pins',
                 'kernel/base.env', 'tools/fetch-kernel.sh'):
        put(repo, name, (ROOT / name).read_bytes())
    put(repo, 'tools/base-source-vocabulary.tsv',
        (ROOT / 'tools/base-source-vocabulary.tsv').read_bytes())
    put(repo, 'tools/base-source-helpers.tsv', '')
    put(repo, 'tools/base-source-configs.tsv', '')
    put(repo, 'tools/base-source-config-classes.tsv', '')
    put(repo, 'tools/base-sources-baseline.tsv', '')
    git(repo, 'add', '-A')
    baseline(repo)


def run(repo, *args):
    return subprocess.run([sys.executable, '-B', str(GUARD), '--repo', str(repo), *args],
                          capture_output=True, text=True, timeout=20)


def odd(label, name, content, prepare=None):
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        put(repo, name, content)
        git(repo, 'add', '-A')
        if prepare:
            prepare(repo / name)
        result = run(repo)
        expect(label, result.returncode == 2 and 'source-guard: invalid input:' in result.stderr
               and 'Traceback' not in result.stderr)


def main():
    SCRATCH.mkdir(parents=True, exist_ok=True)
    declared = (ROOT / 'tools/base-source-helpers.tsv').read_text()
    expect('vendor downloader helper declared',
           'tools/instance/fetch-image.sh\tdownload\n' in declared)
    expect('bound package command declared',
           'image/packages/guest.py\tAPT\n' in declared)
    expect('pinned source fetcher declared',
           'tools/fetch-debian-sources.py\tfetch\n' in declared)
    expect('helper inventory is its tracked seal', guard.HELPERS_NAME in guard.tracked(ROOT))
    expect('config class file is tracked', guard.CONFIG_CLASSES_NAME in guard.tracked(ROOT))
    expect('one word inventory, no ceiling',
           guard.BASELINE_NAME in guard.tracked(ROOT) and
           Path('tools/base-sources-ceiling.tsv') not in guard.tracked(ROOT))
    for name in sorted(guard.INVENTORY_FILES):
        result = subprocess.run(['sort', '-c', str(ROOT / name)], capture_output=True,
                                env={**os.environ, 'LC_ALL': 'C'})
        expect('whole-line C sort: ' + str(name), result.returncode == 0)
    expect('seals need no tool digest edits', not any(hasattr(guard, name) for name in
           ('CEILING_SHA256', 'VOCAB_SHA256', 'HELPERS_SHA256', 'CONFIG_CLASS_SHA256')))
    rows = [line.split('\t') for line in (ROOT / guard.BASELINE_NAME).read_text().splitlines()]
    # The earlier base's vendor rows have left the tree with it; the common package step runs
    # only behind the Debian step's pinned, checked sources.
    expect('no vendor row is left (the earlier image side has left the tree)',
           not [row for row in rows if row[3] == 'vendor'])
    expect('the common package step is a pinned-guest row: image/packages/guest.py',
           any(row[0] == 'image/packages/guest.py' and row[1] == 'apt-get' and row[3] == 'guest-pin'
               for row in rows))
    for name in ('tools/instance/payloads/desktop/run.sh',
                 'tools/instance/payloads/way-prompt-prepare/test.sh', 'image/debian/brand.sh'):
        expect('Debian payload package path uses the pinned snapshot: ' + name,
               any(row[0] == name and row[1] == 'apt-get' and row[3] == 'guest-pin'
                   for row in rows))
    expect('pinned-guest rows are Debian-only', {row[0] for row in rows if row[3] == 'guest-pin'} == {
        'tests/way-debpin/payloads/install/run.sh',
        'tests/way-redteam5/automation.sh', 'tests/way-redteam5/desktop.sh',
        'tools/instance/debian/apt-snapshot.sh', 'tests/way-linkpolicy/guest/run.sh',
        'tools/guest/kernel-tools.sh', 'image/debian/builder.sh', 'image/debian/brand.sh',
        'tools/instance/payloads/boot-packages/derive.py',
        'tools/instance/payloads/desktop/run.sh',
        'tools/instance/payloads/way-prompt-prepare/test.sh', 'image/secureboot/debian-loader.sh', 'tools/release/guest-release.sh',
        'tests/way-secureboot/guest-probes.sh', 'tests/way-auditquote/guest-ukis.sh',
        'tools/release/guest-step.sh', 'image/packages/guest.py',
        'tools/debvm/provision.sh'})
    expect('host source bundle rows count calls and stay outside strict classes',
           {(row[1], row[2], row[3]) for row in rows if row[0] == 'tools/fetch-debian-sources.py'} ==
           {('build_opener', '1', 'pinned-source'), ('helper:fetch', '2', 'pinned-source')})
    scopes = guard.helper_scopes(
        {'tools/lib/net.sh': 'grab() { curl "$1"; }',
         'tools/caller.sh': '. "$WL/tools/lib/net.sh"\ngrab x\n'},
        [('tools/lib/net.sh', 'grab')])
    expect('root-variable source reaches helper', 'grab' in scopes['tools/caller.sh'])
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        workflow = '.github/workflows/host.yml'
        put(repo, workflow, 'name: host\n')
        git(repo, 'add', '-A')
        baseline(repo, {(workflow, 'config'): 'host-config'})
        config = repo / guard.CONFIG_NAME
        rows = config.read_text().splitlines()
        fields = rows[0].split('\t')
        fields[2] = 'config-local'
        rows[0] = '\t'.join(fields)
        config.write_text('\n'.join(rows) + '\n')
        result = run(repo)
        expect('config class change needs seal line', result.returncode == 1 and
               'CHANGED CONFIG CLASS' in result.stderr)
        classes = repo / guard.CONFIG_CLASSES_NAME
        classes.write_text(workflow + '\tconfig-local\n' +
                           ''.join(line for line in classes.read_text().splitlines(keepends=True)
                                   if not line.startswith(workflow + '\t')))
        # The reviewed class line now agrees with the digest row.
        expect('reviewed config class line accepted', run(repo).returncode == 0)
        fields[1] = '0' * 64
        rows[0] = '\t'.join(fields)
        config.write_text('\n'.join(rows) + '\n')
        expect('config digest needs a new prefix', run(repo).returncode == 2)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        put(repo, 'tools/wrapper.sh', 'grab() { curl "$1"; }\ngrab x\n')
        git(repo, 'add', '-A')
        result = run(repo)
        expect('derived helper is a reporting finding', result.returncode == 1 and
               'NEW HELPER tools/wrapper.sh grab' in result.stderr)
        put(repo, 'tools/base-source-helpers.tsv', 'tools/wrapper.sh\tgrab\n')
        baseline(repo)
        expect('reviewed helper line accepted', run(repo).returncode == 0)
        put(repo, 'tools/base-source-helpers.tsv', '')
        put(repo, 'tools/base-sources-baseline.tsv', '')
        result = run(repo)
        expect('removed helper and count rows cannot hide binding', result.returncode == 1 and
               'NEW HELPER tools/wrapper.sh grab' in result.stderr)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        expect('clean reporting', run(repo).returncode == 0)
        expect('clean strict', run(repo, '--strict').returncode == 0)
        put(repo, 'docs/example.md', 'curl ' + VENDOR + '\n')
        git(repo, 'add', '-A')
        expect('prose excluded', run(repo).returncode == 0)
        put(repo, 'tools/untracked.sh', 'curl ' + VENDOR + '\n')
        expect('untracked excluded', run(repo).returncode == 0)
        put(repo, 'tools/local.sh', 'socket address requests clone fetch\ngit status\n')
        git(repo, 'add', 'tools/local.sh')
        expect('generic words and local git operation excluded', run(repo).returncode == 0)
        put(repo, 'tools/local.py', 'def fetch():\n    return 1\n')
        git(repo, 'add', 'tools/local.py')
        expect('Python function named fetch is not an Internet API', run(repo).returncode == 0)
        put(repo, 'tools/local.py', 'snap = "2026"\n')
        git(repo, 'add', 'tools/local.py')
        expect('ordinary snap variable is not a store command', run(repo).returncode == 0)
    for label, (name, content) in CASES.items():
        with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
            repo = Path(folder)
            repository(repo)
            put(repo, name, content)
            git(repo, 'add', '-A')
            result = run(repo)
            if label == 'function forwarding arguments':
                expect(label, result.returncode == 1 and 'NEW HELPER' in result.stderr)
            else:
                expect(label, result.returncode == 1 and 'source-guard: NEW ' in result.stderr)
    for label, (name, content) in CONFIG_CASES.items():
        with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
            repo = Path(folder)
            repository(repo)
            put(repo, name, content)
            git(repo, 'add', '-A')
            result = run(repo)
            expect(label, result.returncode == 1 and 'source-guard: NEW CONFIG ' in result.stderr)
    for label, (name, content) in REGRESSION_CASES.items():
        with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
            repo = Path(folder)
            repository(repo)
            put(repo, name, content)
            git(repo, 'add', '-A')
            result = run(repo)
            expect(label, result.returncode == 1 and 'source-guard: NEW ' in result.stderr)
    for label, (name, content) in CONFIG_REGRESSION_CASES.items():
        with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
            repo = Path(folder)
            repository(repo)
            put(repo, name, content)
            git(repo, 'add', '-A')
            result = run(repo)
            expect(label, result.returncode == 1 and 'source-guard: NEW CONFIG ' in result.stderr)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        put(repo, 'tools/approved.sh', 'curl ' + PINNED + '\n')
        git(repo, 'add', '-A')
        expect('certain pinned fetch accounted', run(repo, '--strict').returncode == 0)
        put(repo, 'tools/approved.sh', 'curl https://snapshot.debian.org:8443/archive/debian/20261118T000000Z/x\n')
        git(repo, 'add', '-A')
        expect('non-default port not approved', run(repo).returncode == 1)
        put(repo, 'tools/approved.sh', 'command -v curl\n')
        git(repo, 'add', '-A')
        expect('presence check accounted', run(repo).returncode == 0)
        put(repo, 'tools/approved.sh', 'cargo test --offline\n')
        git(repo, 'add', '-A')
        expect('offline package command accounted', run(repo).returncode == 0)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        put(repo, 'hosttests/Cargo.toml', '[dependencies]\nserde = "1"\n')
        git(repo, 'add', '-A')
        baseline(repo)
        put(repo, 'hosttests/Cargo.toml', '[dependencies]\nserde = "1"\nreqwest = "0.12"\n')
        git(repo, 'add', '-A')
        result = run(repo)
        expect('existing manifest grows', result.returncode == 1 and
               'CHANGED CONFIG hosttests/Cargo.toml' in result.stderr)
        digest = hashlib.sha256((repo / 'hosttests/Cargo.toml').read_bytes()).hexdigest()
        config = repo / guard.CONFIG_NAME
        before = config.read_bytes()
        suggestion = run(repo, '--suggest')
        candidate = f'hosttests/Cargo.toml\t{digest}\tconfig-local\tB10\tsha256={digest[:12]} '
        expect('changed digest suggestion keeps class owner and new prefix',
               suggestion.returncode == 1 and candidate in suggestion.stdout and
               config.read_bytes() == before)
        config.write_text(candidate + '\n')
        expect('digest prefix without reviewed reason refused', run(repo).returncode == 2)
        baseline(repo)
        expect('reviewed config digest update passes', run(repo).returncode == 0)
        git(repo, 'rm', '-f', 'hosttests/Cargo.toml')
        expect('removed config row is stale', run(repo).returncode == 1 and
               'STALE CONFIG hosttests/Cargo.toml' in run(repo).stderr)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        put(repo, 'tools/fetch.sh', 'curl ' + VENDOR + '\n')
        git(repo, 'add', '-A')
        rows = baseline(repo, {('tools/fetch.sh', 'curl'): 'vendor',
                               ('tools/fetch.sh', 'vendor-name'): 'vendor'})
        expect('reviewed row reporting', run(repo).returncode == 0)
        before = (repo / guard.BASELINE_NAME).read_bytes()
        put(repo, 'tools/fetch.sh', 'curl ' + VENDOR + '\ncurl ' + VENDOR + '\n')
        git(repo, 'add', '-A')
        suggestion = run(repo, '--suggest')
        expect('rise suggests raised existing row', suggestion.returncode == 1 and
               'tools/fetch.sh\tcurl\t2\t?\tB10\tReviewed scratch fetch.' in suggestion.stdout and
               '# review raised tools/fetch.sh curl: prior class vendor' in suggestion.stdout and
               (repo / guard.BASELINE_NAME).read_bytes() == before)
        put(repo, 'tools/fetch.sh', 'curl ' + VENDOR + '\n')
        git(repo, 'add', '-A')
        strict = run(repo, '--strict')
        expect('strict class and count', strict.returncode == 1 and
               'strict mode: 2 rows, 2 occurrences' in strict.stderr and
               '0 new, 0 stale, 0 changed' in strict.stdout)
        put(repo, 'tools/fetch.sh', '# removed\n')
        git(repo, 'add', '-A')
        expect('removal requires lower row', run(repo).returncode == 1 and 'STALE' in run(repo).stderr)
        rows = baseline(repo)
        expect('lowered row passes', run(repo).returncode == 0)
        word_file = repo / 'tools/base-sources-baseline.tsv'
        lines = word_file.read_text().splitlines(keepends=True)
        put(repo, 'tools/base-sources-baseline.tsv', lines[0] + ''.join(lines))
        expect('duplicate row refused', run(repo).returncode == 2)
        put(repo, 'tools/base-sources-baseline.tsv', '{')
        expect('malformed baseline refused', run(repo).returncode == 2)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        word_file = repo / 'tools/base-sources-baseline.tsv'
        parts = word_file.read_text().splitlines()[0].split('\t')
        parts[2] = str(int(parts[2]) + 1)
        lines = word_file.read_text().splitlines()
        lines[0] = '\t'.join(parts)
        put(repo, 'tools/base-sources-baseline.tsv', '\n'.join(lines) + '\n')
        result = run(repo)
        expect('raising a baseline line without a fetch fails as stale', result.returncode == 1 and
               'STALE' in result.stderr)
        parts[2] = str(int(parts[2]) - 1)
        parts[-1] = 'ambiguous'
        lines[0] = '\t'.join(parts)
        put(repo, 'tools/base-sources-baseline.tsv', '\n'.join(lines) + '\n')
        result = run(repo)
        expect('mention needs a true reason kind', result.returncode == 2 and
               'base-sources-baseline.tsv:1:' in result.stderr and
               'row=' in result.stderr)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        config_file = repo / 'tools/base-source-configs.tsv'
        lines = config_file.read_text().splitlines(keepends=True)
        put(repo, 'tools/base-source-configs.tsv', lines[0] + ''.join(lines))
        expect('duplicate config file refused', run(repo).returncode == 2)
        put(repo, 'tools/base-source-configs.tsv', ''.join(lines))
        workflow = '.github/workflows/host.yml'
        put(repo, workflow, 'name: host\n')
        git(repo, 'add', '-A')
        baseline(repo, {(workflow, 'config'): 'host-config'})
        strict = run(repo, '--strict')
        expect('strict includes configuration rows', strict.returncode == 1 and
               'strict mode: 1 rows, 1 occurrences' in strict.stderr)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        vocabulary = (repo / 'tools/base-source-vocabulary.tsv').read_text()
        put(repo, 'tools/base-source-vocabulary.tsv',
            vocabulary.replace('vendor\tubuntu.com\n', 'vendor\tzzubuntu.com\n'))
        result = run(repo)
        expect('sorted vocabulary line is the visible seal', result.returncode == 0)
    for label, content in (
            ('assembled tool name unseen by design', 'A=cu\nB=rl\n"$A$B" "$SITE"\n'),
            ('assembled Python method unseen by design', 'h = __import__("http." + "client", fromlist=["x"])\nname = "HTTPS" + "Connection"\ngetattr(h, name)("host")\n'),
            ('encoded command unseen by design', 'sh -c "$(printf %b \\143\\165)"\n')):
        with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
            repo = Path(folder)
            repository(repo)
            put(repo, 'tools/hidden.sh' if 'Python' not in label else 'tools/hidden.py', content)
            git(repo, 'add', '-A')
            expect(label, run(repo).returncode == 0)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        package_tool = 'ap' + 't-get'
        put(repo, 'tools/wrapper.sh', f'f() {{ {package_tool} "$@"; }}\nf purge pkg\n')
        git(repo, 'add', '-A')
        result = run(repo)
        expect('undeclared forwarding helper reported', result.returncode == 1 and
               'NEW HELPER tools/wrapper.sh f' in result.stderr)
        put(repo, 'tools/base-source-helpers.tsv', 'tools/wrapper.sh\tf\n')
        baseline(repo)
        put(repo, 'tools/wrapper.sh', f'f() {{ {package_tool} "$@"; }}\nf purge pkg\nf download pkg\n')
        git(repo, 'add', '-A')
        result = run(repo)
        expect('declared helper call counted', result.returncode == 1 and
               'NEW tools/wrapper.sh helper:f' in result.stderr)
        put(repo, 'tools/wrapper.sh', f'f() {{ {package_tool} "$@"; }}\nf purge pkg\n${{CALL:-f}} install pkg\n')
        git(repo, 'add', '-A')
        result = run(repo)
        expect('default-value helper call counted', result.returncode == 1 and
               'NEW tools/wrapper.sh helper:f' in result.stderr)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        put(repo, 'tools/package.py', "APT = ['apt-get', '-y']\nrun(APT + ['update'])\n")
        git(repo, 'add', '-A')
        result = run(repo)
        expect('undeclared bound command list reported', result.returncode == 1 and
               'NEW HELPER tools/package.py APT' in result.stderr)
        put(repo, 'tools/base-source-helpers.tsv', 'tools/package.py\tAPT\n')
        git(repo, 'add', '-A')
        baseline(repo)
        put(repo, 'tools/package.py', "APT = ['apt-get', '-y']\nrun(APT + ['update'])\nrun(APT + ['download', 'pkg'])\n")
        git(repo, 'add', '-A')
        result = run(repo)
        expect('bound package list use counted', result.returncode == 1 and
               'NEW tools/package.py helper:APT' in result.stderr)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        package_tool = 'ap' + 't-get'
        put(repo, 'tools/wrapper.sh', f'f() {{ {package_tool} "$@"; }}\n')
        put(repo, 'tools/caller.sh', '. ./wrapper.sh\n')
        put(repo, 'tools/base-source-helpers.tsv', 'tools/wrapper.sh\tf\n')
        git(repo, 'add', '-A')
        baseline(repo)
        put(repo, 'tools/caller.sh', '. ./wrapper.sh\nf download pkg\n')
        git(repo, 'add', '-A')
        result = run(repo)
        expect('statically sourced helper call counted', result.returncode == 1 and
               'NEW tools/caller.sh helper:f' in result.stderr)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        put(repo, 'tools/lib/net.sh', 'grab() { curl "$1"; }\n')
        put(repo, 'tools/caller.sh', '. "$WL/tools/lib/net.sh"\n')
        put(repo, 'tools/base-source-helpers.tsv', 'tools/lib/net.sh\tgrab\n')
        git(repo, 'add', '-A')
        baseline(repo)
        put(repo, 'tools/caller.sh', '. "$WL/tools/lib/net.sh"\ngrab https://example.invalid/item\n')
        git(repo, 'add', '-A')
        result = run(repo)
        expect('root-variable sourced helper call counted', result.returncode == 1 and
               'NEW tools/caller.sh helper:grab' in result.stderr)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        put(repo, 'tools/net.sh', 'grab() { TOOL=curl; "$TOOL" "$1"; }\n')
        put(repo, 'tools/base-source-helpers.tsv', 'tools/net.sh\tgrab\n')
        git(repo, 'add', '-A')
        baseline(repo)
        expect('manual helper shape allowed', run(repo).returncode == 0)
        put(repo, 'tools/net.sh', 'grab() { TOOL=curl; "$TOOL" "$1"; }\ngrab https://example.invalid/item\n')
        git(repo, 'add', '-A')
        expect('manual helper call counted', 'NEW tools/net.sh helper:grab' in run(repo).stderr)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        put(repo, 'tools/net.py', 'from urllib.request import urlopen\ndef grab(url):\n    return urlopen(url)\n')
        git(repo, 'add', '-A')
        result = run(repo)
        expect('Python forwarding def reported', result.returncode == 1 and
               'NEW HELPER tools/net.py grab' in result.stderr)
        put(repo, 'tools/base-source-helpers.tsv', 'tools/net.py\tgrab\n')
        baseline(repo)
        put(repo, 'tools/net.py', 'from urllib.request import urlopen\ndef grab(url):\n    return urlopen(url)\ngrab("https://example.invalid/item")\n')
        git(repo, 'add', '-A')
        expect('Python forwarding def call counted', 'NEW tools/net.py helper:grab' in run(repo).stderr)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        put(repo, 'tools/net', '#!/bin/sh\ngrab() { if curl "$1"; then :; fi; }\n')
        git(repo, 'add', '-A')
        result = run(repo)
        expect('extensionless shell forwarder reported', result.returncode == 1 and
               'NEW HELPER tools/net grab' in result.stderr)
    for label, content in (
            ('dotted Python API forwarder', 'import requests\ndef grab(url):\n    return requests.get(url)\n'),
            ('dotted module opener forwarder',
             'import urllib.request\ndef grab(url):\n    return urllib.request.urlopen(url)\n'),
            ('Python command list forwarder', 'import subprocess\ndef grab(url):\n    return subprocess.run(["curl", url])\n')):
        with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
            repo = Path(folder)
            repository(repo)
            put(repo, 'tools/net.py', content)
            git(repo, 'add', '-A')
            result = run(repo)
            expect(label, result.returncode == 1 and 'NEW HELPER tools/net.py grab' in result.stderr)
    definition = 'def grab(url):\n    return url\n'
    expect('Python helper definition is not counted as a call',
           'helper:grab' not in guard.residual(definition, (set(), set()), Path('tools/net.py'),
                                               guard.load_vocabulary(ROOT), {'grab'}))
    for interpreter in ('sh', 'bash'):
        with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
            repo = Path(folder)
            repository(repo)
            put(repo, 'tools/net', '#!/usr/bin/env ' + interpreter + '\ngrab() { curl "$1"; }\n')
            git(repo, 'add', '-A')
            result = run(repo)
            expect('env ' + interpreter + ' forwarding helper',
                   result.returncode == 1 and 'NEW HELPER tools/net grab' in result.stderr)
    expect('local UNIX socket constructor is no forwarding helper',
           ('tools/net.py', 'local') not in guard.derived_forwarders(
               {'tools/net.py': 'import socket\ndef local(path):\n    s = socket.socket(socket.AF_UNIX)\n    return path\n'},
               guard.load_vocabulary(ROOT)))
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        before = {name: (repo / name).read_bytes() for name in (
            guard.BASELINE_NAME, guard.CONFIG_NAME,
            guard.CONFIG_CLASSES_NAME, guard.HELPERS_NAME)}
        put(repo, 'tools/net.sh', 'grab() { curl "$1"; }\ngrab https://example.invalid/item\n')
        put(repo, '.github/workflows/new.yml', 'name: host\n')
        git(repo, 'add', '-A')
        result = run(repo, '--suggest')
        expect('suggest prints review placeholders', result.returncode == 1 and
               '# tools/base-sources-baseline.tsv' in result.stdout and
               '# tools/base-source-configs.tsv' in result.stdout and
               '# tools/base-source-config-classes.tsv' in result.stdout and
               '# tools/base-source-helpers.tsv' in result.stdout and
               '\t?\t?\t' in result.stdout and
               'tools/net.sh\tgrab' in result.stdout)
        expect('suggest writes no inventory', all((repo / name).read_bytes() == value
                  for name, value in before.items()))
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        put(repo, 'tools/net.sh', 'curl https://example.invalid/one\n')
        git(repo, 'add', '-A')
        baseline(repo, {('tools/net.sh', 'curl'): 'host-config'})
        old = (repo / guard.BASELINE_NAME).read_text()
        put(repo, 'tools/net.sh', 'curl https://example.invalid/one\ncurl https://example.invalid/two\n')
        result = run(repo, '--suggest')
        raised = next((line for line in result.stdout.splitlines()
                       if line.startswith('tools/net.sh\tcurl\t2\t')), '')
        expect('raised suggestion needs a class review',
               result.returncode == 1 and '\t?\t' in raised and
               '# review raised tools/net.sh curl' in result.stdout)
        if raised:
            old_row = next(line for line in old.splitlines() if line.startswith('tools/net.sh\tcurl\t'))
            put(repo, 'tools/base-sources-baseline.tsv', old.replace(old_row, raised))
            result = run(repo)
            expect('raised suggestion cannot be pasted as a valid row',
                   result.returncode == 2 and 'invalid input' in result.stderr)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        for name in sorted(guard.INVENTORY_FILES):
            path = repo / name
            original = path.read_text()
            first = original.splitlines()[0] if original else 'tools/net.sh\tgrab'
            path.write_text(original + first + '\n' + (first + '\n' if not original else ''))
            result = run(repo)
            number = len(original.splitlines()) + 1 + (not original)
            expect('inventory error names file line row: ' + str(name),
                   result.returncode == 2 and f'{name}:{number}:' in result.stderr and
                   repr(first) in result.stderr and str(repo) not in result.stderr)
            path.write_text(original)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        (repo / guard.BASELINE_NAME).unlink()
        result = run(repo)
        expect('missing inventory error uses a repository path',
               result.returncode == 2 and 'tools/base-sources-baseline.tsv:0:' in result.stderr and
               str(repo) not in result.stderr)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        outer = Path(folder)
        repo = outer / 'repo'
        repo.mkdir()
        repository(repo)
        link = outer / 'checkout'
        link.symlink_to(repo, target_is_directory=True)
        (repo / guard.BASELINE_NAME).unlink()
        result = run(link, '--baseline', str(link / guard.BASELINE_NAME))
        expect('missing inventory through linked checkout uses a repository path',
               result.returncode == 2 and 'tools/base-sources-baseline.tsv:0:' in result.stderr and
               str(outer) not in result.stderr and 'Traceback' not in result.stderr)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        rows = ('tools/net.sh\tcurl\t2\tmention\tB10\tfixture\n'
                'tools/net.sh\tcurl\t1\tvendor\tB10\tReviewed fetch.\n')
        put(repo, 'tools/base-sources-baseline.tsv', rows)
        result = run(repo)
        expect('baseline order is whole-line order, including count',
               result.returncode == 2 and 'base-sources-baseline.tsv:2:' in result.stderr and
               'row=' in result.stderr)
    odd('binary file', 'tools/binary.sh', b'#!/bin/sh\n\0')
    odd('invalid encoding', 'tools/invalid.sh', b'#!/bin/sh\n\xff')
    odd('oversize file', 'tools/huge.sh', b'#!/bin/sh\n' + b'x' * (4 * 1024 * 1024 + 1))
    odd('unreadable file', 'tools/unreadable.sh', 'true\n', lambda path: path.chmod(0))
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        outer = Path(folder)
        repo = outer / 'repo'
        repo.mkdir()
        repository(repo)
        outside = outer / 'outside.sh'
        outside.write_text('true\n')
        (repo / 'tools/outside.sh').symlink_to(outside)
        git(repo, 'add', '-A')
        expect('outside link', run(repo).returncode == 2)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        put(repo, 'tools/missing.sh', 'true\n')
        git(repo, 'add', '-A')
        (repo / 'tools/missing.sh').unlink()
        expect('deleted indexed file', run(repo).returncode == 2)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        object_id = subprocess.run(['git', '-C', str(repo), 'hash-object', '-w', '--stdin'],
                                   input=b'true\n', capture_output=True, check=True).stdout.decode().strip()
        git(repo, 'update-index', '--add', '--cacheinfo', '100644', object_id, 'tools/pipe.sh')
        os.mkfifo(repo / 'tools/pipe.sh')
        expect('indexed FIFO refused promptly', run(repo).returncode == 2)
    with tempfile.TemporaryDirectory(prefix='src-', dir=SCRATCH) as folder:
        repo = Path(folder)
        repository(repo)
        (repo / 'loop').symlink_to('loop')
        result = run(repo / 'loop')
        expect('repository link loop refused', result.returncode == 2 and
               'Traceback' not in result.stderr)
    print(f'source-guard-test: {CASES_PASSED}/{CASES_PASSED + CASES_FAILED} cases passed')
    return 0 if CASES_FAILED == 0 else 1


if __name__ == '__main__':
    sys.exit(main())

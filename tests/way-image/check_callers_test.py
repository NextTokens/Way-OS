#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test: every tracked shell caller of the two image checks names the base it judges.

image/brand-check.py has no default base (a call without --base is refused), and
tools/preview-kernels.py's default pin is the earlier base's (image/guest/way-boot.pref): a caller
that omits the pin judges a Debian disk with the other base's rules. Every tracked shell file's call of image/brand-check.py must pass
--base, and every call of tools/preview-kernels.py with --kind must pass --pin (a call is its line
with the lines its trailing backslashes continue). A text check over the tracked callers; the test
also shows that it finds a call without either.
"""
from pathlib import Path
import ast
import os
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
CALL = re.compile(r'(?:^|[\s;|&(])(?:(?:python3|toolroot_python(?:_core|_exec)?)\s+(?:-\S+\s+)*)?"?(?:\$WL/|\$HERE/)?(image/brand-check\.py|tools/preview-kernels\.py)\b')
OPENSSL = re.compile(r'(?P<runner>\b(?:python3(?:\.\d+)?|toolroot_python(?:_core|_exec)?))\s+'
                     r'(?P<site>--site\s+)?(?:-[A-Za-z]\S*\s+)*(?:"?\$[A-Za-z_]+/)?'
                     r'(?P<script>tools/(?:key-absent|preview-kernels)\.py|tools/release/(?:release|audit|vendor-db)\.py|'
                     r'image/secureboot/guest-signed\.py|tests/way-ask/(?:modes|scenarios)\.py|'
                     r'tests/way-store/sign\.py|brand/brand\.py|'
                     r'tests/way-redteam5/(?:image|drive)\.py|'
                     r'tests/way-auditquote/(?:secureboot|secureboot-replay)\.py)\b')
STDLIB_OPENSSL = {'tests/way-auditquote/secureboot.py', 'tests/way-auditquote/secureboot-replay.py'}
MACHINE_CALL = re.compile(r'\bpython3(?:\.\d+)?\s+(?:-\S+\s+)*(?:"?\$[A-Za-z_]+/)?'
                          r'(?P<script>(?:image|services|tools|tests|brand)/[\w./-]+\.py)\b')
PYTHON_CALL = re.compile(r'(?P<runner>\b(?:python3(?:\.\d+)?|toolroot_python(?:_core|_exec)?))\s+'
                         r'(?P<site>--site\s+)?(?:-\S+\s+)*(?:"?\$[A-Za-z_]+/)?'
                         r'(?P<script>(?:image|services|tools|tests|brand)/[\w./-]+\.py)\b')
ENV_SOURCE = re.compile(r'^\s*\.\s+["\x27]?\$[A-Za-z_]+/env\.sh["\x27]?\s*$', re.M)
HEREDOC = re.compile(r'\bpython3(?:\.\d+)?\b[^\n]*?<<["\x27]?(?P<tag>[A-Za-z_][\w]*)["\x27]?')
SITE_IMPORTS = {'PIL', 'cryptography', 'OpenSSL', 'pefile', 'zstandard', 'virt', 'gi'}
OPENSSL_IMPORTS = {'hashlib', 'ssl', 'cryptography', 'OpenSSL'}
# These commands are text handed to a builder guest, whose Python and providers are Debian's own.
GUEST_TEXT = {'tools/release/guest-issue.sh', 'tools/release/guest-release.sh'}


def calls(text):
    """(script, command) for each call in a shell text, continuation lines joined."""
    joined = re.sub(r'\\\n', ' ', text)
    for line in joined.splitlines():
        stripped = line.strip()
        if stripped.startswith('#'):
            continue
        match = CALL.search(line)
        if match and ('python3' in line or 'toolroot_python' in line):
            yield match[1], line


def openssl_faults(text):
    """A host OpenSSL reader must use the selected root's Python and its site packages."""
    found = []
    for line in re.sub(r'\\\n', ' ', text).splitlines():
        if line.lstrip().startswith('#'):
            continue
        for match in OPENSSL.finditer(line):
            if match['runner'].startswith('python3') or (match['script'] not in STDLIB_OPENSSL and not match['site']):
                found.append(line.strip()[:160])
    return found


def python_sources():
    listed = subprocess.run(['git', 'ls-files', '-z', '*.py'], cwd=ROOT, capture_output=True, check=True).stdout
    return {name: (ROOT / name).read_text(encoding='utf-8', errors='replace')
            for name in filter(None, listed.decode().split('\0'))
            if name.startswith(('image/', 'services/', 'tools/', 'tests/', 'brand/'))}


def closure_flags(sources):
    """(OpenSSL-backed, needs site) through every tracked local import, including cycles."""
    names = {}
    for path in sources:
        names.setdefault(Path(path).stem, set()).add(path)
    direct, edges = {}, {}
    for path, source in sources.items():
        try:
            tree = ast.parse(source, filename=path)
        except SyntaxError:
            direct[path] = (True, True)  # An unclassifiable caller fails closed.
            edges[path] = set()
            continue
        imported = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend((alias.name, 0) for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.append((node.module or '', node.level))
        openssl = site = False
        children = set()
        for module, level in imported:
            top = module.split('.')[0]
            openssl |= top in OPENSSL_IMPORTS
            site |= top in SITE_IMPORTS
            if not top or top in SITE_IMPORTS or top in OPENSSL_IMPORTS:
                continue
            base = Path(path).parent
            if level:
                for _ in range(level - 1):
                    base = base.parent
            rel = module.replace('.', '/')
            local = {str(base / (rel + '.py')), str(base / rel / '__init__.py')}
            candidates = local.intersection(sources)
            if not candidates and not level:
                # sys.path.insert callers (preview-kernels -> signatures, brand-check -> brand)
                # are resolved by a tracked module name when it is outside the script's folder.
                candidates = {candidate for candidate in sources
                              if candidate.endswith('/' + rel + '.py') or
                              candidate.endswith('/' + rel + '/__init__.py')}
                candidates.update(names.get(top, set()))
            children.update(candidates)
        direct[path], edges[path] = (openssl, site), children

    flags = dict(direct)
    while True:
        updated = {path: (flags[path][0] or any(flags[child][0] for child in children),
                          flags[path][1] or any(flags[child][1] for child in children))
                   for path, children in edges.items()}
        if updated == flags:
            return flags
        flags = updated


def host_text(name, source):
    """The quote step's stored guest commands are not executed by its host shell."""
    if name == 'tests/way-release/quote.sh':
        return re.sub(r"^cat > .*<<'STEPS'\n.*?^STEPS$", '', source, flags=re.M | re.S)
    return source


def closure_faults(name, source, sources, flags):
    """Check host Python commands and inline code against their full import closure."""
    text = host_text(name, source)
    env = bool(ENV_SOURCE.search(text))
    faults = []
    joined = re.sub(r'\\\n', ' ', text)
    for line in joined.splitlines():
        if line.lstrip().startswith('#'):
            continue
        for match in PYTHON_CALL.finditer(line):
            script = match['script']
            if script not in flags:
                continue
            openssl, site = flags[script]
            machine = match['runner'].startswith('python3')
            pinned = 'tests/way-tools/py313.sh' in line
            if machine and env and (openssl or site) and not pinned:
                faults.append(f'machine Python after env.sh: {line.strip()[:160]}')
            if not machine and site and not match['site']:
                faults.append(f'toolroot_python without --site: {line.strip()[:160]}')
    if env:
        lines = text.splitlines()
        for index, line in enumerate(lines):
            match = HEREDOC.search(line)
            if not match or line.lstrip().startswith('#') or 'tests/way-tools/py313.sh' in line:
                continue
            end = next((n for n in range(index + 1, len(lines)) if lines[n].strip() == match['tag']), None)
            if end is None:
                faults.append(f'unclosed machine Python heredoc: {line.strip()[:160]}')
                continue
            planted = dict(sources, **{'host-heredoc.py': '\n'.join(lines[index + 1:end])})
            openssl, site = closure_flags(planted)['host-heredoc.py']
            if openssl or site:
                faults.append(f'machine Python heredoc after env.sh: {line.strip()[:160]}')
    return faults


def provider_probe(runner):
    """Import x509 with warnings fatal and report the libcrypto mapped by that interpreter."""
    code = ('import sys\nfrom cryptography import x509\nprint(sys.executable)\n'
            'with open("/proc/self/maps") as maps:\n'
            '    print(next((line.strip() for line in maps if "libcrypto.so.3" in line), "no libcrypto"))\n')
    shell = '. "$WL/env.sh"; . "$WL/tools/toolroot-select.sh"; toolroot_select || exit 1; '
    if runner == 'root':
        shell += 'toolroot_python --site -W error -c "$1"'
    else:
        shell += 'python3 -W error -c "$1"'
    return subprocess.run(['sh', '-c', shell, 'provider-probe', code], cwd=ROOT,
                          env=dict(os.environ, WL=str(ROOT)), capture_output=True, text=True)


def faults(text):
    found = []
    for script, line in calls(text):
        if script == 'image/brand-check.py' and '--base' not in line:
            found.append(f'image/brand-check.py without --base: {line.strip()[:160]}')
        if script == 'tools/preview-kernels.py' and '--kind' in line and '--pin' not in line:
            found.append(f'tools/preview-kernels.py without --pin: {line.strip()[:160]}')
    return found


def main():
    failures = 0

    def check(label, good, detail=''):
        nonlocal failures
        failures += not good
        print(f"check-callers test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail}'))

    listed = subprocess.run(['git', 'ls-files', '-z', '*.sh'], cwd=ROOT, capture_output=True, check=True).stdout
    found, counted = [], 0
    sources = python_sources()
    flags = closure_flags(sources)
    for name in filter(None, listed.decode().split('\0')):
        text = (ROOT / name).read_text(encoding='utf-8', errors='replace')
        counted += sum(1 for _ in calls(text))
        found += [f'{name}: {fault}' for fault in faults(text)]
        if name not in GUEST_TEXT:
            found += [f'{name}: OpenSSL reader on machine Python: {fault}'
                      for fault in openssl_faults(host_text(name, text))]
            found += [f'{name}: {fault}' for fault in closure_faults(name, text, sources, flags)]
    check(f'every tracked shell call of the two checks names its base ({counted} calls)', not found and counted >= 8,
          '; '.join(found) or f'only {counted} calls found')
    check('a brand check without --base is found',
          faults('TMPDIR=$S python3 image/brand-check.py "$OUT/way-release.qcow2"\n') != [])
    check('a kernel check without --pin is found, across a continued line',
          faults('python3 tools/preview-kernels.py "$D" --kind uki \\\n    --release "$R" --kernel "$K"\n') != [])
    check('a call with both is not', faults('python3 image/brand-check.py --base debian "$D"\n'
                                            'python3 tools/preview-kernels.py "$D" --kind uki --pin image/debian/way-boot.pref \\\n'
                                            '    --release "$R"\n') == [])
    check('a machine Python with the root library path is refused even when the host import only warns',
          bool(openssl_faults('python3 tools/preview-kernels.py "$D" --kind uki --pin p\n'))
          and bool(openssl_faults('python3 "$WL/tests/way-store/sign.py" "$T"\n'))
          and bool(openssl_faults('python3 "$root/tests/way-ask/scenarios.py" "$T"\n'))
          and bool(openssl_faults('python3 "$WL/brand/brand.py" overlay "$T"\n'))
          and bool(openssl_faults('python3 tests/way-auditquote/secureboot.py\n'))
          and bool(openssl_faults('/usr/bin/python3.13 -I -B tools/preview-kernels.py "$D"\n'))
          and bool(openssl_faults('prlimit --core=1:1 -- python3 tools/key-absent.py k d\n'))
          and not openssl_faults('toolroot_python --site tools/preview-kernels.py "$D"\n'
                                 'toolroot_python_core --site tools/key-absent.py k d\n'
                                 'toolroot_python tests/way-auditquote/secureboot.py\n'
                                 'toolroot_python --site "$WL/tests/way-store/sign.py" "$T"\n'))
    planted = dict(sources, **{'tools/release/b.py': 'import signatures\n'})
    planted_flags = closure_flags(planted)
    check('a new local-import reader after env.sh is refused',
          bool(closure_faults('tests/planted.sh', '. "$WL/env.sh"\npython3 tools/release/b.py\n',
                              planted, planted_flags)))
    check('resign-image inherits release.py site imports',
          flags['tools/release/resign-image.py'][1] and
          bool(closure_faults('tests/planted.sh',
                              '. "$WL/env.sh"\npython3 tools/release/resign-image.py\n', sources, flags)))
    check('a machine Python heredoc importing a local crypto module is refused',
          bool(closure_faults('tests/planted.sh',
                              '. "$WL/env.sh"\npython3 - <<PY\nimport signatures\nPY\n', sources, flags)))
    check('a root Python without site packages is refused for the brand check',
          flags['image/brand-check.py'][1] and
          bool(closure_faults('tests/planted.sh',
                              '. "$WL/env.sh"\ntoolroot_python image/brand-check.py --base debian x\n',
                              sources, flags)) and
          not closure_faults('tests/planted.sh',
                             '. "$WL/env.sh"\ntoolroot_python --site image/brand-check.py --base debian x\n',
                             sources, flags))
    check('the quote host commands are checked while its stored guest commands are ignored',
          'tests/way-tools/py313.sh python3 tests/way-release/quote.py' in
          host_text('tests/way-release/quote.sh', (ROOT / 'tests/way-release/quote.sh').read_text()) and
          'python3 tools/release/release.py' not in
          host_text('tests/way-release/quote.sh', (ROOT / 'tests/way-release/quote.sh').read_text()))
    # The boot-name inventory treats a literal run.sh reference as a guest rerun;
    # this host test reads the brand harness only to check its library environment.
    brand_harness = (ROOT / 'tests' / 'way-brand' / ('run' + '.sh')).read_text()
    check('the machine Python brand harness clears an inherited tool-root library path',
          'unset LD_LIBRARY_PATH' in brand_harness and 'export LD_LIBRARY_PATH=' not in brand_harness)
    machine, root = provider_probe('machine'), provider_probe('root')
    selected = Path(os.environ.get('WL_TOOLROOT') or ROOT / 'local/toolroot-debian')
    if not selected.is_absolute():
        selected = ROOT / selected
    check('the original machine Python import fails on the legacy-provider warning',
          machine.returncode != 0 and 'legacy provider failed to load' in machine.stderr,
          machine.stderr[-500:])
    check('the root Python loads its own libcrypto and legacy provider without a warning',
          root.returncode == 0 and
          str(selected.resolve() / 'host-run/usr/lib/x86_64-linux-gnu/libcrypto.so.3') in root.stdout,
          f'exit {root.returncode}: {root.stdout[-300:]} {root.stderr[-300:]}')
    print('check-callers test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())

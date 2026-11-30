#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Checked runner dependency map and commit-diff guest rerun command.

Usage: python3 -I -B tests/way-tools/runner-reruns.py --check|--list|BASE..TIP
BASE..TIP means git diff BASE TIP. The range prints one guest suite per line.
"""
import ast
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('boot_names', Path(__file__).with_name('boot-names.py'))
boot_names = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot_names)

# Entry points; the checked shared set is their transitive input closure.
ENTRY_PATHS = frozenset({
    'tools/instance/boot.sh', 'tools/instance/guest-lines.sh', 'tools/instance/run-instance.sh',
    'tools/judge-boot.sh', 'tools/judge-log.sh', 'tools/run-reasons.sh',
    'tools/run-session.py', 'tools/run-session.sh', 'tools/run-vm-verdict.sh', 'tools/run-vm.sh',
})
MANIFEST = 'tests/way-tools/runner-reruns-paths.txt'
EXCLUSIONS = 'tests/way-tools/runner-reruns-exclusions.tsv'
HARNESS_PATHS = frozenset({
    'tests/way-agentic/regressions.sh', 'tests/way-agentic/w1.sh',
    'tests/way-ask/regressions.sh', 'tests/way-auditlog/regressions.sh',
    'tests/way-decide/regressions.sh', 'tests/way-desktop/regressions.sh',
    'tests/way-image/regressions.sh', 'tests/way-image/services.sh',
    'tests/way-phrase/run.sh', 'tests/way-prompt/desktop-regression.sh',
    'tests/way-prompt/regressions.sh', 'tests/way-redteam/run.sh',
    'tests/way-redteam5/regressions.py', 'tests/way-sak/regressions.sh',
    'tests/way-secureboot/build-probes.sh', 'tests/way-secureboot/regressions.sh',
    'tests/way-store/regressions.sh', 'tests/way-w1/regressions.sh',
})
PATH_REF = re.compile(
    r'(?<![\w./])(?:(?P<var>\$\{?[A-Za-z_][A-Za-z_0-9]*\}?)/)?'
    r'(?P<root>tools|image|kernel|tests|brand|services)/(?P<tail>[\w./$*{}-]+)'
    r'|(?<![\w./])(?P<alias>\$\{?(?:HERE|here|RUN_TOOLS)\}?)/(?P<local>[\w./$*{}-]+)')
SCRIPT_SUFFIXES = {'.sh', '.py', '.c', '.h'}
SCRIPT_NAMES = {'init', 'way-payload', 'user-data', 'network-config'}
CROSS_KINDS = {'same-names', 'walk', 'instance-rename', 'signed'}


def git(repo, *args):
    done = subprocess.run(['git', '-C', str(repo), *args], capture_output=True, check=False)
    if done.returncode:
        raise ValueError(done.stderr.decode(errors='replace').strip() or f'git {args[0]} failed')
    return done.stdout


class Tree:
    """A checkout, including planted files, or an immutable Git tree."""

    def __init__(self, repo, revision=None):
        self.repo, self.revision = Path(repo).resolve(), revision
        if revision is None:
            paths = set(git(repo, 'ls-files', '-z').decode().split('\0'))
            for folder in ('tools', 'tests'):
                base = self.repo / folder
                if base.is_dir():
                    paths.update(str(p.relative_to(self.repo)) for p in base.rglob('*') if p.is_file())
            self.files = paths - {''}
        else:
            self.files = set(git(repo, 'ls-tree', '-r', '-z', '--name-only', revision).decode().split('\0')) - {''}
        self.cache = {}

    def read(self, path):
        if path not in self.files:
            raise FileNotFoundError(path)
        if path not in self.cache:
            data = ((self.repo / path).read_bytes() if self.revision is None else
                    git(self.repo, 'show', f'{self.revision}:{path}'))
            self.cache[path] = data.decode(errors='replace')
        return self.cache[path]

    def children(self, directory):
        return sorted(p for p in self.files if p.startswith(directory.rstrip('/') + '/'))


def inventory(tree):
    """Cross-suite harnesses in this tree, using boot-names' categories and matcher."""
    found = {}
    rules = 'tests/way-tools/boot-names.py'
    known, ref = boot_names.KNOWN, boot_names.REF
    if rules in tree.files:
        parsed = ast.parse(tree.read(rules), filename=rules)
        for node in parsed.body:
            if not isinstance(node, ast.Assign) or not any(isinstance(t, ast.Name) for t in node.targets):
                continue
            names = {t.id for t in node.targets if isinstance(t, ast.Name)}
            if 'KNOWN' in names:
                known = ast.literal_eval(node.value)
            if 'REF' in names:
                ref = re.compile(ast.literal_eval(node.value.args[0]))
    inventories = {'tests/way-tools/boot-names.py', 'tests/way-tools/runner-reruns.py',
                   'tests/way-tools/runner_reruns_test.py'}
    for path in sorted(tree.files):
        rel = Path(path)
        if len(rel.parts) != 3 or rel.parts[0] != 'tests' or rel.suffix not in ('.sh', '.py') or path in inventories:
            continue
        text = tree.read(path)
        own = rel.parts[1]
        if not any(match.group(1) != own for line in text.splitlines()
                   if not line.lstrip().startswith('#') for match in ref.finditer(line)):
            continue
        row = known.get(path)
        if row:
            if row[0] not in CROSS_KINDS:
                continue
        elif boot_names.kind_of(rel, text) not in ('A', 'B', 'C'):
            raise ValueError(f'{path}: unclassified cross-suite script')
        found[path] = own
    return found


def references(tree, source):
    """Static repository path references in a file reached from a runner."""
    path = Path(source)
    if path.suffix not in SCRIPT_SUFFIXES and path.name not in SCRIPT_NAMES:
        return []
    # These files are copied into a guest. Their own runtime paths are not host runner inputs.
    if source.startswith(('tools/guest/', 'tools/instance/guest/', 'tools/instance/debian/seed/')):
        return []
    found = []
    hidden = set()
    if path.suffix == '.py':
        try:
            parsed = ast.parse(tree.read(source), filename=source)
        except SyntaxError as error:
            return [(error.lineno or 0, source, None)]
        for node in ast.walk(parsed):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
                first = node.body[0]
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                    hidden.update(range(first.lineno, first.end_lineno + 1))
        for node in ast.walk(parsed):
            if isinstance(node, ast.ImportFrom) and node.module:
                candidate = f"tools/{node.module.replace('.', '/')}.py"
                if candidate in tree.files:
                    found.append((node.lineno, candidate, (candidate,)))
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    candidate = f"tools/{alias.name.replace('.', '/')}.py"
                    if candidate in tree.files:
                        found.append((node.lineno, candidate, (candidate,)))
                    if " / 'release'" in tree.read(source):
                        candidate = f"tools/release/{alias.name.replace('.', '/')}.py"
                        if candidate in tree.files:
                            found.append((node.lineno, candidate, (candidate,)))
    for number, original in enumerate(tree.read(source).splitlines(), 1):
        if number in hidden:
            continue
        line = original.strip()
        if not line or (line.startswith(('#', '//', '/*', '*')) and not line.startswith('#include')):
            continue
        if path.suffix in ('.c', '.h') and not line.startswith('#include'):
            continue
        if path.suffix == '.py':
            line = line.split('#', 1)[0]
        else:
            line = re.split(r'\s+#', line, maxsplit=1)[0]
        if re.match(r'^(?:echo|printf|fail|die)\b', line) and ' | ' not in line:
            continue
        for match in PATH_REF.finditer(line):
            raw = match.group().rstrip('}')
            if match.group('alias'):
                alias = match.group('alias').strip('${}')
                base = 'tools' if alias == 'RUN_TOOLS' else str(path.parent)
                relative = f"{base}/{match.group('local').rstrip('}')}"
            else:
                variable = (match.group('var') or '').strip('${}')
                if variable and variable not in ('WL', 'root'):
                    found.append((number, raw, None))
                    continue
                relative = f"{match.group('root')}/{match.group('tail').rstrip('}')}"
            if source == 'tools/instance/base.sh' and relative.startswith('tools/instance/debian/'):
                relative = 'tools/instance/debian'
            # HERE and RUN_TOOLS establish aliases; they do not read the whole directory.
            if re.match(r'^(?:HERE|RUN_TOOLS)=', line) and relative in ('tools', 'tools/instance'):
                continue
            if any(c in relative for c in ('$', '*', '{', '}')) or '/..' in relative:
                found.append((number, raw, None))
            elif relative in tree.files:
                found.append((number, raw, (relative,)))
            else:
                children = tree.children(relative)
                found.append((number, raw, tuple(children) if children else None))
    return found


def shared_paths(tree):
    """Derived transitive closure and references that need explicit classification."""
    found, unclassified, todo = set(), set(), list(ENTRY_PATHS)
    while todo:
        path = todo.pop()
        if path in found:
            continue
        if path not in tree.files:
            unclassified.add((path, 0, path))
            continue
        found.add(path)
        for line, raw, resolved in references(tree, path):
            if resolved is None:
                unclassified.add((path, line, raw))
            else:
                todo.extend(resolved)
    return found, unclassified


def declared_paths(tree):
    if MANIFEST not in tree.files:
        return set()
    return {line for line in tree.read(MANIFEST).splitlines() if line and not line.startswith('#')}


def exclusions(tree):
    if EXCLUSIONS not in tree.files:
        return {}
    rows = {}
    for number, line in enumerate(tree.read(EXCLUSIONS).splitlines(), 1):
        if not line or line.startswith('#'):
            continue
        parts = line.split('\t')
        if len(parts) != 3 or not all(parts):
            raise ValueError(f'{EXCLUSIONS}:{number}: expected source<TAB>reference<TAB>reason')
        key = (parts[0], parts[1])
        if key in rows:
            raise ValueError(f'{EXCLUSIONS}:{number}: duplicate {key}')
        rows[key] = parts[2]
    return rows


def differences(tree, declared_shared=None, declared_harnesses=HARNESS_PATHS):
    shared, unknown = shared_paths(tree)
    harnesses = inventory(tree)
    declared = declared_paths(tree) if declared_shared is None else set(declared_shared)
    allowed = exclusions(tree)
    problems = []
    for source, line, raw in sorted(unknown):
        if (source, raw) not in allowed:
            problems.append(f'{source}:{line}: unclassified path-like reference {raw}')
    for source, raw in sorted(set(allowed) - {(s, r) for s, _, r in unknown}):
        problems.append(f'{EXCLUSIONS}: stale exclusion {source}: {raw}')
    for path in sorted(shared - declared):
        problems.append(f'{path}: runner dependency has no rerun mapping')
    for path in sorted(declared - shared):
        problems.append(f'{path}: mapped runner dependency is absent from the derived closure')
    for path in sorted(set(harnesses) - set(declared_harnesses)):
        problems.append(f'{path}: cross-suite harness has no rerun mapping')
    for path in sorted(set(declared_harnesses) - set(harnesses)):
        problems.append(f'{path}: mapped cross-suite harness is absent from the tree inventory')
    return problems, harnesses


def mapping(tree, check=False, declared_shared=None, declared_harnesses=HARNESS_PATHS):
    shared, unknown = shared_paths(tree)
    harnesses = inventory(tree)
    if check:
        errors, harnesses = differences(tree, declared_shared, declared_harnesses)
        if errors:
            raise ValueError('\n'.join(errors))
    # A historical tree can precede this check and its exclusions file. The checked
    # checkout must classify every reference; ranges use both trees' derived paths.
    suites = frozenset(harnesses.values())
    result = {path: suites for path in shared}
    result.update({path: frozenset({suite}) for path, suite in harnesses.items()})
    return result


def changed_paths(repo, base, tip):
    # --no-renames preserves the old path as a deletion.
    return {path.decode(errors='replace') for path in
            git(repo, 'diff', '--name-only', '--no-renames', '-z', base, tip, '--').split(b'\0') if path}


def range_suites(repo, base, tip):
    left, right = mapping(Tree(repo, base)), mapping(Tree(repo, tip))
    changed = changed_paths(repo, base, tip)
    touched = changed & (left.keys() | right.keys())
    suites = set().union(*(left.get(path, frozenset()) | right.get(path, frozenset()) for path in touched))
    if touched and not suites:
        raise ValueError(f'{base}..{tip}: runner-touching diff produced no guest suites')
    return sorted(suites)


def main(argv):
    if len(argv) != 1:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    try:
        if argv[0] == '--check':
            reruns = mapping(Tree(ROOT), check=True)
            print(f'runner-reruns: {len(set(reruns) - set(HARNESS_PATHS))} shared paths, '
                  f'{len(HARNESS_PATHS)} harnesses, {len(set().union(*reruns.values()))} guest suites mapped')
        elif argv[0] == '--list':
            reruns = mapping(Tree(ROOT), check=True)
            for path, suites in sorted(reruns.items()):
                print(f'{path}\t{",".join(sorted(suites))}')
        else:
            base, sep, tip = argv[0].partition('..')
            if not sep or not base or not tip or '..' in tip:
                raise ValueError('expected commit diff BASE..TIP')
            for suite in range_suites(ROOT, base, tip):
                print(suite)
    except (OSError, ValueError, boot_names.Underived) as error:
        print(f'runner-reruns: FAIL: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

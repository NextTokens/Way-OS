#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Checked runner dependency map and commit-diff guest rerun command.

Usage: python3 -I -B tests/way-tools/runner-reruns.py --check|--list|--write-manifest|BASE..TIP
BASE..TIP means git diff BASE TIP. The range prints one guest suite per line.
"""
import ast
import importlib.util
import os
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
    r'(?<![\w./])(?:(?P<var>\$\{[A-Za-z_][A-Za-z_0-9]*(?::\?)?\}|\$[A-Za-z_][A-Za-z_0-9]*)/)?'
    r'(?P<root>tools|image|kernel|tests|brand|services)/(?P<tail>[\w./$*{}-]+)'
    r'|(?<![\w./])(?P<alias>\$\{?(?:HERE|here|RUN_TOOLS)\}?)/(?P<local>[\w./$*{}-]+)')
VARIABLE_REF = re.compile(r'(?<![\w./])\$(?:\{(?P<braced>[A-Za-z_]\w*)\}|(?P<plain>[A-Za-z_]\w*))/[\w./$*{}-]+')
RELATIVE_REF = re.compile(r'(?<![\w./])(?P<path>\.{1,2}/[\w./$*{}-]+)')
PY_SAME_FILE = re.compile(r"\bwith_name\(\s*['\"]([^'\"]+)['\"]\s*\)")
PY_PARENT_FILE = re.compile(r"\bparent\s*/\s*['\"]([^'\"]+)['\"]")
SUBSTITUTION = re.compile(r'\$\(([^()]*)\)|`([^`]*)`')
KNOWN_VARIABLES = {'WL', 'root', 'HERE', 'here', 'RUN_TOOLS'}
# Wildcards are valid only beneath these generated run, build and scratch roots.
RUNTIME_OUTPUT_VARS = frozenset({
    'DISKS', 'INSTANCE_SCRATCH', 'KERNEL_OUT', 'OUT', 'RUN', 'SCRATCH', 'STAGE',
    'TMPDIR', 'WL_KERNEL_GUEST_BOOT', 'WL_KERNEL_OUT', 'check', 'payload',
    'results', 'scratch', 'work',
})
# Fixed root locators and the pinned image cache are outside checkout inputs.
# They cannot use exclusions because traversal tokens are refused there.
NON_INPUT_REFS = {
    ('tools/build-kernel.sh', '$script_dir/..'),
    ('tools/instance/base.sh', '../../downloads/$INSTANCE_IMAGE_DIR/$WL_INSTANCE_IMAGE'),
    ('tools/toolroot-bin/cc', '$here/../..'),
    ('tools/toolroot-bin/openssl', '$here/../..'),
    ('tools/toolroot-closure.sh', '$here/..'),
    ('tools/release/guest-step-run.sh', '../out.sha256'),
}
BRACED_VARIABLE = re.compile(r'\$\{([A-Za-z_]\w*)\}')
VARIANT_CALL = re.compile(r'\bkernel_out\s+(?P<arg>"[^"\n]+"|\'[^\'\n]+\'|[^\s;]+)')
VARIANT_BUILDER_CALL = re.compile(r'kernel-variant\.sh["\']?\s+([A-Za-z][\w-]*)')
TEST_SCRIPT_REF = re.compile(r'(?<![\w./])(tests/way-[\w-]+/[\w/-]+\.(?:sh|py))')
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
            self.files = set(git(repo, 'ls-files', '-co', '--exclude-standard', '-z').decode().split('\0')) - {''}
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

    def siblings(self, path):
        folder = str(Path(path).parent)
        # These folders contain unrelated files; only explicitly reached files count.
        if folder in ('tools', 'tools/release', 'tests/way-hook'):
            return []
        return sorted(p for p in self.files if str(Path(p).parent) == folder
                      and not p.endswith('.md'))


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


def variant_inputs(tree, harnesses):
    """Rules inputs for variants selected by cross-suite harnesses and their scripts."""
    registry = 'kernel/variants.conf'
    if registry not in tree.files:
        return set(), set()
    scripts, todo, wanted, selectors, edges = set(), list(harnesses), set(), set(), {}
    while todo:
        source = todo.pop()
        if source in scripts or source not in tree.files:
            continue
        scripts.add(source)
        lines = [line for line in tree.read(source).splitlines() if not line.lstrip().startswith('#')]
        body = '\n'.join(lines)
        calls = list(VARIANT_CALL.finditer(body))
        builder_calls = VARIANT_BUILDER_CALL.findall(body)
        if calls or builder_calls:
            selectors.add(source)
        for match in calls:
            argument = match.group('arg').strip('"\'')
            if argument in ('$VARIANT', '${VARIANT}'):
                choices = set(re.findall(r'\bVARIANT=([A-Za-z][\w-]*)', body))
                if not choices:
                    raise ValueError(f'{source}: unresolved kernel variant variable')
                wanted.update(choices)
            elif argument.startswith('$'):
                raise ValueError(f'{source}: unresolved kernel variant argument {argument}')
            else:
                wanted.add(argument)
        wanted.update(builder_calls)
        edges[source] = {ref for ref in TEST_SCRIPT_REF.findall(body) if ref in tree.files}
        todo.extend(edges[source])
    selector_inputs = set(selectors)
    while True:
        parents = {source for source, refs in edges.items() if refs & selector_inputs}
        if parents <= selector_inputs:
            break
        selector_inputs.update(parents)
    rules = {}
    for number, line in enumerate(tree.read(registry).splitlines(), 1):
        words = line.split('#', 1)[0].split()
        if not words:
            continue
        if len(words) < 2 or words[0] in rules:
            raise ValueError(f'{registry}:{number}: invalid or duplicate variant')
        rules[words[0]] = words[1:]
    found, builders = {registry}, set()
    for name in sorted(wanted):
        if name not in rules:
            raise ValueError(f'{registry}: harness selects unknown variant {name}')
        if 'kernel/configs/way-dev.config' not in tree.files:
            raise ValueError(f'{registry}: missing base fragment kernel/configs/way-dev.config')
        found.add('kernel/configs/way-dev.config')
        for word in rules[name]:
            if word.startswith('@'):
                path = word[1:]
                builders.add(path)
            elif word.startswith('+'):
                path = word[1:]
                children = tree.children(path)
                if not children:
                    raise ValueError(f'{registry}: {name} has empty module folder {path}')
                found.update(children)
                continue
            else:
                path = word
            if path not in tree.files:
                raise ValueError(f'{registry}: {name} has missing input {path}')
            found.add(path)
    return found | selector_inputs, builders


def references(tree, source):
    """Static repository path references in a file reached from a runner."""
    path = Path(source)
    source_text = tree.read(source)
    if path.suffix not in SCRIPT_SUFFIXES and path.name not in SCRIPT_NAMES and not source_text.startswith('#!'):
        return []
    # The host copies these bytes into the guest; their guest-runtime paths are not
    # paths the host runner opens from this checkout.
    if source.startswith(('tools/guest/', 'tools/instance/guest/', 'tools/instance/debian/seed/')) or source == 'tools/release/guest-step.sh':
        return []
    found = []
    hidden = set()
    import_dirs = set()
    if path.suffix == '.py':
        try:
            parsed = ast.parse(source_text, filename=source)
        except SyntaxError as error:
            return [(error.lineno or 0, source, None)]
        for node in ast.walk(parsed):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
                first = node.body[0]
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                    hidden.update(range(first.lineno, first.end_lineno + 1))
        for line in source_text.splitlines():
            if 'sys.path.insert(' in line or 'sys.path.append(' in line:
                for match in PY_PARENT_FILE.finditer(line):
                    import_dirs.add(os.path.normpath(f'{path.parent}/{match.group(1)}'))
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
                    for folder in import_dirs:
                        candidate = f"{folder}/{alias.name.replace('.', '/')}.py"
                        if candidate in tree.files:
                            found.append((node.lineno, candidate, (candidate,)))
    for number, original in enumerate(source_text.splitlines(), 1):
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
        direct = []
        for match in PATH_REF.finditer(line):
            raw = match.group().rstrip('}')
            if match.group('alias'):
                alias = match.group('alias').strip('${}')
                base = 'tools' if alias == 'RUN_TOOLS' else str(path.parent)
                relative = f"{base}/{match.group('local').rstrip('}')}"
            else:
                variable = (match.group('var') or '').strip('${}').split(':', 1)[0]
                if variable and variable not in ('WL', 'root'):
                    found.append((number, raw, None))
                    continue
                relative = f"{match.group('root')}/{match.group('tail').rstrip('}')}"
            if source == 'tools/instance/base.sh' and relative.startswith('tools/instance/debian/'):
                relative = 'tools/instance/debian'
            # HERE and RUN_TOOLS establish aliases; they do not read the whole directory.
            if re.match(r'^(?:HERE|RUN_TOOLS)=', line) and relative in ('tools', 'tools/instance'):
                continue
            if relative.endswith('/*') and not any(c in relative for c in ('$', '{', '}')):
                children = tuple(tree.children(relative[:-2]))
                found.append((number, raw, children or None))
            elif any(c in relative for c in ('$', '*', '{', '}')) or '/..' in relative:
                found.append((number, raw, None))
            elif relative in tree.files:
                found.append((number, raw, (relative,)))
                direct.append(raw)
            else:
                children = tree.children(relative)
                found.append((number, raw, tuple(children) if children else None))
                if children:
                    direct.append(raw)
        for match in VARIABLE_REF.finditer(line):
            variable = match.group('braced') or match.group('plain')
            if variable not in KNOWN_VARIABLES and not any(match.group().startswith(x) for x in direct):
                found.append((number, match.group().rstrip('}'), None))
        for match in RELATIVE_REF.finditer(line):
            raw = match.group('path').rstrip('}')
            if any(c in raw for c in ('$', '*', '{', '}')):
                found.append((number, raw, None))
                continue
            relative = os.path.normpath(f'{path.parent}/{raw}')
            if relative == '.' and set(raw) <= {'.', '/'}:
                continue  # Fixed repository-root locator, not a file input.
            target = (relative,) if relative in tree.files else tuple(tree.children(relative))
            found.append((number, raw, target or None))
        for match in SUBSTITUTION.finditer(line):
            body = match.group(1) or match.group(2)
            if body.startswith('command -v '):
                continue  # Installed PATH program lookup, not a checkout file.
            if re.search(r'\b(?:sh|python3|source|cat)\b', body) and not (
                    PATH_REF.search(body) or RELATIVE_REF.search(body) or VARIABLE_REF.search(body)):
                if re.search(r'\b(?:sh|python3|source)\b|\b[\w.-]+\.(?:sh|py|rules|allow)\b', body):
                    found.append((number, match.group(), None))
        if path.suffix == '.py':
            for pattern in (PY_SAME_FILE, PY_PARENT_FILE):
                for match in pattern.finditer(line):
                    if pattern is PY_PARENT_FILE and ('sys.path.insert(' in line or 'sys.path.append(' in line):
                        continue  # Import search folder; the imported modules are resolved above.
                    relative = os.path.normpath(f'{path.parent}/{match.group(1)}')
                    target = (relative,) if relative in tree.files else tuple(tree.children(relative))
                    found.append((number, match.group(), target or None))
            if 'sys.path.insert(' in line or 'sys.path.append(' in line:
                search_root = (re.search(r"ROOT\s*/\s*['\"](?:tools|image|brand)['\"]", line) or
                               'str(HERE)' in line or
                               'Path(__file__).resolve().parent)' in line)
                line_dirs = {os.path.normpath(f'{path.parent}/{match.group(1)}')
                             for match in PY_PARENT_FILE.finditer(line)}
                imported_here = bool(line_dirs) and all(
                    any(resolved and any(target.startswith(folder + '/') for target in resolved)
                        for n, _, resolved in found if n != number)
                    for folder in line_dirs)
                if not search_root and not imported_here and not any(n == number and resolved for n, _, resolved in found):
                    found.append((number, line, None))
            if 'spec_from_file_location(' in line or 'importlib.import_module(' in line:
                if not any(n == number and resolved for n, _, resolved in found):
                    found.append((number, line, None))
    return [(number, raw, resolved) for number, raw, resolved in found
            if (source, raw) not in NON_INPUT_REFS]


def shared_paths(tree):
    """Derived transitive closure and references that need explicit classification."""
    found, scanned, unclassified, todo = set(), set(), set(), list(ENTRY_PATHS)
    harnesses = inventory(tree)
    variant_files, variant_builders = variant_inputs(tree, harnesses)
    found.update(variant_files - set(harnesses))
    todo.extend(variant_builders)
    while todo:
        path = todo.pop()
        if path in scanned:
            continue
        if path not in tree.files:
            unclassified.add((path, 0, path))
            continue
        scanned.add(path)
        found.add(path)
        found.update(tree.siblings(path))
        for line, raw, resolved in references(tree, path):
            if resolved is None:
                unclassified.add((path, line, raw))
            else:
                found.update(resolved)
                # A directory read makes its files inputs. Only a specific file
                # reference runs or sources that file's own dependencies.
                if len(resolved) == 1:
                    todo.extend(resolved)
    return found, unclassified


def declared_paths(tree):
    if MANIFEST not in tree.files:
        return set()
    return {line for line in tree.read(MANIFEST).splitlines() if line and not line.startswith('#')}


def normalise_token(token):
    return BRACED_VARIABLE.sub(lambda match: '$' + match.group(1), token)


def exclusion_matches(raw, pattern):
    raw, pattern = normalise_token(raw), normalise_token(pattern)
    if '..' in raw or '..' in pattern:
        return False
    parts, rule = raw.split('/'), pattern.split('/')
    def segment_matches(part, item):
        expression = ''.join('.*' if char == '*' else '.' if char == '?'
                             else re.escape(char) for char in item)
        return re.fullmatch(expression, part) is not None
    return len(parts) == len(rule) and all(segment_matches(part, item)
                                           for part, item in zip(parts, rule))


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
        pattern = normalise_token(parts[1])
        segments = pattern.split('/')
        if '..' in pattern or any(char in segments[0] for char in '*?'):
            raise ValueError(f'{EXCLUSIONS}:{number}: unsafe exclusion path {parts[1]}')
        if any(char in pattern for char in '*?'):
            variable = segments[0][1:] if segments[0].startswith('$') else ''
            if variable not in RUNTIME_OUTPUT_VARS:
                raise ValueError(f'{EXCLUSIONS}:{number}: wildcard outside runtime output: {parts[1]}')
        key = (parts[0], pattern)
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
    def covered(source, raw):
        return any(source == owner and exclusion_matches(raw, pattern)
                   for owner, pattern in allowed)

    for source, line, raw in sorted(unknown):
        if not covered(source, raw):
            problems.append(f'{source}:{line}: unclassified path-like reference {raw}')
    for source, pattern in sorted(allowed):
        if not any(source == s and exclusion_matches(raw, pattern) for s, _, raw in unknown):
            problems.append(f'{EXCLUSIONS}: stale exclusion {source}: {pattern}')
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
    tip_tree = Tree(repo, tip)
    errors, _ = differences(tip_tree)
    if errors:
        raise ValueError(f'{tip}: TIP rerun mapping check failed:\n' + '\n'.join(errors))
    left, right = mapping(Tree(repo, base)), mapping(tip_tree)
    changed = changed_paths(repo, base, tip)
    touched = changed & (left.keys() | right.keys())
    suites = set().union(*(left.get(path, frozenset()) | right.get(path, frozenset()) for path in touched))
    if touched and not suites:
        raise ValueError(f'{base}..{tip}: runner-touching diff produced no guest suites')
    return sorted(suites)


def write_manifest(repo):
    tree = Tree(repo)
    shared, _ = shared_paths(tree)
    errors, _ = differences(tree, declared_shared=shared)
    if errors:
        raise ValueError('\n'.join(errors))
    header = ('# SPDX-License-Identifier: GPL-3.0-or-later\n'
              '# Checked runner inputs; regenerate with: '
              'python3 -I -B tests/way-tools/runner-reruns.py --write-manifest\n')
    (Path(repo) / MANIFEST).write_text(header + ''.join(f'{path}\n' for path in sorted(shared)))
    return len(shared)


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
        elif argv[0] == '--write-manifest':
            print(f'runner-reruns: wrote {write_manifest(ROOT)} shared paths to {MANIFEST}')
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

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Who may give a boot each scope word that tools/kernel-log.allow excuses records under.

An entry of the allow-list excuses records only in boots that carry its scope words, and the
callers that start boots choose some of those words: a small guest's name (vm:<name>, the name
tools/run-vm.sh is given), an instance's suite (suite:<folder>, the folder its payload is in), a
plain word of WL_INSTANCE_SCOPE (debvm-vm). The callers are the tree's own scripts, run on the
development machine; nothing at run time authenticates them. So who gives which word is held
here, statically, and is visible to review: tests/way-tools/scope-ledger.tsv lists, for every
scope word an entry uses, each tracked file that the checks below see giving it, with its role:
  producer  the file starts the boots that carry the word, as the entry means them
  test      a host test that runs a stand-in or hands the word to the judge as test data
  other     the file has the word's form for another purpose (a folder that is no payload's
            parent, a script it only names), said in the row's reason
A file seen giving a word and not listed for it fails, and so does a row whose file no longer
gives it, a row for a word no entry uses, and a word without a producer.

What counts as giving a word (fail-closed where a form cannot be read; each line that is not a
comment, of every tracked file but the
documents, the allow-list, the ledger and this file, whose planted callers are its controls' data):
  a plain word (no colon)  a line that names WL_INSTANCE_SCOPE, unless every value it gives it is
                           a literal without the word (sh, or Python: a subscript, setdefault, a
                           dict entry, a keyword): any other use could give any word
  vm:<name>[*]             a file that refers to tools/run-vm.sh or vm_boot in any form (a call, a
                           variable holding the runner's path) and has the name as a word,
                           or a prefix of it that it composes a name from (way-hook-$MODE, or a
                           file with a $X-$Y name); a word after vm: is the judge's, not a name
  suite:<folder>           a file that builds or starts an instance payload (run-instance.sh,
                           instance_boot, PAYLOAD=, payload=) and has the folder as a path component
                           (not under tests/ or hosttests/, not under a system folder of a guest)
  <kind>:<word> otherwise  a --scope argument of that kind: the word itself, or the kind followed
                           by an expansion (config:$(basename ...)): the runners' derived words
What it does not see: a name or folder built at run time from parts no file holds as such.
WL_INSTANCE_SCOPE cannot give a derived word: run-instance.sh rewrites its colons
(tests/way-debvm/host-test.sh, 11a).

Self-controls, run each time on a changed copy of the tree's text and ledger: a planted caller of
each kind (WL_INSTANCE_SCOPE=debvm-vm in sh, in os.environ, in an env dict, from a variable;
run-vm.sh way-hook-measure, directly and through a variable holding the runner; a payload in a
way-auditquote folder) fails, a dropped row fails, a stale row fails.

  python3 -I -B tests/way-tools/scope_ledger.py <repository>
Exit status 0 when the ledger holds, 1 when it does not (each problem named).
"""
import re
import subprocess
import sys

LEDGER = 'tests/way-tools/scope-ledger.tsv'
SELF = 'tests/way-tools/scope_ledger.py'  # its planted callers are its controls' data, not callers
ROLES = {'producer', 'test', 'other'}
COMMENT = re.compile(r'^\s*(#|//|/\*|\*)')
# A file that refers to the small-guest runner in any form (a call, a variable holding its path, a
# string): it is taken to start small guests, fail-closed; the name it gives is read below.
BOOT = re.compile(r'run-vm\.sh|\bvm_boot\b')
# WL_INSTANCE_SCOPE given a literal value: in sh (WL_INSTANCE_SCOPE=word, quoted or not) and in
# Python (env['WL_INSTANCE_SCOPE'] = '...', os.environ.setdefault('WL_INSTANCE_SCOPE', '...'),
# {'WL_INSTANCE_SCOPE': '...'}, dict(..., WL_INSTANCE_SCOPE='...')). A line that refers to the
# variable in any other way could give any word: it gives each, fail-closed.
SCOPE_VALUE = re.compile(r'WL_INSTANCE_SCOPE(?:=(?:"([^"$`]*)"' + r"|'([^']*)'" + r'|([^\s"' + r"'" + r'$`;&|)]+)(?=[\s;&|)]|$))'
                         + r'|[' + r"'" + r'"]\s*(?:\]\s*=|:|,)\s*[' + r"'" + r'"]([^' + r"'" + r'"]*)[' + r"'" + r'"]'
                         + r'|\s*=\s*[' + r"'" + r'"]([^' + r"'" + r'"]*)[' + r"'" + r'"])')
NAME = re.compile(r'(?:(?<=:-)|(?<![\w./:-]))(way-[a-z0-9][a-z0-9._-]*?)(-?\$|(?=[^\w.-]|$))')
COMPOSES = re.compile(r'\$\{?\w+\}?-\$')
INSTANCE = re.compile(r'run-instance\.sh|instance_boot\s|PAYLOAD=|payload=')
GUEST_FOLDER = re.compile(r'/(usr|run|etc|var|sys|proc|opt|lib)/')


def allow_words(text):
    return sorted({w for line in text.splitlines() if line.startswith('scope: ')
                   for w in re.split(r'[ &]', line[len('scope: '):]) if w and w != 'all'})


def gives(word, lines):
    """Whether the lines (of one file, comments removed) give the word, by the rules above."""
    kind, colon, name = word.partition(':')
    if not colon:
        token = re.compile(r'(?<![\w.-])' + re.escape(word) + r'(?![\w.-])')
        for line in lines:
            if 'WL_INSTANCE_SCOPE' not in line:
                continue
            values = [next(v for v in m.groups() if v is not None) for m in SCOPE_VALUE.finditer(line)]
            if not values or any(token.search(v) or '$' in v or '`' in v for v in values):
                return True
        return False
    glob = name.endswith('*')
    name = name.rstrip('*')
    if kind == 'vm':
        if not any(BOOT.search(line) for line in lines):
            return False
        composes = any(COMPOSES.search(line) for line in lines)
        for line in lines:
            for m in NAME.finditer(line):
                part, composed = m.group(1), bool(m.group(2)) or composes
                if part == name or (glob and part.startswith(name)) or (composed and name.startswith(part + '-')):
                    return True
        return False
    if kind == 'suite':
        if not any(INSTANCE.search(line) for line in lines):
            return False
        folder = re.compile(r'(?<=/)(?<!tests/)(?<!hosttests/)' + re.escape(name) + r'(?![\w.-])')
        return any(not GUEST_FOLDER.search(line[:m.start()]) for line in lines for m in folder.finditer(line))
    derived = re.compile(r'--scope\'?,?\s*[\'"]?' + re.escape(kind) + r':(' + re.escape(name) + r'(?![\w.-])|\$|\{)')
    return any(derived.search(line) for line in lines)


def read_ledger(text):
    rows, problems = {}, []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith('#'):
            continue
        fields = line.split('\t')
        if len(fields) != 4 or not fields[3].strip():
            problems.append(f'{LEDGER}:{number}: not "word<TAB>file<TAB>role<TAB>reason"')
            continue
        word, path, role, _ = fields
        if role not in ROLES:
            problems.append(f'{LEDGER}:{number}: the role {role} is not one of {sorted(ROLES)}')
        if (word, path) in rows:
            problems.append(f'{LEDGER}:{number}: {word} {path} is listed twice')
        rows[(word, path)] = role
    return rows, problems


def check(texts, allow_text, ledger_text):
    words = allow_words(allow_text)
    rows, problems = read_ledger(ledger_text)
    for word in words:
        for path in sorted(texts):
            if gives(word, texts[path]) and (word, path) not in rows:
                problems.append(f'{path} gives the scope word {word} and is not in {LEDGER}: list it with its role and why, or make it not give the word')
        if not any(w == word and role == 'producer' for (w, _), role in rows.items()):
            problems.append(f'{word}: no producer in {LEDGER}')
    for (word, path), role in sorted(rows.items()):
        if word not in words:
            problems.append(f'{LEDGER}: {word} ({path}) is no scope word of tools/kernel-log.allow: a stale row')
        elif path not in texts:
            problems.append(f'{LEDGER}: {path} ({word}) is not a tracked file')
        elif not gives(word, texts[path]):
            problems.append(f'{LEDGER}: {path} no longer gives {word}: a stale row')
    return problems


def tree_texts(repo):
    names = subprocess.run(['git', '-C', repo, 'ls-files', '-z'], capture_output=True, check=True).stdout.decode().split('\0')
    texts = {}
    for path in names:
        if not path or path.startswith('docs/') or path.endswith('.md') or path in ('tools/kernel-log.allow', LEDGER, SELF):
            continue
        try:
            data = open(f'{repo}/{path}', 'rb').read()
        except (IsADirectoryError, FileNotFoundError):
            continue
        if b'\0' in data:
            continue
        texts[path] = [line for line in data.decode('utf-8', 'replace').splitlines() if not COMMENT.match(line)]
    return texts


def main():
    repo = sys.argv[1] if len(sys.argv) == 2 else sys.exit(__doc__)
    texts = tree_texts(repo)
    allow_text = open(f'{repo}/tools/kernel-log.allow', encoding='utf-8').read()
    ledger_text = open(f'{repo}/{LEDGER}', encoding='utf-8').read()
    problems = check(texts, allow_text, ledger_text)
    for problem in problems:
        print(f'scope-ledger: FAIL {problem}')
    # Self-controls: each change must be found, with the problem it names.
    controls = 0
    planted = {
        'WL_INSTANCE_SCOPE=debvm-vm by another caller': ('debvm-vm', ['WL_INSTANCE_SCOPE=debvm-vm sh tools/instance/run-instance.sh "$p"']),
        'run-vm.sh under the measure mode\'s name by another caller': ('vm:way-hook-measure', ['sh "$WL/tools/run-vm.sh" way-hook-measure']),
        'a payload in a way-auditquote folder by another caller': ('suite:way-auditquote', ['PAYLOAD=$WL/local/tmp/way-auditquote/payload', 'sh tools/instance/run-instance.sh "$PAYLOAD"']),
    }
    planted.update({
        "the review's Python caller (os.environ['WL_INSTANCE_SCOPE'] = 'debvm-vm')": ('debvm-vm', [
            'os.environ["WL_INSTANCE_SCOPE"] = "debvm-vm"',
            "subprocess.run(['sh', 'tools/instance/run-instance.sh', payload], check=True)"]),
        "a Python caller's env dict ({'WL_INSTANCE_SCOPE': 'debvm-vm'})": ('debvm-vm', [
            "env = {**os.environ, 'WL_INSTANCE_SCOPE': 'debvm-vm'}"]),
        'a WL_INSTANCE_SCOPE taken from elsewhere (fail-closed)': ('debvm-vm', [
            'export WL_INSTANCE_SCOPE="$1"']),
        "the review's runner held in a variable (VM_RUNNER=tools/run-vm.sh)": ('vm:way-hook-measure', [
            'VM_RUNNER=tools/run-vm.sh', 'sh "$VM_RUNNER" way-hook-measure']),
    })
    for label, (word, lines) in planted.items():
        found = check({**texts, 'tests/way-planted/run.sh': lines}, allow_text, ledger_text)
        ok = any(p.startswith(f'tests/way-planted/run.sh gives the scope word {word} ') for p in found)
        print(f"scope-ledger: {'ok' if ok else 'FAIL'} control: {label} is found")
        controls += not ok
    rows = [line for line in ledger_text.splitlines() if line.startswith('debvm-vm\ttools/debvm/demonstrate.sh\t')]
    dropped = check(texts, allow_text, ledger_text.replace(rows[0] + '\n', '')) if rows else []
    ok = bool(rows) and any(p.startswith('tools/debvm/demonstrate.sh gives the scope word debvm-vm ') for p in dropped)
    print(f"scope-ledger: {'ok' if ok else 'FAIL'} control: a dropped row (demonstrate.sh, debvm-vm) is found")
    controls += not ok
    stale = check(texts, allow_text, ledger_text + 'debvm-vm\ttools/run-vm.sh\tproducer\ta row its file does not back\n')
    ok = any(p.endswith('tools/run-vm.sh no longer gives debvm-vm: a stale row') for p in stale)
    print(f"scope-ledger: {'ok' if ok else 'FAIL'} control: a stale row is found")
    controls += not ok
    words = allow_words(allow_text)
    status = 1 if problems or controls else 0
    print(f"scope-ledger: {'PASS' if not status else 'FAIL'} ({len(words)} scope words, "
          f"{sum(1 for line in ledger_text.splitlines() if line and not line.startswith('#'))} rows, "
          f"{len(problems)} problems, {controls} controls not found)")
    return status


if __name__ == '__main__':
    sys.exit(main())

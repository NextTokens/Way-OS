#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the hosted CI workflows against decisions 22 and 23.

    python3 -B tools/check-workflows.py [--repo <checkout>]

Reads every tracked-form file under .github/workflows/ (and refuses any under .github/actions/),
parses it with a small reader of the YAML forms this tree uses (block mappings and sequences,
plain and quoted scalars, one-line sequences of plain words, literal blocks; anything else, a
duplicate key or a tab in the indentation is refused, so what passes here reads the same to any
YAML reader), then refuses:

- a job that does not run in a container, a container image that is not Debian 13 from the
  Docker library by digest (docker.io/library/debian:trixie[-<date>][-slim]@sha256:<64 hex>),
  an Ubuntu image, an image from a variable, a service container, or two different images;
- the one exception: the placeholder digest DIGEST-TO-BE-RECORDED while the workflow is
  DORMANT (it runs on workflow_dispatch alone); an active workflow needs the digest;
- a runner label other than a versioned hosted one (ubuntu-YY.MM: the runner's own system is
  infrastructure, decision 23), a reusable workflow, a shell of a step's own;
- an action that is not actions/checkout pinned by a 40-hex commit, or a checkout that keeps
  its credentials; any use of secrets (the word secrets in any value, in any case and form:
  secrets.X, secrets['X'], secrets["X"], toJSON(secrets)), pull_request_target or workflow_run; a permission
  other than read or none;
- a step command that does not go through tools/ci/container.sh (setup first, from the Git-less
  checkout, then own, then run), and a package tool, rustup, sudo or a download tool anywhere
  in a step's command: each shell word is read (shlex), split at = and :, and judged by its last
  path part (/usr/bin/apt-get is apt-get), and a word that holds a command of its own (sh -c,
  bash -c, $(...), backquotes) is read again the same way; a command that does not split into
  words is refused;
- a dormant workflow without its ACTIVATION comment and its one-line `on: [workflow_dispatch]`;
- until activation (while the container digest is the placeholder): any file under
  .github/workflows/ but host.yml, and any trigger but workflow_dispatch (push, pull_request,
  schedule or any other), each named;
- a workflow whose leading comment block does not hold, as one whole line, exactly
  ALLOWED_HEADER (below), or that names allowed actions on any other line, or that uses any
  action but ALLOWED_ACTION: activation adds no action;
- FAIL CLOSED: a step command that is not, by its exact text, setup, own, or run with one of
  RUN_COMMANDS (below); the program and secrets words are a second layer, not the boundary;
- FAIL CLOSED on what could change what a listed command does: an environment other than
  exactly WORKFLOW_ENV (the workflow's) and JOB_ENV (a job's, or none), and any step or
  container environment (BASH_ENV, PATH, ...); defaults other than the exact shell and folder;
  a step working-directory other than the bootstrap checkout's or "."; container volumes or
  options beyond --device /dev/kvm; services, outputs, matrices, conditions, step shells and
  every other key not listed; a ${{ }} expression in any value.

Prints one line per fault and a last line PASS or FAIL; exit 0 or 1 (2 for a usage fault).
"""
import argparse
from pathlib import Path
import re
import shlex
import sys

PLACEHOLDER = 'DIGEST-TO-BE-RECORDED'
IMAGE = re.compile(r'^docker\.io/library/debian:trixie(?:-[0-9]{8})?(?:-slim)?'
                   r'@sha256:(?P<digest>[0-9a-f]{64}|' + PLACEHOLDER + r')$')
RUNNER = re.compile(r'^ubuntu-[0-9]{2}\.[0-9]{2}$')
ACTION = re.compile(r'^(?P<name>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@(?P<ref>[^\s]+)$')
COMMIT = re.compile(r'^[0-9a-f]{40}$')
ALLOWED_ACTIONS = {'actions/checkout'}
ALLOWED_OPTIONS = {'--device /dev/kvm'}
# FAIL CLOSED on everything that can change what a listed command does: only these keys, and
# the environment exactly as below. No step env, no container env or volumes, no services,
# outputs, matrices, conditions, step shells or job defaults; no ${{ }} expression in any value.
TOP_KEYS = {'name', 'on', 'permissions', 'env', 'defaults', 'jobs'}
JOB_KEYS = {'name', 'runs-on', 'timeout-minutes', 'env', 'container', 'steps'}
STEP_KEYS = {'name', 'uses', 'with', 'run', 'working-directory'}
CONTAINER_KEYS = {'image', 'options'}
# The workflow's environment, exactly; a job's is absent or exactly the placeholder Git identity
# the kernel tree's commits need (tools/check-series.sh).
WORKFLOW_ENV = {'WL_CI_CONTAINER': '1', 'PYTHONDONTWRITEBYTECODE': '1'}
JOB_ENV = {'GIT_AUTHOR_NAME': 'waylinux-ci', 'GIT_AUTHOR_EMAIL': 'ci@waylinux.invalid',
           'GIT_COMMITTER_NAME': 'waylinux-ci', 'GIT_COMMITTER_EMAIL': 'ci@waylinux.invalid'}
STEP_DIRECTORIES = {None, '.ci-bootstrap', '.'}
CHECKOUT_DEPTHS = {None, '0'}
TOP_PERMISSIONS = {'contents': 'read'}
SHELL = 'sh -eu {0}'
SETUP = 'sh tools/ci/container.sh setup'
OWN = 'sh tree/tools/ci/container.sh own tree'
RUN = 'sh tools/ci/container.sh run '
BOOTSTRAP = '.ci-bootstrap'
TREE = 'tree'
# Programs no step command may name, judged by a word's last path part: package tools, rustup and
# other toolchain or package fetchers, ways to another identity, download and transfer tools, and
# container tools. A step fetches nothing itself: the checkout action and the tree's own scripts,
# which the tracked source guard counts, do.
FORBIDDEN_PROGRAMS = frozenset({
    'apt', 'apt-get', 'apt-cache', 'apt-key', 'apt-mark', 'aptitude', 'add-apt-repository', 'dpkg',
    'debootstrap', 'mmdebstrap', 'rustup', 'rustup-init', 'cargo', 'pip', 'pip3', 'pipx', 'uv',
    'npm', 'npx', 'gem', 'sudo', 'su', 'doas', 'runuser', 'curl', 'wget', 'aria2c', 'gh', 'nc',
    'ncat', 'docker', 'podman', 'snap', 'brew'})
WORD_PARTS = re.compile(r'[=:]')
# Anywhere in any value, in any case (not in comments): Ubuntu's archives, rustup, every form
# of a secrets reference, the job token and the runner's own variables.
FORBIDDEN_TEXT = re.compile(r'(?i)(rustup|archive\.ubuntu\.com|ubuntu\.com/|launchpad|ppa:|'
                            r'(?<![A-Za-z0-9_])secrets(?![A-Za-z0-9_])|github\.token|\bACTIONS_)')
ACTIVATION_COMMENT = '# ACTIVATION (decision 23)'
# The one action a workflow may use, and the whole header line that must name it, exactly.
ALLOWED_ACTION = 'actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683'
ALLOWED_HEADER = '# ALLOWED ACTIONS (decision 23): ' + ALLOWED_ACTION + ' (v4.2.2)'
# FAIL CLOSED: the only commands a step may run as the checks' account, each by its exact text
# after "sh tools/ci/container.sh run ". Anything else in a run: is refused, whatever it contains;
# the program and secrets words above are a second layer, not the boundary. A command listed
# here that no workflow runs is refused too, so the list holds only what the jobs use.
RUN_COMMANDS = (
    'sh tools/publish-check.sh --history HEAD',
    'python3 -B tests/way-tools/publish_check_test.py',
    'python3 -B tests/way-tools/sanitize_export_test.py',
    'python3 -B tools/check-workflows.py --repo .',
    'python3 -B tests/way-tools/ci_workflow_test.py',
    'python3 -B tools/check-base-sources.py --repo .',
    'python3 -B tools/check-base-sources.py --repo . --strict',
    'python3 -B tests/way-tools/spdx_check.py --repo .',
    'sh tools/fetch-toolroot.sh',
    'python3 -B .claude/hooks/test_guard.py',
    'python3 -B tests/way-diagnose/test.py',
    'python3 -B tests/way-pressure/test.py',
    'python3 -B tests/way-image/audit_check_test.py',
    'python3 -B tests/way-image/probe_contract_test.py',
    'python3 -B tests/way-image/walk_checks_test.py',
    'python3 -B tests/way-redteam3/scan_kernel_logs_test.py',
    'python3 -B tests/way-redteam4/judge-test.py',
    'python3 -B tests/way-redteam5/test_judge.py',
    'python3 -B tests/way-tools/redteam_verdict_test.py',
    'sh -c \'for list in tests/way-redteam*/cases.toml; do python3 -B tools/redteam-verdict.py --cases "$list" --check || exit 1; done\'',
    'sh tests/way-redteam3/judge-test.sh',
    'sh tests/way-ask/units-test.sh',
    'sh tests/way-release/retire-test.sh',
    'sh tests/way-variants/selftest.sh',
    'sh tools/check-series.sh --into linux',
    'sh tests/way-audit/host/names.sh',
    'sh hosttests/way-consent/run.sh',
    'sh hosttests/way-decide/run.sh',
    'sh hosttests/way-engine/run.sh',
    'sh hosttests/way-store/run.sh',
    'sh tests/way-tools/run.sh',
)
ONLY_WORKFLOW = '.github/workflows/host.yml'
DORMANT_LINE = 'on: [workflow_dispatch]'


def programs(command, depth=0):
    """The forbidden programs a shell command names (see FORBIDDEN_PROGRAMS), or None when it
    does not split into words."""
    if depth > 8:
        return None
    lexer = shlex.shlex(command.replace('`', ' ; '), posix=True, punctuation_chars=';&|()<>')
    lexer.whitespace_split = True
    lexer.commenters = ''
    try:
        words = list(lexer)
    except ValueError:
        return None
    found = []
    for word in words:
        for part in WORD_PARTS.split(word.replace('$', ' ')):
            for piece in part.split():
                name = piece.rstrip('/').rsplit('/', 1)[-1]
                if name in FORBIDDEN_PROGRAMS:
                    found.append(name)
        if word != command and re.search(r'[\s;&|()`]', word):
            inner = programs(word, depth + 1)
            if inner is None:
                return None
            found.extend(inner)
    return found


class YamlError(Exception):
    pass


KEY = re.compile(r'''^(?P<key>[A-Za-z_][A-Za-z0-9_.-]*|"[^"\\]*"|'[^']*'):(?:[ ]+(?P<rest>.*))?$''')


def strip_comment(line):
    """The line without a comment: '#' at its start or after a blank, outside quotes."""
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
            continue
        if ch in '"\'' and (i == 0 or line[i - 1] in ' [,:-'):
            quote = ch
        elif ch == '#' and (i == 0 or line[i - 1] in ' \t'):
            return line[:i].rstrip()
    if quote:
        raise YamlError(f'an unclosed quote: {line.strip()!r}')
    return line.rstrip()


def scalar(text, where):
    text = text.strip()
    if not text:
        return None
    first = text[0]
    if first == '[':
        if not text.endswith(']'):
            raise YamlError(f'{where}: a sequence on one line must close on it')
        items = [item.strip() for item in text[1:-1].split(',')]
        if any(not re.fullmatch(r'[A-Za-z0-9_.-]+', item) for item in items):
            raise YamlError(f'{where}: a one-line sequence holds plain words only')
        return items
    if first in '{&*!?%@`|>':
        raise YamlError(f'{where}: a form this reader does not take ({first})')
    if first == "'":
        if not text.endswith("'") or len(text) < 2:
            raise YamlError(f'{where}: an unclosed quote')
        body = text[1:-1]
        if re.search(r"(?<!')'(?!')", body.replace("''", '')):
            raise YamlError(f'{where}: a quote inside a quoted word')
        return body.replace("''", "'")
    if first == '"':
        if not text.endswith('"') or len(text) < 2 or '\\' in text or '"' in text[1:-1]:
            raise YamlError(f'{where}: a double-quoted word with escapes or inner quotes')
        return text[1:-1]
    if ': ' in text or text.endswith(':'):
        raise YamlError(f'{where}: a plain word holding ": "')
    return text


class Reader:
    def __init__(self, text):
        if '\t' in text:
            raise YamlError('a tab character')
        self.lines = text.split('\n')
        self.i = 0

    def peek(self):
        while self.i < len(self.lines):
            raw = self.lines[self.i]
            body = strip_comment(raw)
            if body.strip():
                if body.strip() in ('---', '...'):
                    raise YamlError(f'line {self.i + 1}: a document marker')
                return len(body) - len(body.lstrip(' ')), body.strip()
            self.i += 1
        return None

    def node(self, indent):
        head = self.peek()
        if head is None or head[0] != indent:
            raise YamlError(f'line {self.i + 1}: expected content at indent {indent}')
        if head[1] == '-' or head[1].startswith('- '):
            return self.sequence(indent)
        return self.mapping(indent)

    def value_after(self, indent, rest, where):
        if rest is None or rest == '':
            nxt = self.peek()
            if nxt is not None and nxt[0] > indent:
                return self.node(nxt[0])
            if nxt is not None and nxt[0] == indent and (nxt[1] == '-' or nxt[1].startswith('- ')):
                raise YamlError(f'{where}: a sequence at its key\'s own indent')
            return None
        if rest in ('|', '|-'):
            return self.block(indent, rest == '|-')
        return scalar(rest, where)

    def block(self, indent, strip):
        lines = []
        width = None
        while self.i < len(self.lines):
            raw = self.lines[self.i]
            if raw.strip():
                lead = len(raw) - len(raw.lstrip(' '))
                if lead <= indent:
                    break
                if width is None:
                    width = lead
                if lead < width:
                    raise YamlError(f'line {self.i + 1}: a literal block line less indented than its first')
                lines.append(raw[width:])
            else:
                lines.append('')
            self.i += 1
        while lines and lines[-1] == '':
            lines.pop()
        if not lines:
            raise YamlError(f'line {self.i}: an empty literal block')
        return '\n'.join(lines) + ('' if strip else '\n')

    def mapping(self, indent):
        out = {}
        while True:
            head = self.peek()
            if head is None or head[0] < indent:
                return out
            if head[0] > indent:
                raise YamlError(f'line {self.i + 1}: unexpected indentation')
            if head[1] == '-' or head[1].startswith('- '):
                raise YamlError(f'line {self.i + 1}: a sequence item inside a mapping')
            where = f'line {self.i + 1}'
            match = KEY.match(head[1])
            if not match:
                raise YamlError(f'{where}: not a "key: value" line: {head[1]!r}')
            key = match.group('key').strip('"\'')
            if key in out:
                raise YamlError(f'{where}: the key {key!r} twice')
            self.i += 1
            out[key] = self.value_after(indent, match.group('rest'), where)

    def sequence(self, indent):
        out = []
        while True:
            head = self.peek()
            if head is None or head[0] < indent:
                return out
            if head[0] > indent or not (head[1] == '-' or head[1].startswith('- ')):
                if head[0] == indent:
                    raise YamlError(f'line {self.i + 1}: a mapping key inside a sequence')
                raise YamlError(f'line {self.i + 1}: unexpected indentation')
            item = head[1][1:].lstrip(' ')
            where = f'line {self.i + 1}'
            if not item:
                raise YamlError(f'{where}: an empty sequence item')
            if KEY.match(item):
                # "- key: value": a mapping whose first line is this one, two columns in.
                self.lines[self.i] = ' ' * (indent + 2) + item
                out.append(self.mapping(indent + 2))
            else:
                self.i += 1
                out.append(scalar(item, where))


def parse(text):
    reader = Reader(text)
    head = reader.peek()
    if head is None:
        raise YamlError('an empty workflow')
    if head[0] != 0:
        raise YamlError('the document does not start at column 0')
    data = reader.node(0)
    if reader.peek() is not None:
        raise YamlError(f'line {reader.i + 1}: content after the document')
    if not isinstance(data, dict):
        raise YamlError('the document is not a mapping')
    return data


def values(node):
    if isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from values(value)
    elif isinstance(node, list):
        for item in node:
            yield from values(item)
    elif node is not None:
        yield node


def triggers(on):
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return set(on)
    if isinstance(on, dict):
        return set(on)
    return set()


def check_permissions(perms, where, faults):
    if perms is None:
        return
    if isinstance(perms, str) or not isinstance(perms, dict):
        faults.append(f'{where}: permissions must be a mapping of read or none')
        return
    for key, value in perms.items():
        if value not in ('read', 'none'):
            faults.append(f'{where}: permission {key}: {value} (only read or none)')


def check_workflow(name, text):
    """Faults of one workflow, its images, and whether it is dormant."""
    faults = []
    try:
        data = parse(text)
    except YamlError as error:
        return [f'{name}: does not parse: {error}'], set(), False
    images = set()
    for key in set(data) - TOP_KEYS:
        faults.append(f'{name}: top-level key {key!r} is not taken')
    for value in values(data):
        if isinstance(value, str) and FORBIDDEN_TEXT.search(value):
            faults.append(f'{name}: {FORBIDDEN_TEXT.search(value).group(0)!r} in {value.strip()[:80]!r}')
        if isinstance(value, str) and '${{' in value:
            faults.append(f'{name}: an expression (${{{{ }}}}) in {value.strip()[:80]!r}: none is taken')
    if data.get('env') != WORKFLOW_ENV:
        faults.append(f'{name}: the workflow env must be exactly {WORKFLOW_ENV}')
    if data.get('permissions') != TOP_PERMISSIONS:
        faults.append(f'{name}: the permissions must be exactly {TOP_PERMISSIONS}')
    if data.get('defaults') != {'run': {'shell': SHELL, 'working-directory': TREE}}:
        faults.append(f'{name}: defaults must be exactly run: shell {SHELL!r}, working-directory {TREE}')
    on = triggers(data.get('on'))
    if not on:
        faults.append(f'{name}: no trigger')
    for bad in sorted(on & {'pull_request_target', 'workflow_run'}):
        faults.append(f'{name}: trigger {bad} is not taken')
    dormant = on == {'workflow_dispatch'}
    # The header is the comment block the file starts with; the line must be one of its lines,
    # whole and exact, and no other line of the file may name allowed actions.
    lines_all = text.split('\n')
    header = []
    for line in lines_all:
        if not line.startswith('#'):
            break
        header.append(line)
    if header.count(ALLOWED_HEADER) != 1 or sum('ALLOWED ACTIONS' in line for line in lines_all) != 1:
        faults.append(f'{name}: the header must hold the one whole line {ALLOWED_HEADER!r}, '
                      'and no other line may name allowed actions')
    allowed = ALLOWED_ACTION
    if dormant:
        if text.count(ACTIVATION_COMMENT) != 1:
            faults.append(f'{name}: dormant without its one "{ACTIVATION_COMMENT}" comment')
        if [line for line in text.split('\n') if line.startswith('on:')] != [DORMANT_LINE]:
            faults.append(f'{name}: dormant, but its trigger is not the one line {DORMANT_LINE!r}')
    if 'permissions' not in data:
        faults.append(f'{name}: no top-level permissions')
    check_permissions(data.get('permissions'), name, faults)
    defaults = data.get('defaults') or {}
    run_defaults = defaults.get('run') if isinstance(defaults, dict) else None
    if not isinstance(run_defaults, dict) or run_defaults.get('shell') != SHELL \
            or run_defaults.get('working-directory') != TREE:
        faults.append(f'{name}: defaults.run must be shell {SHELL!r}, working-directory {TREE}')
    jobs = data.get('jobs')
    if not isinstance(jobs, dict) or not jobs:
        return faults + [f'{name}: no jobs'], images, dormant
    for job_name, job in jobs.items():
        where = f'{name}: job {job_name}'
        if not isinstance(job, dict):
            faults.append(f'{where}: not a mapping')
            continue
        for key in set(job) - JOB_KEYS:
            faults.append(f'{where}: key {key!r} is not taken (a reusable workflow, services, ...)')
        check_permissions(job.get('permissions'), where, faults)
        if job.get('env') is not None and job.get('env') != JOB_ENV:
            faults.append(f'{where}: a job env must be absent or exactly {JOB_ENV}')
        if not re.fullmatch(r'[0-9]{1,3}', str(job.get('timeout-minutes', '0'))):
            faults.append(f'{where}: timeout-minutes is not a number')
        runner = job.get('runs-on')
        if not isinstance(runner, str) or not RUNNER.match(runner):
            faults.append(f'{where}: runs-on {runner!r} is not a versioned hosted runner (ubuntu-YY.MM)')
        container = job.get('container')
        if not isinstance(container, dict):
            faults.append(f'{where}: runs outside a container')
        else:
            for key in set(container) - CONTAINER_KEYS:
                faults.append(f'{where}: container key {key!r} is not taken')
            image = container.get('image')
            match = IMAGE.match(image) if isinstance(image, str) else None
            if not isinstance(image, str):
                faults.append(f'{where}: no container image')
            elif 'ubuntu' in image.lower():
                faults.append(f'{where}: an Ubuntu container ({image})')
            elif not match:
                faults.append(f'{where}: image {image!r} is not Debian 13 from the Docker library by digest')
            elif match.group('digest') == PLACEHOLDER and not dormant:
                faults.append(f'{where}: active, but the image digest is not recorded ({image})')
            if isinstance(image, str):
                images.add(image)
            options = container.get('options')
            if options is not None and options not in ALLOWED_OPTIONS:
                faults.append(f'{where}: container options {options!r} are not taken')
        steps = job.get('steps')
        if not isinstance(steps, list) or not steps:
            faults.append(f'{where}: no steps')
            continue
        stage = 'start'  # start -> bootstrap -> setup -> tree -> owned
        for number, step in enumerate(steps, 1):
            here = f'{where}, step {number}'
            if not isinstance(step, dict):
                faults.append(f'{here}: not a mapping')
                continue
            for key in set(step) - STEP_KEYS:
                faults.append(f'{here}: key {key!r} is not taken')
            if ('uses' in step) == ('run' in step):
                faults.append(f'{here}: needs exactly one of uses and run')
                continue
            if 'uses' in step:
                uses = step['uses']
                match = ACTION.match(uses) if isinstance(uses, str) else None
                if not match or match.group('name') not in ALLOWED_ACTIONS:
                    faults.append(f'{here}: action {uses!r} is not taken')
                    continue
                if not COMMIT.match(match.group('ref')):
                    faults.append(f'{here}: action {uses!r} is not pinned by commit')
                elif uses != allowed:
                    faults.append(f'{here}: action {uses!r} is not the one the header allows ({allowed})')
                options = step.get('with') or {}
                if not isinstance(options, dict) or options.get('persist-credentials') != 'false':
                    faults.append(f'{here}: a checkout must not keep its credentials')
                    options = options if isinstance(options, dict) else {}
                for key in set(options) - {'path', 'persist-credentials', 'fetch-depth'}:
                    faults.append(f'{here}: checkout option {key!r} is not taken')
                if options.get('fetch-depth') not in CHECKOUT_DEPTHS:
                    faults.append(f'{here}: checkout fetch-depth {options.get("fetch-depth")!r} is not taken')
                if 'working-directory' in step:
                    faults.append(f'{here}: a checkout with a working-directory')
                path = options.get('path')
                if stage == 'start' and path == BOOTSTRAP:
                    stage = 'bootstrap'
                elif stage == 'setup' and path == TREE:
                    stage = 'tree'
                else:
                    faults.append(f'{here}: checkout to {path!r} out of order '
                                  f'(first {BOOTSTRAP}, then after setup {TREE})')
                continue
            run = step['run']
            if not isinstance(run, str):
                faults.append(f'{here}: run is not text')
                continue
            directory = step.get('working-directory')
            if directory not in STEP_DIRECTORIES:
                faults.append(f'{here}: working-directory {directory!r} is not taken')
            lines = [line.strip() for line in run.split('\n') if line.strip()]
            for line in lines:
                if line.endswith('\\'):
                    faults.append(f'{here}: a continued line')
                if line == SETUP:
                    if stage != 'bootstrap' or directory != BOOTSTRAP or len(lines) != 1:
                        faults.append(f'{here}: setup must be the only command of the step after the '
                                      f'{BOOTSTRAP} checkout, in {BOOTSTRAP}')
                    else:
                        stage = 'setup'
                elif line == OWN:
                    if stage != 'tree' or directory != '.' or len(lines) != 1:
                        faults.append(f'{here}: own must be the only command of the step after the '
                                      f'{TREE} checkout, in .')
                    else:
                        stage = 'owned'
                elif line.startswith(RUN):
                    if stage != 'owned' or directory is not None:
                        faults.append(f'{here}: a check before the checkout is the account\'s, '
                                      f'or outside {TREE}')
                    if line[len(RUN):] not in RUN_COMMANDS:
                        faults.append(f'{here}: a command the checker does not list (fail closed): '
                                      f'{line[len(RUN):][:80]!r}')
                else:
                    faults.append(f'{here}: a command that does not go through tools/ci/container.sh: '
                                  f'{line[:80]!r}')
                named = programs(line)
                if named is None:
                    faults.append(f'{here}: a command that does not split into shell words: {line[:80]!r}')
                for program in sorted(set(named or [])):
                    faults.append(f'{here}: {program!r} in a step command')
        if stage != 'owned':
            faults.append(f'{where}: never reaches the account\'s checkout (bootstrap, setup, tree, own)')
    if any(image.endswith(PLACEHOLDER) for image in images):
        for trigger in sorted(on - {'workflow_dispatch'}):
            faults.append(f'{name}: trigger {trigger} while the container digest is the placeholder '
                          '(workflow_dispatch only until activation)')
    return faults, images, dormant


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--repo', type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args()
    repo = args.repo
    workflows = repo / '.github' / 'workflows'
    faults = []
    if (repo / '.github' / 'actions').exists():
        faults.append('.github/actions: local actions are not taken')
    files = sorted(p for p in workflows.iterdir() if p.is_file()) if workflows.is_dir() else []
    if not files:
        faults.append('.github/workflows: no workflow')
    images = set()
    dormant_names = []
    jobs = 0
    for path in files:
        name = path.relative_to(repo).as_posix()
        if path.suffix not in ('.yml', '.yaml'):
            faults.append(f'{name}: not a .yml or .yaml file')
            continue
        text = path.read_text(encoding='utf-8')
        found, used, dormant = check_workflow(name, text)
        faults.extend(found)
        images |= used
        if dormant:
            dormant_names.append(name)
        try:
            jobs += len(parse(text).get('jobs') or {})
        except YamlError:
            pass
    if len(images) > 1:
        faults.append(f'more than one container image: {", ".join(sorted(images))}')
    names = [path.relative_to(repo).as_posix() for path in files]
    used = set()
    for path in files:
        try:
            jobs_of = parse(path.read_text(encoding='utf-8')).get('jobs') or {}
        except (YamlError, UnicodeDecodeError):
            continue
        for job in (jobs_of.values() if isinstance(jobs_of, dict) else []):
            for step in (job.get('steps') or []) if isinstance(job, dict) else []:
                run = step.get('run') if isinstance(step, dict) else None
                if isinstance(run, str):
                    used |= {line.strip()[len(RUN):] for line in run.split('\n') if line.strip().startswith(RUN)}
    for command in RUN_COMMANDS:
        if command not in used:
            faults.append(f'tools/check-workflows.py: the listed command {command!r} is run by no workflow')
    if ONLY_WORKFLOW not in names or any(image.endswith(PLACEHOLDER) for image in images):
        for name in names:
            if name != ONLY_WORKFLOW:
                faults.append(f'{name}: until activation the only workflow is {ONLY_WORKFLOW}')
    for fault in faults:
        print(f'check-workflows: {fault}')
    state = (f'DORMANT ({", ".join(dormant_names)}: workflow_dispatch only)' if dormant_names
             else 'ACTIVE')
    digest = 'none'
    if len(images) == 1:
        image = next(iter(images))
        digest = ('NOT RECORDED (allowed only while dormant)' if image.endswith(PLACEHOLDER)
                  else image.split('@', 1)[1])
    verdict = 'FAIL' if faults else 'PASS'
    print(f'check-workflows: {verdict}: {len(files)} workflows, {jobs} jobs; {state}; '
          f'container digest {digest}')
    return 1 if faults else 0


if __name__ == '__main__':
    sys.exit(main())

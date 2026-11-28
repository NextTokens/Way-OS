# SPDX-License-Identifier: GPL-3.0-or-later
"""The rules of tools/debvm/packages.list and tools/debvm/steps.tsv (tests/way-debvm/host-test.sh).

packages.list: each line is <package> <word> <file>...; the package name is a Debian name; each
file exists in the tree and names the word as a word of its own; no package that the default path
takes from the tool root or the builder guest (or that would hide a defect of it) is listed.
steps.tsv: each line is <name><TAB><command>; names are unique; a command never names
WL_KERNEL_BUILDER or WL_KERNEL_TOOLCHAIN; its assignments (wherever its prefixes put them: leading,
after env and its options, export or flock) are the three approved ones (WL_KERNEL_OFFLINE,
WAY_SECUREBOOT_MODE, WL_TOOLS_TEST_SCRATCH) or one a document gives as part of a command, whole and
text for text (`<NAME>=<value>` in docs/interfaces/*.md, a tests/**/README.md or a test script's
usage header); every `sh <path>` and `python3 <path>` it runs from the checkout, after those
prefixes, is a tracked file. The order: no step uses what a later step makes (ORDER, below): the
instance base disk (tools/instance/prepare.sh) before any step that builds a kernel or boots a
guest; a layer (WL_INSTANCE_COMMIT=<name>) before a step that boots on it (WL_INSTANCE_BASE=<name>);
an image (image/build.sh, image/secureboot/build.sh, services/agentic/image.sh) before a step that
names its output folder or the variable that names it (WL_IMAGE_OUT, WL_SECUREBOOT_OUT,
WL_AGENTIC_IMAGE_OUT); and an image made at an output its step gives the maker (OUTPUTS: WL_IMAGE_OUT=
<folder> and the other output variables of the makers) before a later step that names that folder. A step uses a thing when its command, or the text of a script it runs from
the checkout, of a script that one names, or of any script the step runs however deep (their lines
that are not comments), names it. A step makes what its command makes and what a script it runs,
however deep, makes: a layer such a script keeps (WL_INSTANCE_COMMIT=<name>, or a variable of
that script holding the name), an image maker such a script runs for the default output. A layer
is read as sh writes it (quoted, a variable's default) or as Python passes it (a string). A host
test (HOST_TEST: a *_test.py, *-test.sh or selftest script, which runs stand-ins) uses nothing, and
what it runs is not followed.

    python3 -I -B tests/way-debvm/lists.py <tree> [--mutate <case>]
    python3 -I -B tests/way-debvm/lists.py <tree> --subset <step>[,<step>...]

--subset prints the lines of steps.tsv for the named steps and every step they need, in the list's
order: the steps of a targeted run B (tools/debvm/demonstrate.sh --steps). What a step needs is
what the order rules see it use (needs, below), and what those steps need in turn. A name that is
no step, a name given twice, or no name is refused (status 2), and nothing is printed.

--mutate <case> checks a copy of the lists changed by one fault (the host test expects each to be
refused): no-caller, missing-word, forbidden-package, builder-set, unknown-assignment,
undocumented-value, partial-value, env-assignment, env-ignore, env-double-dash, locked-env,
env-split, env-split-quote, flock-wait, toolchain-set, missing-script, locked-missing-script, duplicate-step,
order-base, order-layer, order-image, order-image-out, order-secureboot, order-agentic, order-script,
order-script-layer.
"""
import functools
import os
import re
import shlex
import sys

# Not in the VM: the tool root or the builder guest supplies them, or installing them would hide a
# default-path defect (a compiler from PATH is one: it is recorded, never installed; so is a QEMU or
# sfdisk of the machine, which tools/toolroot-bin takes from the tool root's [host-run] section).
FORBIDDEN = {'gcc', 'cc', 'clang', 'rustc', 'cargo', 'rustup', 'ovmf', 'swtpm', 'python3-pefile',
             'build-essential', 'curl', 'wget', 'debootstrap', 'mmdebstrap', 'gcc-14',
             'qemu-system-x86', 'qemu-utils', 'fdisk'}
ALLOWED_ASSIGNMENTS = {'WL_KERNEL_OFFLINE', 'WAY_SECUREBOOT_MODE', 'WL_TOOLS_TEST_SCRATCH'}
PACKAGE = re.compile(r'[a-z0-9][a-z0-9.+-]+')


def WHOLE(assignment):
    """The assignment as a whole token of a document's text, not the start of a longer value."""
    return re.compile(r'(?<![A-Za-z0-9_$])' + re.escape(assignment) + r"(?=[\s`'\"\\;)|&]|$)")


def packages(tree, text):
    faults = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        if len(fields) < 3:
            faults.append(f'packages.list:{number}: a package, its word and at least one caller')
            continue
        name, word, callers = fields[0], fields[1], fields[2:]
        if not PACKAGE.fullmatch(name):
            faults.append(f'packages.list:{number}: {name} is not a package name')
        if name in FORBIDDEN:
            faults.append(f'packages.list:{number}: {name} is not installed in the VM')
        pattern = re.compile(r'(?<![A-Za-z0-9_-])' + re.escape(word) + r'(?![A-Za-z0-9_-])')
        for caller in callers:
            path = os.path.join(tree, caller)
            if not os.path.isfile(path):
                faults.append(f'packages.list:{number}: {caller} does not exist')
            elif not pattern.search(open(path, encoding='utf-8', errors='replace').read()):
                faults.append(f'packages.list:{number}: {caller} does not name {word}')
    return faults


def documented(tree):
    """The documents' text, where a step's assignments must be found: the interface documents, the
    tests' READMEs (a suite's own document) and the usage of each test script (its leading comment
    block)."""
    names = [os.path.join('docs/interfaces', n) for n in sorted(os.listdir(os.path.join(tree, 'docs/interfaces')))
             if n.endswith('.md')]
    headers = []
    for folder, _, files in sorted(os.walk(os.path.join(tree, 'tests'))):
        if 'README.md' in files:
            names.append(os.path.relpath(os.path.join(folder, 'README.md'), tree))
        # A suite's usage, the leading comment block of its script.
        for name in sorted(files):
            if name.endswith(('.sh', '.py')):
                head = []
                for line in open(os.path.join(folder, name), encoding='utf-8', errors='replace'):
                    if not line.startswith('#'):
                        break
                    head.append(line)
                headers.append(''.join(head))
    return '\n'.join([open(os.path.join(tree, n), encoding='utf-8').read() for n in names] + headers)


def split(text, number, faults):
    """The words of env -S's string as sh splits them; a string sh cannot split is a fault."""
    try:
        return shlex.split(text)
    except ValueError as error:
        faults.append(f'steps.tsv:{number}: env -S {text!r}: {error}')
        return []


def steps(tree, text, tracked):
    faults, names = [], set()
    documents = documented(tree)
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith('#'):
            continue
        if '\t' not in line:
            faults.append(f'steps.tsv:{number}: no tab between name and command')
            continue
        name, command = line.split('\t', 1)
        if not re.fullmatch(r'[a-z0-9][a-z0-9-]*', name):
            faults.append(f'steps.tsv:{number}: {name!r} is not a step name')
        if name in names:
            faults.append(f'steps.tsv:{number}: the step {name} is named twice')
        names.add(name)
        for name in ('WL_KERNEL_BUILDER', 'WL_KERNEL_TOOLCHAIN'):
            if name in command:
                faults.append(f'steps.tsv:{number}: {name}: the demonstration sets no kernel builder or toolchain')
        for part in re.split(r'&&|\|\||;|\|', command):
            try:
                words = shlex.split(part)
            except ValueError as error:
                faults.append(f'steps.tsv:{number}: {error}')
                continue
            # The command's prefixes, in any order and number: assignments; `env` with its options
            # (-i, -, --, -0, -v, -u <name>, -C <folder> and their long forms; -S <string>, whose
            # string is split and read as more of the command) and its assignments; `export`;
            # `flock [-options] <lock>` (-w, --wait, --timeout, -E and --conflict-exit-code take a
            # value). Every assignment among them is checked; what follows is the command.
            while words:
                head = words[0]
                if head in ('env', 'export'):
                    words.pop(0)
                    while words and words[0].startswith('-'):
                        option = words.pop(0)
                        if option.startswith('--split-string='):
                            words = split(option.split('=', 1)[1], number, faults) + words
                        elif option in ('-S', '--split-string') and words:
                            words = split(words.pop(0), number, faults) + words
                        elif option.startswith('-S') and len(option) > 2:
                            words = split(option[2:], number, faults) + words
                        elif option in ('-u', '--unset', '-C', '--chdir') and words:
                            words.pop(0)
                    continue
                if head == 'flock':
                    words.pop(0)
                    while words and words[0].startswith('-'):
                        option = words.pop(0)
                        if option in ('-w', '--wait', '--timeout', '-E', '--conflict-exit-code') and words:
                            words.pop(0)
                    words = words[1:]
                    continue
                if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=.*', head):
                    break
                assignment = words.pop(0)
                variable = assignment.split('=', 1)[0]
                if variable not in ALLOWED_ASSIGNMENTS and not WHOLE(assignment).search(documents):
                    faults.append(f'steps.tsv:{number}: the assignment {assignment} is not one the documents name')
            if len(words) >= 2 and words[0] in ('sh', 'python3'):
                script = next((w for w in words[1:] if not w.startswith('-')), '')
                if script.startswith('/way/payload/'):
                    staged = os.path.join(tree, 'tools/debvm', script[len('/way/payload/'):])
                    if not os.path.isfile(staged):
                        faults.append(f'steps.tsv:{number}: {script} is not a file tools/debvm stages')
                elif script not in tracked:
                    faults.append(f'steps.tsv:{number}: {script} is not a tracked file')
    if not names:
        faults.append('steps.tsv: no step')
    return faults


# What a step makes and how a later step is seen to use it. GUEST: the entry points that build a
# kernel or boot a guest, every one of which needs the instance base disk (the builder guest boots
# on it). IMAGES: the script that makes an image, and the output folder its users name.
BASE_MAKER = 'tools/instance/prepare.sh'
GUEST = re.compile(r'tools/(kernel-variant|build-kernel|build-kernel-guest|run-vm|instance/run-instance)\.sh'
                   r'|image/build\.sh|image/secureboot/build[a-z-]*\.sh|kernel_out ')
IMAGES = {'image/build.sh': ('local/build/way-image-debian', 'WL_IMAGE_OUT'),
          'image/secureboot/build.sh': ('local/build/way-secureboot-debian', 'WL_SECUREBOOT_OUT'),
          'services/agentic/image.sh': ('local/build/way-agentic/image', 'WL_AGENTIC_IMAGE_OUT')}
# A host test by the tree's naming (a *_test.py, a *-test.sh, a selftest.sh or .py): it runs
# stand-ins in a fixture of its own and uses none of what the steps make, though its text names it.
HOST_TEST = re.compile(r'(?:^|/)(?:[A-Za-z0-9_-]+_test\.py|[A-Za-z0-9_-]+-test\.sh|selftest\.(?:sh|py))')
NAMED = re.compile(r'(?<![A-Za-z0-9_.-])((?:tests|hosttests|tools|image|services|desktop)/[A-Za-z0-9_.-]+'
                   r'(?:/[A-Za-z0-9_.-]+)*\.(?:sh|py))')
# A script of the checkout that a script RUNS (or sources): in sh, a line's `sh`, `python3`, `exec` or
# `.` before its path (the path as written, or after one variable such as "$WL/"); in Python, a string
# that is the path alone (`ROOT / 'tools/run-vm.sh'`, `['sh', 'tests/x.sh']`, f'{ROOT}/tools/x.sh').
SCRIPT_PATH = r'((?:tests|hosttests|tools|image|services|desktop)/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.(?:sh|py))'
RUN_SH = re.compile(r'(?:^|[\s;&|(`])(?:sh|python3|exec|\.)\s+(?:-[A-Za-z]+\s+)*["\']?'
                    r'(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?/|\./)?' + SCRIPT_PATH + r'(?![A-Za-z0-9_./-])')
RUN_PY = re.compile(r'[\'"](?:\{[^}\'"]*\}/)?' + SCRIPT_PATH + r'[\'"]')
# A layer, as a command or a script gives it: `WL_INSTANCE_<KEY>=<name>` (quoted or not, or as the
# default of a variable: "${WL_PROMPT_LAYER_FROM:-way-prompt-cage}", ${WL_INSTANCE_BASE:-base}) or
# a variable of that script that holds a name (keep=way-prompt ... WL_INSTANCE_COMMIT="$keep"); in
# Python, the key given a string (WL_INSTANCE_BASE='way-prompt', 'WL_INSTANCE_BASE': 'x',
# env['WL_INSTANCE_BASE'] = 'x', env.setdefault('WL_INSTANCE_BASE', 'x'); a comparison with == is
# not one). A value built at run time ("debpin-$n", $NAME-kept) is no name.
NAME_END = r'(?=["\'}\s;)|&`\\]|$)'
SH_LAYER = r'(?<![A-Za-z0-9_])WL_INSTANCE_{key}(?:=|:-)["\']?(?:\$\{[A-Za-z_][A-Za-z0-9_]*:-)?' \
           r'([A-Za-z0-9._-]+|\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\})' + NAME_END
PY_LAYER = r'(?<![A-Za-z0-9_])[\'"]?WL_INSTANCE_{key}[\'"]?\s*(?:\]\s*)?[=:,]\s*[\'"]([A-Za-z0-9._-]+)[\'"]'
SH_VALUE = re.compile(r'^\s*(?:export\s+|local\s+|readonly\s+)?([A-Za-z_][A-Za-z0-9_]*)=["\']?([A-Za-z0-9._-]+)["\']?\s*(?:;|$)',
                      re.M)


def scripts(command):
    """The files a command runs from the checkout by sh or python3, after its prefixes."""
    found = []
    for part in re.split(r'&&|\|\||;|\|', command):
        try:
            words = shlex.split(part)
        except ValueError:
            continue
        while words and (words[0] in ('env', 'export', 'flock', 'mkdir') or
                         re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=.*', words[0]) or words[0].startswith('-')):
            head = words.pop(0)
            if head == 'flock':
                while words and words[0].startswith('-'):
                    words.pop(0)
                words = words[1:]
        if len(words) >= 2 and words[0] in ('sh', 'python3'):
            script = next((w for w in words[1:] if not w.startswith('-')), '')
            if script and not script.startswith('/'):
                found.append(script)
    return found


@functools.lru_cache(maxsize=None)
def lines_of(tree, script):
    """The lines of a script that are not comments (read once: every step's reading shares them)."""
    try:
        with open(os.path.join(tree, script), encoding='utf-8', errors='replace') as handle:
            return tuple(line for line in handle if not line.lstrip().startswith('#'))
    except OSError:
        return ()


def runs(tree, script):
    """The scripts of the checkout that a script runs or sources (RUN_SH, RUN_PY), in its own lines."""
    text = ''.join(lines_of(tree, script))
    found = RUN_PY.findall(text) if script.endswith('.py') else RUN_SH.findall(text)
    return [name for name in dict.fromkeys(found) if name != script and os.path.isfile(os.path.join(tree, name))]


@functools.lru_cache(maxsize=None)
def executed(tree, command):
    """Every script a step runs: those of its command, and every one those run, however deep; not
    into a host test (HOST_TEST), which runs stand-ins of what it names."""
    seen = list(dict.fromkeys(scripts(command)))
    frontier = [script for script in seen if not HOST_TEST.search(script)]
    while frontier:
        found = []
        for script in frontier:
            for name in runs(tree, script):
                if HOST_TEST.search(name):
                    continue
                if name not in seen:
                    seen.append(name)
                    found.append(name)
        frontier = found
    return tuple(seen)


def text_of(tree, command):
    """The command, the lines that are not comments of every script it runs, and those of every
    script of the checkout that such a script names (one level more: a runner and its walk), and
    those of every script that the step runs however deep (executed)."""
    parts, seen = [command], set()
    for script in scripts(command):
        own = lines_of(tree, script)
        parts.extend(own)
        seen.add(script)
        for named in sorted(set(NAMED.findall(''.join(own))) - seen):
            seen.add(named)
            parts.extend(lines_of(tree, named))
    for script in executed(tree, command):
        if script not in seen:
            seen.add(script)
            parts.extend(lines_of(tree, script))
    return '\n'.join(parts), sorted(seen)


@functools.lru_cache(maxsize=None)
def text(tree, script):
    return ''.join(lines_of(tree, script))


@functools.lru_cache(maxsize=None)
def script_layers(tree, key, script):
    """The layers (WL_INSTANCE_<key>) one script names, its variables resolved (SH_VALUE)."""
    body = text(tree, script)
    if script.endswith('.py'):
        return tuple(re.findall(PY_LAYER.replace('{key}', key), body))
    values, found = {}, []
    for variable, value in SH_VALUE.findall(body):
        values.setdefault(variable, []).append(value)
    for value in re.findall(SH_LAYER.replace('{key}', key), body):
        found.extend(values.get(value.strip('${}'), []) if value.startswith('$') else [value])
    return tuple(found)


def layers(tree, key, command, files):
    """The layers (WL_INSTANCE_<key>: COMMIT made, BASE booted on) the command and the files name."""
    found = [value for value in re.findall(SH_LAYER.replace('{key}', key), command) if not value.startswith('$')]
    for script in files:
        found.extend(script_layers(tree, key, script))
    return list(dict.fromkeys(found))


@functools.lru_cache(maxsize=None)
def default_makers(tree, script):
    """The image makers (IMAGES) a shell script runs for the default output: on a line that does
    not stage only, the script naming the maker's variable nowhere (a maker given another output
    is not the default image)."""
    if script.endswith('.py'):
        return frozenset()
    body = text(tree, script)
    makers = set()
    for maker, (_, variable) in IMAGES.items():
        if script == maker or re.search(r'(?<![A-Za-z0-9_])' + variable + r'(?![A-Za-z0-9_])', body):
            continue
        if any(maker in RUN_SH.findall(line) and '--stage-only' not in line for line in body.splitlines()):
            makers.add(maker)
    return frozenset(makers)


def images_made(tree, command, run):
    """The images a step makes: a maker (IMAGES) its command runs without naming the maker's
    variable, or one a script it runs runs for the default output (default_makers)."""
    made = []
    for maker, (folder, variable) in IMAGES.items():
        if maker in scripts(command) and variable + '=' not in command:
            made.append(folder)
        elif any(maker in default_makers(tree, script) for script in run):
            made.append(folder)
    return made


# The variables through which a step's command gives an image maker another output (OUTPUTS):
# the maker then makes that folder, and a later step that names the folder uses it.
OUTPUTS = {'image/build.sh': ('WL_IMAGE_OUT', 'WL_IMAGE_SCRATCH'),
           'image/secureboot/build.sh': ('WL_SECUREBOOT_OUT', 'WL_SECUREBOOT_SCRATCH'),
           'services/agentic/image.sh': ('WL_AGENTIC_IMAGE_OUT', 'WL_AGENTIC_IMAGE_SCRATCH', 'WL_AGENTIC_OUT',
                                         'WL_AGENTIC_SCRATCH')}
ASSIGNED = re.compile(r'(?<![A-Za-z0-9_$])([A-Z][A-Z0-9_]*)=(?:"([^"]*)"|\'([^\']*)\'|([^\s;&|]+))')


def outputs_made(command):
    """The folders a step's command gives an image maker it runs as its output (OUTPUTS), each
    relative to the checkout ($PWD/ and the like taken off)."""
    made = []
    for maker, variables in OUTPUTS.items():
        if maker not in scripts(command):
            continue
        for variable, *values in ASSIGNED.findall(command):
            value = next((v for v in values if v), '')
            if variable in variables and value:
                folder = re.sub(r'^(?:"?\$\{?PWD\}?"?|\.)/', '', value).rstrip('/')
                if folder and not folder.startswith('$'):
                    made.append(folder)
    return list(dict.fromkeys(made))


def order(tree, text):
    """Each fault: a step that uses what only a later step makes (or what no step makes before it).
    A step makes a layer that its command, or a script it runs however deep, keeps
    (WL_INSTANCE_COMMIT), and an image as images_made says; it uses a layer that its command or a
    script it runs or names boots on (WL_INSTANCE_BASE), and an image whose folder or variable they
    name; and a folder a step gives an image maker as its output (outputs_made), which a later step
    uses when it names it. What a step makes itself it may use."""
    faults, rows = [], []
    for number, line in enumerate(text.splitlines(), 1):
        if line.strip() and not line.startswith('#') and '\t' in line:
            name, command = line.split('\t', 1)
            body, files = text_of(tree, command)
            run = executed(tree, command)
            rows.append((number, name, command, body, scripts(command), files,
                         layers(tree, 'COMMIT', command, run), images_made(tree, command, run), outputs_made(command)))
    base_at = next((i for i, row in enumerate(rows) if BASE_MAKER in row[4]), None)
    made = {}
    outputs = {folder for row in rows for folder in row[8]}
    for i, (number, name, command, body, run, files, own_layers, own_images, own_outputs) in enumerate(rows):
        if run and all(HOST_TEST.fullmatch(script) or HOST_TEST.search(script) for script in run):
            continue
        if BASE_MAKER not in run and GUEST.search(body) and (base_at is None or i < base_at):
            faults.append(f'steps.tsv:{number}: {name} builds a kernel or boots a guest before the instance '
                          f'base disk is made ({BASE_MAKER}' + (f', the step {rows[base_at][1]})' if base_at is not None else ')'))
        for layer in layers(tree, 'BASE', command, files):
            if layer in made or layer in own_layers:
                continue
            later = next((r[1] for r in rows[i + 1:] if layer in r[6]), None)
            if later:
                faults.append(f'steps.tsv:{number}: {name} boots on the layer {layer}, which the later step {later} makes')
        for layer in own_layers:
            made.setdefault(layer, name)
        for maker, (folder, variable) in IMAGES.items():
            if folder in own_images:
                made.setdefault(folder, name)
            elif (folder in body or re.search(r'(?<![A-Za-z0-9_])' + variable + r'(?![A-Za-z0-9_])', body)) \
                    and folder not in made:
                later = next((r[1] for r in rows[i + 1:] if folder in r[7]), None)
                if later:
                    faults.append(f'steps.tsv:{number}: {name} uses {folder}, which the later step {later} makes')
        for folder in own_outputs:
            made.setdefault(folder, name)
        for folder in sorted(outputs - set(own_outputs)):
            if folder in body and folder not in made:
                later = next((r[1] for r in rows[i + 1:] if folder in r[8]), None)
                if later:
                    faults.append(f'steps.tsv:{number}: {name} uses {folder}, which the later step {later} makes')
    return faults


# needs: the two fetches every other step starts from (FETCHES), the scripts of a suite (SUITE),
# a kernel variant a script asks for by name (VARIANT: `kernel_out <variant>`, or `sh
# tools/kernel-variant.sh <variant>`, the path as written or after one variable), and a command that
# takes the lane itself (LANE: under it tools/kernel-variant.sh builds nothing).
FETCHES = ('toolroot', 'kernel-source')
SUITE = re.compile(r'(?:tests|hosttests)/')
VARIANT = re.compile(r'(?m)(?:^\s*kernel_out\s+|\bsh\s+"?(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?/)?tools/kernel-variant\.sh"?\s+)'
                     r'([a-z][a-z0-9-]*)(?![A-Za-z0-9_-])')
LANE = re.compile(r'(?:^|[\s;&|])flock\s[^;&|]*lane-heavy\.lock')


def needs(tree, stext):
    """[(name, line, the names of the earlier steps it needs)] for each step of steps.tsv, read as
    the order rules read it (order, above). A step needs: the two fetches (FETCHES); unless it is a
    host test, the instance base's maker when it builds a kernel or boots a guest, the first earlier
    maker of each layer it boots on and of each image it uses, at its default output or at an
    output a step gave its maker (outputs_made); every earlier step that runs one of
    the suite scripts it runs (a suite's modes build on each other: a --build before its run, the
    installs before their comparison); and, when it takes the lane itself, the builder of each
    kernel variant its scripts ask for (an earlier step whose own command asks for it outside the
    lane, else the first earlier step outside the lane whose scripts do). It errs toward more
    steps. What the rules cannot see (a variant or a product named at run time) is not found: the
    step then fails with its own message, as it would alone."""
    rows = []
    for line in stext.splitlines():
        if not line.strip() or line.startswith('#') or '\t' not in line:
            continue
        name, command = line.split('\t', 1)
        body, files = text_of(tree, command)
        run = executed(tree, command)
        own = scripts(command)
        host = bool(own) and all(HOST_TEST.search(script) for script in own)
        asked = command + '\n' + ''.join(text(tree, script) for script in run)
        rows.append(dict(name=name, line=line, command=command, body=body, files=files, run=run, own=own,
                         host=host, made=layers(tree, 'COMMIT', command, run), images=images_made(tree, command, run),
                         outputs=outputs_made(command),
                         lane=bool(LANE.search(command)), variants=set() if host else set(VARIANT.findall(asked)),
                         builds=set(VARIANT.findall(command))))
    base = next((row['name'] for row in rows if BASE_MAKER in row['own']), None)
    out = []
    for i, row in enumerate(rows):
        before = rows[:i]
        names = [r['name'] for r in before]
        need = [name for name in FETCHES if name in names]
        suite = {script for script in row['own'] if SUITE.match(script)}
        need += [r['name'] for r in before if suite & set(r['own'])]
        if not row['host']:
            if base in names and GUEST.search(row['body']):
                need.append(base)
            for layer in layers(tree, 'BASE', row['command'], row['files']):
                if layer not in row['made']:
                    need += [r['name'] for r in before if layer in r['made']][:1]
            for folder, variable in IMAGES.values():
                if folder not in row['images'] and (folder in row['body'] or
                                                    re.search(r'(?<![A-Za-z0-9_])' + variable + r'(?![A-Za-z0-9_])', row['body'])):
                    need += [r['name'] for r in before if folder in r['images']][:1]
            for folder in sorted({f for r in before for f in r['outputs']} - set(row['outputs'])):
                if folder in row['body']:
                    need += [r['name'] for r in before if folder in r['outputs']][:1]
            if row['lane']:
                for variant in sorted(row['variants']):
                    outside = [r for r in before if not r['lane']]
                    builder = next((r['name'] for r in outside if variant in r['builds']), None) or \
                        next((r['name'] for r in outside if variant in r['variants']), None)
                    need += [builder] if builder else []
        out.append((row['name'], row['line'], list(dict.fromkeys(need))))
    return out


def subset(tree, stext, wanted):
    """(the lines of the named steps and of every step they need, in the list's order; the names
    that are no step)."""
    steps = needs(tree, stext)
    known = {name: need for name, _, need in steps}
    unknown = [name for name in wanted if name not in known]
    take, todo = set(), [name for name in wanted if name in known]
    while todo:
        name = todo.pop()
        if name not in take:
            take.add(name)
            todo += known[name]
    return [line for name, line, _ in steps if name in take], unknown


def move(stext, name, after):
    """steps.tsv with the step <name> moved to just after the step <after>."""
    lines = stext.splitlines(keepends=True)
    line = next(item for item in lines if item.startswith(name + '\t'))
    lines.remove(line)
    at = next(i for i, item in enumerate(lines) if item.startswith(after + '\t'))
    lines.insert(at + 1, line)
    return ''.join(lines)


def mutate(case, plist, stext):
    if case == 'order-base':
        return plist, move(stext, 'instance-base', 'instance-kernel')
    if case == 'order-layer':
        return plist, move(stext, 'desktop-layer', 'desktop-check')
    if case == 'order-image':
        return plist, move(stext, 'image-build', 'image-walk')
    if case == 'order-secureboot':
        return plist, move(stext, 'secureboot-build', 'secureboot-walk')
    if case == 'order-agentic':
        return plist, move(stext, 'agentic-build', 'agentic-seats')
    if case == 'order-image-out':
        # The review's miss: the second image build, made at an output of its own (WL_IMAGE_OUT=
        # local/build/way-reprobuild), after the comparison that reads it.
        return plist, move(stext, 'reprobuild-image', 'reprobuild')
    if case == 'order-script':
        # A use seen only in the script's text: tests/way-phrase/run.sh names the image's folder.
        return plist, move(stext, 'image-build', 'phrase-run')
    if case == 'order-script-layer':
        # Run B's miss: phrase-run back after brand-run, before the kiosk layer. Its use is two
        # scripts deep (run.sh, unavailable-run.sh, unavailable.py: WL_INSTANCE_BASE='way-prompt'),
        # and the layer is made inside tests/way-prompt/provision-layer.sh (WL_INSTANCE_COMMIT="$keep").
        return plist, move(stext, 'phrase-run', 'brand-run')
    if case == 'no-caller':
        return plist + 'make make tools/no-such-file.sh\n', stext
    if case == 'missing-word':
        return plist + 'gdisk sgdisk tools/run-vm.sh\n', stext
    if case == 'forbidden-package':
        return plist + 'gcc gcc tools/build-kernel.sh\n', stext
    if case == 'builder-set':
        return plist, stext + 'image-again\tWL_KERNEL_BUILDER=guest sh image/build.sh\n'
    if case == 'unknown-assignment':
        return plist, stext + 'image-again\tWL_VM_CPUS=1 sh image/build.sh\n'
    if case == 'undocumented-value':
        return plist, stext + 'image-again\tWL_IMAGE_OUT=$PWD/local/build/elsewhere sh image/build.sh\n'
    if case == 'partial-value':
        return plist, stext + 'image-again\tWL_VM_SECONDS=1 sh image/build.sh\n'
    if case == 'env-assignment':
        return plist, stext + 'image-again\tenv WL_VM_CPUS=1 sh image/build.sh\n'
    if case == 'env-ignore':
        return plist, stext + 'image-again\tenv -i WL_VM_CPUS=1 sh image/build.sh\n'
    if case == 'env-double-dash':
        return plist, stext + 'image-again\tenv -- WL_VM_CPUS=1 sh image/build.sh\n'
    if case == 'locked-env':
        return plist, stext + 'image-again\tflock local/locks/lane-heavy.lock env WL_VM_CPUS=1 sh image/build.sh\n'
    if case == 'env-split':
        return plist, stext + "image-again\tenv -S 'WL_VM_CPUS=1 sh image/no-such-build.sh'\n"
    if case == 'env-split-quote':
        return plist, stext + "image-again\tenv -S 'WL_VM_CPUS=1 \"sh' image/build.sh\n"
    if case == 'flock-wait':
        return plist, stext + 'image-again\tflock -w 10 local/locks/lane-heavy.lock env WL_VM_CPUS=1 sh image/build.sh\n'
    if case == 'toolchain-set':
        return plist, stext + 'image-again\tWL_KERNEL_TOOLCHAIN=debian sh image/build.sh\n'
    if case == 'missing-script':
        return plist, stext + 'image-again\tsh image/no-such-build.sh\n'
    if case == 'locked-missing-script':
        return plist, stext + 'image-again\tflock local/locks/lane-heavy.lock sh image/no-such-build.sh\n'
    if case == 'duplicate-step':
        return plist, stext + 'toolroot\tsh tools/fetch-toolroot.sh\n'
    raise SystemExit(f'lists.py: no case {case}')


def main():
    tree = sys.argv[1]
    plist = open(os.path.join(tree, 'tools/debvm/packages.list'), encoding='utf-8').read()
    stext = open(os.path.join(tree, 'tools/debvm/steps.tsv'), encoding='utf-8').read()
    if len(sys.argv) == 4 and sys.argv[2] == '--subset':
        wanted = sys.argv[3].split(',')
        chosen, unknown = subset(tree, stext, wanted)
        if unknown or '' in wanted or len(set(wanted)) != len(wanted):
            why = f'no step of steps.tsv: {" ".join(unknown)}' if unknown and '' not in wanted else \
                'names of steps, each once, with a comma between them'
            print(f'lists: --subset {sys.argv[3]!r}: {why}', file=sys.stderr)
            return 2
        print('\n'.join(chosen))
        return 0
    if len(sys.argv) == 4 and sys.argv[2] == '--mutate':
        plist, stext = mutate(sys.argv[3], plist, stext)
    elif len(sys.argv) != 2:
        raise SystemExit(__doc__)
    import subprocess
    tracked = set(subprocess.run(['git', '-C', tree, 'ls-files', '-z'], check=True,
                                 capture_output=True).stdout.decode().split('\0'))
    faults = packages(tree, plist) + steps(tree, stext, tracked) + order(tree, stext)
    for fault in faults:
        print(f'lists: {fault}')
    return 1 if faults else 0


if __name__ == '__main__':
    sys.exit(main())

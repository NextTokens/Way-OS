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
prefixes, is a tracked file.

    python3 -I -B tests/way-debvm/lists.py <tree> [--mutate <case>]

--mutate <case> checks a copy of the lists changed by one fault (the host test expects each to be
refused): no-caller, missing-word, forbidden-package, builder-set, unknown-assignment,
undocumented-value, partial-value, env-assignment, env-ignore, env-double-dash, locked-env,
env-split, env-split-quote, flock-wait, toolchain-set, missing-script, locked-missing-script, duplicate-step.
"""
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


def mutate(case, plist, stext):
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
    if len(sys.argv) == 4 and sys.argv[2] == '--mutate':
        plist, stext = mutate(sys.argv[3], plist, stext)
    elif len(sys.argv) != 2:
        raise SystemExit(__doc__)
    import subprocess
    tracked = set(subprocess.run(['git', '-C', tree, 'ls-files', '-z'], check=True,
                                 capture_output=True).stdout.decode().split('\0'))
    faults = packages(tree, plist) + steps(tree, stext, tracked)
    for fault in faults:
        print(f'lists: {fault}')
    return 1 if faults else 0


if __name__ == '__main__':
    sys.exit(main())

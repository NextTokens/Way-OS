#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Every name under which a suite's guest test boots is covered by the entries meant for it.

An entry of tools/kernel-log.allow is scoped by words of what a boot is. Two of those words
depend on how the boot was started: a small guest's name (vm:<name>, tools/run-vm.sh) and an
instance's suite (suite:<folder>, the folder its payload was built in,
tools/instance/run-instance.sh). Some scripts run another suite's guest test again under a
name or in a folder of their own; a message the test provokes on purpose is then excused under
the first word and not under the second, and nothing shows it until a guest runs that script
(wave 13: the decide probe in way-store-decide; the W1 quota kill in suite:w1).

The check finds every script under tests/ and tools/ that names another suite's run.sh,
build.sh or test.sh, and for each one either derives its words or takes what it does from the
table KNOWN below. A script that names another suite and is neither derived nor in the table
fails the check (exit 2), and so does a table row whose script no longer names one. Derived,
without a guest and without a build, on a scratch copy of the tests/ and hosttests/ scripts
with the boot, build, initramfs and kernel-output steps replaced by stubs:
  A. a shell harness with an embedded Python step that rewrites other suites' run.sh copies
     (the regressions.sh of way-store, way-ask and way-decide): its prefix up to the end of
     the step is run in the copy; every later line that runs a script must have one of the
     forms understood ("for entry in <suite>:<mode> ...; do" around sh ".../$unit/run.sh"
     "$mode", or sh ".../<suite>/run.sh" <mode>), or the check fails; the copy and the suite's
     own run.sh are dry-run for that mode with a stub tools/run-vm.sh that records the name it
     is given. Each dry run must exit 0 and record exactly one name.
  B. a Python harness that rewrites other suites' build.sh and boots them with tools/run-vm.sh
     itself (tests/way-redteam5/regressions.py): it is run whole in the copy, its "for <suite>,
     <mode> in ((...))" pairs are read, and it must exit 0 and record one name for each pair.
  C. a shell harness with an embedded Python step that rewrites another suite's build.sh and
     boots the payload with tools/instance/run-instance.sh (tests/way-agentic/w1.sh,
     tests/way-image/services.sh): the payload folder is computed from the suite's build.sh and
     from the rewritten copy, each run only up to its PAYLOAD= line, which gives the suite: and
     payload: words of the two boots.
Then an entry whose vm: words fit a test's own boot name must fit its other names, and one
whose suite: or payload: words fit a payload's own folder must fit its other folders. A table
row of kind instance-rename (a suite's own test run from another folder, not derived) fails
the check while any entry is scoped to that suite's own folder, and a row of kind walk while
any entry is scoped walk:, until the script is derived.

Not checked: an entry wider than the test it is meant for (the check is one-sided); a name
changed through the environment (WL_HOOK_NAME, WL_RT_NAME, WL_RT2_NAME, which keep their
suite's prefix today); a script that starts another suite's test without naming its run.sh,
build.sh or test.sh.

Usage: python3 tests/way-tools/boot-names.py <repository> <scratch folder> [<allow-list>]
Exit status: 0 when every derived word is covered, 1 when one is not (each is named), 2 when a
script cannot be derived or classified (each is named), or the call is wrong.
"""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

# What the scripts that name another suite and are not derived do with it. Each row was read
# in the script itself (wave 13, way-hookoom, review round 1).
KNOWN = {
    'tests/way-agentic/host-regressions.sh': ('host', 'runs the way-services and way-ask host suites with rewritten paths; boots nothing'),
    'tests/way-auditlog/host-regressions.sh': ('host', 'runs the way-services and way-ask host suites with rewritten paths; boots nothing'),
    'tests/way-release/paths.sh': ('host', 'runs tests/way-reprobuild/run.sh, which builds and compares images; boots nothing'),
    'tests/way-tools/walks_test.py': ('host', "the walks' host test; loads tests/way-release/run.py as a module"),
    'tests/way-tools/clean_machine_test.py': ('host', "the clean-machine host test; runs run-vm.sh's swtpm line alone, and tests/way-engine/run.sh in a staged copy whose payload builder is a stub that stops it; boots nothing"),
    'tests/way-tools/initramfs_modes_test.py': ('host', "the initramfs modes' host test; runs tools/mk-initramfs.sh on a made-up kernel output and payload and reads the cpio back; boots nothing"),
    'tests/way-tools/rewrites_test.py': ('host', "the rewrites' host test; runs each harness's rewrite step with its writes discarded; boots nothing"),
    'tests/way-secureboot/firmware.py': ('host', 'the firmware wording the Secure Boot tests match; names tests/way-release/run.py, which imports it; boots nothing'),
    'tests/way-tools/run.sh': ('host', "the judges' host test; names other suites' scripts only in the harnesses it plants in scratch copies"),
    'tests/way-tools/publish_check_test.py': ('host', "the publish check's host test; its \"build.sh\" is a file it plants in a scratch repository; boots nothing"),
    'tests/way-reprobuild/kernel_boot_test.py': ('host', "the boot check's host test; runs tools/instance/boot.sh, console.sh, run-instance.sh, mk-modules.sh, tools/run-vm.sh, tools/mk-initramfs.sh, the image builders and tests/way-tools/{real-warning,hostile,hostile-instance,poweroff-warning,guest-controls,long-record}.sh and tests/way-redteam4/run.sh in a scratch copy of the checkout whose QEMU and builder guest are stand-ins that record their call; boots nothing"),
    'tests/way-reprobuild/kernel_builder_test.py': ('host', "the kernel builder's host test; runs image/build.sh, services/agentic/image.sh, image/secureboot/build-debian.sh, tools/kernel-variant.sh and tests/way-redteam4/build.sh in a scratch copy of the checkout until their kernel step, whose tools/build-kernel-guest.sh is a stand-in that records its call and starts no guest; boots nothing"),
    'tests/way-reprobuild/image_kernel.py': ('host', "the bootstrap kernel's host test; runs tools/instance/prepare.sh and run-instance.sh from a scratch copy of tools/ whose boot.sh, mk-seed.sh and mk-modules.sh are stand-ins, and boot.sh with QEMU replaced by a recorder; boots nothing"),
    'tests/way-tools/compiler_select_test.py': ('host', "the compiler selection's host test; reads other suites' scripts as text and dry-runs the services Makefiles (make -n); boots nothing"),
    'tests/way-tools/scope_ledger.py': ('host', "the scope ledger's check; reads the tree's text for the lines that give a boot its scope words, and plants such lines in copies of that text; boots nothing"),
    'tests/way-tools/toolroot_test.py': ('host', "the tool root's host test; runs copies of hosttests/way-decide/run.sh and hosttests/way-store/run.sh in a scratch repository with a stand-in cargo that prints its toolchain argument and compiles nothing; boots nothing"),
    'tools/check-workflows.py': ('host', "the hosted workflow checker; lists, as text it compares, the exact commands the workflow's jobs run (tests/way-tools/run.sh and the hosttests' run.sh among them); runs none"),
    'tools/sanitize-dryrun.py': ('host', "the export's gated dry run; runs tests/way-tools/run.sh (the host row above) in a checkout of the published tip"),
    'tests/way-agentic/regressions.sh': ('same-names', 'runs unchanged copies of way-lsm, way-audit and way-consent from a stage'),
    'tests/way-auditlog/regressions.sh': ('same-names', 'runs unchanged copies of way-lsm, way-audit and way-consent from a stage'),
    'tests/way-w1/regressions.sh': ('same-names', 'runs unchanged copies of way-lsm, way-audit and way-consent from a stage'),
    'tests/way-image/regressions.sh': ('same-names', 'runs unchanged copies of way-lsm, way-audit and way-consent from a stage'),
    'tests/way-prompt/regressions.sh': ('same-names', 'runs unchanged copies of way-lsm, way-audit and way-consent from a stage'),
    'tests/way-secureboot/regressions.sh': ('same-names', 'runs unchanged copies of way-lsm, way-audit and way-consent from a stage'),
    'tests/way-desktop/regressions.sh': ('same-names', 'runs way-services and way-ask (host suites), then unchanged copies of way-lsm, way-audit and way-consent'),
    'tests/way-redteam/run.sh': ('same-names', 'runs way-lsm normal, way-audit notpm and way-consent normal in place'),
    'tests/way-phrase/run.sh': ('walk', 'runs the way-seats image walk with a scratch folder of its own'),
    'tests/way-secureboot/build-probes.sh': ('signed', 'builds the way-store payload into a signed probe; the walk that boots it scopes it probe:<probe>'),
    'tests/way-release/quote.sh': ('own-test', 'builds the way-auditquote payload and puts its own test.sh in a copy'),
    'tests/way-redteam3/run-audit-lag-cap.sh': ('own-test', 'builds the way-auditquote payload and puts its own test.sh in it'),
    'tests/way-redteam3/run-audit-lag-pending.sh': ('own-test', 'builds the way-auditquote payload and puts its own test.sh in it'),
    'tests/way-redteam3/run-audit-live-race.sh': ('own-test', 'builds the way-auditquote payload and puts its own test.sh in it'),
    'tests/way-redteam3/run-quote-rotation.sh': ('own-test', 'builds the way-auditquote payload and puts its own test.sh in it'),
    'tests/way-auditload/run.py': ('own-test', 'builds the way-prompt payload and puts its own test.sh in it'),
    'tests/way-phrase/unavailable-run.sh': ('own-test', 'builds the way-prompt payload and puts its own test.sh in it'),
    'tests/way-redteam5/run.sh': ('own-test', 'builds the way-sak or way-agentic payload and puts its own test.sh in it'),
    'tests/way-sak/build.sh': ('own-test', 'builds the way-prompt payload and puts its own test.sh in it'),
    'tests/way-seats/system-run.sh': ('own-test', 'copies the way-agentic payload and puts its own test.sh in the copy'),
    'tests/way-sak/regressions.sh': ('instance-rename', 'runs the way-prompt suite with its scratch folder moved', 'way-prompt'),
    'tests/way-prompt/desktop-regression.sh': ('instance-rename', "runs the way-desktop suite from copies in way-prompt's scratch", 'way-desktop'),
    'tests/way-image/control_plant_test.py': ('host', "the image controls' host test; makes a staged builder's test.sh from image/debian/builder.sh in a scratch folder and plants each control's fault in it; boots nothing"),
    'tests/way-debvm/host-test.sh': ('host', "the clean Debian 13 VM's host test; runs copies of tests/way-redteam4/run.sh and tests/way-linkpolicy/drain.sh in a scratch folder with a stand-in tools/kernel-variant.sh that records what it is asked for; boots nothing"),
}

REF = re.compile(r"""tests/((?:[^/\s'"]|'\s*\+\s*\w+\s*\+\s*')+)/(run|build|test)\.(sh|py)|['"](run|build|test)\.sh['"]""")
STEP = re.compile(r"^python3 -[^\n]*<<'PY'\n(.*?)^PY$", re.M | re.S)
SCRIPT_RUN = re.compile(r'\b(sh|exec)\s+"?[^"\s]*\b(run|run-vm|run-instance)\.sh')

STUB_RUN_VM = '#!/bin/sh\nprintf "%s\\n" "$1" >> "$WL_BOOT_NAMES"\nexit 0\n'
STUB_KERNEL_OUT = '''kernel_out() {
    WL_KERNEL_OUT=$WL_BOOT_NAMES_ROOT/local/build/kernel-stub
    mkdir -p "$WL_KERNEL_OUT/drivers/way/engine" "$WL_KERNEL_OUT/drivers/way/decide"
    : > "$WL_KERNEL_OUT/drivers/way/engine/way_engine.ko"
}
kernel_hold() { :; }
kernel_own() { :; }
'''
STUB_EXIT = '#!/bin/sh\nexit 0\n'
# tools/instance/guest-lines.sh, whose boots a run.sh starts: each runs the stub runner with the
# boot's environment, and no console is judged (the dry run asks for the name alone).
STUB_GUEST_LINES = '''instance_boot() {
    instance_payload=$2
    shift 3
    env "$@" sh "$WL/tools/instance/run-instance.sh" "$instance_payload"
    instance_console= instance_results=
}
vm_boot() {
    vm_name=$2
    shift 3
    env "$@" sh "$WL/tools/run-vm.sh" "$vm_name"
    vm_console=
}
'''
# The tool root's selection (tools/toolroot-select.sh), for a script that runs a tool root's
# program by path before its boot (tests/way-engine/run.sh's disassembler): a stub root whose
# objdump lists one empty section.
STUB_TOOLROOT_SELECT = '''toolroot_select() { WL_TOOLROOT_SELECTED=$WL_BOOT_NAMES_ROOT/local/toolroot-stub; }
toolroot_program() { printf '%s\\n' "$WL_TOOLROOT_SELECTED/$1"; }
toolroot_library() { printf '%s\\n' "$WL_TOOLROOT_SELECTED/$1"; }
'''
STUB_OBJDUMP = '#!/bin/sh\nprintf "Disassembly of section .text:\\n"\n'
# A build.sh: prints a payload folder with a test.sh in it (in $WL_TEST_OUT when that is set,
# as tests/way-redteam5/regressions.py asks), and has the WL= line the harnesses rewrite.
STUB_BUILD = '''#!/bin/sh
set -eu
WL=$(cd "$(dirname "$0")/../.." && pwd)
p=${WL_TEST_OUT:-$TMPDIR/stub-payload}
mkdir -p "$p"
: > "$p/test.sh"
echo "$p"
'''


class Underived(Exception):
    pass


def entries(allow):
    """(name, scope words) of each entry, read as tools/judge-log.sh reads the list."""
    found, name, scope = [], None, None
    for line in allow.read_text().splitlines() + ['']:
        if line.startswith('#'):
            continue
        if not line.strip():
            if name is not None:
                found.append((name, (scope or '').split()))
            name, scope = None, None
        elif line.startswith('entry: '):
            name = line[len('entry: '):]
        elif line.startswith('scope: '):
            scope = line[len('scope: '):]
    return found


def fits(word, value):
    """Does the scope word fit the boot's word (tools/judge-log.sh, applies). A word of parts
    joined by & fits when one part does: the others name what the boot is besides that word.
    A word with an empty part fits nothing, as the judge applies it to no boot."""
    if '&' in word:
        parts = word.split('&')
        return all(parts) and any(fits(part, value) for part in parts)
    if word.endswith('*'):
        return value.startswith(word[:-1])
    return word == value


def names(word, prefix):
    """Does the scope word name a boot by this kind of word (vm:, suite:, payload:), in any of
    its parts: base:other&suite:way-w1 is an entry for suite:way-w1 as much as the reverse."""
    return any(part.startswith(prefix) for part in word.split('&'))


def names_another(path):
    """Does the script name another suite's run.sh, build.sh or test.sh."""
    own = path.parts[-2] if 'tests' in path.parts[-3:-2] else None
    for line in path.read_text(errors='replace').splitlines():
        if line.lstrip().startswith('#'):
            continue
        for match in REF.finditer(line):
            if match.group(1) is None or match.group(1) != own:
                return True
    return False


def sandbox(repo, at):
    if at.exists():
        shutil.rmtree(at)
    for folder in ('tests', 'hosttests'):
        for path in (repo / folder).glob('*/*'):
            if path.is_file() and path.suffix in ('.sh', '.py', '.md'):
                copy = at / path.relative_to(repo)
                copy.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, copy)
    tools = at / 'tools'
    (tools / 'instance').mkdir(parents=True)
    (tools / 'run-vm.sh').write_text(STUB_RUN_VM)
    (tools / 'kernel-out.sh').write_text(STUB_KERNEL_OUT)
    (tools / 'instance' / 'guest-lines.sh').write_text(STUB_GUEST_LINES)
    (tools / 'toolroot-select.sh').write_text(STUB_TOOLROOT_SELECT)
    objdump = at / 'local/toolroot-stub/usr/bin/x86_64-linux-gnu-objdump'
    objdump.parent.mkdir(parents=True)
    objdump.write_text(STUB_OBJDUMP)
    objdump.chmod(0o755)
    # The harnesses' rewrites go through tools/rewrite.py. Every build.sh here is a stub, so a
    # rewrite of a copied build.sh cannot match: the stub rewrites and checks nothing. Whether a
    # rewrite matches the real scripts is tests/way-tools/rewrites_test.py's question.
    (tools / 'rewrite.py').write_text(STUB_REWRITE)
    for name in ('mk-initramfs.sh', 'kernel-variant.sh', 'build-kernel.sh', 'instance/run-instance.sh'):
        (tools / name).write_text(STUB_EXIT)
    path = at / 'bin'
    path.mkdir()
    # Rust's tools are stubs too: the real rustc here is the rustup proxy, which must never run
    # with another home (it would fetch a toolchain).
    for name in ('objdump', 'qemu-system-x86_64', 'swtpm', 'cargo', 'rustc', 'rustup', 'systemd-run', 'cc', 'gcc', 'make'):
        (path / name).write_text(STUB_EXIT)
        (path / name).chmod(0o755)
    (at / 'tmp').mkdir()
    for suite in (repo / 'tests').iterdir():
        if suite.is_dir():
            (at / 'local/tmp' / suite.name).mkdir(parents=True, exist_ok=True)
    return at


STUB_REWRITE = """class Rewrites:
    def __init__(self, where):
        pass

    def sub(self, text, old, new, key=None, count=None, required=True):
        return text.replace(old, new)

    def line(self, text, prefix, new, key=None, count=1):
        return '\\n'.join(new if line.startswith(prefix) else line for line in text.splitlines()) + '\\n'

    def check(self):
        pass
"""


def stub_builds(at):
    for path in at.rglob('build.sh'):
        path.write_text(STUB_BUILD)


def base_env(at):
    env = {k: v for k, v in os.environ.items() if not k.startswith(('WL_', 'WAY_'))}
    env.update({
        'PATH': f'{at / "bin"}:{os.environ.get("PATH", "/usr/bin:/bin")}',
        'TMPDIR': str(at / 'tmp'),
        'WL_BOOT_NAMES_ROOT': str(at),
        'WL_BOOT_NAMES': str(at / 'tmp/boot-names'),
        'WL_KERNEL_SRC': str(at / 'linux'),
    })
    return env


def run_prefix(at, rel, text, env, templates):
    """Run the harness up to the end of its Python step in the copy: the environment after it,
    and each template (a path in its own words, such as "$work/way-lsm/run.sh") as it expands there."""
    step = STEP.search(text)
    runner = at / rel.parent / ('.boot-names-prefix-' + rel.name)
    shown = ''.join(f'printf "%s\\n" "{t}" >> "$WL_BOOT_NAMES_PATHS"\n' for t in templates)
    runner.write_text(text[:step.end()] + '\nenv -0 > "$WL_BOOT_NAMES_ENV"\n' + shown)
    paths = at / 'tmp/prefix-paths'
    dump = at / 'tmp/prefix-env'
    done = subprocess.run(['sh', str(runner)], env=dict(env, WL_BOOT_NAMES_ENV=str(dump), WL_BOOT_NAMES_PATHS=str(paths)),
                          cwd=at, capture_output=True, text=True, timeout=120)
    if done.returncode != 0 or not dump.exists():
        raise Underived(f'{rel}: its lines up to the end of its Python step failed in the copy: '
                        f'{done.stderr.strip()[-300:]}')
    after = {}
    for item in dump.read_bytes().split(b'\0'):
        key, sep, value = item.decode(errors='replace').partition('=')
        if sep:
            after[key] = value
    after.update({k: env[k] for k in ('PATH', 'WL_BOOT_NAMES_ROOT', 'WL_BOOT_NAMES')})
    expanded = paths.read_text().splitlines() if paths.exists() else []
    if len(expanded) != len(templates) or not all(expanded):
        raise Underived(f'{rel}: the paths {templates} did not expand in its own context')
    return step, after, [Path(p) for p in expanded]


def dry_run(at, script, mode, env, rel):
    """The one boot name a run.sh gives tools/run-vm.sh for one mode."""
    names = Path(env['WL_BOOT_NAMES'])
    if names.exists():
        names.unlink()
    done = subprocess.run(['sh', str(script), mode], env=env, cwd=at, capture_output=True, text=True, timeout=120)
    got = names.read_text().split() if names.exists() else []
    if done.returncode != 0 or len(got) != 1:
        raise Underived(f'{rel}: the dry run of {script.relative_to(at)} {mode} exited {done.returncode} with '
                        f'names {got}, where exit 0 and one name are required: {done.stderr.strip()[-200:]}')
    return got[0]


CALL_LOOP = re.compile(r'^for entry in ([^;]+); do$')
CALL_BODY = re.compile(r'^\s*sh "([^"]*)/\$unit/run\.sh" "\$mode"(?: > "\$log" 2>&1)?(?: \|\| status=\$\?)?\s*$')
CALL_ONE = re.compile(r'^\s*sh "([^"]*)/(way-[a-z0-9-]+)/run\.sh" ([a-z0-9-]+)\s*$')


def kind_a(at, rel, text, env):
    """Renamed small-guest runs of a shell harness: [(suite, mode, own name, harness name)]."""
    step = STEP.search(text)
    calls, loop = [], None
    for line in text[step.end():].splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        m = CALL_LOOP.match(stripped)
        if m:
            loop = [tuple(w.split(':', 1)) for w in m.group(1).split()]
            continue
        if stripped == 'done':
            loop = None
            continue
        if not SCRIPT_RUN.search(stripped):
            continue
        m = CALL_BODY.match(line)
        if m and loop:
            calls += [(s, mo, m.group(1).replace('$unit', s) + '/' + s + '/run.sh') for s, mo in loop]
            continue
        m = CALL_ONE.match(line)
        if m:
            calls.append((m.group(2), m.group(3), m.group(1) + '/' + m.group(2) + '/run.sh'))
            continue
        raise Underived(f'{rel}: a line that runs a script in a form the check does not understand: {stripped}')
    if not calls:
        raise Underived(f"{rel}: no call of another suite's run.sh is understood")
    _, env, copies = run_prefix(at, rel, text, env, [template for _, _, template in calls])
    stub_builds(at)
    runs = []
    for (suite, mode, template), copy in zip(calls, copies):
        if not copy.is_file():
            raise Underived(f'{rel}: {template} for {suite} is no file in the copy')
        runs.append((suite, mode, dry_run(at, at / 'tests' / suite / 'run.sh', mode, env, rel),
                     dry_run(at, copy, mode, env, rel)))
    return runs


def kind_b(at, rel, text, env):
    """Renamed small-guest runs of a Python harness that boots with tools/run-vm.sh itself, or with
    vm_boot of tools/instance/guest-lines.sh in a shell it starts."""
    boots = text.count('tools/run-vm.sh') + len(re.findall(r'^vm_boot ', text, re.M))
    if boots != 1 or 'run-instance' in text or 'instance_boot' in text:
        raise Underived(f'{rel}: a Python harness must start tools/run-vm.sh (or vm_boot) in one place, and no instance')
    m = re.search(r"^for (\w+), (\w+) in \(((?:\('[a-z0-9-]+', '[a-z0-9-]+'\),? ?)+)\):", text, re.M)
    if not m or "f'tests/way-{" + m.group(1) + "}/build.sh'" not in text:
        raise Underived(f'{rel}: its pairs of suite and mode are not in the one form understood')
    pairs = [('way-' + s, mo) for s, mo in re.findall(r"\('([a-z0-9-]+)', '([a-z0-9-]+)'\)", m.group(3))]
    stub_builds(at)
    work = at / 'local/tmp/boot-names-python'
    work.mkdir(parents=True)
    names = Path(env['WL_BOOT_NAMES'])
    done = subprocess.run([sys.executable, '-I', str(at / rel), str(work)], env=env, cwd=at,
                          capture_output=True, text=True, timeout=120)
    got = names.read_text().split() if names.exists() else []
    if done.returncode != 0 or len(got) != len(pairs):
        raise Underived(f'{rel}: its dry run exited {done.returncode} with names {got} for {len(pairs)} pairs: '
                        f'{done.stderr.strip()[-200:]}')
    return [(s, mo, dry_run(at, at / 'tests' / s / 'run.sh', mo, env, rel), name) for (s, mo), name in zip(pairs, got)]


def payload_words(at, text, place, env):
    """suite: and payload: words of the payload a build.sh makes, from its lines up to PAYLOAD=."""
    lines = text.splitlines()
    upto = [i for i, line in enumerate(lines) if line.startswith('PAYLOAD=')]
    if len(upto) != 1:
        raise Underived(f'{place}: not one PAYLOAD= line')
    runner = place.parent / ('.boot-names-payload-' + place.name)
    # The tool root's selection (. "$WL/env.sh") names compilers, not the payload; a staged copy's
    # root need not hold env.sh, so the selection is left out of the prefix run.
    kept = [line for line in lines[:upto[0] + 1] if not re.fullmatch(r'\s*\.\s+"\$WL/env\.sh"\s*', line)]
    runner.write_text('\n'.join(kept) + '\nprintf "%s\\n" "$PAYLOAD"\n')
    done = subprocess.run(['sh', str(runner)], env=env, cwd=at, capture_output=True, text=True, timeout=60)
    if done.returncode != 0 or not done.stdout.strip():
        raise Underived(f'{place}: its payload folder could not be computed: {done.stderr.strip()[-200:]}')
    payload = Path(done.stdout.strip().splitlines()[-1])
    return 'suite:' + payload.parent.name, 'payload:' + payload.name


def boots_nothing(at, line):
    """A line that runs another suite's run.sh as it is ("$WL/tests/<suite>/run.sh"), where neither
    that script nor any script or Python file it names, at any depth ("$WL/...", "$root/...",
    "$here/..." or "$HERE/..."), starts a runner: it boots no guest, so it gives no boot a name."""
    m = re.search(r'\bsh "\$WL/tests/(way-[a-z0-9-]+)/run\.sh"', line)
    if not m:
        return False
    first = at / 'tests' / m.group(1) / 'run.sh'
    seen, todo = set(), [first]
    while todo:
        script = todo.pop()
        if script in seen or not script.is_file():
            continue
        seen.add(script)
        # Comments boot nothing: only the other lines are read.
        text = '\n'.join(line for line in script.read_text(errors='replace').splitlines()
                         if not line.lstrip().startswith('#'))
        if re.search(r'run-vm\.sh|run-instance\.sh|walk\.py|\b(instance_boot|vm_boot)\b', text):
            return False
        for var, rel in re.findall(r'\$\{?(WL|root|here|HERE)\}?/([\w./-]+\.(?:sh|py))', text):
            todo.append((at if var in ('WL', 'root') else script.parent) / rel)
    return first.is_file()


def kind_c(at, rel, text, env):
    """A rebuilt instance payload: (suite, its own words, the harness's words)."""
    step = STEP.search(text)
    sources = set(re.findall(r'tests/(way-[a-z0-9-]+)/build\.sh', step.group(1)))
    if len(sources) != 1:
        raise Underived(f"{rel}: its Python step must rewrite one suite's build.sh, not {sorted(sources)}")
    suite = sources.pop()
    rest = [line for line in text[step.end():].splitlines() if line.strip() and not line.lstrip().startswith('#')]
    built = [m.group(1) for m in (re.match(r'^payload=\$\(sh "([^"]+)"\)$', line.strip()) for line in rest) if m]
    boots = [line.strip() for line in rest if 'run-instance' in line or re.match(r'\s*instance_boot ', line)]
    if len(built) != 1 or len(boots) != 1 or not (boots[0].startswith('sh "$WL/tools/instance/run-instance.sh" "$payload"')
                                                  or re.match(r'instance_boot [\w-]+ "\$payload" ', boots[0])):
        raise Underived(f'{rel}: it must build one payload with payload=$(sh "...") and boot it once with '
                        f'sh "$WL/tools/instance/run-instance.sh" "$payload" or instance_boot <label> "$payload"')
    for line in rest:
        if SCRIPT_RUN.search(line) and 'run-instance' not in line and not boots_nothing(at, line):
            raise Underived(f'{rel}: a line that runs a script in a form the check does not understand: {line.strip()}')
    _, env, (copy,) = run_prefix(at, rel, text, env, built)
    if not copy.is_file():
        raise Underived(f'{rel}: {built[0]} is no file in the copy')
    theirs = payload_words(at, copy.read_text(), copy, env)
    own_build = at / 'tests' / suite / 'build.sh'
    return suite, payload_words(at, own_build.read_text(), own_build, env), theirs


def kind_of(rel, text):
    if str(rel) in KNOWN:
        return 'table'
    step = STEP.search(text) if rel.suffix == '.sh' else None
    if step and ('run-instance' in text or 'instance_boot' in text) and 'build.sh' in step.group(1) and "'run.sh'" not in step.group(1):
        return 'C'
    if step and ('run.sh' in step.group(1)):
        return 'A'
    if rel.suffix == '.py' and ('tools/run-vm.sh' in text or re.search(r'^vm_boot ', text, re.M)):
        return 'B'
    if step:
        return 'step'
    return 'unknown'


def script_candidates(repo):
    """Scripts that name another suite's run, build or test script."""
    # These inventory programs quote harness paths as data; neither starts a guest.
    inventories = {Path('tests/way-tools/boot-names.py'), Path('tests/way-tools/runner-reruns.py'),
                   Path('tests/way-tools/runner_reruns_test.py')}
    scripts = sorted(p.relative_to(repo) for p in list((repo / 'tests').glob('*/*')) + list((repo / 'tools').rglob('*'))
                     if p.is_file() and p.suffix in ('.sh', '.py'))
    return [p for p in scripts if p not in inventories and names_another(repo / p)]


def cross_suite_harnesses(repo):
    """The booting harnesses in the checked inventory, keyed by their tracked path."""
    found = {}
    for rel in script_candidates(repo):
        kind = kind_of(rel, (repo / rel).read_text())
        if kind == 'table':
            if KNOWN[str(rel)][0] not in ('same-names', 'walk', 'instance-rename', 'signed'):
                continue
        elif kind not in ('A', 'B', 'C'):
            raise Underived(f'{rel}: an unclassified cross-suite script cannot be mapped')
        if rel.parts[:1] != ('tests',) or not rel.parts[1].startswith('way-'):
            raise Underived(f'{rel}: a cross-suite harness must belong to a tests/way-* suite')
        found[str(rel)] = rel.parts[1]
    return found


def main():
    if len(sys.argv) not in (3, 4):
        print('usage: boot-names.py <repository> <scratch folder> [<allow-list>]', file=sys.stderr)
        sys.exit(2)
    repo, scratch = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    allow = Path(sys.argv[3]) if len(sys.argv) == 4 else repo / 'tools/kernel-log.allow'
    if not allow.is_file():
        print(f'boot-names: no allow-list at {allow}', file=sys.stderr)
        sys.exit(2)
    listed = entries(allow)
    candidates = script_candidates(repo)
    problems, gaps, small, instance, tabled = [], [], 0, 0, 0
    for row in sorted(set(KNOWN) - {str(p) for p in candidates}):
        problems.append(f'{row}: a row of the table, but no script there names another suite now; correct the row')
    for rel in candidates:
        text = (repo / rel).read_text()
        kind = kind_of(rel, text)
        try:
            if kind in 'ABC':
                at = sandbox(repo, scratch / rel.parent.name / rel.stem)
                env = base_env(at)
            if kind == 'C':
                suite, own, theirs = kind_c(at, rel, text, env)
                instance += 1
                print(f"boot-names: {rel} rebuilds the {suite} payload: its own words {' '.join(own)}, "
                      f"the harness's {' '.join(theirs)}")
                for entry, words in listed:
                    for i, prefix in ((0, 'suite:'), (1, 'payload:')):
                        mine = [w for w in words if names(w, prefix)]
                        if any(fits(w, own[i]) for w in mine) and not any(fits(w, theirs[i]) for w in mine):
                            gaps.append(f'entry {entry} ({" ".join(words)}) does not apply to {theirs[i]}, the '
                                        f'{prefix[:-1]} word {rel} gives the {suite} payload it is meant for')
            elif kind in 'AB':
                for suite, mode, own, theirs in (kind_a if kind == 'A' else kind_b)(at, rel, text, env):
                    small += 1
                    print(f"boot-names: {rel} runs {suite} {mode}: its own boot {own}, the harness's {theirs}")
                    for entry, words in listed:
                        mine = [w for w in words if names(w, 'vm:')]
                        if any(fits(w, 'vm:' + own) for w in mine) and not any(fits(w, 'vm:' + theirs) for w in mine):
                            gaps.append(f'entry {entry} ({" ".join(words)}) does not apply to vm:{theirs}, the name '
                                        f'{rel} gives the {suite} {mode} test it is meant for')
            elif kind == 'step':
                problems.append(f'{rel}: an embedded Python step that the check does not understand (neither run.sh '
                                f'copies nor one rebuilt payload)')
            elif kind == 'table':
                row = KNOWN[str(rel)]
                tabled += 1
                print(f'boot-names: {rel}: {row[0]} (table): {row[1]}')
                if row[0] == 'own-test' and not re.search(r'(\bcp\b|copy2?\()[^\n]*payload[^\n/]*(/"?|\s*/\s*")test\.sh', text):
                    problems.append(f'{rel}: the table says it puts its own test.sh in the payload, and no such copy is there')
                for entry, words in listed:
                    if row[0] == 'instance-rename' and any(names(w, 'suite:') and fits(w, 'suite:' + row[2]) for w in words):
                        problems.append(f'{rel}: entry {entry} is scoped to suite:{row[2]}, whose test this script runs '
                                        f'from another folder, which the check does not derive')
                    if row[0] == 'walk' and any(names(w, 'walk:') for w in words):
                        problems.append(f"{rel}: entry {entry} is scoped by a walk's name, which this script changes "
                                        f'and the check does not derive')
            else:
                problems.append(f"{rel}: it names another suite's scripts, is not derived and is not in the table")
        except Underived as error:
            problems.append(str(error))
    for text in problems:
        print(f'boot-names: CANNOT DERIVE: {text}', file=sys.stderr)
    for text in gaps:
        print(f'boot-names: {text}', file=sys.stderr)
    print(f'boot-names: {small} renamed small-guest runs and {instance} rebuilt instance payloads derived, '
          f'{tabled} scripts by the table, {len(gaps)} not covered, {len(problems)} not derived')
    if problems or small == 0 or instance == 0:
        sys.exit(2)
    sys.exit(1 if gaps else 0)


if __name__ == '__main__':
    main()

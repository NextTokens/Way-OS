#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test: no tracked test script on the Debian path fetches packages, signs or assembles a UKI on this machine.

Every tracked script under tests/ (shell and Python) is read, except the host unit tests (their
fixtures are signed with throwaway keys and never boot: *_test.*, *-test.*, selftest.*,
fixtures.py) and the scripts that run only inside a guest (their first lines say GUEST ONLY, or
"Runs only as root inside"). A line that calls the package downloader (apt-get or apt, download or source;
an install runs only in a guest, which is refused one elsewhere), the signer (sbsign), the UKI
assembler (ukify, called or named by its path) or the variable store tool (virt-fw-vars) fails the
test, unless it lies in the text of a step the script hands to a builder guest
(tools/release/guest-step-run.sh), or the script is in OUTSTANDING below (the earlier base's marked
regions have left the tree with it: a region marked `<earlier-base>` is no exemption any more), each named with its reason; a listed script with no such
line any more fails too, so the list only shrinks. Comment lines are skipped. And: the refusal
walk (tests/way-secureboot/refusals.sh) fails loudly, with the probe build's own error and a
verdict line, when that build fails; the audit-quote and release-quote walks take their UKIs from
the builder guest's step (tests/way-auditquote/guest-ukis.sh), which keeps the project key on a
tmpfs and removes it before it writes its digests, and whose host side checks digests, signer and
key absence and fails loudly, naming the tool, when this machine lacks one it needs. And the
signer of every module the Secure Boot kernel build checks (image/secureboot/module-signer.sh):
with a PATH that lacks /usr/sbin (an ordinary Debian user's) the machine's modinfo is found there,
an unsigned module reads as unsigned, a file modinfo cannot read and a machine without modinfo
fail loudly and never read as "not signed by the project key" (the earlier form, the control,
did); build-kernel.sh reads signers only through it, ready before the build.
"""
from pathlib import Path
import ast
import re
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DOWNLOAD = re.compile(r'\bapt-get\s+(download|source)\b|\bapt\s+(download|source)\b')
SIGN = re.compile(r"(^|[\s;&|(`$])sbsign(\s|$)|['\"]sbsign['\"]")
UKIFY = re.compile(r"systemd/ukify\b|(^|[\s;&|(`$])ukify\s+build\b|['\"]ukify['\"]")
# The variable store tool, which finalises firmware variables (an enrolment, a revocation).
VARS = re.compile(r"\bvirt-fw-vars\b")
# The kernel tree's module signer, run with a key.
SIGN_FILE = re.compile(r"""sign-file['"]?\s*,?\s*['"]?sha(256|384|512)\b""")
# tools/release/release.py's subcommands that sign or finalise: called by name from a test script.
RELEASE = re.compile(r"(['\"]|\s)(sign-efi|sign-module|sign-model|manifest-create|record-guest-modules|revoke|"
                     r"embed-kernel|sbat-set)(['\"]|\s|$)")
# Host steps on the Debian path that remain, under owner decision 10, until they move into a
# builder guest. Each is reported as OUTSTANDING by name.
OUTSTANDING = {}
# A script that re-runs itself whole in a builder guest on Debian says so in its first lines, and
# its entry hands itself to the guest step (in_builder_guest(), through tools/release/guest_step.py).
WHOLE = 'RUNS IN A BUILDER GUEST ON DEBIAN'
HOST_TEST = re.compile(r'(_test|-test)\.(py|sh)$|(^|/)selftest\.(py|sh)$|(^|/)fixtures\.py$')


def tracked():
    out = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z', 'tests'], capture_output=True, check=True).stdout
    return [name for name in out.decode().split('\0') if name.endswith(('.sh', '.py'))]


def guest_step_call(node):
    """A call guest_step.run(...)."""
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'run'
            and isinstance(node.func.value, ast.Name) and node.func.value.id == 'guest_step')


def guest_lines_python(text):
    """The lines of the string literals the file hands, as the step's text, to a guest_step.run(...)
    call (its third argument, or steps=): a literal there, or a module-level name bound to one."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return set()
    names, lines = set(), set()
    for node in ast.walk(tree):
        if not guest_step_call(node):
            continue
        steps = node.args[2] if len(node.args) >= 3 else next((k.value for k in node.keywords if k.arg == 'steps'), None)
        if isinstance(steps, ast.Name):
            names.add(steps.id)
        elif isinstance(steps, ast.Constant) and isinstance(steps.value, str):
            lines |= set(range(steps.lineno, steps.end_lineno + 1))
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id in names and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)):
            lines |= set(range(node.value.lineno, node.value.end_lineno + 1))
    return lines


HEREDOC = re.compile(r"""^\s*cat\s+>\s*"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?/steps\.sh"\s*<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\2\s*$""")
HANDOFF = re.compile(r"""^\s*(env\s+(\S+=\S+\s+)*)?([A-Z_][A-Z0-9_]*=\S+\s+)*sh\s+("?\$WL"?/)?tools/release/guest-step-run\.sh\s+\S+\s+"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?"\s*$""")


def guest_lines_shell(text):
    """The body lines of the heredocs the file writes to "$<folder>/steps.sh" where a command line of
    the same file (not a comment, not inside a heredoc) hands that folder to
    tools/release/guest-step-run.sh."""
    lines = text.splitlines()
    bodies, code, i = [], [], 0
    while i < len(lines):
        match = HEREDOC.match(lines[i])
        other = re.search(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1\s*$", lines[i])
        if match or other:
            tag = match[3] if match else other[2]
            j = i + 1
            while j < len(lines) and lines[j].strip() != tag:
                j += 1
            if match:
                bodies.append((match[1], set(range(i + 2, j + 1))))
            code.append(lines[i])
            i = j + 1
            continue
        if not lines[i].strip().startswith('#'):
            code.append(lines[i])
        i += 1
    handed = {m[5] for m in (HANDOFF.match(line) for line in code) if m}
    return set().union(*[body for folder, body in bodies if folder in handed])


def whole_python(text):
    """The script's entry hands it whole to a builder guest on Debian: the first statement of its
    __main__ guard is `if <a test of WL_INSTANCE_DIST>: sys.exit(in_builder_guest())`, and
    in_builder_guest calls guest_step.run. Comments are no part of a syntax tree."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return False
    function = next((node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'in_builder_guest'), None)
    if function is None or not any(guest_step_call(node) for node in ast.walk(function)):
        return False
    for node in tree.body:
        if (isinstance(node, ast.If) and isinstance(node.test, ast.Compare) and isinstance(node.test.left, ast.Name)
                and node.test.left.id == '__name__' and node.body):
            first = node.body[0]
            if not (isinstance(first, ast.If) and 'WL_INSTANCE_DIST' in ast.unparse(first.test) and len(first.body) == 1):
                return False
            call = first.body[0].value if isinstance(first.body[0], ast.Expr) else None
            return (isinstance(call, ast.Call) and ast.unparse(call.func) == 'sys.exit' and len(call.args) == 1
                    and isinstance(call.args[0], ast.Call) and ast.unparse(call.args[0].func) == 'in_builder_guest')
    return False


def hits(text, exempt=frozenset()):
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if number in exempt or stripped.startswith('#'):
            continue
        for kind, pattern in (('package download', DOWNLOAD), ('host signing', SIGN), ('host UKI assembly', UKIFY),
                              ('variable store', VARS), ('release signing', RELEASE), ('module signing', SIGN_FILE)):
            if pattern.search(line):
                found.append(f'{number}: {kind}: {stripped[:100]}')
    return found


def scan(files=None):
    faults, seen = [], set()
    for name in (files if files is not None else tracked()):
        path = ROOT / name if files is None else Path(name)
        text = path.read_text(errors='replace')
        rel = name
        if HOST_TEST.search(rel) or 'GUEST ONLY' in text[:400] or 'Runs only as root inside' in text[:400]:
            continue
        if WHOLE in text[:600]:
            if rel.endswith('.py') and whole_python(text):
                continue
            faults.append(f'{rel}: says it runs in a builder guest on Debian but its entry does not hand it to the guest step')
            continue
        exempt = guest_lines_python(text) if rel.endswith('.py') else guest_lines_shell(text)
        found = hits(text, exempt)
        if not found:
            continue
        if rel in OUTSTANDING:
            seen.add(rel)
            continue
        faults += [f'{rel}:{hit}' for hit in found]
    return faults, seen


def main():
    failures = 0

    def check(label, good, detail=''):
        nonlocal failures
        failures += not good
        print(f"host-steps test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail}'))

    faults, seen = scan()
    check('no Debian-path test script fetches packages, signs or assembles a UKI on this machine outside the named list',
          not faults, '; '.join(faults[:5]))
    stale = sorted(set(OUTSTANDING) - seen)
    check('every listed outstanding host step is still there (the list only shrinks)', not stale, ', '.join(stale))
    for line in ('apt-get download systemd-ukify', 'sbsign --key k --cert c --output o i',
                 "subprocess.run(['sbsign', '--key', key])", 'x=$(sbsign --key k)',
                 'python3 "$TOOLS/usr/lib/systemd/ukify" build \\', "command('python3', tr_root / 'usr/lib/systemd/ukify', 'build',",
                 'ukify build --linux=k', "subprocess.run(['ukify', 'build'])"):
        check(f'a script with "{line[:30]}" is found', hits(line + '\n') != [])
    check('a region marked as the earlier base\'s is found (no exemption is left)',
          hits('# <earlier-base>\nsbsign --key k\n# </earlier-base>\n') != [])
    check('a host module signature with sign-file is found',
          hits('"$WL_KERNEL_OUT/scripts/sign-file" sha256 k c m.ko\n') != [] and
          hits("command(KERNEL / 'scripts/sign-file', 'sha256', key, cert, ko)\n") != [])
    check('a release.py signing subcommand called here is found',
          hits("command('python3', ROOT / 'tools/release/release.py', 'sign-efi', keys)\n") != [] and
          hits('python3 tools/release/release.py manifest-create "$K" m f\n') != [])
    import tempfile
    cases = {
        'spoof: a commented <in-guest> region around live Python calls': ('spoof.py',
            '# <in-guest>\nsubprocess.run(["sbsign", "--key", "k"])\n'
            'command("python3", "tools/release/release.py", "sign-efi", keys)\n# </in-guest>\n', True),
        'spoof: a commented <in-guest> region around live shell calls': ('spoof.sh',
            '# <in-guest>\nsbsign --key k --cert c --output o i\nvirt-fw-vars -i v\n# </in-guest>\n', True),
        'spoof: the whole-script marker with a commented-out handoff': ('whole.py',
            '"""RUNS IN A BUILDER GUEST ON DEBIAN"""\n# guest_step.run(x)\n# in_builder_guest()\n'
            'subprocess.run(["sbsign", "--key", "k"])\n', True),
        'spoof: a whole-script entry that works on the host before the handoff': ('late.py',
            '"""RUNS IN A BUILDER GUEST ON DEBIAN"""\ndef in_builder_guest():\n    return guest_step.run("n", f, S, {})\n'
            "if __name__ == '__main__':\n    main()\n    if os.environ.get('WL_INSTANCE_DIST') == 'debian':\n"
            '        sys.exit(in_builder_guest())\n', True),
        'a string the file hands to guest_step.run is exempt': ('real.py',
            "S = r\'\'\'set -eu\nsbsign --key k\nvirt-fw-vars -i v\n\'\'\'\nout = guest_step.run('n', f, S, {})\n", False),
        'a string the file does not hand to guest_step.run is not': ('unhanded.py',
            "S = r\'\'\'set -eu\nsbsign --key k\n\'\'\'\nT = 1\nout = guest_step.run('n', f, T, {})\n", True),
        'a heredoc the file hands to guest-step-run.sh is exempt': ('real.sh',
            'cat > "$step/steps.sh" <<\'STEPS\'\nsbsign --key k\nvirt-fw-vars -i v\nSTEPS\n'
            'sh tools/release/guest-step-run.sh name "$step"\n', False),
        'a heredoc whose folder is handed only in a comment is not': ('commented.sh',
            'cat > "$step/steps.sh" <<\'STEPS\'\nsbsign --key k\nSTEPS\n# sh tools/release/guest-step-run.sh name "$step"\n', True),
        'a heredoc whose folder is handed only inside another heredoc is not': ('nested.sh',
            'cat > "$step/steps.sh" <<\'STEPS\'\nsbsign --key k\nSTEPS\ncat > x <<EOF\n'
            'sh tools/release/guest-step-run.sh name "$step"\nEOF\n', True),
        'a heredoc handed under another folder is not': ('other.sh',
            'cat > "$step/steps.sh" <<\'STEPS\'\nsbsign --key k\nSTEPS\nsh tools/release/guest-step-run.sh name "$other"\n', True),
    }
    with tempfile.TemporaryDirectory(dir=ROOT / 'local/tmp') as folder:
        for label, (name, text, fails) in cases.items():
            path = Path(folder) / name
            path.write_text(text)
            faults, _ = scan([str(path)])
            check(label, bool(faults) == fails, '; '.join(faults) or 'no fault')
    # Run the wrapper in a copy with a variant launcher that records any call. The old wrapper
    # reached that launcher for an unsupported base, creating WL_KERNEL_OUT on its --into path.
    with tempfile.TemporaryDirectory(dir=ROOT / 'local/tmp') as folder:
        copy = Path(folder)
        for sub in ('tools', 'image/secureboot'):
            (copy / sub).mkdir(parents=True)
        (copy / 'image/secureboot/build-kernel.sh').write_text(
            (ROOT / 'image/secureboot/build-kernel.sh').read_text())
        (copy / 'tools/kernel-builder.sh').write_text('kernel_builder() { :; }\n')
        (copy / 'image/secureboot/keys.sh').write_text('secureboot_keys() { :; }\n')
        (copy / 'tools/kernel-variant.sh').write_text(
            '#!/bin/sh\nprintf "%s\\n" called > variant-called\n'
            '[ "$1" = --into ] && mkdir -p "$2"\n')
        for selector, message in (('ubuntu', 'the retired earlier base'),
                                  ('fedora', 'unsupported base fedora; only debian')):
            output = copy / f'fresh-{selector}'
            env = {'PATH': '/usr/bin:/bin', 'HOME': folder, 'WL_INSTANCE_DIST': selector,
                   'WL_KERNEL_OUT': str(output)}
            done = subprocess.run(['sh', str(copy / 'image/secureboot/build-kernel.sh')], env=env,
                                  capture_output=True, text=True, timeout=10)
            check(f'build-kernel.sh refuses {selector} before --into creates WL_KERNEL_OUT',
                  done.returncode == 2 and message in done.stderr and not output.exists() and
                  not (copy / 'variant-called').exists(), f'{done.returncode} {done.stderr[-300:]}')
    check('a host call of the variable store tool is found', hits('python3 "$S/tools/usr/bin/virt-fw-vars" -i v\n') != [])
    check('a comment is not', hits('# sbsign --key k\n') == [])
    check('a name that only mentions the package is not', hits("tools='systemd-ukify systemd-boot-efi'\n") == [])
    # tests/way-secureboot/refusals.sh with a probe build that fails: the walk fails loudly, with
    # the build's own error and a verdict line (a copy with stand-ins, so nothing is built).
    with tempfile.TemporaryDirectory(dir=ROOT / 'local/tmp') as folder:
        copy = Path(folder)
        for sub in ('tests/way-secureboot', 'tools', 'image/secureboot'):
            (copy / sub).mkdir(parents=True)
        (copy / 'tests/way-secureboot/refusals.sh').write_text((ROOT / 'tests/way-secureboot/refusals.sh').read_text())
        (copy / 'tools/kernel-out.sh').write_text('kernel_out() { WL_KERNEL_OUT=/nonexistent; }\n')
        (copy / 'image/secureboot/keys.sh').write_text('secureboot_keys() { :; }\n')
        (copy / 'tests/way-secureboot/build-probes.sh').write_text(
            "echo 'ModuleNotFoundError: the probe stand-in failed' >&2\nexit 1\n")
        (copy / 'tests/way-secureboot/refusals.py').write_text("raise SystemExit('reached the walk')\n")
        env = {'PATH': '/usr/bin:/bin', 'HOME': folder, 'WL_INSTANCE_DIST': 'debian',
               'WL_SECUREBOOT_SCRATCH': str(copy / 'local/tmp/sb'), 'WL_SECUREBOOT_OUT': str(copy / 'local/build/sb')}
        done = subprocess.run(['sh', str(copy / 'tests/way-secureboot/refusals.sh')], env=env,
                              capture_output=True, text=True, timeout=60)
        check('a failed probe build fails the refusal walk loudly with its own error and a verdict line',
              done.returncode == 1 and 'ModuleNotFoundError: the probe stand-in failed' in done.stderr and
              'way-secureboot refusal judge: FAIL the probe build failed' in done.stderr and
              'reached the walk' not in done.stderr, f'{done.returncode} {done.stderr[-300:]}')
    # The audit-quote and release-quote UKIs: made in the builder guest, the key on its tmpfs.
    guest = (ROOT / 'tests/way-auditquote/guest-ukis.sh').read_text()
    runner = (ROOT / 'tests/way-auditquote/guest-ukis-run.sh').read_text()
    for name in ('tests/way-auditquote/secureboot.sh', 'tests/way-release/quote.sh'):
        check(f'{name} takes its UKIs from the builder guest step',
              'sh tests/way-auditquote/guest-ukis-run.sh "$stage"' in (ROOT / name).read_text())
    check('the guest UKI step refuses outside the builder guest and installs Debian\'s tools there',
          'refusing to run outside the builder guest' in guest and 'GUEST ONLY' in guest[:400] and
          'apt-get install -y --no-install-recommends $tools' in guest)
    try:
        order = [guest.index(step) for step in (
            '[ "$(findmnt -n -o FSTYPE /run)" = tmpfs ]', 'install -m 600 "$here/keys/project.key" "$keys/"',
            'sbsign --key "$keys/project.key"', 'rm -rf -- "$keys"\n', '> "$WAY_RESULTS/ukis.sha256"')]
    except ValueError:
        order = []
    check('the guest UKI step keeps the key on a tmpfs and removes it before it writes its digests',
          bool(order) and order == sorted(order))
    check('the host side of the UKI step checks digests, signer and key absence, and signs nothing',
          all(step in runner for step in ('sha256sum --quiet --strict -c ukis.sha256', 'tools/key-absent.py',
                                          'sbverify --cert "$cert"', "grep -q '^signature [0-9]'")) and
          not hits(runner))
    with tempfile.TemporaryDirectory(dir=ROOT / 'local/tmp') as folder:
        stage = Path(folder) / 'stage'
        stage.mkdir()
        for name in ('ukis.tsv', 'bzImage', 'kernel.release'):
            (stage / name).write_text('')
        tools = Path(folder) / 'bin'
        tools.mkdir()
        for name in ('sh', 'dirname', 'printf'):
            (tools / name).symlink_to(subprocess.run(['sh', '-c', f'command -v {name}'], capture_output=True,
                                                    text=True).stdout.strip() or f'/bin/{name}')
        done = subprocess.run(['sh', str(ROOT / 'tests/way-auditquote/guest-ukis-run.sh'), str(stage),
                               str(Path(folder) / 'out')], env={'PATH': str(tools), 'HOME': folder},
                              capture_output=True, text=True, timeout=60)
        check('the UKI step fails loudly, naming the tool, when this machine lacks sbverify',
              done.returncode == 1 and 'no sbverify on this machine' in done.stderr and
              not (Path(folder) / 'out').exists(), f'{done.returncode} {done.stderr[-300:]}')
    signer_cases(check)
    print('host-steps test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


def module_object(name=b'way_test'):
    """An unsigned relocatable ELF module: its .modinfo names it, no signature is appended."""
    sections = [(b'', b''), (b'.gnu.linkonce.this_module', name.ljust(64, b'\0')),
                (b'.modinfo', b'name=' + name + b'\0license=GPL\0'), (b'.shstrtab', None)]
    strings = b''.join(section[0] + b'\0' for section in sections)
    body, table, offset = b'', b'', 64
    for label, data in sections:
        data = strings if data is None else data
        table += struct.pack('<IIQQQQIIQQ', strings.index(label + b'\0') if label else 0,
                             1 if label else 0, 0, 0, offset if label else 0, len(data), 0, 0, 1, 0)
        body += data
        offset += len(data)
    header = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01' + bytes(9), 1, 62, 1, 0, 0,
                         offset, 0, 64, 0, 0, 64, len(sections), len(sections) - 1)
    return header + body + table


def signer_cases(check):
    """image/secureboot/module-signer.sh, which build-kernel.sh reads every module's signer with:
    modinfo is in /usr/sbin on Debian, which an ordinary user's PATH (here /usr/bin:/bin) lacks; a
    machine without it, or a module it cannot read, fails loudly and never reads as unsigned."""
    helper = ROOT / 'image/secureboot/module-signer.sh'
    signer = 'Way ephemeral project'
    run = 'set -eu; . "$1"; module_signer_ready; module_signed "$2" "$3"'

    def signed(helper_path, module, path):
        return subprocess.run(['/bin/sh', '-c', run, 'sh', str(helper_path), str(module), signer],
                              env={'PATH': path}, capture_output=True, text=True, timeout=60)

    with tempfile.TemporaryDirectory(dir=ROOT / 'local/tmp') as folder:
        work = Path(folder)
        module, other = work / 'way_test.ko', work / 'not-a-module.ko'
        module.write_bytes(module_object())
        other.write_bytes(b'not an ELF object\n')
        # The machine's own modinfo, from /usr/sbin or /sbin, with a PATH that lacks both.
        machine = next((d for d in ('/usr/sbin', '/sbin') if Path(d, 'modinfo').is_file()), None)
        if machine:
            done = signed(helper, module, '/usr/bin:/bin')
            check(f"with PATH /usr/bin:/bin the machine's modinfo ({machine}) reads an unsigned module as unsigned",
                  done.returncode == 1 and 'way_test.ko is not signed by the project key (its signer: none)' in done.stderr,
                  f'{done.returncode} {done.stderr[-300:]}')
            done = signed(helper, other, '/usr/bin:/bin')
            check('a file modinfo cannot read fails loudly, not as unsigned',
                  done.returncode == 2 and 'modinfo could not read' in done.stderr and 'not signed' not in done.stderr,
                  f'{done.returncode} {done.stderr[-300:]}')
        else:
            print('host-steps test: not run: the machine has no modinfo in /usr/sbin or /sbin')
        # No modinfo at all: a copy whose sbin folders are a missing one, and an empty PATH.
        copy = work / 'module-signer.sh'
        text = helper.read_text()
        check('the helper appends /usr/sbin and /sbin to PATH, as tools/instance/mk-modules.sh does',
              text.count('PATH="$PATH:/usr/sbin:/sbin"') == 1)
        copy.write_text(text.replace('/usr/sbin:/sbin', str(work / 'no-sbin') + ':' + str(work / 'no-sbin2')))
        empty = work / 'empty'
        empty.mkdir()
        done = signed(copy, module, str(empty))
        check('a machine without modinfo fails loudly before any module is judged',
              done.returncode == 2 and 'no modinfo on this machine' in done.stderr and 'not signed' not in done.stderr,
              f'{done.returncode} {done.stderr[-300:]}')
        # The control: the form build-kernel.sh had reads that machine's every module as unsigned.
        old = subprocess.run(['/bin/sh', '-c', '[ "$(modinfo -F signer "$1" 2>/dev/null)" = "$2" ] || '
                              'echo "$1 is not signed by the project key"', 'sh', str(module), signer],
                             env={'PATH': str(empty)}, capture_output=True, text=True, timeout=60)
        check('control: the earlier form reads a missing modinfo as a module not signed by the project key',
              'is not signed by the project key' in old.stdout, f'{old.returncode} {old.stdout[-200:]}')
        # Stand-in modinfo programs: the signer read, and another signer.
        for label, printed, status in (('the project key', signer, 0), ('another key', 'Other key', 1)):
            standin = work / f'standin-{status}'
            standin.mkdir()
            (standin / 'modinfo').write_text(f"#!/bin/sh\nprintf '%s\\n' '{printed}'\n")
            (standin / 'modinfo').chmod(0o755)
            done = signed(helper, module, f'{standin}:/usr/bin:/bin')
            check(f'a module signed by {label} reads as such (status {status})',
                  done.returncode == status and (status == 0 or f'(its signer: {printed})' in done.stderr),
                  f'{done.returncode} {done.stderr[-300:]}')
    script = (ROOT / 'image/secureboot/build-kernel.sh').read_text()
    calls = [line for line in script.splitlines()
             if re.search(r'(^|[\s;&|(`$])modinfo\s', line) and not line.lstrip().startswith('#')]
    check('build-kernel.sh reads signers only through the helper, ready before the build',
          not calls and '. "$WL/image/secureboot/module-signer.sh"' in script and
          script.index('\nmodule_signer_ready\n') < script.index('sh tools/build-kernel.sh dev') and
          script.count("module_signed ") == 2, '; '.join(calls))


if __name__ == '__main__':
    sys.exit(main())

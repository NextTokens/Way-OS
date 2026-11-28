#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The image build's negative controls, planted on the host: no staging, no guest.

Each control (tests/way-image/{index,kiosk,scheduler,apparmor}-control.sh) takes --plant <staged
builder>: it puts its fault into that folder and prints where, and the line it expects of the
build. The folder here is made from the tree's own builder (image/debian/builder.sh as test.sh,
image/guest/provision-prompt.sh), so a fault whose place left the builder fails here, not in a
guest. Checked:
  1. every control on the builder as it is: status 0, exactly one line added, at the fault's
     place (index: right after the proof; --late and apparmor: directly before the package
     step, in its root; kiosk: right after the mask is laid down; scheduler: directly before
     the guard), and the script still parses;
  2. the package step is found in the builder, not named: another verb, the earlier builder's
     form (in the builder's own root) are followed, the text of a here document is passed over; no step, or an in_root of two roots, is
     refused (status 2, the builder unchanged); the step found is the first the builder runs
     (its function is called before every other function with a package step);
  3. a place gone (the proof, the guard, the kiosk install) is refused, status 2;
  4. the start: a build.sh whose one start of the runner is not the controls' CONTROL_START is
     refused, status 2 (a setting changed or gone, a variable before it on its line or on a line
     continued into it, its first line commented out, a second start, its text left only in a
     here document); its text also in a here document beside the start as it is passes;
  5. each expected line matches the product's own message (its text found in the sources).
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / 'image/debian/builder.sh'
PROVISION = ROOT / 'image/guest/provision-prompt.sh'
STEP = re.compile(r'^\s*(in_root\s+)?python3(\s+-[A-Za-z]+)*\s+packages/debian\.py\s+[a-z]+(\s|$)')
CONTROLS = {
    'index': ['index-control.sh'],
    'index-late': ['index-control.sh', '--late'],
    'kiosk': ['kiosk-control.sh'],
    'scheduler': ['scheduler-control.sh'],
    'scheduler-blind': ['scheduler-control.sh', '--blind'],
    'scheduler-dropin': ['scheduler-control.sh', '--dropin'],
    'scheduler-noisy': ['scheduler-control.sh', '--noisy'],
    'apparmor': ['apparmor-control.sh'],
}
failures = 0
cases = 0


def check(ok, what):
    global failures, cases
    cases += 1
    print(('ok    ' if ok else 'FAIL  ') + what)
    if not ok:
        failures += 1


def stage(at, builder=None, provision=None):
    if at.exists():
        shutil.rmtree(at)
    (at / 'guest').mkdir(parents=True)
    (at / 'test.sh').write_text(BUILDER.read_text() if builder is None else builder)
    (at / 'guest/provision-prompt.sh').write_text(PROVISION.read_text() if provision is None else provision)
    return at


def plant(control, at, root=ROOT):
    argv = ['sh', str(root / 'tests/way-image' / control[0])] + control[1:] + ['--plant', str(at)]
    env = {key: value for key, value in os.environ.items() if not key.startswith('WL_')}
    return subprocess.run(argv, capture_output=True, text=True, env=env, timeout=60)


def added(before, after):
    """(index, line) of the one line after has more than before, or None."""
    a, b = before.split('\n'), after.split('\n')
    if len(b) != len(a) + 1:
        return None
    for i, line in enumerate(a):
        if b[i] != line:
            return (i, b[i]) if b[i + 1:] == a[i:] else None
    return len(a), b[-1]


def parses(path):
    shell = 'bash' if 'bash' in path.read_text().split('\n', 1)[0] else 'sh'
    return subprocess.run([shell, '-n', str(path)], capture_output=True).returncode == 0


def here_lines(text):
    """The indexes of the lines that are the text of a here document."""
    out, body, dash = set(), None, False
    for index, line in enumerate(text.split('\n')):
        if body is not None:
            out.add(index)
            if (line.lstrip('\t') if dash else line) == body:
                body = None
            continue
        opened = HERE_DOCUMENT.search(line)
        if opened and not line.lstrip().startswith('#'):
            dash, body = opened.group(1) == '-', opened.group(3)
    return out


HERE_DOCUMENT = re.compile(r'(?:^|[^<])<<(-?)\s*([\'"]?)([A-Za-z_][A-Za-z0-9_]*)\2')


def functions(text):
    """{name: [line indexes]} of the script's functions written as `name() {` ... `}`, and its
    top-level calls of them, in order; the text of a here document is no line of the script."""
    found, calls, current, body, dash = {}, [], None, None, False
    for index, line in enumerate(text.split('\n')):
        if body is not None:
            if (line.lstrip('\t') if dash else line) == body:
                body = None
            continue
        opened = HERE_DOCUMENT.search(line)
        if opened and not line.lstrip().startswith('#'):
            dash, body = opened.group(1) == '-', opened.group(3)
        start = re.match(r'^([a-z_]+)\(\) \{$', line)
        if current is None and start:
            current = found[start.group(1)] = []
        elif current is not None and line == '}':
            current = None
        elif current is not None:
            current.append(index)
        elif re.fullmatch(r'[a-z_]+', line):
            calls.append(line)
    return found, calls


def main():
    scratch = Path(os.environ.get('WL_TOOLS_TEST_SCRATCH') or ROOT / 'local/tmp')
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='control-plant-', dir=scratch) as tmp:
        tmp = Path(tmp)
        builder = BUILDER.read_text()
        lines = builder.split('\n')
        texts = here_lines(builder)
        steps = [i for i, line in enumerate(lines) if STEP.match(line) and i not in texts]
        check(bool(steps), 'the builder as it is has a package step')
        first = steps[0] if steps else -1

        # 1. Every control on the builder as it is.
        expects = {}
        for name, control in CONTROLS.items():
            at = stage(tmp / name)
            done = plant(control, at)
            target = at / ('guest/provision-prompt.sh' if name == 'kiosk' else 'test.sh')
            before = PROVISION.read_text() if name == 'kiosk' else builder
            one = added(before, target.read_text())
            check(done.returncode == 0 and 'planted at' in done.stdout,
                  f'{name}: planted (status {done.returncode}: {(done.stdout + done.stderr).strip()[-200:]})')
            check(one is not None, f'{name}: exactly one line added')
            check(parses(target), f'{name}: {target.name} still parses')
            match = re.search(r': expects (.*)$', done.stdout, re.M)
            expects[name] = match.group(1) if match else None
            if one is None:
                continue
            at_line, text = one
            old = before.split('\n')
            if name == 'index':
                check(old[at_line - 1] == "sh /way/payload/.way-apt-snapshot.sh || fail 'the archive snapshot could not be used'",
                      'index: the fault right after the proof, in the builder\'s own lists')
                check(text.startswith('cp /var/lib/apt/lists/'), 'index: the builder\'s own list folder')
            elif name in ('index-late', 'apparmor'):
                check(at_line == first, f'{name}: directly before the package step: {old[first].strip() if first >= 0 else None}')
                in_root = old[first].lstrip().startswith('in_root ') if first >= 0 else False
                where = 'the target root' if in_root else "the builder's own"
                check(('$TARGET' in text) == in_root, f'{name}: in the root the step runs in ({where})')
            elif name == 'kiosk':
                check(old[at_line - 1] == '/usr/lib/way-prompt/kiosk-session install /etc/systemd/system',
                      'kiosk: right after the mask is laid down')
            else:
                check(old[at_line] == 'sh guest/scheduler.sh stop "$WAY_RESULTS"', f'{name}: directly before the guard')
        if 'in_root ' in (lines[first] if first >= 0 else ''):
            check(builder.count('chroot "$TARGET" ') == 1 and re.search(r'^in_root\(\) \{\n\s*chroot "\$TARGET" ', builder, re.M),
                  'the builder\'s in_root runs in $TARGET')

        # 2. The package step is found, not named.
        found, calls = functions(builder)
        holders = [fn for fn, body in found.items() if any(STEP.match(lines[at]) for at in body)]
        first_fn = next((fn for fn, body in found.items() if first in body), None)
        called = [fn for fn in calls if fn in holders]
        check(bool(called) and called[0] == first_fn,
              f'the first package step in the file is the first the builder runs ({first_fn}; called in order: {called})')
        for what, changed, want_root in (
                ('another verb', builder.replace('recheck enforce\n    in_root python3 -I packages/debian.py enforce\n',
                                                 'recheck verify\n    in_root python3 -I packages/debian.py verify --all now\n'), True),
                ('the earlier builder\'s form', builder.replace('    in_root python3 -I packages/debian.py enforce\n',
                                                               'python3 -I packages/debian.py sync make gcc libc6-dev libcurl4-openssl-dev\n'), False)):
            check(changed != builder, f'late, {what}: the case changes the builder')
            at = stage(tmp / 'follow', changed)
            done = plant(CONTROLS['index-late'], at)
            one = added(changed, (at / 'test.sh').read_text())
            new_lines = (at / 'test.sh').read_text().split('\n')
            ok = done.returncode == 0 and one is not None and STEP.match(new_lines[one[0] + 1])
            check(bool(ok) and ('$TARGET' in one[1]) == want_root, f'late, {what}: followed ({done.stdout.strip()[:160]})')
        # A here document's text that reads like the step, before it, is not the step.
        note = "cat > /run/way-note <<'NOTE'\npython3 -I packages/debian.py sync make\nNOTE\n"
        changed = builder.replace('root_packages() {\n', note + 'root_packages() {\n', 1)
        check(changed != builder, 'late, a here document before the step: the case changes the builder')
        at = stage(tmp / 'here', changed)
        done = plant(CONTROLS['index-late'], at)
        new_lines = (at / 'test.sh').read_text().split('\n')
        one = added(changed, '\n'.join(new_lines))
        check(done.returncode == 0 and one is not None and new_lines[one[0] + 1] == '    in_root python3 -I packages/debian.py enforce'
              and note in '\n'.join(new_lines),
              f'late, a here document before the step: planted before the step, the text untouched ({done.stdout.strip()[:120]})')
        no_step = '\n'.join(line for line in lines if not STEP.match(line))
        bad_root = builder.replace('in_root() {\n', 'in_root() {\n    [ -n "${OTHER:-}" ] && chroot "$OTHER" true\n', 1)
        for what, changed in (('no package step', no_step), ('an in_root of two roots', bad_root)):
            check(changed != builder, f'{what}: the case changes the builder')
            for name in ('index-late', 'apparmor'):
                at = stage(tmp / 'refuse', changed)
                done = plant(CONTROLS[name], at)
                check(done.returncode == 2 and 'ERROR' in done.stdout and (at / 'test.sh').read_text() == changed,
                      f'{name}, {what}: refused, nothing planted ({done.stdout.strip()[:160]})')

        # 3. A place gone.
        proof = "sh /way/payload/.way-apt-snapshot.sh || fail 'the archive snapshot could not be used'\n"
        guard = 'sh guest/scheduler.sh stop "$WAY_RESULTS"\n'
        install = '/usr/lib/way-prompt/kiosk-session install /etc/systemd/system\n'
        for name, kind, changed in (('index', 'builder', builder.replace(proof, '')),
                                    ('scheduler', 'builder', builder.replace(guard, guard + guard)),
                                    ('kiosk', 'provision', PROVISION.read_text().replace(install, ''))):
            at = stage(tmp / 'gone', changed if kind == 'builder' else None, changed if kind == 'provision' else None)
            done = plant(CONTROLS[name], at)
            check(done.returncode == 2 and 'ERROR' in done.stdout, f'{name}: its place gone or doubled is refused ({done.stdout.strip()[:120]})')

        # 4. The start is image/build.sh's.
        build = (ROOT / 'image/build.sh').read_text()
        head = 'WL_INSTANCE_NO_SCHEDULER=1 WL_INSTANCE_BASE=base WL_INSTANCE_TARGET="$name" WL_INSTANCE_TARGET_SIZE=12G \\\n'
        tee = '    sh tools/instance/run-instance.sh "$PAYLOAD" | tee "$TMPDIR/build-instance.log"\n'
        block = build[build.find(head):build.find(tee) + len(tee)] if head in build and tee in build else ''
        check(block.count('\n') == 3, 'image/build.sh starts its builder in three lines, from the start of a line')
        copy = "cat > /dev/null <<'COPY'\n" + block + 'COPY\n'
        for what, changed, status in (('as it is', build, 0),
                                      ('a shorter time limit', build.replace('WL_VM_SECONDS=1800', 'WL_VM_SECONDS=900'), 2),
                                      ('no target drive', build.replace('WL_INSTANCE_TARGET="$name" ', ''), 2),
                                      ('a variable put before the start', build.replace(head, 'WL_INSTANCE_SCRATCH_SIZE=4G ' + head), 2),
                                      ('a variable on the line above, continued', build.replace(head, 'WL_INSTANCE_SCRATCH_SIZE=4G \\\n' + head), 2),
                                      ('the first line of the start commented out', build.replace(head, '# ' + head), 2),
                                      ('a second start of the runner', build.replace(tee, tee + 'sh tools/instance/run-instance.sh "$PAYLOAD" > /dev/null\n'), 2),
                                      ('the start changed, its old text in a here document', build.replace('WL_VM_SECONDS=1800', 'WL_VM_SECONDS=900') + copy, 2),
                                      ('its text also in a here document, the start as it is', build + copy, 0)):
            fake = tmp / 'fake'
            if fake.exists():
                shutil.rmtree(fake)
            (fake / 'tests/way-image').mkdir(parents=True)
            (fake / 'image').mkdir()
            for script in ('control-start.sh', 'index-control.sh'):
                shutil.copy(ROOT / 'tests/way-image' / script, fake / 'tests/way-image' / script)
            (fake / 'image/build.sh').write_text(changed)
            done = plant(CONTROLS['index'], stage(tmp / 'start'), fake)
            check((status == 0 or changed != build) and done.returncode == status,
                  f'the start, image/build.sh {what}: status {done.returncode}, wanted {status} ({done.stdout.strip()[:120]})')

        # 5. Each expected line is the product's message.
        def source_has(path, text):
            found = text in (ROOT / path).read_text()
            check(found, f'{path} still says: {text}')
            return found
        messages = {
            'index': ('image/debian/builder.sh', 'fail "the package indexes in use are not the pinned ones (before $1)"',
                      'WAY-IMAGE FAILED the package indexes in use are not the pinned ones (before builder-tools)'),
            'index-late': ('image/packages/debian/debian.py', "guest.fail(f'the package indexes in use are not the pinned ones (before {step})')",
                           'WAY-PACKAGES FAILED the package indexes in use are not the pinned ones (before versions)'),
            'kiosk': ('desktop/prompt/kiosk-session', 'fail "/etc/systemd/system/$manager is not a mask"',
                      'kiosk-session: FAIL /etc/systemd/system/user@61200.service is not a mask'),
            'scheduler': ('image/guest/scheduler.sh', 'fail "ran in this boot:$ran"',
                          'WAY-IMAGE FAILED scheduler: ran in this boot: dpkg-db-backup.service'),
            'scheduler-dropin': ('image/guest/scheduler.sh', 'fail "ran in this boot:$ran"',
                                 'WAY-IMAGE FAILED scheduler: ran in this boot: way-control-job.service'),
            'scheduler-blind': ('image/guest/scheduler.sh', 'fail "the journal of this boot shows no start of its own daemon',
                                'WAY-IMAGE FAILED scheduler: the journal of this boot shows no start of its own daemon: no job that ran could be seen'),
            'scheduler-noisy': ('image/guest/scheduler.sh', 'fail "the journal of this boot shows no start of its own daemon',
                                'WAY-IMAGE FAILED scheduler: the journal of this boot shows no start of its own daemon: no job that ran could be seen'),
            'apparmor': ('image/packages/guest.py', "fail(f'{len(missing)} AppArmor profiles shipped and not loaded after {step}: '",
                         'WAY-PACKAGES FAILED 1 AppArmor profiles shipped and not loaded after enforce: way-control-refused'),
        }
        for name, (path, text, line) in messages.items():
            if source_has(path, text) and expects.get(name):
                check(re.search(expects[name], line) is not None, f'{name}: its expected line matches the product\'s: {line}')
        source_has('tools/instance/debian/apt-snapshot.sh',
                   'fault "index $index: the list in use has sha256 $sum${owner:+, the pin of $owner,} not its pin ${pin:-(none)}"')
    print(f'control-plant: {cases} cases, {failures} failed')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())

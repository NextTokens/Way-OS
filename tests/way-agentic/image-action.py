# SPDX-License-Identifier: GPL-3.0-or-later
# Installed-image test through user login and QMP, with only private-disk
# root introspection probes matching the standard image walk.
import base64
import importlib.util
import json
import os
import pathlib
import re
import secrets
import subprocess
import time
import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[2] / 'tools'))
import toolroot_path  # noqa: E402,F401  tools/toolroot-bin first in PATH: the tool root's qemu-img

root = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('image_walk', root / 'tests/way-image/walk.py')
walk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(walk)

scratch_default = root / 'local/tmp/way-agentic'
out_default = root / 'local/build/way-agentic/image'
run = pathlib.Path(os.environ.get('WL_AGENTIC_TEST_SCRATCH', scratch_default)) / (
    'image-action-' + secrets.token_hex(3)
)
run.mkdir(parents=True)
print('way-agentic image action evidence:', run, flush=True)
disk = run / 'installed.qcow2'
medium = pathlib.Path(os.environ.get('WL_AGENTIC_IMAGE_OUT', out_default)) / 'way-agentic.qcow2'


def install_agentic_probe(target, work):
    raw = work / 'agentic-probe.raw'
    staged = work / 'agentic-probe.qcow2'
    raw_tr = os.environ.get('WL_TOOLROOT')
    tr_root = pathlib.Path(raw_tr) if raw_tr and pathlib.Path(raw_tr).is_absolute() else root / (raw_tr or 'local/toolroot-debian')
    debugfs = tr_root / 'usr/sbin/debugfs'
    try:
        subprocess.run(['qemu-img', 'convert', '-O', 'raw', '-S', '4k', str(target), str(raw)], check=True)
        layout = walk.disk_layout(raw)
        protected = {name: walk.partition_digest(raw, layout[name]) for name in walk.PROTECTED}
        root_offset, _ = layout['root']
        volume = f'{raw}?offset={root_offset}'
        for source, dest in (
            (root / 'tests/way-agentic/image-probe.py', '/usr/lib/way-agentic/image-probe-test.py'),
            (root / 'tests/way-agentic/image-probe.service', '/etc/systemd/system/way-agentic-probe.service'),
        ):
            result = subprocess.run(
                [str(debugfs), '-w', '-R', f'write {source} {dest}', volume],
                capture_output=True, text=True, check=True,
            )
            assert 'Allocated inode:' in result.stdout, result
        link = '/etc/systemd/system/multi-user.target.wants/way-agentic-probe.service'
        subprocess.run(
            [str(debugfs), '-w', '-R', f'symlink {link} /etc/systemd/system/way-agentic-probe.service', volume],
            check=True, capture_output=True,
        )
        # Root-owned, as debugfs would otherwise give them the host user's uid.
        for path in ('/usr/lib/way-agentic/image-probe-test.py', '/etc/systemd/system/way-agentic-probe.service'):
            for command in (f'sif {path} uid 0', f'sif {path} gid 0', f'sif {path} mode 0100644'):
                subprocess.run([str(debugfs), '-w', '-R', command, volume], check=True, capture_output=True)
        for path in ('/usr/lib/way-agentic/image-probe-test.py',
                     '/etc/systemd/system/way-agentic-probe.service', link):
            result = subprocess.run(
                [str(debugfs), '-R', f'stat {path}', volume],
                capture_output=True, text=True, check=True,
            )
            assert 'Inode:' in result.stdout and ('User:     0' in result.stdout or path == link), (path, result.stdout[:300])
        if walk.disk_layout(raw) != layout or any(
            walk.partition_digest(raw, layout[name]) != protected[name] for name in protected
        ):
            raise ValueError('agentic probe changed a boot or EFI partition')
        subprocess.run(['qemu-img', 'convert', '-O', 'qcow2', '-S', '4k', str(raw), str(staged)], check=True)
        subprocess.run(['qemu-img', 'check', str(staged)], check=True)
        os.replace(staged, target)
        print('way-agentic private disk: root worker and device-access probe installed', flush=True)
    finally:
        raw.unlink(missing_ok=True)
        staged.unlink(missing_ok=True)


PROBE_CLIENT = '''import base64, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect("/run/way-agentic-probe/ctl.sock")
s.sendall((sys.argv[1] + "\\n").encode())
s.shutdown(socket.SHUT_WR)
data = b""
while True:
    chunk = s.recv(65536)
    if not chunk:
        break
    data += chunk
print("WAY-PROBE-BEGIN")
print(base64.encodebytes(data).decode(), end="")
print("WAY-PROBE-END")
'''


def probe_call(boot, cmd):
    """One command to the root probe on its socket; its JSON reply comes back base64-encoded in
    short lines, which the serial console carries unchanged."""
    encoded = base64.b64encode(PROBE_CLIENT.encode()).decode()
    out = boot.command(
        f'python3 -c "import base64; exec(base64.b64decode({encoded!r}).decode())" {cmd}',
        timeout=90,
    )
    match = re.search(r'(?ms)^WAY-PROBE-BEGIN\s*$(.*?)^WAY-PROBE-END\s*$', out)
    assert match, f'probe {cmd} gave no reply: {out}'
    return json.loads(base64.b64decode(''.join(match[1].split())))


def audit_after(audit_text, after_seq):
    lines = []
    for line in audit_text.splitlines():
        match = re.match(r'^(\d+) \d', line)
        if match and int(match[1]) > after_seq:
            lines.append(line)
    return '\n'.join(lines)


def invocation_id(output):
    match = re.search(r'(?m)^([0-9a-f]{32})$', output)
    return match[1] if match else None


def wait_card(boot, name, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        shot = boot.shot(name)
        image = walk.desktop.Image.open(shot).convert('RGB')
        if image.getpixel((10, 10)) == (21, 38, 56):
            try:
                walk.trusted_advice(image, phrase_set=True, card=True)
                return image
            except AssertionError:
                pass
        time.sleep(0.25)
    return None


def wait_card_armed(boot, name):
    return boot.wait_screen(
        name,
        lambda im: (lambda r, g, b: g > r + 20 and g > b + 15)(*im.getpixel((670, 535))),
        timeout=8,
    )


USER_SETUP = '''#!/bin/sh
set -eu
exec >/tmp/ag-user-setup.log 2>&1
systemctl start way-user-loop@wayuser.service
conf=/etc/way-agentic/users/$(id -u)
cat >"$conf/record-pressure.run" <<'BOOK'
name = record-pressure
risk_budget = 2
step.1 = sys.meminfo
step.2 = service.restart way-w1-harmless
BOOK
sed -i 's/risk_budget = 0/risk_budget = 2/' "$conf/memory-pressure.trigger"
/usr/lib/way-agentic/way-agentic check "$conf" record-pressure
systemctl reload way-user-loop@wayuser.service
echo ag-user-setup-ok
'''

USER_FIRE = '''#!/bin/sh
set -u
/usr/lib/way-agentic/way-agentic user-event "$(id -u)" memory.pressure high
echo "ag-user-event-rc=$?" >/tmp/ag-user-event.log
'''

# Typed into the desktop user's own terminal: an ordinary process of that user.
USER_UNLISTED_SCRIPT = '''import os
res = []
for p in ('/dev/way', '/dev/way-consent'):
    for f in (os.O_RDONLY, os.O_RDWR):
        try:
            fd = os.open(p, f)
            os.close(fd)
            res.append((p, f, 0))
        except OSError as exc:
            res.append((p, f, exc.errno))
print('WAY-UNLISTED', res)
'''

# The combined installer: the live kiosk probe (and the shutdown flush unit) on this disk,
# plus the private-disk agentic probe for worker credentials and the device-access table.
probe = walk.install_with_kiosk_probe(medium, disk, run)
install_agentic_probe(disk, run)
b = walk.Boot(disk, run / 'guest')
assert probe.disk == b.disk.resolve()
try:
    password = 'walk' + secrets.token_hex(8)
    b.setup(password, 'yes', 'yes')
    b.login(password)
    b.graphical_login(password)
    b.phrase = walk.fresh_phrase()
    b.set_phrase(password, b.phrase)
    # set_phrase passes the secure attention screen (its key, then the phrase form): its live isolation.
    walk.kiosk_probe_result(b, 'attention', 'way-sak-kiosk')
    units_state = b.command('systemctl is-active way-loop way-agentic-watch way-agentic-probe')
    assert units_state.splitlines().count('active') >= 3, units_state
    initial = invocation_id(b.command('systemctl show way-w1-harmless -p InvocationID --value'))
    assert initial

    # Existing Ask Bar check: ordinary ai client -> polkit bridge -> confined requester -> isolated card.
    b.open_ask('01-ask-open')
    b.type('restart way-w1-harmless\n')
    assert wait_card(b, '01-action-card', timeout=20) is not None, 'Ask Bar consent card did not appear'
    b.type('restart')
    b.wait_noun_armed('01-action-armed', 'restart')
    b.click_approve()
    # The card closes and the Ask Bar is back with its notice; Esc closes it, as the image walk does.
    b.wait_screen('02-action-approved', lambda im: im.getpixel((10, 10)) != (21, 38, 56), timeout=20)
    b.qmp.keys('esc')
    b.wait_desktop('02-ask-closed')
    result = b.wait_journal(
        'way-agentic-restart', lambda data: 'outcome status=0' in data, 'Ask Bar approved restart', timeout=20
    )
    assert 'outcome status=0' in result, result
    after_ask = invocation_id(b.command('systemctl show way-w1-harmless -p InvocationID --value'))
    assert after_ask and after_ask != initial
    starts = b.wait_command(
        "journalctl -b -u way-w1-harmless --no-pager | grep -c 'Started way-w1-harmless.service'",
        lambda data: bool(re.search(r'^2$', data, re.M)),
        'second harmless start',
    )
    assert re.search(r'^2$', starts, re.M), starts
    prompt = b.command('journalctl -b -u way-image-session --no-pager')
    assert 'frozen=yes' in prompt and 'action=APPROVE result=1' in prompt, prompt
    walk.kiosk_probe_result(b, 'card', 'way-prompt-kiosk')

    failures = []

    # Case 1: User loop worker runs a book to its first consent step on the installed image.
    audit_0 = b.audit_check()
    assert 'VERIFIED' in audit_0 and 'dropped: 0 events' in audit_0, audit_0
    seq_before_user = walk.audit_last_seq(audit_0)
    b.qmp.keys('ctrl', 'alt', 't')
    b.wait_terminal('wayuser', '03-user-loop-terminal')
    encoded_setup = base64.b64encode(USER_SETUP.encode()).decode()
    b.command(f'printf %s {encoded_setup} | base64 -d >/tmp/ag-user-setup.sh; chmod 755 /tmp/ag-user-setup.sh')
    b.type('sh /tmp/ag-user-setup.sh\n')
    setup_log = b.wait_command(
        'cat /tmp/ag-user-setup.log 2>/dev/null',
        lambda data: 'ag-user-setup-ok' in data,
        'way-user-loop@wayuser configured and reloaded',
        timeout=30,
    )
    assert 'valid record-pressure steps=2' in setup_log, setup_log
    assert probe_call(b, 'watch-user-worker').get('ok')
    encoded_fire = base64.b64encode(USER_FIRE.encode()).decode()
    b.command(f'printf %s {encoded_fire} | base64 -d >/tmp/ag-user-fire.sh; chmod 755 /tmp/ag-user-fire.sh')
    b.type('sh /tmp/ag-user-fire.sh\n')
    user_card = wait_card(b, '04-user-loop-card', timeout=12)
    if user_card is not None:
        wait_card_armed(b, '04-user-loop-armed')
        time.sleep(0.5)
        b.qmp.keys('ret')
        b.wait_terminal('wayuser', '04-user-loop-denied', timeout=20)
    # Two unlisted openers by the file mode: this ordinary process of the desktop user, here in
    # its own terminal; another account's process is walked by the probe (table, below).
    encoded_unlisted = base64.b64encode(USER_UNLISTED_SCRIPT.encode()).decode()
    b.command(f'printf %s {encoded_unlisted} | base64 -d >/tmp/ag-unlisted.py; chmod 644 /tmp/ag-unlisted.py')
    b.type('python3 /tmp/ag-unlisted.py >/tmp/ag-unlisted.log 2>&1\n')
    user_unlisted = b.wait_command(
        'cat /tmp/ag-unlisted.log 2>/dev/null', lambda data: 'WAY-UNLISTED' in data,
        'desktop user process opens the Way devices', timeout=15,
    )
    b.type('exit\n')
    b.wait_desktop('04-after-user-terminal')
    b.wait_command(
        'cat /tmp/ag-user-event.log 2>/dev/null',
        lambda data: 'ag-user-event-rc=' in data,
        'user-event completion',
        timeout=10,
    )
    user_journal = b.wait_journal(
        'way-user-loop@wayuser',
        lambda data: 'step 2 refused' in data or 'audit admission refused' in data,
        'user worker outcome in journal',
        timeout=15,
    )
    audit_1 = b.audit_check()
    user_audit = audit_after(audit_1, seq_before_user)
    user_begin = re.search(
        r'(?m)^\d+ \S+ user subject=[1-9]\d*/1000/agent pid=\d+ tid=\d+ uid=1000 euid=1000 '
        r'result=0 "\.{12}wayloop\.run\.begin\.+book=record-pressure steps=2\.*"$',
        user_audit,
    )
    user_ticket = re.search(
        r'(?m)^\d+ \S+ consent-issued subject=[1-9]\d*/1000/agent pid=\d+ tid=\d+ uid=1000 euid=1000\b',
        user_audit,
    )
    raw_worker = b.command('cat /run/way-agentic-probe/user-worker.json 2>/dev/null || echo missing', expected=None)
    worker_match = re.search(r'(?ms)^(\{.*\})$', raw_worker)
    user_worker_status = json.loads(worker_match[1]) if worker_match else None
    user_worker_creds_ok = bool(
        user_worker_status
        and user_worker_status.get('uid') == [1000, 1000, 1000, 1000]
        and user_worker_status.get('gid') == [1000, 1000, 1000, 1000]
        and user_worker_status.get('groups') == [61111]
    )
    if (
        user_card is not None
        and user_begin is not None
        and user_ticket is not None
        and 'user worker Landlock refused /etc/passwd (EACCES)' in user_journal
        and 'audit admission refused' not in user_journal
        and user_worker_creds_ok
    ):
        print(
            f'PASS user loop worker: begin={user_begin[0].split()[0]} ticket={user_ticket[0].split()[0]} '
            f'live_creds=uid:1000/gid:1000/groups:{user_worker_status["groups"]}',
            flush=True,
        )
    else:
        msg = (
            f'user-loop-worker: card={user_card is not None} begin={bool(user_begin)} '
            f'ticket={bool(user_ticket)} live_creds_ok={user_worker_creds_ok} '
            f'worker_status={user_worker_status} journal={user_journal.strip()!r}'
        )
        print('WAY-AGENTIC-IMAGE FAIL ' + msg, flush=True)
        failures.append(msg)

    # Case 2: System loop worker runs restart-failed-service to its first consent step.
    seq_before_sys = walk.audit_last_seq(audit_1)
    fault = probe_call(b, 'trigger-system-fault')
    assert fault.get('ok'), fault
    sys_journal = b.wait_journal(
        'way-loop',
        lambda data: 'step 2 refused' in data or 'audit admission refused' in data,
        'system worker outcome in journal',
        timeout=20,
    )
    harmless_after_fault = b.command('systemctl is-active way-w1-harmless', expected=None)
    restored = probe_call(b, 'restore-harmless')
    assert restored.get('ok'), restored
    audit_2 = b.audit_check()
    sys_audit = audit_after(audit_2, seq_before_sys)
    sys_begin = re.search(
        r'(?m)^\d+ \S+ user subject=[1-9]\d*/61112/agent pid=\d+ tid=\d+ uid=61112 euid=61112 '
        r'result=0 "\.{12}wayloop\.run\.begin\.+book=restart-failed-service steps=3\.*"$',
        sys_audit,
    )
    sys_ticket = re.search(
        r'(?m)^\d+ \S+ consent-issued subject=[1-9]\d*/61112/agent pid=\d+ tid=\d+ uid=61112 euid=61112\b',
        sys_audit,
    )
    if (
        sys_begin is not None
        and sys_ticket is not None
        and 'system worker Landlock refused /etc/passwd (EACCES)' in sys_journal
        and 'step 2 refused (3)' in sys_journal
        and 'audit admission refused' not in sys_journal
        and 'failed' in harmless_after_fault
    ):
        print(
            f'PASS system loop worker: begin={sys_begin[0].split()[0]} ticket={sys_ticket[0].split()[0]} '
            'step2_refused_no_session=yes',
            flush=True,
        )
    else:
        msg = (
            f'system-loop-worker: begin={bool(sys_begin)} ticket={bool(sys_ticket)} '
            f'harmless_after_fault={harmless_after_fault.strip()!r} journal={sys_journal.strip()!r}'
        )
        print('WAY-AGENTIC-IMAGE FAIL ' + msg, flush=True)
        failures.append(msg)

    # Case 3: Walk the Way device access table (all listed openers + two unlisted accounts refused by mode).
    seq_before_table = walk.audit_last_seq(audit_2)
    table = probe_call(b, 'walk-table')
    assert table.get('ok'), table
    audit_3 = b.audit_check()
    table_audit = audit_after(audit_3, seq_before_table)
    launch_ticket = re.search(
        r'(?m)^\d+ \S+ consent-issued subject=[1-9]\d*/61111/agent pid=\d+ tid=\d+ uid=61111 euid=61111\b',
        table_audit,
    )
    table_errors = []
    for dev in ('/dev/way', '/dev/way-consent'):
        info = table['devices'][dev]
        if not (info['is_chr'] and info['mode'] == 0o660 and info['uid'] == 0 and info['gid'] == 61111):
            table_errors.append(f'device {dev}={info}')
    if table['group'] != {'gid': 61111, 'members': ['way-auditlog']}:
        table_errors.append(f'group={table["group"]}')
    listed = table['listed']
    for name in ('way-w1-plane', 'way-w1-gate', 'way-prompt', 'way-loop', 'way-user-loop', 'way-agentic-watch'):
        entry = listed[name]
        st = entry['status']
        opens = entry['probe'].get('opens', [])
        if not (st.get('pid', 0) > 0 and st.get('uid') == [0, 0, 0, 0] and st.get('gid') == [0, 0, 0, 0]
                and set(st.get('groups', [])).issubset({0}) and opens and all(o['errno'] == 0 for o in opens)):
            table_errors.append(f'{name}={entry}')
    al = listed['way-auditlog']
    if not (
        al['status'].get('pid', 0) > 0
        and al['status'].get('uid') == [al['expected_uid']] * 4
        and al['status'].get('gid') == [al['expected_gid']] * 4
        and 61111 in al['status'].get('groups', [])
        and set(al['status'].get('groups', [])).issubset({al['expected_gid'], 61111})
        and al['holds_dev_way']
        and all(o['errno'] == 0 for o in al['probe'].get('opens', []))
    ):
        table_errors.append(f'way-auditlog={al}')
    for name in ('way-prompt-failure', 'way-quota-record', 'way-image-audit'):
        entry = listed[name]
        unit = entry['unit']
        if not (unit.get('User') == '' and unit.get('Group') == '' and unit.get('SupplementaryGroups') == ''
                and all(o['errno'] == 0 for o in entry['probe'].get('opens', []))):
            table_errors.append(f'{name}={entry}')
    ai_setup = listed['way-ai-setup']
    if not (ai_setup['user_directives'] == ['User=root'] and ai_setup['device_allow_way']
            and all(o['errno'] == 0 for o in ai_setup['probe'].get('opens', []))):
        table_errors.append(f'way-ai-setup={ai_setup}')
    av = listed['way-audit-verify']
    if not (av['unit'].get('User') == '' and av['unit'].get('SupplementaryGroups') == ''
            and 'audit-check' in av['unit'].get('ExecStart', '') and 'VERIFIED' in audit_3):
        table_errors.append(f'way-audit-verify={av} verified={"VERIFIED" in audit_3}')
    ld = listed['way-launch-agent-default']
    if not (ld['rc'] == 3 and 'reply status=' in ld['stdout'] and launch_ticket is not None
            and all(o['errno'] == 0 for o in ld['probe'].get('opens', []))):
        table_errors.append(f'way-launch-agent-default={ld} ticket={bool(launch_ticket)}')
    lu = listed['way-launch-agent-uid']
    if not all(o['errno'] == 0 for o in lu['probe'].get('opens', [])):
        table_errors.append(f'way-launch-agent-uid={lu}')
    sw = listed['system-loop-worker']
    if not (sw['rc'] == 0 and 'system worker Landlock refused /etc/passwd (EACCES)' in sw['stderr']
            and all(o['errno'] == 0 for o in sw['probe'].get('opens', []))
            and sys_begin is not None and sys_ticket is not None):
        table_errors.append(f'system-loop-worker={sw} sys_begin={bool(sys_begin)} sys_ticket={bool(sys_ticket)}')
    uw = listed['user-loop-worker']
    if not (all(o['errno'] == 0 for o in uw['probe'].get('opens', []))
            and user_worker_creds_ok and user_begin is not None and user_ticket is not None):
        table_errors.append(f'user-loop-worker={uw} live_creds_ok={user_worker_creds_ok}')
    eacces = table['eacces']
    for account in ('wayuser', 'way-ask', 'nobody', 'way-system-agent-default'):
        entry = table['unlisted'][account]
        opens = entry.get('opens', [])
        if not (len(opens) == 4 and all(o['errno'] == eacces for o in opens)
                and 61111 not in entry.get('groups', [])):
            table_errors.append(f'unlisted {account}={entry}')
    if user_unlisted.count(f', {eacces})') != 4:
        table_errors.append(f'desktop user terminal={user_unlisted!r}')
    if not table_errors:
        print(
            'PASS device access table: 14 listed entries opened their Way devices; '
            '4 unlisted account checks (including desktop wayuser, way-ask, nobody, way-system-agent default) '
            'refused with EACCES; /dev/way and /dev/way-consent are 0:61111 0660',
            flush=True,
        )
    else:
        msg = 'device-access-table: ' + '; '.join(table_errors)
        print('WAY-AGENTIC-IMAGE FAIL ' + msg, flush=True)
        failures.append(msg)

    if failures:
        raise AssertionError('installed agentic image checks failed:\n  ' + '\n  '.join(failures))

    assert 'VERIFIED' in audit_3 and 'dropped: 0 events' in audit_3, audit_3
    assert 'running' in b.command('systemctl is-system-running --wait')
    b.poweroff()
    print('PASS installed Ask Bar exact action, system and user loop workers, device access table, isolated card (both kiosks live-checked), confined requester, TPM audit', flush=True)
finally:
    b.close()
    disk.unlink(missing_ok=True)

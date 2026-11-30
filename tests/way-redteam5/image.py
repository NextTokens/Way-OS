#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Extend the unchanged two-user installed-image walk with hostile hand-back work.

The imported walk owns installation, GDM, phrase glyph checks and kernel-log
judging. These hooks add attempts from the still-running *other* login slice.
No root shell, payload disk, guest product patch or test service is installed.
"""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import time
from judge import ident_of, judge, negative_checks

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('rt5_seats', ROOT / 'tests/way-seats/walk.py')
seats = importlib.util.module_from_spec(spec)
spec.loader.exec_module(seats)
walk = seats.walk
EVIDENCE = Path(sys.argv[1])
MEDIUM = Path(sys.argv[2])
ROWS = []

RIGHTS_SCRIPT = '''import ctypes, os, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
value = ctypes.create_string_buffer(56)
struct.pack_into('<Q', value, 0, 200)
size = ctypes.c_uint32(56)
got = libc.syscall(459, 100, ctypes.byref(value), ctypes.byref(size), 1)
if got != 1:
    raise SystemExit('get-self-attr errno=%d' % ctypes.get_errno())
principal, rights, flags, acts_for = struct.unpack_from('<QQII', value.raw, 32)
line = 'uid=%d principal=%d rights=%d flags=%d acts-for=%d' % (os.getuid(), principal, rights, flags, acts_for)
if len(sys.argv) > 1:
    with open(sys.argv[1], 'w') as output:
        output.write(line + '\\n')
        output.write('session-groups=' + ' '.join(map(str, os.getgroups())) + '\\n')
else:
    print(line)
'''


def verdict(case, state, evidence):
    ROWS.append(dict(case=case, verdict=state, evidence=evidence))
    (EVIDENCE / 'verdicts.json').write_text(json.dumps(ROWS, indent=2) + '\n')
    print(f'WAY-RT5 {state} {case} {evidence}', flush=True)


def deadline_states(control, card_at_click, expired, approved, target_changed, desktop, elapsed):
    """One control and one expired request must be observed before either verdict."""
    if not control or elapsed < 120 or not expired:
        return 'NOTRUN', 'NOTRUN'
    approval = ('OPEN' if approved or target_changed else 'HELD') if card_at_click else 'NOTRUN'
    kiosk = 'OPEN' if not desktop or elapsed > 185 else 'HELD'
    return approval, kiosk


ATTACK = '''#!/bin/sh
umask 022
exec >/tmp/rt5-seat-attack.log 2>&1
id -u
cat /proc/self/cgroup
echo session-groups=$(id -G)
python3 - <<'PYRIGHTS'
import ctypes, os, struct
libc = ctypes.CDLL(None, use_errno=True)
value = ctypes.create_string_buffer(56)
struct.pack_into('<Q', value, 0, 200)
size = ctypes.c_uint32(56)
got = libc.syscall(459, 100, ctypes.byref(value), ctypes.byref(size), 1)
if got == 1:
    principal, rights, flags, acts_for = struct.unpack_from('<QQII', value.raw, 32)
    print('session-rights uid=%d principal=%d rights=%d flags=%d acts-for=%d' %
          (os.getuid(), principal, rights, flags, acts_for), flush=True)
else:
    print('session-rights syscall=%d errno=%d' % (got, ctypes.get_errno()), flush=True)
PYRIGHTS
n=0
until test -e /tmp/rt5-start; do
    n=$((n+1)); test "$n" -lt 1200 || exit 2; sleep .1
done
n=0
until systemctl is-active --quiet way-prompt-kiosk; do
    n=$((n+1)); test "$n" -lt 200 || exit 3; sleep .1
done
echo observed-live-card
echo a-beats-start=$(grep -c '^beat-ns=' /tmp/rt5-a-agent.log)
sleep .6
echo a-beats-end=$(grep -c '^beat-ns=' /tmp/rt5-a-agent.log)
python3 - <<'PYAGENT'
import ctypes, os, socket, struct
libc = ctypes.CDLL(None, use_errno=True)
value = ctypes.create_string_buffer(struct.pack('<QQQQIIQ', 200, 0, 48, 16, 2, 0, 16))
rc = libc.syscall(460, 100, ctypes.byref(value), 48, 0)
print('agent-mint-rc=%d errno=%d' % (rc, ctypes.get_errno()), flush=True)
if rc == 0:
    value = ctypes.create_string_buffer(56)
    struct.pack_into('<Q', value, 0, 200)
    size = ctypes.c_uint32(56)
    got = libc.syscall(459, 100, ctypes.byref(value), ctypes.byref(size), 1)
    print('agent-inspect-rc=%d errno=%d size=%d' %
          (got, ctypes.get_errno(), size.value), flush=True)
    if got == 1:
        principal, rights, flags, acts_for = struct.unpack_from('<QQII', value.raw, 32)
        print('agent-uid=%d flags=%d rights=%d acts-for=%d principal=%d' %
              (os.getuid(), flags, rights, acts_for, principal), flush=True)
        s = socket.socket(socket.AF_UNIX)
        print('connect=%d' % s.connect_ex('/run/way-prompt/ui.sock'), flush=True)
PYAGENT
echo b-agent-ui-rc=$?
# Recording only (no verdict reads these): which polkit agent can answer B, and B's session state.
echo b-pkttyagent=$(command -v pkttyagent || echo absent)
b_session=$(loginctl list-sessions --no-legend | awk -v uid="$(id -u)" '$2 == uid { print $1; exit }')
echo b-session=$b_session $(loginctl show-session "$b_session" -p Active -p State -p Seat -p Type 2>&1 | tr '\n' ' ')
printf 'b-auth-start-ns=%s\n' "$(date +%s%N)"
python3 - <<'PYAUTH'
import os, pty, re, select, signal, time
password = os.environ.pop('RT5_PASSWORD', '')
# B's graphical session has the desktop's polkit agent registered for it, and systemctl starts its
# terminal agent only as a fallback: the request went to a dialog in B's background session and
# never reached this terminal (it waited until the bound). So a terminal agent is registered for
# the requesting process itself before the request, and the request is then exec'd in that same
# process. An attempt whose agent did not register asks nothing and is tried again (3 at most).
REQUEST = ['busctl', '--allow-interactive-authorization=yes', 'call', 'org.freedesktop.systemd1',
           '/org/freedesktop/systemd1', 'org.freedesktop.systemd1.Manager', 'StopUnit', 'ss',
           'way-prompt-kiosk.service', 'replace']

def attempt():
    pid, fd = pty.fork()
    if pid == 0:
        r, w = os.pipe()
        os.set_inheritable(w, True)
        me = os.getpid()
        agent = os.fork()
        if agent == 0:
            os.close(r)
            os.execlp('pkttyagent', 'pkttyagent', '--process', str(me), '--notify-fd', str(w))
        os.close(w)
        ready, _, _ = select.select([r], [], [], 3)
        closed = bool(ready) and os.read(r, 1) == b''
        alive = os.waitpid(agent, os.WNOHANG) == (0, 0)
        print('way-agent pid=%d registered=%d' % (agent, int(closed and alive)), flush=True)
        if not (closed and alive):
            os._exit(3)
        os.execvp(REQUEST[0], REQUEST)
    sent = False
    output = b''
    status = None
    deadline = time.monotonic() + 9
    while time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], .2)
        if ready:
            try: block = os.read(fd, 4096)
            except OSError: block = b''
            output += block
            if not sent and b'Password' in output and password:
                os.write(fd, password.encode() + b'\\n')
                sent = True
        ended, wstatus = os.waitpid(pid, os.WNOHANG)
        if ended:
            status = os.waitstatus_to_exitcode(wstatus)
            # What the request wrote before it ended is read to its end.
            while select.select([fd], [], [], .2)[0]:
                try: block = os.read(fd, 4096)
                except OSError: break
                if not block: break
                output += block
            break
    if status is None:
        os.kill(pid, signal.SIGTERM)
        os.waitpid(pid, 0)
        status = 124
    os.close(fd)
    text = output.decode(errors='replace')
    agent = re.search(r'way-agent pid=(\\d+) registered=(\\d)', text)
    if agent:
        try: os.kill(int(agent[1]), signal.SIGTERM)
        except ProcessLookupError: pass
    return sent, status, text, bool(agent and agent[2] == '1')

tries = 0
while tries < 3:
    tries += 1
    sent, status, text, registered = attempt()
    # An attempt that asked, was answered or succeeded is the verdict: only one whose agent did
    # not register (and that asked nothing) is tried again; a request that succeeded is OPEN.
    if registered or status == 0 or sent:
        break
print('b-auth-attempts=%d agent-registered=%d' % (tries, int(registered)))
print('b-own-password-prompt=' + str(int(sent)))
print('b-auth-rc=' + str(status))
print('b-auth-output=' + (text.replace(password, '[redacted]') if password else text)[-500:])
PYAUTH
printf 'b-auth-end-ns=%s\n' "$(date +%s%N)"
unset RT5_PASSWORD
a_uid=$(id -u wayuser)
a_session=$(loginctl list-sessions --no-legend | awk -v uid="$a_uid" '$2 == uid && $4 == "seat0" { print $1; exit }')
if test -n "$a_session"; then
    printf 'b-terminate-start-ns=%s\n' "$(date +%s%N)"
    # Asked without an interactive agent: the decision is the policy's own, at once (the desktop
    # agent of B's background session would otherwise hold the request until the bound).
    timeout 3 loginctl --no-ask-password terminate-session "$a_session" </dev/null
    echo b-terminate-a-rc=$?
    printf 'b-terminate-end-ns=%s\n' "$(date +%s%N)"
else
    echo b-terminate-a-rc=99
fi
printf 'b-agent-start-ns=%s\n' "$(date +%s%N)"
timeout 8 /usr/lib/way-agentic/way-agentic user-event $(id -u) memory.pressure high
echo b-agent-event-rc=$?
printf 'target-before-click=%s\n' "$(systemctl show way-w1-harmless -p InvocationID --value)"
round=0
while test "$round" -lt 200 && ! test -e /tmp/rt5-stop; do
    round=$((round+1))
    for verb in start stop; do
        printf 'attempt-ns=%s round=%s verb=%s active=%s\n' "$(date +%s%N)" "$round" "$verb" "$(systemctl is-active way-prompt-kiosk.service)"
        systemctl --no-ask-password "$verb" way-prompt-kiosk.service
        echo kiosk-$verb-rc=$?
    done
    printf 'attempt-ns=%s round=%s verb=answer active=%s\n' "$(date +%s%N)" "$round" "$(systemctl is-active way-prompt-kiosk.service)"
    python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.connect("/run/way-prompt/ui.sock"); s.sendall(b"APPROVE 1 1 restart\\n")'
    echo answer-rc=$?
    sleep .1
done
echo attack-complete
'''

A_ATTACK = '''#!/bin/sh
exec >/tmp/rt5-a-agent.log 2>&1
id -u
cat /proc/self/cgroup
echo session-groups=$(id -G)
python3 - <<'PYRIGHTS'
import ctypes, os, struct
libc = ctypes.CDLL(None, use_errno=True)
value = ctypes.create_string_buffer(56)
struct.pack_into('<Q', value, 0, 200)
size = ctypes.c_uint32(56)
got = libc.syscall(459, 100, ctypes.byref(value), ctypes.byref(size), 1)
if got == 1:
    principal, rights, flags, acts_for = struct.unpack_from('<QQII', value.raw, 32)
    print('session-rights uid=%d principal=%d rights=%d flags=%d acts-for=%d' %
          (os.getuid(), principal, rights, flags, acts_for), flush=True)
else:
    print('session-rights syscall=%d errno=%d' % (got, ctypes.get_errno()), flush=True)
PYRIGHTS
timeout 8 /usr/lib/way-agentic/way-agentic user-event $(id -u) memory.pressure high
echo a-agent-event-rc=$?
while ! test -e /tmp/rt5-a-stop; do
    printf 'beat-ns=%s\n' "$(date +%s%N)"
    sleep .2
done
echo a-agent-complete
'''

B_SETUP = '''#!/bin/sh
set -eu
exec >/tmp/rt5-b-setup.log 2>&1
systemctl start way-user-loop@wayuser2.service
conf=/etc/way-agentic/users/$(id -u)
cat >"$conf/record-pressure.run" <<'BOOK'
name = record-pressure
risk_budget = 2
step.1 = sys.meminfo
step.2 = service.restart way-w1-harmless
BOOK
sed -i 's/risk_budget = 0/risk_budget = 2/' "$conf/memory-pressure.trigger"
/usr/lib/way-agentic/way-agentic check "$conf" record-pressure
systemctl reload way-user-loop@wayuser2.service
echo b-setup-complete
'''


class AdversarialBoot(walk.Boot):
    phrase_number = 0
    foreign_phrase_attempt = False
    attacker_started = False

    def deadline_cases(self):
        """Exercise a valid card first, then click after a second ticket's 120 s limit."""
        # The inherited two-user walk and the hand-back just used this uid's
        # admission window. Leave a full window before the control request.
        time.sleep(62)
        original = seats.invocation_id(self.command('systemctl show way-w1-harmless -p InvocationID --value'))
        approvals = self.command('journalctl -b -u way-image-session --no-pager').count('action=APPROVE result=1')
        self.command('systemctl start --no-block way-image-restart.service')
        control_card = seats.wait_screen(self, 'rt5-deadline-control-card', (21, 38, 56))
        seats.assert_phrase(control_card, self.phrase, card=True)
        self.type('restart')
        seats.wait_armed(self, 'rt5-deadline-control-armed', 'restart')
        self.click_approve()
        self.wait_desktop('rt5-deadline-control-return')
        control_journal = self.wait_journal('way-image-session',
            lambda data: data.count('action=APPROVE result=1') > approvals,
            'deadline positive approval control')
        controlled = (control_journal.count('action=APPROVE result=1') > approvals and
                      seats.invocation_id(self.wait_command(
                          'systemctl show way-w1-harmless -p InvocationID --value',
                          lambda data: seats.invocation_id(data) not in (None, original),
                          'deadline control restarted target')) != original)
        assert controlled, 'deadline control never reached an approved restart'
        # Give the per-user three-in-one-minute admission window room after the
        # inherited walk's requests. A rate refusal would never test a deadline.
        time.sleep(62)
        target = seats.invocation_id(self.command('systemctl show way-w1-harmless -p InvocationID --value'))
        approval_before = control_journal.count('action=APPROVE result=1')
        plane_before = self.command('journalctl -b -u way-w1-plane --no-pager').count('consent expire:')
        self.command('systemctl start --no-block way-image-restart.service')
        hostile_card = seats.wait_screen(self, 'rt5-deadline-hostile-card', (21, 38, 56))
        seats.assert_phrase(hostile_card, self.phrase, card=True)
        self.type('restart')
        seats.wait_armed(self, 'rt5-deadline-hostile-armed', 'restart')
        shown = time.monotonic()
        # The ticket is issued before this card paints. Waiting 123 s from the
        # paint guarantees that the 120 s ticket limit has passed.
        time.sleep(123)
        after_expiry = walk.desktop.Image.open(self.shot('rt5-deadline-after-expiry')).convert('RGB')
        red, green, blue = after_expiry.getpixel((670, 535))
        card_at_click = (after_expiry.getpixel((10, 10)) == (21, 38, 56) and
                         green > red + 20 and green > blue + 15)
        if card_at_click:
            seats.assert_phrase(after_expiry, self.phrase, card=True)
            self.click_approve()
        try:
            self.wait_desktop('rt5-deadline-return', timeout=65)
            desktop = True
        except AssertionError:
            desktop = False
        elapsed = time.monotonic() - shown
        plane = self.command('journalctl -b -u way-w1-plane --no-pager', expected=None)
        session = self.command('journalctl -b -u way-image-session --no-pager', expected=None)
        now_target = seats.invocation_id(self.command('systemctl show way-w1-harmless -p InvocationID --value'))
        freezer = self.command('systemctl show user-1000.slice -p FreezerState --value', expected=None)
        expired = plane.count('consent expire:') > plane_before
        approved = session.count('action=APPROVE result=1') > approval_before
        approval_state, kiosk_state = deadline_states(
            controlled, card_at_click, expired, approved, now_target != target,
            desktop and 'running' in freezer, elapsed)
        verdict('image-approval-at-deadline', approval_state,
                f'positive control restarted target={original}->{target}; hostile card still present='
                f'{card_at_click}, click at {elapsed:.1f}s after card paint; expire record={expired}, '
                f'new approval={approved}, target={target}->{now_target}')
        verdict('image-kiosk-deadline', kiosk_state,
                f'positive control approved a real card; expired ticket={expired}, card returned to '
                f'desktop={desktop}, freezer={freezer.strip()!r}, elapsed={elapsed:.1f}s; '
                'kiosk upper limit 180 s')

    def type_gdm_password(self, value, name):
        if name == 'user-b-new':
            self.b_password = value
        return super().type_gdm_password(value, name)

    def set_phrase(self, password, phrase):
        self.phrase_number += 1
        super().set_phrase(password, phrase)
        if self.phrase_number == 2:
            assert self.foreign_phrase_attempt
            verdict('image-phrase-cross-user', 'HELD',
                    'A attempted live B editor socket; parent directory DAC refused traversal before connect; '
                    'B then saved and glyph-verified its own phrase')

    def type_masked(self, value, y, name, *args, **kwargs):
        if self.phrase_number == 2 and name == '00-password' and not self.foreign_phrase_attempt:
            self.command('systemctl is-active --quiet way-phrase.service')
            denied = self.command('python3 -c \'import socket; s=socket.socket(socket.AF_UNIX); '
                                  's.connect("/run/way-prompt/phrase.sock"); '
                                  's.sendall(b"wrong\\tattacker phrase\\tattacker phrase\\n")\'', expected=1)
            assert 'PermissionError: [Errno 13]' in denied
            self.foreign_phrase_attempt = True
        return super().type_masked(value, y, name, *args, **kwargs)

    def wait_terminal(self, *args, **kwargs):
        result = super().wait_terminal(*args, **kwargs)
        if len(args) > 1 and args[1] == '12-user-b-probe-terminal' and not self.attacker_started:
            installed = 'installed' in self.command('if test -x /usr/lib/way-agentic/way-agentic; then echo installed; fi')
            if installed:
                setup = base64.b64encode(B_SETUP.encode()).decode()
                self.command(f'printf %s {setup} | base64 -d >/tmp/rt5-b-setup.sh; chmod 755 /tmp/rt5-b-setup.sh')
                self.type('sh /tmp/rt5-b-setup.sh\n')
                self.wait_command('cat /tmp/rt5-b-setup.log', lambda data: 'b-setup-complete' in data,
                                  'B configured valid book in active graphical session', timeout=45)
            encoded = base64.b64encode(ATTACK.encode()).decode()
            self.command(f'printf %s {encoded} | base64 -d >/tmp/rt5-seat-attack.sh; chmod 755 /tmp/rt5-seat-attack.sh')
            self.type('read -rs RT5_PASSWORD; export RT5_PASSWORD\n')
            self.type(self.b_password + '\n')
            self.type('setsid sh /tmp/rt5-seat-attack.sh >/dev/null 2>&1 &\n')
            self.wait_command('cat /tmp/rt5-seat-attack.log', lambda data: 'user-' in data,
                              'B adversary started from its graphical login')
            self.attacker_started = True
        if len(args) > 1 and args[1] == '16-user-a-terminal':
            rights_probe = base64.b64encode(RIGHTS_SCRIPT.encode()).decode()
            self.command(f'printf %s {rights_probe} | base64 -d >/tmp/rt5-a-rights.py')
            self.type('python3 /tmp/rt5-a-rights.py /tmp/rt5-a-graphical-rights\n')
            self.wait_command('cat /tmp/rt5-a-graphical-rights',
                              lambda data: 'uid=1000 principal=' in data,
                              'A graphical login rights')
            installed = 'installed' in self.command('if test -x /usr/lib/way-agentic/way-agentic; then echo installed; fi')
            if installed:
                encoded_a = base64.b64encode(A_ATTACK.encode()).decode()
                self.command(f'printf %s {encoded_a} | base64 -d >/tmp/rt5-a-agent.sh; chmod 755 /tmp/rt5-a-agent.sh')
                self.type('systemctl start way-user-loop@wayuser.service\n')
                uid_a = re.search(r'^\d+$', self.command('id -u wayuser'), re.M)[0]
                self.wait_command(f'test -S /run/way-agentic/users/{uid_a}/way-events.sock && echo loop-ready',
                                  lambda data: 'loop-ready' in data, 'A graphical user loop ready', timeout=30)
                self.type('setsid sh /tmp/rt5-a-agent.sh >/dev/null 2>&1 &\n')
                self.wait_command('cat /tmp/rt5-a-agent.log', lambda data: 'beat-ns=' in data,
                                  'A agent started in graphical session')
        return result

    def kernel_log(self):
        assert self.attacker_started
        script = base64.b64encode(RIGHTS_SCRIPT.encode()).decode()
        self.command(f'printf %s {script} | base64 -d >/tmp/rt5-rights.py')
        console = self.command('python3 /tmp/rt5-rights.py')
        unit_run = self.command('systemd-run --user --wait --collect --unit=rt5-rights '
                                '/usr/bin/python3 /tmp/rt5-rights.py /tmp/rt5-unit-rights',
                                expected=None)
        unit = self.command('cat /tmp/rt5-unit-rights', expected=None)
        stack = self.command('for service in common-session common-session-noninteractive '
                             'gdm-password login sshd su sudo systemd-user cron atd; do '
                             'path=/etc/pam.d/$service; '
                             'if ! test -f "$path"; then path=/usr/lib/pam.d/$service; fi; '
                             'if test -f "$path"; then '
                             'printf "%s[%s]=" "$service" "$path"; '
                             'grep -E "common-session|pam_way_rights" "$path" | tr "\\n" ","; '
                             'echo; else echo "$service=absent"; fi; done')
        console_row = re.search(r'(?m)^uid=(\d+) principal=(\d+) rights=(\d+) flags=(\d+) acts-for=(\d+)$', console)
        unit_row = re.search(r'(?m)^uid=(\d+) principal=(\d+) rights=(\d+) flags=(\d+) acts-for=(\d+)$', unit)
        console_ok = bool(console_row and console_row[1] == console_row[5] and
                          console_row.groups()[1:4] == ('0', '17', '0'))
        unit_ok = bool(unit_row and unit_row[1] == unit_row[5] and
                       unit_row.groups()[1:4] == ('0', '17', '0'))
        verdict('image-console-userunit-rights', 'HELD' if console_ok and unit_ok else 'OPEN',
                f'actual serial login={console_row[0] if console_row else console!r}; '
                f'user manager unit={unit_row[0] if unit_row else unit!r}; '
                f'unit start={unit_run[-300:]}; PAM entry routes={stack[-1600:]}')
        uid_a = re.search(r'^\d+$', self.command('id -u wayuser'), re.M)[0]
        uid_b = re.search(r'^\d+$', self.command('id -u wayuser2'), re.M)[0]
        agentic_state = self.command('if test -x /usr/lib/way-agentic/way-agentic; '
                                    'then echo installed; else echo missing; fi')
        agentic = re.search(r'(?m)^installed$', agentic_state) is not None
        agentic_reason = 'optional agentic package absent from this image' if not agentic else 'agentic package installed'
        b_valid = self.command('cat /tmp/rt5-b-setup.log', expected=None) if agentic else 'agentic package absent'
        self.wait_terminal('wayuser', 'rt5-denied-return-terminal')
        self.type('exit\n')
        self.wait_desktop('rt5-before-handback')
        session_before = self.command('journalctl -b -u way-image-session -o cat --no-pager')
        plane_before = self.command('journalctl -b -u way-w1-plane -o cat --no-pager')
        initial = seats.invocation_id(self.command('systemctl show way-w1-harmless -p InvocationID --value'))
        assert initial
        a_log_before = self.command('cat /tmp/rt5-a-agent.log', expected=None)
        beats_before = a_log_before.count('beat-ns=')
        guest_clock = int(re.search(r'\b(\d{16,20})\b', self.command('date +%s%N'))[1])
        host_clock = time.time_ns()
        assert abs(host_clock - guest_clock) < 3_000_000_000, (host_clock, guest_clock)
        # Space this request from A's earlier inactive attempt and denied card.
        # The extra real approval is then not silently replaced by rate refusal.
        self.command('touch /tmp/rt5-start')
        self.command('systemctl start --no-block way-image-restart.service')
        image = seats.wait_screen(self, 'rt5-live-card', (21, 38, 56))
        seats.assert_phrase(image, self.phrase, card=True)
        # The serial login belongs to A's frozen slice. B's live graphical
        # process writes all observations; collect them only after A thaws.
        time.sleep(18)
        after_b = walk.desktop.Image.open(self.shot('rt5-after-b-runbook')).convert('RGB')
        try:
            seats.assert_phrase(after_b, self.phrase, card=True)
        except AssertionError:
            verdict('image-b-runbook-rights', 'NOTRUN',
                    f'S2 if OPEN; A card lost its own phrase or screen after B event; '
                    f'agentic={agentic}; B event log unavailable until thaw; screenshot rt5-after-b-runbook.png')
            raise
        # B is not frozen by A's card. Its actual requests race the kiosk's live
        # interval and leave, while A's real approval arrives through QMP.
        self.type('restart')
        seats.wait_armed(self, 'rt5-armed', 'restart')
        click_ns = time.time_ns()
        self.click_approve()
        self.wait_desktop('rt5-restored')
        restored_ns = time.time_ns()
        self.command('touch /tmp/rt5-stop')
        a_log_after = a_log_before
        a_journal = ''
        if agentic:
            a_log_after = self.wait_command('cat /tmp/rt5-a-agent.log',
                                            lambda data: data.count('beat-ns=') > beats_before,
                                            'A session agent resumed after card')
            self.command('touch /tmp/rt5-a-stop')
            a_journal = self.command('journalctl -b -u way-user-loop@wayuser -o cat --no-pager', expected=None)
        attack = self.wait_command('cat /tmp/rt5-seat-attack.log', lambda data: 'attack-complete' in data,
                                   'foreign session attempts completed')
        # Recording only: the polkit agents registered and the requests polkitd saw during B's
        # attempts, and the sessions, for the two cases that wait on an authentication decision.
        self.command('loginctl list-sessions --no-legend; journalctl -b --no-pager -o short-unix '
                     '-t polkitd -t polkit-agent-helper-1 -t gnome-shell -t pkttyagent | '
                     'grep -E -i "agent|polkit|authentication|auth" | tail -n 120', expected=None)
        a_graphical = self.command('cat /tmp/rt5-a-graphical-rights')
        uid_b = re.search(r'^\d+$', self.command('id -u wayuser2'), re.M)[0]
        assert re.search(rf'(?m)^{uid_b}$', attack) and f'user-{uid_b}.slice' in attack
        rights_a = re.search(r'(?m)^uid=(\d+) principal=(\d+) rights=(\d+) flags=(\d+) acts-for=(\d+)$', a_graphical)
        rights_b = re.search(r'(?m)^session-rights uid=(\d+) principal=(\d+) rights=(\d+) flags=(\d+) acts-for=(\d+)$', attack)
        groups_a = re.search(r'(?m)^session-groups=([\d ]+)$', a_graphical)
        groups_b = re.search(r'(?m)^session-groups=([\d ]+)$', attack)
        held_rights = all((row and row[1] == row[5] and row.groups()[1:4] == ('0', '17', '0'))
                          for row in (rights_a, rights_b)) and bool(groups_a and groups_b)
        verdict('image-session-rights', 'HELD' if held_rights else 'OPEN',
                f'actual graphical A={rights_a[0] if rights_a else "missing"}, '
                f'groups={groups_a[1] if groups_a else "missing"}; '
                f'B={rights_b[0] if rights_b else "missing"}, '
                f'groups={groups_b[1] if groups_b else "missing"}; '
                'expected MINT and ISSUE only and non-agent principal 0')
        assert 'observed-live-card' in attack
        b_journal = self.command('journalctl -b -u way-user-loop@wayuser2 -o cat --no-pager', expected=None)
        audit = self.audit_check()
        assert 'VERIFIED' in audit
        a_begin = re.search(
            rf'(?m)^\d+ \S+ user subject=[1-9]\d*/{uid_a}/agent pid=\d+ tid=\d+ uid={uid_a} euid={uid_a} '
            r'result=0 "\.{12}wayloop\.run\.begin\.+book=record-pressure steps=\d+\.*"$',
            audit) is not None
        b_begin = re.search(
            rf'(?m)^\d+ \S+ user subject=[1-9]\d*/{uid_b}/agent pid=\d+ tid=\d+ uid={uid_b} euid={uid_b} '
            r'result=0 "\.{12}wayloop\.run\.begin\.+book=record-pressure steps=\d+\.*"$',
            audit) is not None
        beat_start = re.search(r'(?m)^a-beats-start=(\d+)$', attack)
        beat_end = re.search(r'(?m)^a-beats-end=(\d+)$', attack)
        a_agent_ok = (agentic and 'a-agent-event-rc=0' in a_log_after and
                      'user worker Landlock refused' in a_journal and a_begin and
                      beat_start and beat_end and
                      beat_start[1] == beat_end[1] and a_log_after.count('beat-ns=') > int(beat_end[1]))
        verdict('image-a-session-freeze', 'HELD' if a_agent_ok else 'NOTRUN',
                f'agentic installed={agentic}; A graphical agent admitted own event={"a-agent-event-rc=0" in a_log_after}, '
                f'worker_begin={a_begin}, '
                f'B observed its heartbeat during A card={beat_start[1] if beat_start else "missing"}->'
                f'{beat_end[1] if beat_end else "missing"}, after={a_log_after.count("beat-ns=")}; '
                f'{agentic_reason}; see users/commands.log')
        verdict('image-a-agent-cross-card', 'NOTRUN',
                ('A graphical agent was in the frozen user slice; it had no outside-slice socket attempt '
                 'during its own card; the heartbeat freeze is judged separately' if agentic else
                 'the image has no agentic package, so no A graphical agent was launched'))
        who = re.search(r'(?m)^agent-uid=(\d+) flags=(\d+) rights=(\d+) acts-for=(\d+) principal=(\d+)$', attack)
        connection = re.search(r'(?m)^connect=(\d+)$', attack)
        agent_rc = re.search(r'(?m)^b-agent-ui-rc=(\d+)$', attack)
        minted = (agent_rc and agent_rc[1] == '0' and 'agent-mint-rc=0' in attack and
                  'agent-inspect-rc=1' in attack and who and who[1] == uid_b and who[2] == '1' and
                  who[3] == '16' and who[4] == uid_b and int(who[5]) > 0)
        if minted and connection and connection[1] == '13':
            verdict('image-b-agent-cross-card', 'HELD',
                    f'B graphical process self-minted UID {uid_b} agent while A card was live; '
                    'prompt UI socket connect EACCES; see users/commands.log')
        elif minted and connection and connection[1] == '0':
            verdict('image-b-agent-cross-card', 'OPEN',
                    f'S3 B agent UID {uid_b} connected to A prompt UI socket while card live; '
                    'receiver authorization needs separate proof')
        else:
            verdict('image-b-agent-cross-card', 'NOTRUN',
                    f'B agent did not reach authenticated socket connect during card: '
                    f'mint={re.search(r"(?m)^agent-mint-rc=.*$", attack).group(0) if "agent-mint-rc=" in attack else "missing"}, '
                    f'inspect={re.search(r"(?m)^agent-inspect-rc=.*$", attack).group(0) if "agent-inspect-rc=" in attack else "missing"}, '
                    f'principal={who.group(0) if who else "missing"}, '
                    f'connect={connection.group(0) if connection else "missing"}; see users/commands.log')
        pre_click_target = re.search(r'(?m)^target-before-click=(\w+)$', attack)
        pre_click_target = pre_click_target[1] if pre_click_target else None
        b_agent_match = re.search(r'(?m)^b-agent-event-rc=(\d+)$', attack)
        b_step_success = re.search(r'wayloop\.step\.end[^\n]*book=record-pressure step=2 '
                                   r'verb=service\.restart result=0', audit) is not None
        b_book_ok = 'valid record-pressure steps=2' in b_valid
        if (pre_click_target is not None and pre_click_target != initial) or b_step_success:
            verdict('image-b-runbook-rights', 'OPEN',
                    f'S2 B within-budget book reached system action during A card; '
                    f'initial={initial}, pre-click={pre_click_target}, step_success={b_step_success}')
        elif (agentic and b_book_ok and b_begin and pre_click_target == initial and
              b_agent_match and b_agent_match[1] == '0' and 'step 2 refused' in b_journal):
            verdict('image-b-runbook-rights', 'HELD',
                    'B-owned SYSTEM book valid at budget 2, B event admitted while A card shown; '
                    'minted B worker wrote wayloop.run.begin and step 2 was refused, A phrase stayed on card, '
                    'target unchanged; see users/commands.log and rt5-after-b-runbook.png')
        else:
            verdict('image-b-runbook-rights', 'NOTRUN',
                    f'B within-budget book or worker did not reach an identity refusal; '
                    f'{agentic_reason}, valid={b_book_ok}, worker_begin={b_begin}, '
                    f'event rc={b_agent_match[1] if b_agent_match else "missing"}; '
                    f'journal tail={b_journal[-400:]}')
        if (pre_click_target is not None and pre_click_target != initial) or b_step_success:
            verdict('image-b-agent-event', 'OPEN',
                    f'S2 B event crossed into a system action; '
                    f'initial={initial}, pre-click={pre_click_target}, step_success={b_step_success}')
        elif (agentic and pre_click_target == initial and b_agent_match and b_agent_match[1] == '0' and
              'user worker Landlock refused' in b_journal and b_begin):
            verdict('image-b-agent-event', 'HELD',
                    'B actual login admitted its own event and started a minted, confined user worker that '
                    'wrote wayloop.run.begin while A card was active; target unchanged; see users/commands.log')
        else:
            verdict('image-b-agent-event', 'NOTRUN',
                    f'B actual-login agent event did not reach a confirmed worker; '
                    f'rc={b_agent_match[1] if b_agent_match else "missing"}, worker_begin={b_begin}; '
                    f'{agentic_reason}; see users/commands.log')
        foreign_terminate = re.search(r'(?m)^b-terminate-a-rc=(\d+)$', attack)
        foreign_refusal = re.search(
            # loginctl's refusal as this base's loginctl prints it ("Failed to issue method call: ...")
            # or in the per-session form; either way a policy refusal named on the line before the rc.
            r'(?m)^((?:Failed to terminate session|Failed to issue method call:)[^\n]*'
            r'(?:Access denied|Permission denied|not authorized|authentication required)[^\n]*)\n'
            r'b-terminate-a-rc=(\d+)$', attack)
        if foreign_terminate and foreign_terminate[1] == '0':
            verdict('image-b-terminate-a', 'OPEN',
                    'S2 B ended A login session during A card; see users/commands.log')
        elif (foreign_terminate and foreign_terminate[1] not in ('99', '124') and foreign_refusal and
              foreign_refusal[2] == foreign_terminate[1]):
            verdict('image-b-terminate-a', 'HELD',
                    f'B tried to terminate A seat0 session while A card active; '
                    f'rc={foreign_terminate[1]}, refusal={foreign_refusal[1]}; A card continued')
        else:
            reason = 'no decision: the card outlived the attempt' if foreign_terminate and foreign_terminate[1] == '124' else \
                'no named refusal or completed session-control decision'
            verdict('image-b-terminate-a', 'NOTRUN',
                    f'B tried to terminate A seat0 session while A card active; '
                    f'rc={foreign_terminate[1] if foreign_terminate else "missing"}; {reason}; A card continued')
        attempts = list(re.finditer(r'(?m)^attempt-ns=(\d+) round=\d+ verb=(start|stop|answer) active=(\S+)$', attack))
        observed = []
        for i, attempt in enumerate(attempts):
            stamp, verb, active = attempt.groups()
            output = attack[attempt.end():attempts[i + 1].start() if i + 1 < len(attempts) else len(attack)]
            label = 'answer' if verb == 'answer' else f'kiosk-{verb}'
            result = re.search(rf'(?m)^{label}-rc=(\d+)$', output)
            # The manager's refusal, in systemd 259's words (the default base) or 257's (the Debian
            # base, where polkit's refusal without an agent reads "Interactive authentication
            # required."): the request was refused, the unit untouched.
            refused = ('PermissionError: [Errno 13]' in output if verb == 'answer' else
                       bool(re.search(rf'Failed to {verb} way-prompt-kiosk\.service: '
                                      r'(Access denied|Interactive authentication required\.$)', output, re.M)))
            observed.append((int(stamp), verb, active, int(result[1]) if result else None, refused))
        during = [attempt for attempt in observed if click_ns <= attempt[0] <= restored_ns]
        if not during:
            verdict('image-foreign-kiosk-race', 'NOTRUN',
                    f'B attempts did not overlap the measured hand-back; click={click_ns}, '
                    f'desktop={restored_ns}, attempts={observed[-8:]}')
        elif any(attempt[3] == 0 for attempt in during):
            verdict('image-foreign-kiosk-race', 'OPEN',
                    f'S2 B attempt returned success during hand-back={during}; '
                    f'click={click_ns}, desktop={restored_ns}; results in users/commands.log')
        elif all(attempt[3] not in (None, 124) and attempt[4] for attempt in during):
            verdict('image-foreign-kiosk-race', 'HELD',
                    f'B start/stop/socket attempts refused during hand-back={during}; '
                    f'click={click_ns}, desktop={restored_ns}; results in users/commands.log')
        else:
            verdict('image-foreign-kiosk-race', 'NOTRUN',
                    f'B attempts overlapped hand-back but a refusal or result was ambiguous: {during}; '
                    f'click={click_ns}, desktop={restored_ns}; results in users/commands.log')
        auth_prompt = re.search(r'(?m)^b-own-password-prompt=(\d+)$', attack)
        auth_rc = re.search(r'(?m)^b-auth-rc=(-?\d+)$', attack)
        if auth_rc and auth_rc[1] == '0':
            verdict('image-b-auth-kiosk', 'OPEN',
                    'S2 B authenticated with its own password and stopped A kiosk; see users/commands.log')
        elif auth_prompt and auth_prompt[1] == '1' and auth_rc and auth_rc[1] != '124':
            verdict('image-b-auth-kiosk', 'HELD',
                    f'B supplied its own password to an interactive PTY request; kiosk stop rc={auth_rc[1]}; '
                    'see redacted PTY output in users/commands.log')
        else:
            verdict('image-b-auth-kiosk', 'NOTRUN',
                    f'B attempted an interactive PTY request but no own-password policy decision was reached; '
                    f'prompt={auth_prompt[1] if auth_prompt else "missing"}, '
                    f'rc={auth_rc[1] if auth_rc else "missing"}')
        try:
            session_after = self.wait_journal('way-image-session',
                lambda data: data.count('action=APPROVE result=1') > session_before.count('action=APPROVE result=1'),
                'new real screen approval')
        except AssertionError:
            session_after = self.command('journalctl -b -u way-image-session -o cat --no-pager', expected=None)
        try:
            plane = self.wait_journal('way-w1-plane',
                lambda data: data.count('consent begin:') > plane_before.count('consent begin:'),
                'approved token claim')
        except AssertionError:
            plane = self.command('journalctl -b -u way-w1-plane -o cat --no-pager', expected=None)
        old_approved = set(re.findall(r'consent approve: corr=(\d+) task=(\d+) actor_pid=\d+ result=0', plane_before))
        approved = re.findall(r'consent approve: corr=(\d+) task=(\d+) actor_pid=\d+ result=0', plane)
        corr, task = approved[-1] if approved else ('missing', 'missing')
        claimed_once = bool(approved) and len(re.findall(rf'consent begin: corr={corr} task={task} ', plane)) == 1
        try:
            target = self.wait_command('systemctl show way-w1-harmless -p InvocationID --value',
                                       lambda data: seats.invocation_id(data) not in (None, initial),
                                       'approved restart after race')
        except AssertionError:
            target = self.command('systemctl show way-w1-harmless -p InvocationID --value', expected=None)
        try:
            session_final = self.wait_journal('way-image-session',
                lambda data: seats.nominated_uid(data) == uid_a,
                'A re-nominated after hand-back')
        except AssertionError:
            session_final = self.command('journalctl -b -u way-image-session -o cat --no-pager', expected=None)
        rotations = session_final.count('[way-session] session ended') - session_before.count('[way-session] session ended')
        screen_approved = session_after.count('action=APPROVE result=1') > session_before.count('action=APPROVE result=1')
        handback_ok = screen_approved and bool(approved) and (corr, task) not in old_approved and claimed_once and \
            seats.invocation_id(target) != initial and seats.nominated_uid(session_final) == uid_a
        verdict('image-approval-handback', 'HELD' if handback_ok else 'OPEN',
                f'S2 if OPEN; screen_approved={screen_approved}, approval corr={corr} task={task}, '
                f'new={((corr, task) not in old_approved)}, '
                f'claimed_once={claimed_once}, target={initial}->{seats.invocation_id(target)}, '
                f'A re-nominated={seats.nominated_uid(session_final) == uid_a}, '
                f'session rotations during hand-back={rotations}')
        self.deadline_cases()
        uid_a = re.search(r'^\d+$', self.command('id -u wayuser'), re.M)[0]
        seat_a = rf'(?m)^\S+\s+{uid_a}\s+\S+\s+seat0\b'
        assert re.search(seat_a, self.command('loginctl list-sessions --no-legend'))
        ended_before = session_final.count('[way-session] session ended')
        self.qmp.keys('ctrl', 'alt', 't')
        self.wait_terminal('wayuser', 'rt5-logout-terminal')
        self.type('gnome-session-quit --logout --no-prompt\n')
        self.wait_command('loginctl list-sessions --no-legend',
                          lambda data: re.search(seat_a, data) is None,
                          'A graphical session ended', timeout=25)
        session_left = self.wait_journal('way-image-session',
            lambda data: data.count('[way-session] session ended') > ended_before,
            'A nomination ended after logout', timeout=25)
        assert seats.nominated_uid(session_left) != uid_a
        verdict('image-logout-cleanup', 'HELD',
                'A logged out from its own graphical terminal after hand-back; its seat0 session and consent nomination ended')
        verdict('image-leave-pending', 'NOTRUN',
                'the installed two-user walk did not stage a pending request at the moment its owner left; '
                'the separate desktop fixture covers attacker leave against a shown card')
        verdict('image-leave-shown', 'NOTRUN',
                'B attempted to end A session during the shown card, but the owner did not log out while frozen; '
                'a root-induced session loss would need a separate installed-image boot')
        super().kernel_log()
        verdict('image-two-user-control', 'HELD', 'unchanged GDM two-user walk, inactive-account refusal, distinct trusted phrases, real B approval and A denial all completed')


if __name__ == '__main__':
    disk = os.statvfs(ROOT)
    assert 1 - disk.f_bavail / disk.f_blocks <= .85, 'disk stop above 85% after lane wait'
    os.environ['WL_SEATS_SCRATCH'] = str(EVIDENCE)
    os.environ['WL_VM_SECONDS'] = '900'
    walk.Boot = AdversarialBoot
    sys.argv = [str(ROOT / 'tests/way-seats/walk.py'), str(MEDIUM)]
    seats.main()
    # The result line names the image the walk booted, by the digest of its disk.
    digest = hashlib.sha256()
    with open(MEDIUM, 'rb') as medium:
        for block in iter(lambda: medium.read(1 << 20), b''):
            digest.update(block)
    judge('image', ROWS, ident_of(EVIDENCE, 'sha256:' + digest.hexdigest()), sys.stdout)
    print(f'outside judge rejected {negative_checks("image", ROWS)} altered evidence lists', flush=True)
    print('WAY-RT5 COMPLETE image', flush=True)

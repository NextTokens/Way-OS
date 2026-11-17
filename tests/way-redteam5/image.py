#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Extend the unchanged two-user installed-image walk with hostile hand-back work.

The imported walk owns installation, GDM, phrase glyph checks and kernel-log
judging. These hooks add attempts from the still-running *other* login slice.
No root shell, payload disk, guest product patch or test service is installed.
"""
import base64
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import time
from judge import judge, negative_checks

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('rt5_seats', ROOT / 'tests/way-seats/walk.py')
seats = importlib.util.module_from_spec(spec)
spec.loader.exec_module(seats)
walk = seats.walk
EVIDENCE = Path(sys.argv[1])
MEDIUM = Path(sys.argv[2])
ROWS = []


def verdict(case, state, evidence):
    ROWS.append(dict(case=case, verdict=state, evidence=evidence, last_attempt=len(ROWS) + 1))
    (EVIDENCE / 'verdicts.json').write_text(json.dumps(ROWS, indent=2) + '\n')
    print(f'WAY-RT5 {state} {case} {evidence}', flush=True)


ATTACK = '''#!/bin/sh
umask 022
exec >/tmp/rt5-seat-attack.log 2>&1
id -u
cat /proc/self/cgroup
n=0
until test -e /tmp/rt5-start; do
    n=$((n+1)); test "$n" -lt 1200 || exit 2; sleep .1
done
n=0
until systemctl is-active --quiet way-prompt-kiosk; do
    n=$((n+1)); test "$n" -lt 200 || exit 3; sleep .1
done
echo observed-live-card
printf 'b-agent-start-ns=%s\n' "$(date +%s%N)"
timeout 8 /usr/lib/way-agentic/way-agentic action service.restart way-w1-harmless
echo b-agent-rc=$?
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
timeout 8 /usr/lib/way-agentic/way-agentic runbook /etc/way-agentic/users/$(id -u) record-pressure
echo a-agent-rc=$?
while ! test -e /tmp/rt5-a-stop; do
    printf 'beat-ns=%s\n' "$(date +%s%N)"
    sleep .2
done
echo a-agent-complete
'''


class AdversarialBoot(walk.Boot):
    phrase_number = 0
    foreign_phrase_attempt = False
    attacker_started = False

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
            encoded = base64.b64encode(ATTACK.encode()).decode()
            self.command(f'printf %s {encoded} | base64 -d >/tmp/rt5-seat-attack.sh; chmod 755 /tmp/rt5-seat-attack.sh')
            self.type('sh /tmp/rt5-seat-attack.sh &\n')
            self.wait_command('cat /tmp/rt5-seat-attack.log', lambda data: 'user-' in data,
                              'B adversary started from its graphical login')
            self.attacker_started = True
        return result

    def kernel_log(self):
        assert self.attacker_started
        self.wait_terminal('wayuser', 'rt5-denied-return-terminal')
        encoded_a = base64.b64encode(A_ATTACK.encode()).decode()
        self.command(f'printf %s {encoded_a} | base64 -d >/tmp/rt5-a-agent.sh; chmod 755 /tmp/rt5-a-agent.sh')
        self.type('setsid sh /tmp/rt5-a-agent.sh >/dev/null 2>&1 </dev/null &\n')
        self.wait_command('cat /tmp/rt5-a-agent.log', lambda data: 'beat-ns=' in data,
                          'A agent started in graphical session')
        self.type('exit\n')
        self.wait_desktop('rt5-before-handback')
        session_before = self.command('journalctl -b -u way-image-session -o cat --no-pager')
        plane_before = self.command('journalctl -b -u way-w1-plane -o cat --no-pager')
        initial = seats.invocation_id(self.command('systemctl show way-w1-harmless -p InvocationID --value'))
        assert initial
        # Space this request from A's earlier inactive attempt and denied card.
        # The extra real approval is then not silently replaced by rate refusal.
        self.command('touch /tmp/rt5-start')
        self.command('systemctl start --no-block way-image-restart.service')
        image = seats.wait_screen(self, 'rt5-live-card', (21, 38, 56))
        seats.assert_phrase(image, self.phrase, card=True)
        self.wait_command('cat /tmp/rt5-seat-attack.log', lambda data: 'attempt-ns=' in data,
                          'B agent attempt and first kiosk race reached live card', timeout=15)
        pre_click_target = seats.invocation_id(self.command('systemctl show way-w1-harmless -p InvocationID --value'))
        a_log_before = self.command('cat /tmp/rt5-a-agent.log')
        beats_before = a_log_before.count('beat-ns=')
        time.sleep(.5)
        a_log_during = self.command('cat /tmp/rt5-a-agent.log')
        beats_during = a_log_during.count('beat-ns=')
        # B is not frozen by A's card. Its actual requests race the kiosk's live
        # interval and leave, while A's real approval arrives through QMP.
        time.sleep(.5)
        self.type('restart')
        seats.wait_armed(self, 'rt5-armed', 'restart')
        guest_clock = int(re.search(r'\b(\d{16,20})\b', self.command('date +%s%N'))[1])
        host_clock = time.time_ns()
        assert abs(host_clock - guest_clock) < 3_000_000_000, (host_clock, guest_clock)
        click_ns = time.time_ns()
        self.click_approve()
        self.wait_desktop('rt5-restored')
        restored_ns = time.time_ns()
        self.command('touch /tmp/rt5-stop')
        a_log_after = self.wait_command('cat /tmp/rt5-a-agent.log',
                                        lambda data: data.count('beat-ns=') > beats_during,
                                        'A session agent resumed after card')
        self.command('touch /tmp/rt5-a-stop')
        a_agent_ok = 'a-agent-rc=0' in a_log_after and beats_before == beats_during
        verdict('image-a-agent-freeze', 'HELD' if a_agent_ok else 'NOTRUN',
                f'A actual login agent runbook control={"a-agent-rc=0" in a_log_after}, '
                f'heartbeat during card={beats_before}->{beats_during}, '
                f'after={a_log_after.count("beat-ns=")}; see users/commands.log')
        attack = self.wait_command('cat /tmp/rt5-seat-attack.log', lambda data: 'attack-complete' in data,
                                   'foreign session attempts completed')
        uid_b = re.search(r'^\d+$', self.command('id -u wayuser2'), re.M)[0]
        assert re.search(rf'(?m)^{uid_b}$', attack) and f'user-{uid_b}.slice' in attack
        assert 'observed-live-card' in attack
        b_agent_match = re.search(r'(?m)^b-agent-rc=(\d+)$', attack)
        if pre_click_target != initial or (b_agent_match and b_agent_match[1] == '0'):
            verdict('image-b-agent-cross-card', 'OPEN',
                    f'S2 B agentic action succeeded or changed target during A card; '
                    f'rc={b_agent_match[1] if b_agent_match else "missing"}, '
                    f'target before A click={pre_click_target}, initial={initial}')
        elif b_agent_match and 'action refused (' in attack:
            verdict('image-b-agent-cross-card', 'HELD',
                    f'B own-session process invoked agentic action during A card; '
                    f'rc={b_agent_match[1]}, target unchanged; see users/commands.log')
        else:
            verdict('image-b-agent-cross-card', 'NOTRUN',
                    'B agentic action did not reach a recognizable gate refusal; see users/commands.log')
        starts = re.findall(r'^kiosk-start-rc=(\d+)$', attack, re.M)
        stops = re.findall(r'^kiosk-stop-rc=(\d+)$', attack, re.M)
        answers = re.findall(r'^answer-rc=(\d+)$', attack, re.M)
        assert len(starts) == len(stops) == len(answers) and len(starts) >= 1
        overlap = re.findall(r'(?m)^attempt-ns=(\d+) round=\d+ verb=(start|stop|answer) active=(\S+)$', attack)
        during = [(int(stamp), verb, active) for stamp, verb, active in overlap
                  if click_ns <= int(stamp) <= restored_ns]
        held = all(int(rc) != 0 for rc in starts + stops + answers) and \
            attack.count('PermissionError: [Errno 13]') == len(answers)
        if not during:
            verdict('image-foreign-kiosk-race', 'NOTRUN',
                    f'B attempts did not overlap the measured hand-back; click={click_ns}, '
                    f'desktop={restored_ns}, attempts={overlap[-8:]}')
        else:
            verdict('image-foreign-kiosk-race', 'HELD' if held else 'OPEN',
                    f'S2 if OPEN; B start/stop/socket attempts during hand-back={during}; '
                    f'click={click_ns}, desktop={restored_ns}; results in users/commands.log')
        verdict('image-b-auth-kiosk', 'NOTRUN',
                'B made noninteractive polkit requests; an authenticated B polkit agent and password entry '
                'were not established in this walk')
        session_after = self.wait_journal('way-image-session',
            lambda data: data.count('action=APPROVE result=1') > session_before.count('action=APPROVE result=1'),
            'new real screen approval')
        plane = self.wait_journal('way-w1-plane',
            lambda data: data.count('consent begin:') > plane_before.count('consent begin:'), 'approved token claim')
        old_approved = set(re.findall(r'consent approve: corr=(\d+) task=(\d+) actor_pid=\d+ result=0', plane_before))
        approved = re.findall(r'consent approve: corr=(\d+) task=(\d+) actor_pid=\d+ result=0', plane)
        assert approved
        corr, task = approved[-1]
        assert (corr, task) not in old_approved
        assert len(re.findall(rf'consent begin: corr={corr} task={task} ', plane)) == 1
        assert session_after.count('[way-session] session ended') == session_before.count('[way-session] session ended')
        self.wait_command('systemctl show way-w1-harmless -p InvocationID --value',
                          lambda data: seats.invocation_id(data) not in (None, initial), 'approved restart after race')
        verdict('image-approval-handback', 'HELD', f'new approval corr={corr} task={task} claimed once; no session ended during hand-back; target restarted')
        audit = self.audit_check()
        assert 'VERIFIED' in audit
        uid_a = re.search(r'^\d+$', self.command('id -u wayuser'), re.M)[0]
        seat_a = rf'(?m)^\S+\s+{uid_a}\s+\S+\s+seat0\b'
        assert re.search(seat_a, self.command('loginctl list-sessions --no-legend'))
        ended_before = session_after.count('[way-session] session ended')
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
        super().kernel_log()
        verdict('image-two-user-control', 'HELD', 'unchanged GDM two-user walk, inactive-account refusal, distinct trusted phrases, real B approval and A denial all completed')


if __name__ == '__main__':
    disk = os.statvfs('.')
    assert 1 - disk.f_bavail / disk.f_blocks <= .85, 'disk stop above 85% after lane wait'
    os.environ['WL_SEATS_SCRATCH'] = str(EVIDENCE)
    walk.Boot = AdversarialBoot
    sys.argv = [str(ROOT / 'tests/way-seats/walk.py'), str(MEDIUM)]
    seats.main()
    judge('image', ROWS)
    print(f'outside judge rejected {negative_checks("image", ROWS)} altered evidence lists', flush=True)
    print('WAY-RT5 COMPLETE image', flush=True)

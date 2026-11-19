# SPDX-License-Identifier: GPL-3.0-or-later
# Installed-image test through user login and QMP, with no payload or back door.
import importlib.util, os, pathlib, re, secrets, time
root=pathlib.Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('image_walk',root/'tests/way-image/walk.py')
walk=importlib.util.module_from_spec(spec);spec.loader.exec_module(walk)
run=pathlib.Path(os.environ.get('WL_AGENTIC_TEST_SCRATCH',root/'local/tmp/way-agentic'))/('image-action-'+secrets.token_hex(3));run.mkdir()
print('way-agentic image action evidence:',run,flush=True)
disk=run/'installed.qcow2'
# The combined installer: the live kiosk probe (and the shutdown flush unit) on this disk.
probe=walk.install_with_kiosk_probe(pathlib.Path(os.environ.get('WL_AGENTIC_IMAGE_OUT',root/'local/build/way-agentic/image'))/'way-agentic.qcow2',disk,run)
b=walk.Boot(disk,run/'guest')
assert probe.disk==b.disk.resolve()
try:
    password='walk'+secrets.token_hex(8)
    b.setup(password,'yes','yes');b.login(password);b.graphical_login(password)
    b.phrase=walk.fresh_phrase();b.set_phrase(password,b.phrase)
    # set_phrase passes the secure attention screen (its key, then the phrase form): its live isolation.
    walk.kiosk_probe_result(b,'attention','way-sak-kiosk')
    assert 'active' in b.command('systemctl is-active way-loop way-agentic-watch')
    initial=b.command('systemctl show way-w1-harmless -p InvocationID --value')
    # The actual installed extension launches the ordinary ai client. The fixed
    # polkit bridge creates a confined requester; the real isolated card follows.
    b.qmp.keys('meta_l','slash');time.sleep(.4)
    b.type('restart way-w1-harmless\n');time.sleep(2)
    b.shot('01-action-card')
    b.type('restart');time.sleep(1.5);b.qmp.move(100,100);time.sleep(.05);b.qmp.click(850,550)
    time.sleep(2);b.shot('02-action-approved')
    result=b.command('journalctl -b -u way-agentic-restart --no-pager')
    assert 'outcome status=0' in result,result
    assert b.command('systemctl show way-w1-harmless -p InvocationID --value') != initial
    assert re.search(r'^2$',b.command("journalctl -b -u way-w1-harmless --no-pager | grep -c 'Started way-w1-harmless.service'"),re.M)
    prompt=b.command('journalctl -b -u way-image-session --no-pager')
    assert 'frozen=yes' in prompt and 'action=APPROVE result=1' in prompt,prompt
    # The card's live isolation, read once the ordinary session is back (frozen during the card).
    walk.kiosk_probe_result(b,'card','way-prompt-kiosk')
    audit=b.audit_check()
    assert 'VERIFIED' in audit and 'dropped: 0 events' in audit,audit
    assert 'running' in b.command('systemctl is-system-running --wait')
    b.poweroff()
    print('PASS installed Ask Bar exact action, isolated card (both kiosks live-checked), confined requester, one restart, TPM audit',flush=True)
finally:
    b.close()

# SPDX-License-Identifier: GPL-3.0-or-later
"""Outside tests: actual clients, endpoints, cards and recorded effects."""
import os, pathlib, shutil, subprocess as sp, sys, time
root=pathlib.Path(__file__).resolve().parents[2]
os.umask(0o077)
variant=sys.argv[1]
work=pathlib.Path(os.environ.get('WL_AGENTIC_TEST_SCRATCH', root/'local/tmp/way-agentic'))/f'h-{variant}-{os.getpid()}'
work.mkdir(mode=0o700)
conf=work/'config'; conf.mkdir(mode=0o700)
state=work/'state'; state.mkdir(mode=0o700)
for f in (root/'services/agentic/examples').iterdir(): shutil.copyfile(f,conf/f.name)
build=pathlib.Path(os.environ.get('WL_AGENTIC_TEST_OUT', root/'local/build/way-agentic'))
agent=build/variant/'bin/way-agentic'; gate=build/'gate'/variant; ask=build/'ask'/variant/'bin'
# Every child runs with work as its cwd; the socket name stays short in a long checkout.
env={**os.environ,'WAY_RUNTIME_DIR':'/proc/self/cwd','WAY_ACTION_CLIENT':str(agent),
     'WAY_AGENTIC_STATE_DIR':str(state),
     'ASAN_OPTIONS':'detect_leaks=1:exitcode=97','UBSAN_OPTIONS':'halt_on_error=1:exitcode=97'}
procs=[]; logs=[]; checks=0

def check(ok, why):
    global checks
    assert ok, why
    checks+=1

def call(argv, extra=None, ok=True, expected=None):
    p=sp.run(list(map(str,argv)),env={**env,**(extra or {})},cwd=work,stdout=sp.PIPE,stderr=sp.STDOUT,timeout=15)
    text=p.stdout.decode(errors='replace')
    if ok: check(p.returncode==0,(argv,p.returncode,text))
    else: check(p.returncode!=0,(argv,text))
    if expected is not None: check(p.returncode==expected,(argv,p.returncode,text))
    check('Sanitizer' not in text and 'runtime error:' not in text,text)
    return text

def start(name,argv,extra=None,stdin=None):
    f=open(work/(name+'.log'),'wb'); logs.append(f)
    p=sp.Popen(list(map(str,argv)),env={**env,**(extra or {})},cwd=work,stdout=f,stderr=sp.STDOUT,stdin=stdin)
    procs.append(p)
    daemon_cwd=pathlib.Path(f'/proc/{p.pid}/cwd').resolve()
    assert daemon_cwd==work.resolve(), f'{name} cwd is {daemon_cwd}, expected {work.resolve()}'
    return p

def wait_for(fn,why):
    end=time.monotonic()+12
    while time.monotonic()<end:
        if fn():return
        time.sleep(.025)
    raise AssertionError(why)

def text(name):
    f=work/name
    return f.read_text(errors='replace') if f.exists() else ''

try:
    plane=start('plane',[gate/'bin/agentd'])
    wait_for(lambda:(work/'agentd.sock').exists(),'plane endpoint')
    gr=start('gate',[gate/'tests/wayagent-rec','--setup-file',work/'setup'],
        {'WAY_STUB_RIGHTS':'agent,fs,process','WAY_RESTART_RECORD':str(work/'restarts')})
    wait_for(lambda:(work/'wayagent.sock').exists(),'gate endpoint')
    prompt=start('prompt',[gate/'bin/way-session','--uid',str(os.getuid()),'--',gate/'bin/wayconsent'],
        {'WAY_STUB_RIGHTS':'session,nominate'},sp.PIPE)
    wait_for(lambda:'ready pid=' in text('prompt.log'),'presenter ready')
    providers=work/'providers';providers.mkdir()
    start('broker',[ask/'wayllm-broker','--config',providers])
    start('ask',[ask/'way-askd'])
    wait_for(lambda:(work/'way-ask.sock').exists(),'ask endpoint')
    q=call([ask/'ai','why restart way-w1-harmless?'],ok=False)
    check('[AI ERROR] AI not configured.' in q and not (work/'restarts').exists(),
          'unconfigured question did not act')
    for hostile in ['restart way-w1-harmless; proc.kill 1','restart way-w1-harmless and restart x',
                    'restart  way-w1-harmless','restart way-w1-harmless\n','restart way-w1-harmless\x1b[2J',
                    'restart way-w1-harmless\u202e','restart '+'x'*3080]:
        refused=any(c in hostile for c in ['\n','\x1b','\u202e']) or len(hostile)>3072
        answer=call([ask/'ai',hostile],ok=False,expected=2 if refused else 3)
        check(('[AI ERROR] AI not configured.' in answer) if not refused else
              (bool(answer) and 'AI not configured.' not in answer),
              ('hostile input must be classified before dispatch', repr(hostile), answer))
    check('prompt task=' not in text('prompt.log'),'hostile inputs raised no card')
    ai=start('action',[ask/'ai','restart','way-w1-harmless'])
    wait_for(lambda:'prompt task=' in text('prompt.log'),'exact action raises card')
    check(not (work/'restarts').exists(),'no effect before approval')
    time.sleep(.7);prompt.stdin.write(b'approve restart\n');prompt.stdin.flush()
    check(ai.wait(timeout=12)==0,text('action.log'));check(text('restarts').count('way-w1-harmless')==1,'one restart')
    check('cpu ' in call([gate/'bin/wayagent-cli','ask','kstats.read']),'Linux counters')
    packages=call([gate/'bin/wayagent-cli','ask','pkg.list'])
    check('output:' in packages and 'status=0' in packages,'installed package reader')
    call([gate/'bin/wayagent-cli','ask','pkg.list','unexpected'],ok=False)
    for path in ['/var/log/../etc/passwd','/var/log/subdir/log','/tmp/log']:
        call([gate/'bin/wayagent-cli','ask','log.read',path],ok=False)
    for verb in ['fs.write','fs.mkdir','proc.kill','audit.read','llm.chat']:
        output=call([gate/'bin/wayagent-cli','ask','--budget','3',verb,'x'],ok=False)
        check('status=-3' in output and 'error:' in output,verb+' explicit refusal')
    call([agent,'check',conf,'restart-failed-service','SERVICE=way-w1-harmless'])
    good='name = bad\nrisk_budget = 2\nstep.1 = service.restart ${SERVICE}\n'
    for n,data in enumerate([good+'name = duplicate\n',good+'typo = yes\n',good.replace('step.1','step.2'),
             good+'step.2 = unknown x\n',good.replace('2','0',1),good+'#'+'x'*4096,
             good.replace('${SERVICE}','${OUTPUT_1}'),good.replace('service.restart','${SERVICE}')]):
        (conf/'bad.run').write_text(data)
        call([agent,'check',conf,'bad','SERVICE=way-w1-harmless'],ok=False)
    (conf/'bad.run').write_text(good);os.chmod(conf/'bad.run',0o666)
    call([agent,'check',conf,'bad','SERVICE=way-w1-harmless'],ok=False)
    (conf/'bad.run').unlink(); (conf/'bad.run').symlink_to(conf/'restart-failed-service.run')
    call([agent,'check',conf,'bad','SERVICE=way-w1-harmless'],ok=False)
    (conf/'bad.run').unlink()
    call([agent,'tool',conf,'telemetry'])
    (conf/'memory-pressure.trigger').write_text("name = memory-pressure\nevent = memory.pressure\naction = record-pressure\nrisk_budget = 0\nmax_invocations = 1\nwindow_seconds = 60\ncooldown_seconds = 60\n")
    # Two matching triggers still report acceptance when one worker starts;
    # the other's busy reservation must not turn an admitted effect into refusal.
    (conf/'also-pressure.trigger').write_text((conf/'memory-pressure.trigger').read_text().replace('name = memory-pressure','name = also-pressure'))
    call([agent,'state-init',conf])
    call([agent,'state-init',conf],ok=False)
    loop=start('loop',[agent,'loop',conf]);wait_for(lambda:(work/'way-events.sock').exists(),'event endpoint')
    stale=state/f'rates.v1.{loop.pid}.new'
    stale.write_text('crash left this temporary')
    call([agent,'event','service.failed','way-w1-harmless'],ok=False)
    check('key=wayloop.event.refused' in text('audit.log'),'unauthorized event audited')
    call([agent,'event','service.failed','way-w1-harmless'],{'WAY_STUB_RIGHTS':'session'})
    check(not stale.exists(),'safe stale temporary removed before reservation')
    wait_for(lambda:text('prompt.log').count('prompt task=')==2,'trigger raises card')
    check(text('restarts').count('way-w1-harmless')==1,'trigger waits for approval')
    for _ in range(3): call([agent,'event','service.failed','way-w1-harmless'],{'WAY_STUB_RIGHTS':'session'},ok=False)
    time.sleep(.7);prompt.stdin.write(b'approve restart\n');prompt.stdin.flush()
    wait_for(lambda:text('audit.log').count('key=wayloop.run.end')==2,'runbook completed')
    check(text('restarts').count('way-w1-harmless')==2,'trigger restarted once')
    wait_for(lambda:text('audit.log').count('key=wayloop.worker.end')==1,'worker reaped')
    completed=1
    call([agent,'event','memory.pressure','high'],{'WAY_STUB_RIGHTS':'session'})
    completed+=1
    wait_for(lambda:text('audit.log').count('key=wayloop.worker.end')==completed,'telemetry complete')
    call([agent,'event','memory.pressure','high'],{'WAY_STUB_RIGHTS':'session'},ok=False)
    saved=(state/'rates.v1').read_bytes()
    loop.terminate();check(loop.wait(timeout=5)==0,'loop stopped for restart')
    loop=start('loop-restart',[agent,'loop',conf]);wait_for(lambda:(work/'way-events.sock').exists(),'restarted endpoint')
    refusal=call([agent,'event','service.failed','way-w1-harmless'],{'WAY_STUB_RIGHTS':'session'},ok=False)
    check('event refused (-11)' in refusal,'restart kept service cooldown, not broken state')
    refusal=call([agent,'event','memory.pressure','high'],{'WAY_STUB_RIGHTS':'session'},ok=False)
    check('event refused (-11)' in refusal,'restart kept pressure cooldown, not broken state')
    # SIGHUP refuses weaker files and keeps the old admissions and config.
    old=(conf/'memory-pressure.trigger').read_text()
    (conf/'memory-pressure.trigger').write_text(old.replace('max_invocations = 1','max_invocations = 2'))
    loop.send_signal(__import__('signal').SIGHUP)
    wait_for(lambda:'key=wayloop.reload.refused' in text('audit.log'),'weaker reload refused')
    call([agent,'event','memory.pressure','high'],{'WAY_STUB_RIGHTS':'session'},ok=False)
    (conf/'memory-pressure.trigger').write_text(old)
    loop.send_signal(__import__('signal').SIGHUP)
    wait_for(lambda:'key=wayloop.reload ' in text('audit.log'),'valid reload')
    call([agent,'event','memory.pressure','high'],{'WAY_STUB_RIGHTS':'session'},ok=False)
    fresh=conf/'new-pressure.trigger'
    fresh_text='name = new-pressure\nevent = service.failed\naction = record-pressure\nrisk_budget = 0\nfilter = new-service\nmax_invocations = 1\nwindow_seconds = 60\ncooldown_seconds = 60\n'
    fresh.write_text(fresh_text)
    previous=text('audit.log').count('key=wayloop.reload ')
    loop.send_signal(__import__('signal').SIGHUP)
    wait_for(lambda:text('audit.log').count('key=wayloop.reload ')>previous,'new trigger reload')
    call([agent,'event','service.failed','new-service'],{'WAY_STUB_RIGHTS':'session'},ok=False)
    fresh.unlink()
    previous=text('audit.log').count('key=wayloop.reload ')
    loop.send_signal(__import__('signal').SIGHUP)
    wait_for(lambda:text('audit.log').count('key=wayloop.reload ')>previous,'removed trigger reload')
    # A newly added file at process start gets its own full cooldown while
    # previously configured trigger histories remain usable.
    loop.terminate();check(loop.wait(timeout=5)==0,'loop stopped before new-name startup')
    fresh.write_text(fresh_text)
    loop=start('loop-added',[agent,'loop',conf]);wait_for(lambda:(work/'way-events.sock').exists(),'new-name endpoint')
    refusal=call([agent,'event','service.failed','new-service'],{'WAY_STUB_RIGHTS':'session'},ok=False)
    check('event refused (-11)' in refusal,'new startup name cooled down, not broken')
    refusal=call([agent,'event','memory.pressure','high'],{'WAY_STUB_RIGHTS':'session'},ok=False)
    check('event refused (-11)' in refusal,'old rate survived new-name startup')
    fresh.unlink()
    previous=text('audit.log').count('key=wayloop.reload ')
    loop.send_signal(__import__('signal').SIGHUP)
    wait_for(lambda:text('audit.log').count('key=wayloop.reload ')>previous,'startup name removed')
    # A live mutation, damaged restart and missing restart all fail closed.
    (state/'rates.v1').write_bytes(saved[:-1]+b'X')
    refusal=call([agent,'event','memory.pressure','high'],{'WAY_STUB_RIGHTS':'session'},ok=False)
    check('event refused (-74)' in refusal,'live damage distinguished from cooldown')
    loop.terminate();check(loop.wait(timeout=5)==0,'loop stopped after damage')
    loop=start('loop-damaged',[agent,'loop',conf]);wait_for(lambda:(work/'way-events.sock').exists(),'damaged endpoint')
    refusal=call([agent,'event','memory.pressure','high'],{'WAY_STUB_RIGHTS':'session'},ok=False)
    check('event refused (-74)' in refusal,'damaged restart distinguished from cooldown')
    loop.terminate();check(loop.wait(timeout=5)==0,'damaged loop stopped')
    (state/'rates.v1').unlink()
    loop=start('loop-missing',[agent,'loop',conf]);wait_for(lambda:(work/'way-events.sock').exists(),'missing endpoint')
    refusal=call([agent,'event','memory.pressure','high'],{'WAY_STUB_RIGHTS':'session'},ok=False)
    check('event refused (-74)' in refusal,'missing restart distinguished from cooldown')
    loop.terminate();check(loop.wait(timeout=5)==0,'missing loop stopped')
    (state/'rates.v1').write_bytes(saved)
    loop=start('loop-restored',[agent,'loop',conf]);wait_for(lambda:(work/'way-events.sock').exists(),'restored endpoint')
    refusal=call([agent,'event','memory.pressure','high'],{'WAY_STUB_RIGHTS':'session'},ok=False)
    check('event refused (-11)' in refusal,'restored state is valid and cooling down')
    check(text('audit.log').count('key=wayloop.state.refused')>=3,'state failures audited')
    check(text('restarts').count('way-w1-harmless')==2,'rate tests caused no new effects')
    # A later file edit cannot increase this trigger's admitted risk budget.
    (conf/'record-pressure.run').write_text('name = record-pressure\nrisk_budget = 2\nstep.1 = service.restart way-w1-harmless\n')
    call([agent,'event','audit.refusal-burst','high'],{'WAY_STUB_RIGHTS':'session'})
    completed+=1
    wait_for(lambda:text('audit.log').count('key=wayloop.worker.end')==completed,'changed book refused')
    check('book exceeds admitted trigger budget' in text('loop-restored.log'),'admission budget retained')
    check(text('prompt.log').count('prompt task=')==2,'changed file raised no card')
    a=text('audit.log')
    for key in ['wayloop.fire','wayloop.throttle','wayloop.step.begin','wayloop.step.end','wayagent.consent.execute']:
        check('key='+key in a,'audit '+key)
    print(f'PASS way-agentic {variant}: {checks} checks; {work}')
finally:
    for p in reversed(procs):
        if p.poll() is None:p.terminate()
        try:p.wait(timeout=5)
        except sp.TimeoutExpired:p.kill();p.wait()
    for f in logs:f.close()
    for f in work.glob('*.log'):
        t=f.read_text(errors='replace'); assert 'Sanitizer' not in t and 'runtime error:' not in t,t

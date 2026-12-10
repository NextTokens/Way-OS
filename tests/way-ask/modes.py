#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Product broker and setup against a local TLS test double; no provider account.
After BIN SETUP WORK, pass --local-facts for focused ordinary-user coverage.
Run --local-facts-fixture under unshare --user --map-root-user --mount --propagation private.
"""
import http.server
import contextlib
import io
import runpy
import errno
import json
import os
import platform
from pathlib import Path
import resource
import select
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from unittest.mock import patch

BIN, SETUP, WORK = map(lambda value: Path(value).resolve(), sys.argv[1:4])
WORK.mkdir(mode=0o700, parents=True)
os.chmod(WORK, 0o700)
os.chdir(WORK)
os.environ['WAY_RUNTIME_DIR'] = '/proc/self/cwd'
os.environ['TMPDIR'] = str(WORK)
install = WORK / 'installed'
install.mkdir(mode=0o700)
(install / 'etc/wayllm/providers.d').mkdir(parents=True)
token = secrets.token_hex(512)  # maximum supported credential, generated for this loopback fixture
wrong = secrets.token_hex(24)
requests = []
processes = []
logs = []
checks = 0


def check(ok, name):
    global checks
    if not ok:
        raise AssertionError(name)
    checks += 1
    print('  PASS', name, flush=True)


def audit_has(data, name, host, result):
    exact = f' host={host} result={result}'.encode()
    prefix = name.encode() + b' '
    return any(line.startswith(prefix) and line.endswith(exact)
               for line in data.splitlines())


def proc_metadata_safe(pid, supplied_env):
    proc = Path('/proc') / str(pid)
    listing = (proc / 'cmdline').read_bytes()
    try:
        environment = (proc / 'environ').read_bytes()
    except OSError as error:
        # A non-dumpable process denies this same-user /proc read. Check the
        # exact environment supplied to exec as well as the denial.
        assert error.errno in (errno.EACCES, errno.EPERM), error
        environment = b'\0'.join(f'{name}={value}'.encode() for name, value in supplied_env.items())
    return token.encode() not in listing + environment and wrong.encode() not in listing + environment


def require_prompt_environ_denial(pid):
    # Establish that this host permits a same-user /proc read for a dumpable
    # process. Otherwise a policy denial could hide a missing setup flag.
    marker = b'WAY_AI_PROC_CONTROL=readable'
    control = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(5)'],
                               env={'WAY_AI_PROC_CONTROL': 'readable'},
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 2
        while True:
            try:
                visible = marker in (Path('/proc') / str(control.pid) / 'environ').read_bytes()
            except OSError:
                visible = False
            if visible or time.monotonic() >= deadline:
                break
            time.sleep(.01)
        check(visible, 'dumpable same-user control environment is readable')
    finally:
        control.terminate()
        control.wait(timeout=5)
    try:
        (Path('/proc') / str(pid) / 'environ').read_bytes()
        denied = False
    except OSError as error:
        denied = error.errno in (errno.EACCES, errno.EPERM)
    check(denied, 'setup environment is refused to same user after key prompt')


def openssl(*args):
    with open(WORK / 'certificate.log', 'ab') as log:
        subprocess.run(['openssl', *args], check=True, stdout=log, stderr=log)


openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
        '-subj', '/CN=way-ai-test-ca', '-keyout', 'ca.key', '-out', 'ca.pem')
openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=localhost',
        '-keyout', 'server.key', '-out', 'server.csr')
(WORK / 'extensions').write_text('subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n')
openssl('x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
        '-CAcreateserial', '-days', '1', '-extfile', 'extensions', '-out', 'server.pem')


class StandIn(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        requests.append((self.headers.get('Authorization'), json.loads(body)))
        answer = json.dumps({'choices': [{'message': {'content': 'Local stand-in answer.'}}]}).encode()
        self.send_response(200 if self.headers.get('Authorization') == 'Bearer ' + token else 401)
        self.send_header('Content-Length', str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)


server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), StandIn)
server.daemon_threads = True
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain('server.pem', 'server.key')
server.socket = tls.wrap_socket(server.socket, server_side=True)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()


def start(name, args):
    log = open(WORK / f'{name}-{len(logs)}.log', 'wb')
    logs.append(log)
    p = subprocess.Popen([str(BIN / name), *args], stdout=log, stderr=log, cwd=WORK)
    processes.append(p)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if b': ready' in Path(log.name).read_bytes():
            return p
        if p.poll() is not None:
            raise AssertionError(f'{name} failed: {Path(log.name).read_text()}')
        time.sleep(.01)
    raise AssertionError(f'{name} startup timed out')


def stop(p):
    p.terminate()
    p.wait(timeout=5)
    check(p.returncode == 0, 'clean service stop')


def ai(*args):
    return subprocess.run([str(BIN / 'ai'), *args], cwd=WORK, capture_output=True, timeout=5)


def assist_bridge():
    def propose(document):
        return subprocess.run([str(BIN / 'ai'), '--assist-propose'], cwd=WORK,
                              input=document, capture_output=True, timeout=5)

    document = b'{"goal":"synthetic request","evidence":"quote \\" and brace }"}'
    start('way-askd', [])
    b = broker()
    check(propose(document).returncode != 0 and not requests, 'missing configuration sends nothing')
    stop(b)
    setup('set', f'https://localhost:{server.server_port}/answer', 'test-model', token)
    b = broker()
    for invalid in (b'', b'{}\n', b'word', b'{\x1b}', b'{' + b'x'*3071 + b'}'):
        result = propose(invalid)
        check(result.returncode == 2 and not result.stdout and not requests, 'invalid request sends nothing')
    result = propose(document)
    check(result.returncode == 0 and result.stdout == b'Local stand-in answer.' and
          len(requests) == 1 and requests[0][1]['messages'][0]['content'].encode() == document,
          'proposal bridge sends exact preview and returns unwrapped model text')
    stop(b)


def setup_env(test_root, broker_path=None, restart_fail=False):
    env = {**os.environ, 'WAY_AI_SETUP_TEST_ROOT': str(test_root),
           'WAY_AI_SETUP_TEST_BROKER': str(broker_path or BIN / 'wayllm-broker')}
    if restart_fail:
        env['WAY_AI_SETUP_TEST_RESTART_FAIL'] = '1'
    return env


def setup(operation, endpoint='', model='', key='', test_root=install,
          expected=0, broker_path=None, restart_fail=False):
    env = setup_env(test_root, broker_path, restart_fail)
    p = subprocess.Popen([str(SETUP), operation], cwd=WORK, env=env,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    processes.append(p)
    check(proc_metadata_safe(p.pid, env),
          'setup initial argv and environment exclude the key')
    data = f'{endpoint}\n{model}\n{key}\n'.encode() if operation != 'remove' else b''
    output, error = p.communicate(data, timeout=5)
    check(p.returncode == expected and token.encode() not in output + error and wrong.encode() not in output + error,
          f'{operation} exits {expected} without printing the key')
    return output, error


def blocked_validator(path):
    path.write_text('''#!/usr/bin/env python3
import os
import platform
from pathlib import Path
import time
base = Path(__file__)
base.with_suffix('.entered').write_text(str(os.getpid()))
while not base.with_suffix('.release').exists():
    time.sleep(.01)
raise SystemExit(1)
''')
    path.chmod(0o700)
    return path.with_suffix('.entered'), path.with_suffix('.release')


def wait_for(path):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(.01)
    raise AssertionError(f'{path.name} did not appear')


def broker(*extra):
    return start('wayllm-broker', ['--config', str(install / 'etc/wayllm/providers.d'),
                                  '--keys', str(install / 'etc/wayllm/keys'),
                                  '--ca-file', str(WORK / 'ca.pem'), *extra])


def check_local_facts(os_display=None):
    if os_display is None:
        release = platform.freedesktop_os_release()
        path = Path('/etc/os-release')
        if not path.exists():
            path = Path('/usr/lib/os-release')
        # Python fills in a generic PRETTY_NAME when the key is absent.
        pretty_present = any(line.startswith('PRETTY_NAME=') for line in path.read_text().splitlines())
        version = release.get('VERSION') or release.get('VERSION_ID')
        os_display = (release['PRETTY_NAME'] if pretty_present else '') or ' '.join(
            filter(None, [release['NAME'], version]))
    os_line = '[AI LOCAL FACT] Operating system: '
    kernel = '[AI LOCAL FACT] Running kernel: ' + platform.release()
    both = [os_line + os_display, kernel]
    examples = (
        (('What', 'OS', 'and', 'kernel', 'am', 'I', 'running?'), both),
        (('--', 'What is the OS and Kernel version of this VM?'), both),
        (('--', 'What OS am I running'), [os_line + os_display]),
        (('--', 'What OS is this VM running?'), [os_line + os_display]),
        (('--', ' Which   OS  am I  running ?? '), [os_line + os_display]),
        (('--', "What's the OS?"), [os_line + os_display]),
        (('--', 'What OS is running on this machine?'), [os_line + os_display]),
        (('--', 'What OS and kernel is this VM running?'), both),
        (('--', 'What OS and kernel is the VM running.'), both),
        (('--', 'What OS and kernel version am I running?'), both),
        (('--', 'What is my kernel version?'), [kernel]),
        (('--', 'What is the kernel version of this VM?'), [kernel]),
        (('--', 'What operating system am I running?'), [os_line + os_display]),
        (('--', 'What is the OS running?'), [os_line + os_display]),
        (('--', 'What is the OS running on this device?'), [os_line + os_display]),
        (('--', 'What kernel am I running?'), [kernel]),
        (('--', 'What is the kernel version?'), [kernel]),
        (('--', '  WHAT KERNEL VERSION AM I RUNNING?  '), [kernel]),
    )
    before = len(requests)
    for args, expected in examples:
        result = ai(*args)
        labelled = [line for line in result.stdout.decode().splitlines() if line.startswith('[AI ')]
        prefix = '[AI LOCAL FACT] '
        width = 79 - len(prefix)  # non-terminal ai output uses 80 columns, leaving the last free
        wrapped = []
        for line in expected:
            value = line.removeprefix(prefix)
            piece = ''
            columns = 0
            for char in value:
                cells = 1 if char.isascii() else 2
                if columns + cells > width:
                    wrapped.append(prefix + piece)
                    piece, columns = '', 0
                piece += char
                columns += cells
            wrapped.append(prefix + piece)
        check(result.returncode == 0 and labelled == wrapped, 'only requested local fields, labelled')
    prompt = b'What kernel am I running?'
    packet = struct.pack('<HHIQIIII16s48s', 3, 17, 7, 0, 32, 0, 0, len(prompt), b'', b'') + prompt
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as sock:
        sock.connect('/proc/self/cwd/wayllm-broker.sock')
        sock.sendall(packet)
        wire = sock.recv(4096)
    header = struct.Struct('<HHIiIII16s48s64s')
    version, kind, req_id, status, flags, provenance, length, provider, model, error = header.unpack_from(wire)
    check((version, kind, req_id, status, flags, provenance) == (3, 17, 7, 0, 0, 3) and
          not any(provider + model + error) and length == len(wire) - header.size and
          wire[header.size:].decode() == kernel.removeprefix('[AI LOCAL FACT] '),
          'wire response identifies local facts and contains no provider, model or extra fields')
    check(len(requests) == before, 'local questions send zero provider requests')


def assistant_local_answer():
    module = Path(__file__).resolve().parents[2] / 'image/guest/way_assist_facts.py'
    answer = runpy.run_path(str(module))['local_answer']
    answer.__globals__['AI'] = str(BIN / 'ai')
    return answer


def focused_facts():
    start('way-askd', [])
    b = broker()
    check_local_facts()
    answer = assistant_local_answer()
    before = len(requests)
    os_only = answer('Please tell me which Linux distribution I am using.')
    kernel_only = answer('What is the version of the running kernel?')
    both = answer('Which distribution and kernel release is this machine running?')
    check(os_only.startswith('[AI LOCAL FACT] Operating system: ') and 'Running kernel:' not in os_only
          and kernel_only == '[AI LOCAL FACT] Running kernel: ' + platform.release()
          and both == os_only + '\n' + kernel_only and len(requests) == before,
          'interactive local questions compose only the requested observed OS and kernel fields')
    for phrase in ('Upgrade my kernel', 'What is a kernel?', 'kernel',
                   'Show my CPU usage and remove unused packages', 'What OS am I running? Ask the provider.',
                   'List mounted drives on another server', 'Show my kernel and graphics driver version'):
        check(answer(phrase) is None and len(requests) == before,
              'ambiguous, remote or mixed request has no local execution or provider submission')
    with patch.object(subprocess, 'run') as launch:
        check(answer('Check my CPU usage and restart a service') is None and not launch.called,
              'a mixed request starts no program')
        launch.return_value = subprocess.CompletedProcess([], 0, b'[AI MODEL/UNVALIDATED] fixture\n')
        check('unavailable' in answer('What kernel am I running?'), 'unexpected provenance is never displayed')
        rows = [f'[AI LOCAL COMMAND] fixture row {i}' for i in range(40)]
        launch.return_value = subprocess.CompletedProcess([], 0, '\n'.join(rows).encode())
        summary = answer('List mounted drives').splitlines()
        check(len(summary) == 24 and summary[-1] == rows[-1] and '17 display lines omitted' in summary[-2],
              'long local reports retain their final status and count the omitted lines')
    for text in ['What OS\tam I running?', 'What OS am I running?\n']:
        result = ai('--', text)
        check(result.returncode == 2 and not requests, 'control whitespace retains global input rejection')
    for args in [('What is the OS running on my server?',), ('What is the OS running? Explain.',),
                 ('What OS is this VM running? Also recommend a kernel.',),
                 ('--model', 'test-model', 'What OS am I running?'),
                 ('--provider', 'primary', 'What OS am I running?')]:
        check(ai(*args).returncode == 3, 'unmatched or explicit request follows ordinary provider route')
    stop(b)
    setup('set', f'https://localhost:{server.server_port}/answer', 'test-model', token)
    b = broker()
    check_local_facts()
    before = len(requests)
    check(answer('What OS and kernel is the VM running?') == both and len(requests) == before,
          'a configured provider receives no interactive identity question')
    for phrase in ('Check my processor utilization', 'Which disks are mounted?', 'Show my resource pressure'):
        observed = answer(phrase)
        check(observed and observed.startswith(('[AI LOCAL COMMAND]', '[AI ERROR]')) and len(requests) == before,
              'the selected fixed observation stays local even when its installed helper is unavailable')
    for args in [('--provider', 'primary', 'What OS am I running?'),
                 ('--model', 'test-model', 'What OS am I running?'),
                 ('What OS do you recommend?',)]:
        before = len(requests)
        result = ai(*args)
        check(result.returncode == 0 and b'[AI MODEL/UNVALIDATED]' in result.stdout and
              len(requests) == before + 1, 'explicit or unmatched question retains model provenance')
    stop(b)
    record = WORK / 'setup-choice'
    record.touch(mode=0o600)
    record.write_text('recorded=1\nai=disabled\nagents=disabled\n')
    b = broker('--setup-file', str(record))
    before = len(requests)
    result = ai('--', 'What OS and kernel am I running?')
    check(result.returncode == 1 and b'status=-11: AI is off' in result.stdout and
          len(requests) == before, 'owner setup denial precedes both local facts and provider')
    for phrase in ('Tell me my kernel release', 'Show my CPU use', 'List my mounted disks', 'Show resource pressure'):
        denied = answer(phrase)
        check(denied.startswith('[AI ERROR]') and 'AI is off' in denied and len(requests) == before,
              'interactive local answers and commands honor opt-out without provider use')
    stop(b)


def fixture_facts():
    # Invoke only in a private mount namespace owned by a mapped ordinary user.
    # Only the test process tree sees the bind mount. The backing file is in WORK.
    mapping = Path('/proc/self/uid_map').read_text().split()
    if os.geteuid() != 0 or len(mapping) != 3 or mapping[0] != '0' or int(mapping[1]) == 0 or mapping[2] != '1':
        raise RuntimeError('this fixture needs an ordinary user mapped to root in a private mount namespace')
    source = WORK / 'synthetic-os-release'
    source.write_text('NAME="Fixture OS"\nPRETTY_NAME="Fixture OS 2"\nEXTRA=omit-me\n')
    subprocess.run(['mount', '--bind', str(source), '/etc/os-release'], check=True)
    start('way-askd', [])
    record = WORK / 'setup-choice'
    record.touch(mode=0o600)
    record.write_text('recorded=1\nai=enabled\nagents=disabled\n')
    setup('set', f'https://localhost:{server.server_port}/answer', 'test-model', token)
    b = broker('--setup-file', str(record))
    check_local_facts('Fixture OS 2')
    for metadata, expected in [
        ('NAME="Fixture OS"\nVERSION="3 (Example)"\nVERSION_ID=3\n', 'Fixture OS 3 (Example)'),
        ('PRETTY_NAME=""\nNAME="Fixture OS"\nVERSION_ID=3\n', 'Fixture OS 3'),
        ('NAME="Fixture OS"\n', 'Fixture OS'),
        ('NAME=other\nPRETTY_NAME="Système 测试 2"   \r\n', 'Système 测试 2'),
        ('PRETTY_NAME="Système\u202e2"\n', r'Système\u202e2'),
    ]:
        source.write_text(metadata, encoding='utf-8')
        for prompt in ['What OS is this VM running?', 'What OS and kernel version am I running?']:
            result = ai(prompt)
            check(result.returncode == 0 and
                  ('[AI LOCAL FACT] Operating system: ' + expected) in result.stdout.decode().splitlines()
                  and not requests, 'consistent OS identity with UTF-8, safe presentation and local fallback')
    for data in [b'VERSION=3\n', b'NAME="unfinished\n', b'PRETTY_NAME=Bad\xffName\n']:
        source.write_bytes(data)
        result = ai('What OS and kernel am I running?')
        check(result.returncode == 1 and b'local operating system information unavailable' in result.stdout
              and not requests, 'unavailable or malformed local identity never falls back to a provider')
        check('local operating system information unavailable' in assistant_local_answer()('Check my distro')
              and not requests, 'an unavailable interactive fact remains an explicit local error')
    result = ai('What kernel am I running?')
    check(result.returncode == 0 and b'[AI LOCAL FACT] Running kernel:' in result.stdout and not requests,
          'kernel-only question is independent of OS release metadata')
    source.write_text('NAME="' + 'X' * 100 + '"\n')
    result = ai('--brief', 'What OS am I running?')
    check(result.returncode == 1 and b'retry without --brief' in result.stdout and not requests,
          'brief response never presents a partial identity as a local fact')
    result = ai('--brief', 'What OS and kernel am I running?')
    kernel_line = '[AI LOCAL FACT] Running kernel: ' + platform.release()
    if len(kernel_line.removeprefix('[AI LOCAL FACT] ').encode()) <= 79:
        check(result.returncode == 0 and b'[AI NOTICE] answer cut short' in result.stdout and
              b'Operating system:' not in result.stdout and not requests,
              'brief retains the complete kernel field when only that requested field fits')
    else:
        check(result.returncode == 1 and b'retry without --brief' in result.stdout and not requests,
              'neither complete requested identity fits in brief view')
    record.write_text('recorded=1\nai=disabled\nagents=disabled\n')
    result = ai('What OS am I running?')
    check(result.returncode == 1 and b'status=-11: AI is off' in result.stdout and not requests,
          'changing the same owner-controlled setup record revokes local answers')
    stop(b)


def command_checks():
    helper = Path('/usr/local/lib/way/way-system-question')
    functions = runpy.run_path(str(helper))
    check(os.geteuid() != 0 and
          'CapEff:\t0000000000000000' in Path('/proc/self/status').read_text(),
          'real local tools run under an ordinary user without ambient or effective privileges')
    start('way-askd', [])
    b = broker()
    cpu = ai('Show', 'CPU', 'usage')
    check(cpu.returncode == 0 and b'Command: /usr/bin/vmstat -n -w -y 1 1' in cpu.stdout and
          b'CPU executing:' in cpu.stdout and b'I/O wait' in cpu.stdout, 'terminal samples real interval CPU')
    answer = assistant_local_answer()
    check('CPU executing:' in answer('What is my processor utilization?') and
          '[AI LOCAL COMMAND] Command: /usr/bin/lsblk' in answer('Could you list my mounted disks?') and
          'pressure fixture' in answer('Check the system resource pressure') and not requests,
          'interactive questions use the same ordinary-user CPU, block device and pressure observations')
    check(ai('show CPU usage!').returncode == 0 and ai("what's my CPU usage?").returncode == 0,
          'common CPU wording and terminal punctuation use local execution')
    mounts = ai('--', 'show me my mounted drives')
    check(mounts.returncode == 0 and b'Command: /usr/bin/lsblk' in mounts.stdout and
          (b'Mounted block devices:' in mounts.stdout or b'No mounted block devices' in mounts.stdout),
          'desktop argv reaches actual block-device tool in the caller mount namespace')
    diagnosed = ai('diagnose way-w1-harmless')
    check(diagnosed.returncode == 0 and
          b'[AI LOCAL COMMAND] Command: /usr/local/bin/way-diagnose way-w1-harmless' in diagnosed.stdout and
          f'ordinary uid {os.getuid()}'.encode() in diagnosed.stdout,
          'diagnostic bridge uses only the fixed service and inherits caller identity')
    help_text = ai('--help')
    check(help_text.returncode == 0 and b'show mounted drives' in help_text.stdout and not help_text.stderr,
          'offline help gives a short local example')
    for phrase in ('show resource pressure', 'why is my computer slow?'):
        pressure = ai('--', phrase)
        check(pressure.returncode == 0 and b'Command: /usr/local/bin/way-pressure' in pressure.stdout and
              b'pressure fixture' in pressure.stdout, 'resource-pressure aliases invoke zero-argument local tool')
    fixtures = WORK.parent / 'command-bin'
    marker = fixtures / 'diagnostic-size-fixture'
    marker.touch()
    over = ai('diagnose the sample service')
    marker.unlink()
    check(over.returncode == 1 and b'4096 bytes' in over.stdout and b'fixture row' not in over.stdout,
          'an over-limit diagnostic reports incomplete output instead of clipping text')
    marker = fixtures / 'pressure-empty-fixture'
    marker.touch()
    missing = ai('why is my computer slow?')
    marker.unlink()
    check(missing.returncode == 1 and b'[AI ERROR]' in missing.stdout and
          b'No usable pressure averages' in missing.stdout, 'missing pressure data preserves helper status')
    timed = ai('--timeout-ms', '350', 'show CPU usage')
    check(timed.returncode == 1 and b'[AI ERROR] One CPU sample takes one second' in timed.stdout,
          'an incomplete CPU interval reports timeout')
    check(ai('show CPU usage and reboot').returncode == 3 and
          ai('--provider', 'primary', 'show CPU usage').returncode == 3,
          'extra prose and explicit provider retain the existing question route')
    check(not requests, 'unconfigured local execution sends zero provider requests')
    stop(b)
    setup('set', f'https://localhost:{server.server_port}/answer', 'test-model', token)
    b = broker()
    check(ai(' How  busy is my CPU ??').returncode == 0 and not requests,
          'configured default provider receives none of the local question or observed output')
    check(ai('--model', 'test-model', 'show CPU usage').returncode == 0 and len(requests) == 1,
          'explicit model selection retains the existing provider behavior')
    stop(b)

    # Pure, deterministic data fixtures avoid printing the tester's own mount names.
    cpu_lines, drive_lines = functions['cpu_lines'], functions['drive_lines']
    header = b'procs --cpu--\nid wa st us sy\n'
    check('CPU executing: 0%' in cpu_lines(header + b'99 1 0 0 0')[0] and
          'CPU executing: 84%' in cpu_lines(header + b'10 4 2 78 6')[0],
          'busy interval spike excludes I/O wait and stolen time')
    try:
        cpu_lines(header + b'99 1 0 0 0\n10 4 2 78 6')
    except ValueError:
        pass
    else:
        raise AssertionError('expected exactly the interval row, never a first-since-boot sample')
    check('No mounted block devices' in drive_lines(b'{"blockdevices":[]}', False)[0],
          'empty block-device inventory is distinct from command failure')
    block = {'path': '/dev/example', 'maj:min': '8:1', 'mountpoints': ['/space one', '/données', '/line\nbreak', '[SWAP]']}
    rows = drive_lines(json.dumps({'blockdevices':[block]}).encode(), False)
    check(len(rows) == 4 and '3 mount location(s)' in rows[0] and '"/space one"' in rows[1] and
          'données' in rows[2] and r'\n' in rows[3] and all('\n' not in r for r in rows),
          'each mount location is preserved, including spaces and UTF-8; no swap or forged row')
    loops = [{'path': f'/dev/loop{n}', 'maj:min': f'7:{n}', 'mountpoints': [f'/snap/example/{n}']}
             for n in range(40)]
    filtered = drive_lines(json.dumps({'blockdevices': loops + [block]}).encode(), False)
    check(filtered == rows and b'--exclude' in mounts.stdout and '1 device(s), 3 mount location(s)' in rows[0],
          'forty loop mounts cannot displace a mounted disk and its three locations')
    brief = drive_lines(json.dumps({'blockdevices':[block]}).encode(), True)
    check(brief[-1].startswith('Showing 1 of 3'), 'brief mode counts every omitted complete location')
    block['mountpoints'] = ['/vol/' + str(i) for i in range(35)]
    full = drive_lines(json.dumps({'blockdevices':[block]}).encode(), False)
    check(full[-1].startswith('Showing 32 of 35'), 'full output counts complete retained and omitted rows')
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink):
        functions['emit']('LOCAL COMMAND', 'safe\u202evalue ' * 9, 41)
    check(all(line.startswith('[AI LOCAL COMMAND] ') for line in sink.getvalue().splitlines()) and
          '\u202e' not in sink.getvalue() and r'\u202e' in sink.getvalue(),
          'all display wraps retain local provenance and direction controls are escaped')
    deadline = lambda: int(time.clock_gettime(time.CLOCK_BOOTTIME) * 1000) + 2000
    unavailable = functions['Unavailable']
    for argv, reason in [(('/does-not-exist-way-command',), 'unavailable'), ((str(WORK),), 'Permission denied')]:
        try:
            functions['capture'](argv, deadline())
        except unavailable as error:
            check(reason in str(error), 'missing executable and denied execution are explicit')
        else:
            raise AssertionError('expected command start error')
    for message, category in [('Permission denied', 'access denied'), ('unknown column', 'does not support')]:
        try:
            functions['capture'](('/usr/bin/python3', '-c', 'import sys; print(sys.argv[1], file=sys.stderr)',
                                  message), deadline())
        except unavailable as error:
            check(category in str(error), 'private stderr is classified without exposing its contents')
        else:
            raise AssertionError('expected a fixed local diagnostic')
    try:
        functions['capture'](('/usr/bin/python3', '-c', 'print("x"*600000)'), deadline())
    except unavailable as error:
        check('capture limit' in str(error), 'oversize output is incomplete, never silently accepted')
    else:
        raise AssertionError('expected capture bound')


def command_optout():
    record = WORK / 'command-owner-setup'
    record.touch(mode=0o600)
    check(os.geteuid() == 0 and record.stat().st_uid == 0, 'setup record belongs to mapped owner')
    start('way-askd', [])
    record.write_text('recorded=1\nai=enabled\nagents=disabled\n')
    b = broker('--setup-file', str(record))
    check(ai('show CPU usage').returncode == 0, 'same trusted record initially allows a local command')
    record.write_text('recorded=1\nai=disabled\nagents=disabled\n')
    for prompt in ('show CPU usage', 'show mounted drives', 'diagnose way-w1-harmless', 'show resource pressure'):
        result = ai(prompt)
        check(result.returncode == 1 and b'status=-11: AI is off' in result.stdout and
              b'[AI LOCAL COMMAND]' not in result.stdout and not requests, 'owner opts out before local execution')
    stop(b)


def active_key():
    config = (install / 'etc/wayllm/providers.d/primary.conf').read_text()
    name = next(line.removeprefix('key_name = ') for line in config.splitlines()
                if line.startswith('key_name = '))
    return install / 'etc/wayllm/keys' / name


def check_key_file_boundaries(key_file):
    original = key_file.read_bytes()
    try:
        key_file.write_bytes(original + b'\n')
        check(ai('hello').returncode == 0, 'broker accepts a maximum-length key with a final newline')
        before = len(requests)
        key_file.write_bytes(original + b'x')
        check(ai('hello').returncode == 3 and len(requests) == before,
              'broker refuses a one-byte-over credential before dispatch')
    finally:
        key_file.write_bytes(original)


try:
    if sys.argv[4:] == ['--assist-bridge']:
        assist_bridge()
        print(f'PASS terminal proposal bridge: {checks} checks')
        sys.exit(0)
    if sys.argv[4:] == ['--sample-explanation']:
        verify = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'way-diagnose/provider.py'))['verify']
        verify(start, broker, stop, ai, setup, f'https://localhost:{server.server_port}/answer',
               token, requests, WORK, check)
        print(f'PASS optional sample explanation: {checks} checks')
        sys.exit(0)
    if sys.argv[4:] == ['--local-commands']:
        command_checks()
        print(f'PASS interactive local commands: {checks} checks')
        sys.exit(0)
    if sys.argv[4:] == ['--local-commands-optout']:
        command_optout()
        print(f'PASS local command opt-out: {checks} checks')
        sys.exit(0)
    if sys.argv[4:] == ['--local-facts-fixture']:
        fixture_facts()
        print(f'PASS mapped-user source and setup fixtures: {checks} checks')
        sys.exit(0)
    if sys.argv[4:] == ['--local-facts']:
        focused_facts()
        print(f'PASS local facts: {checks} checks')
        sys.exit(0)
    if sys.argv[4:] == ['--credential-lengths']:
        endpoint = f'https://localhost:{server.server_port}/answer'
        start('way-askd', [])
        for op, size in [('set', 164), ('replace', 1024)]:
            token = secrets.token_hex(size // 2)
            setup(op, endpoint, 'test-model', token)
            check(active_key().read_bytes() == token.encode(), f'setup stores all {size} credential bytes')
            b = broker()
            check(ai('hello').returncode == 0 and requests[-1][0] == 'Bearer ' + token,
                  f'loopback provider receives the exact {size}-byte bearer credential')
            if size == 1024:
                check_key_file_boundaries(active_key())
                setup('replace', endpoint, 'test-model', token + 'x', expected=1)
                check(active_key().read_bytes() == token.encode(), 'oversized replacement preserves the previous key')
            stop(b)
        print(f'PASS provider key lengths: {checks} checks')
        sys.exit(0)

    failure_root = WORK / 'failed-install'
    failure_root.mkdir()
    setup('set', f'https://localhost:{server.server_port}/answer', 'test-model', token,
          test_root=failure_root, expected=1, broker_path=Path('/bin/false'))
    check(not list((failure_root / 'etc/wayllm/keys').iterdir()) and
          not (failure_root / 'etc/wayllm/providers.d/primary.conf').exists() and
          audit_has((failure_root / 'audit.log').read_bytes(),
                    'provider.key.set.outcome', 'none', 'unchanged') and
          b'provider.key.set.failed' not in (failure_root / 'audit.log').read_bytes(),
          'failed staged parse removes the new key and records failure')
    setup('set', f'https://localhost:{server.server_port}/answer\tbad', 'test-model', token,
          test_root=failure_root, expected=1)
    check(not list((failure_root / 'etc/wayllm/keys').iterdir()) and
          audit_has((failure_root / 'audit.log').read_bytes(),
                    'provider.key.set.outcome', 'invalid', 'invalid-endpoint') and
          b'host=localhost' not in (failure_root / 'audit.log').read_bytes(),
          'invalid endpoint is refused and audit does not name the old host')
    stale = failure_root / 'etc/wayllm/providers.d/primary.conf.new'
    outside = failure_root / 'outside-staging-target'
    outside.write_text('link target survives\n')
    stale.symlink_to(outside)
    setup('set', f'https://localhost:{server.server_port}/answer', 'test-model', token,
          test_root=failure_root)
    check(not stale.exists() and not stale.is_symlink() and
          outside.read_text() == 'link target survives\n' and
          (failure_root / 'etc/wayllm/providers.d/primary.conf').exists() and
          audit_has((failure_root / 'audit.log').read_bytes(),
                    'provider.key.recover.intent', 'none', 'pending') and
          audit_has((failure_root / 'audit.log').read_bytes(),
                    'provider.key.recover.outcome', 'none', 'config-only'),
          'lock-held recovery unlinks only the staging name without following a link')
    setup('remove', test_root=failure_root)
    setup('remove', test_root=failure_root)
    check(b'provider.key.remove.intent' in (failure_root / 'audit.log').read_bytes() and
          audit_has((failure_root / 'audit.log').read_bytes(),
                    'provider.key.remove.outcome', 'none', 'noop') and
          b'provider.key.remove.complete' not in (failure_root / 'audit.log').read_bytes(),
          'already-unconfigured removal has intent and a distinct noop outcome')

    crash_root = WORK / 'crashed-install'
    crash_root.mkdir()
    crash_validator = WORK / 'crash-validator'
    entered, release = blocked_validator(crash_validator)
    crashed = subprocess.Popen([str(SETUP), 'set'], env=setup_env(crash_root, crash_validator),
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    processes.append(crashed)
    crashed.stdin.write(f'https://localhost:{server.server_port}/answer\ntest-model\n{token}\n'.encode())
    crashed.stdin.close()
    wait_for(entered)
    check((crash_root / 'etc/wayllm/providers.d/primary.conf.new').is_file() and
          len(list((crash_root / 'etc/wayllm/keys').glob('primary-*'))) == 1,
          'crash fixture reached the window after both staging writes and before rename')
    crashed.kill()
    crashed.wait(timeout=5)
    release.touch()
    setup('set', f'https://localhost:{server.server_port}/answer', 'test-model', wrong,
          test_root=crash_root)
    check(not (crash_root / 'etc/wayllm/providers.d/primary.conf.new').exists() and
          len(list((crash_root / 'etc/wayllm/keys').glob('primary-*'))) == 1 and
          wrong == next((crash_root / 'etc/wayllm/keys').glob('primary-*')).read_text() and
          audit_has((crash_root / 'audit.log').read_bytes(),
                    'provider.key.recover.intent', 'none', 'pending') and
          audit_has((crash_root / 'audit.log').read_bytes(),
                    'provider.key.recover.outcome', 'none', 'config-and-key') and
          token.encode() not in (crash_root / 'audit.log').read_bytes() and
          wrong.encode() not in (crash_root / 'audit.log').read_bytes(),
          'next setup recovers crashed staging and orphan key under the lock')
    setup('remove', test_root=crash_root)

    cleanup_root = WORK / 'cleanup-install'
    cleanup_root.mkdir()
    cleanup_validator = WORK / 'cleanup-validator'
    entered, release = blocked_validator(cleanup_validator)
    pending = subprocess.Popen([str(SETUP), 'set'], env=setup_env(cleanup_root, cleanup_validator),
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    processes.append(pending)
    pending.stdin.write(f'https://localhost:{server.server_port}/answer\ntest-model\n{token}\n'.encode())
    pending.stdin.close()
    pending.stdin = None
    wait_for(entered)
    cleanup_keys = cleanup_root / 'etc/wayllm/keys'
    cleanup_keys.chmod(0o500)
    release.touch()
    _, error = pending.communicate(timeout=5)
    check(pending.returncode == 1 and b'provider configuration refused' in error and
          b'Permission denied' not in error and
          len(list(cleanup_keys.glob('primary-*'))) == 1 and
          not (cleanup_root / 'etc/wayllm/providers.d/primary.conf.new').exists() and
          audit_has((cleanup_root / 'audit.log').read_bytes(),
                    'provider.key.set.outcome', 'none', 'stage-cleanup-incomplete'),
          'failed staging reports first error and still removes the staged config')
    cleanup_keys.chmod(0o700)
    setup('remove', test_root=cleanup_root)
    check(not list(cleanup_keys.iterdir()), 'recoverable staged key removed after cleanup obstruction')

    restart_root = WORK / 'restart-install'
    restart_root.mkdir()
    setup('set', f'https://localhost:{server.server_port}/answer', 'test-model', token,
          test_root=restart_root, expected=1, restart_fail=True)
    check((restart_root / 'etc/wayllm/providers.d/primary.conf').exists() and
          audit_has((restart_root / 'audit.log').read_bytes(),
                    'provider.key.set.outcome', 'localhost', 'activated-restart-failed') and
          b'provider.key.set.failed' not in (restart_root / 'audit.log').read_bytes(),
          'post-rename restart failure records the active new pair')
    setup('remove', test_root=restart_root)

    invalid_root = WORK / 'invalid-replacement'
    invalid_root.mkdir()
    setup('set', f'https://localhost:{server.server_port}/answer', 'test-model', token,
          test_root=invalid_root)
    retained_key = next((invalid_root / 'etc/wayllm/keys').glob('primary-*'))
    setup('replace', f'https://localhost:{server.server_port}/answer\tbad', 'test-model', wrong,
          test_root=invalid_root, expected=1)
    outcome_line = next(line for line in (invalid_root / 'audit.log').read_bytes().splitlines()
                        if line.startswith(b'provider.key.replace.outcome '))
    check(outcome_line.endswith(b' host=invalid result=invalid-endpoint') and
          b'host=localhost' not in outcome_line and retained_key.read_text() == token,
          'invalid replacement names no previously configured host and keeps its key')
    setup('remove', test_root=invalid_root)
    check(not audit_has(b'provider.key.set.outcome actor_uid=1 host=localhost '
                        b'result=activated-restart-failed\n',
                        'provider.key.set.outcome', 'localhost', 'activated') and
          not audit_has(b'provider.key.remove.outcome actor_uid=1 host=localhost '
                        b'result=removed-restart-failed\n',
                        'provider.key.remove.outcome', 'localhost', 'removed'),
          'audit value check rejects longer outcomes with the same prefix')

    preflight_root = WORK / 'preflight-install'
    preflight_root.mkdir()
    (preflight_root / 'etc/wayllm').mkdir(parents=True)
    (preflight_root / 'etc/wayllm/providers.d').write_text('unsafe directory entry\n')
    _output, preflight_error = setup('remove', test_root=preflight_root, expected=1)
    preflight_audit = (preflight_root / 'audit.log').read_bytes()
    check(b'way-ai-setup:' in preflight_error and
          audit_has(preflight_audit, 'provider.key.prepare.intent', 'none', 'pending') and
          audit_has(preflight_audit, 'provider.key.prepare.outcome', 'none', 'failed'),
          'preflight failure after lock records intent and failure')

    late_root = WORK / 'late-signal-install'
    late_root.mkdir()
    marker = late_root / 'after-read'
    late_env = {**setup_env(late_root), 'WAY_AI_SETUP_TEST_LATE_SIGNAL_MARKER': str(marker)}
    late = subprocess.Popen([str(SETUP), 'set'], env=late_env,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    processes.append(late)
    late.stdin.write(f'https://localhost:{server.server_port}/answer\ntest-model\n{token}\n'.encode())
    late.stdin.close()
    late.stdin = None
    wait_for(marker)
    require_prompt_environ_denial(late.pid)
    os.kill(late.pid, signal.SIGUSR1)
    late_output, late_error = late.communicate(timeout=5)
    check(late.returncode == 1 and b'input interrupted' in late_error and
          token.encode() not in late_output + late_error and
          not (late_root / 'etc/wayllm/providers.d/primary.conf').exists() and
          not list((late_root / 'etc/wayllm/keys').glob('primary-*')) and
          audit_has((late_root / 'audit.log').read_bytes(),
                    'provider.key.set.outcome', 'none', 'unchanged'),
          'terminating signal after final key byte refuses activation')
    post_root = WORK / 'post-string-signal-install'
    post_root.mkdir()
    post_marker = post_root / 'after-string'
    post_env = {**setup_env(post_root), 'WAY_AI_SETUP_TEST_POST_STRING_MARKER': str(post_marker)}
    post = subprocess.Popen([str(SETUP), 'set'], env=post_env,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    processes.append(post)
    post.stdin.write(f'https://localhost:{server.server_port}/answer\ntest-model\n{token}\n'.encode())
    post.stdin.close()
    post.stdin = None
    wait_for(post_marker)
    os.kill(post.pid, signal.SIGUSR1)
    post_output, post_error = post.communicate(timeout=5)
    check(post.returncode == 1 and b'input interrupted' in post_error and
          token.encode() not in post_output + post_error and
          not (post_root / 'etc/wayllm/providers.d/primary.conf').exists() and
          not list((post_root / 'etc/wayllm/keys').glob('primary-*')) and
          audit_has((post_root / 'audit.log').read_bytes(),
                    'provider.key.set.outcome', 'none', 'unchanged'),
          'signal after key String allocation refuses activation')
    lock_root = WORK / 'locked-install'
    lock_root.mkdir()
    first = subprocess.Popen([str(SETUP), 'set'], env=setup_env(lock_root),
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    processes.append(first)
    check(bool(select.select([first.stdout], [], [], 5)[0]) and
          b'HTTPS provider endpoint:' in os.read(first.stdout.fileno(), 80),
          'first setup acquired lock before prompting')
    second = subprocess.Popen([str(SETUP), 'remove'], env=setup_env(lock_root),
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    processes.append(second)
    time.sleep(.1)
    check(second.poll() is None and bool(select.select([second.stderr], [], [], 5)[0]) and
          b'another setup is in progress; waiting' in os.read(second.stderr.fileno(), 160),
          'waiting setup reports contention without another run’s details')
    first.communicate(f'https://localhost:{server.server_port}/answer\ntest-model\n{token}\n'.encode(), timeout=5)
    check(first.returncode == 0, 'locked setup completed')
    second.communicate(timeout=5)
    check(second.returncode == 0 and
          not (lock_root / 'etc/wayllm/providers.d/primary.conf').exists() and
          not list((lock_root / 'etc/wayllm/keys').iterdir()),
          'waiting removal completed after setup without resurrecting its key')
    b = broker()
    a = start('way-askd', [])
    check_local_facts()
    result = ai('hello')
    check(result.returncode == 3 and b'[AI ERROR] AI not configured.' in result.stdout and
          not requests, 'no provider: CLI returns mode and sends no request')
    result = ai('--provider', 'mock', 'hello')
    check(result.returncode == 3 and b'[AI ERROR] AI not configured.' in result.stdout,
          'product refuses explicit mock name')
    packet = struct.pack('<HHIQIIII16s48s', 3, 17, 1, 0, 32, 0, 0, 5, b'', b'') + b'hello'
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
        s.connect('/proc/self/cwd/wayllm-broker.sock')
        s.send(packet)
        response = s.recv(4096)
    check(struct.unpack_from('<i', response, 8)[0] == -21,
          'direct broker cannot bypass not-configured mode')
    stop(b)
    endpoint = f'https://localhost:{server.server_port}/answer'
    setup('set', endpoint, 'test-model', token)
    check(subprocess.run([str(BIN / 'wayllm-broker'), '--check-config-file',
                          str(install / 'etc/wayllm/providers.d/primary.conf')],
                         capture_output=True, timeout=5).returncode == 0,
          'broker parser accepts activated provider file')
    malformed = WORK / 'malformed-provider.conf'
    malformed.write_text('name = primary\nbase_url = https://localhost/answer\n')
    check(subprocess.run([str(BIN / 'wayllm-broker'), '--check-config-file', str(malformed)],
                         capture_output=True, timeout=5).returncode == 1,
          'broker parser refuses malformed staged file')
    key_file = active_key()
    check(key_file.stat().st_mode & 0o777 == 0o600 and
          key_file.parent.stat().st_mode & 0o777 == 0o700,
          'credential is in private 0600 file under 0700 directory')
    for path in (install / 'etc/wayllm').rglob('*'):
        if path.is_file() and path.stat().st_mode & 0o004:
            check(token.encode() not in path.read_bytes(),
                  'world-readable provider file contains no key')
    b = broker()
    result = ai('hello')
    check(result.returncode == 0 and b'[AI MODEL/UNVALIDATED] Local stand-in answer.' in result.stdout and
          requests[-1][0] == 'Bearer ' + token, 'configured state reaches local TLS stand-in')
    check_key_file_boundaries(key_file)
    before = len(requests)
    key_file.chmod(0o644)
    result = ai('hello')
    check(result.returncode == 3 and b'credential is missing or unsafe' in result.stdout and
          len(requests) == before, 'unsafe key is not configured and makes no request')
    check(ai('--tokens', '999', 'hello').returncode == 3 and len(requests) == before,
          'missing key state takes precedence over token budget')
    key_file.chmod(0o600)
    before = len(requests)
    check(ai('--tokens', '999', 'hello').returncode == 1 and len(requests) == before,
          'configured over-budget request refused without dispatch')
    setup('replace', endpoint, 'test-model', wrong)
    check(active_key() != key_file and not key_file.exists(),
          'replacement switches to a fresh key name and retires the old file')
    before = len(requests)
    check(ai('hello').returncode == 3 and len(requests) == before,
          'old broker cannot send replacement key to old endpoint before reload')
    stop(b)
    b = broker()
    result = ai('hello')
    check(result.returncode == 1 and b'provider authentication refused' in result.stdout,
          'wrong key is configured but refused')
    setup('replace', endpoint, 'test-model', token)
    stop(b)
    b = broker()
    check(ai('hello').returncode == 0, 'replacement restores configured answer')
    setup('replace', 'https://localhost:1/answer', 'test-model', token)
    stop(b)
    b = broker()
    result = ai('hello')
    check(result.returncode == 1 and b'provider transport failed' in result.stdout,
          'unreachable endpoint is configured but unavailable')
    key_file = active_key()
    setup('remove')
    stop(b)
    b = broker()
    check(ai('hello').returncode == 3 and not key_file.exists(),
          'remove returns to not-configured mode')
    audit = (install / 'audit.log').read_bytes()
    check(b'provider.key.set.intent' in audit and b'provider.key.set.outcome' in audit and
          audit.count(b'provider.key.replace.intent') == 3 and
          audit.count(b'provider.key.replace.outcome') == 3 and
          b'provider.key.remove.intent' in audit and b'provider.key.remove.outcome' in audit and
          audit_has(audit, 'provider.key.set.outcome', 'localhost', 'activated') and
          audit_has(audit, 'provider.key.remove.outcome', 'localhost', 'removed') and
          b'provider.key.set.complete' not in audit and b'provider.key.replace.complete' not in audit and
          token.encode() not in audit and wrong.encode() not in audit,
          'audit records intent, outcome, actor and host, never key bytes')
    for p in (a, b):
        check(proc_metadata_safe(p.pid, os.environ),
              'service argv and environment contain no key')
        check(resource.prlimit(p.pid, resource.RLIMIT_CORE) == (0, 0),
              'service core dumps disabled')
    stop(a); stop(b)
    egress_root = WORK / 'egress-order'
    egress_conf = egress_root / 'providers.d'
    egress_keys = egress_root / 'keys'
    egress_conf.mkdir(mode=0o700, parents=True)
    egress_keys.mkdir(mode=0o700, parents=True)

    def write_egress_provider(name, allowed_hosts, key_name):
        (egress_conf / f'{name}.conf').write_text(
            f'name = {name}\n'
            f'base_url = https://localhost:{server.server_port}/answer\n'
            f'default_model = test-model\n'
            f'key_name = {key_name}\n'
            f'auth_header = Authorization: Bearer ${{API_KEY}}\n'
            f'allowed_hosts = {allowed_hosts}\n'
            f'max_output_tokens = 256\n'
            'request_template = {"model":"${MODEL}","messages":[{"role":"user","content":"${PROMPT}"}]}\n'
            'response_path = choices[0].message.content\n'
        )

    def make_egress_key(name, mode):
        path = egress_keys / name
        path.write_text(token)
        path.chmod(mode)
        os.utime(path, (1_000_000, 1_000_001))
        return path

    allowed_key = make_egress_key('primary-egress-allowed', 0o600)
    present_key = make_egress_key('primary-egress-present', 0o600)
    unsafe_key = make_egress_key('primary-egress-unsafe', 0o644)
    write_egress_provider('allowed', 'localhost', 'primary-egress-allowed')
    write_egress_provider('denied-present', 'allowed.example', 'primary-egress-present')
    write_egress_provider('denied-missing', 'allowed.example', 'primary-egress-missing')
    write_egress_provider('denied-unsafe', 'allowed.example', 'primary-egress-unsafe')

    eb = start('wayllm-broker', ['--config', str(egress_conf),
                                 '--keys', str(egress_keys),
                                 '--ca-file', str(WORK / 'ca.pem')])
    ea = start('way-askd', [])
    result = ai('--provider', 'allowed', 'hello')
    check(result.returncode == 0 and allowed_key.stat().st_atime > 1_000_000,
          'allowed host reads credential and updates its access time')
    egress_failures = []
    before = len(requests)
    result = ai('--provider', 'denied-present', 'hello')
    if not (result.returncode == 1 and b'status=-11' in result.stdout and
            b'provider host refused by allow-list' in result.stdout and
            len(requests) == before and present_key.stat().st_atime == 1_000_000):
        egress_failures.append(
            f'denied-present: rc={result.returncode} atime={present_key.stat().st_atime} '
            f'out={result.stdout!r}'
        )
    else:
        check(True, 'refused host with present key is refused by allow-list without reading key')
    result = ai('--provider', 'denied-missing', 'hello')
    if not (result.returncode == 1 and b'status=-11' in result.stdout and
            b'provider host refused by allow-list' in result.stdout and
            len(requests) == before):
        egress_failures.append(
            f'denied-missing: rc={result.returncode} out={result.stdout!r}'
        )
    else:
        check(True, 'refused host with missing key is refused by allow-list')
    result = ai('--provider', 'denied-unsafe', 'hello')
    if not (result.returncode == 1 and b'status=-11' in result.stdout and
            b'provider host refused by allow-list' in result.stdout and
            len(requests) == before and unsafe_key.stat().st_atime == 1_000_000):
        egress_failures.append(
            f'denied-unsafe: rc={result.returncode} atime={unsafe_key.stat().st_atime} '
            f'out={result.stdout!r}'
        )
    else:
        check(True, 'refused host with unsafe key file is refused by allow-list without reading key')
    stop(ea); stop(eb)
    check(not egress_failures, 'egress allow-list before credential read: ' + '; '.join(egress_failures))
    for path in [*WORK.rglob('*.log'), *install.rglob('*.conf')]:
        data = path.read_bytes()
        check(token.encode() not in data and wrong.encode() not in data,
              'logs and public configuration contain no key')
    print(f'PASS product AI modes and local TLS test double: {checks} checks', flush=True)
finally:
    for p in processes:
        if p.poll() is None:
            p.terminate(); p.wait(timeout=5)
    server.shutdown(); server.server_close(); thread.join(timeout=2)
    for log in logs:
        log.close()
    for path in WORK.rglob('*'):
        if path.name in ('ca.key', 'server.key') or path.name.startswith('primary-'):
            if path.is_file() or path.is_symlink():
                path.unlink()

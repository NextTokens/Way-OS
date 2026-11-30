#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Each guard of the setup service, removed, makes its own check of serve_test.py fail.

    serve_mutations.py BROKER_BIN WORK [NAME ...]        (tests/way-ask/run.sh mutations)

For every mutation: copy image/ai_setup.rs, ai_setup_peer.c and ai_setup_client.c to WORK,
replace one exact piece of source (it must be there once), build the test forms as
tests/way-ask/run.sh does, run serve_test.py, and require that it FAILS with the named check in
its failure. The unmutated build must pass (the first line). A mutation that still passes is a
guard the host test does not see.
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
BIN, WORK = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
ONLY = set(sys.argv[3:])
RS, PEER, CLIENT = 'ai_setup.rs', 'ai_setup_peer.c', 'ai_setup_client.c'
MUTATIONS = [
    # (name, file, exact source, replacement, the check that must fail)
    ('owner-uid', PEER, '    if (peer.uid != owner)\n        return E_OWNER;', '',
     'second-user: refused'),
    ('sender', PEER, 'sender_ino != peer_ino || sender_pid != peer.pid || sender.pid != peer.pid ||\n'
     '                 sender.uid != peer.uid', '0',
     'handoff: refused'),
    ('descriptor-count', PEER, '    else if (rights != 1 || nfds != 1)\n        rc = E_DESCRIPTORS;', '',
     'no-descriptor: refused'),
    ('agent-at-request', PEER, '    if (out->principal_flags & WAY_AI_AGENT_FLAG)\n        return E_AGENT;\n', '',
     'separate-uid-agent: refused'),
    ('principal-unchanged', PEER, '    if (flags & WAY_AI_AGENT_FLAG)\n        return E_AGENT;\n'
     '    if (id != b->principal_id || flags != b->principal_flags || acts_for != b->principal_acts_for)\n'
     '        return E_CHANGED;\n', '',
     'becomes an agent during the dialog'),
    ('same-terminal', PEER, '    return tty_nr && major(rdev) == major_nr && minor(rdev) == minor_nr;',
     '    (void)major_nr; (void)minor_nr; (void)rdev; return tty_nr != 0;',
     'terminal-foreign: refused'),
    # Not here: terminal_kind (only a pty slave or a virtual console). On a host every descriptor
    # it refuses is refused by the same-terminal check as well; it alone refuses a serial line that
    # IS the requester's controlling terminal, which a host user cannot have: the image walk's
    # serial-console case proves it (tests/way-image/walk.py ai_setup_refusals).
    ('foreground', PEER, '    if (now.tpgid <= 0 || now.tpgid != now.pgrp)\n        return E_FOREGROUND;\n', '',
     'terminal-background: refused'),
    # The connection is watched twice during a prompt: in the wait, and by the re-check on each
    # tick; either alone stops the service, so both go.
    ('connection-watch', PEER, ['        { .fd = b->sock, .events = POLLIN | POLLRDHUP },',
                                '    int rc = connection_open(b->sock);\n    return rc ? rc : check_live(b);'],
     ['        { .fd = -1, .events = POLLIN | POLLRDHUP },', '    return check_live(b);'],
     'extra-message: refused'),
    ('foreground-each-tick', RS, '            if ready == 0 { peer_check(bound)?; continue; }',
     '            if ready == 0 { continue; }',
     "a requester that leaves its terminal's foreground at a prompt"),
    ('polkit-exit-0-only', RS, '        Some(0) => (),\n        Some(2)', '        Some(_) if true => (),\n        Some(2)',
     'control: the hand-made client, well formed, reaches polkit'),
    ('recheck-after-dialog', RS, '        _ => return Err(io::Error::other("not authorized")),\n    }\n    peer_check(bound)',
     '        _ => return Err(io::Error::other("not authorized")),\n    }\n    Ok(())',
     'becomes an agent during the dialog'),
    ('recheck-before-rename', RS, '                if let Some(bound) = &context.served { peer_check(bound)?; }\n'
     '                host = proposed_host.clone();', '                host = proposed_host.clone();',
     'the requester gone while the change is staged'),
    ('hidden-key', RS, '    let guard = if secret {\n        let own', '    let guard = if false {\n        let own',
     'the key prompt hides the input'),
    ('actor-from-environment', RS, '    let actor = context.actor;',
     '    let actor: u32 = std::env::var("PKEXEC_UID").ok().and_then(|v| v.parse().ok()).unwrap_or(context.actor);',
     "the actor uid is the bound requester's"),
    ('non-dumpable', RS, '    if unsafe { prctl(4, 0usize, 0usize, 0usize, 0usize) } != 0 {',
     '    if unsafe { prctl(4, 1usize, 0usize, 0usize, 0usize) } != 0 {',
     'the service at the key prompt is not dumpable'),
    ('child-strip', RS, '            let rc = way_ai_child_strip();', '            let rc = 0;',
     'the polkit check runs with no new privileges'),
    ('client-guardian', CLIENT, '    if (tty >= 0)\n        tcsetattr(tty, TCSANOW, &saved);', '',
     'the service killed with echo off'),
    # A read that takes nothing: only the system call witness can see it.
    ('client-reads-terminal', CLIENT, '    for (;;) {\n        n = recv(s, buf, sizeof buf, 0);',
     '    { char c; if (read(tty, &c, 0) < 0) return 1; }\n    for (;;) {\n        n = recv(s, buf, sizeof buf, 0);',
     'the client never reads its terminal'),
    ('connected-at-request', PEER, '    /* Also still connected, with nothing more sent after the request. */\n    return way_ai_recheck(out);',
     '    return check_live(out);',
     'extra-message: refused'),
    ('read-write-terminal', PEER, '    if (access < 0 || (access & O_ACCMODE) != O_RDWR)\n        return E_TERMINAL;\n', '',
     'terminal-wronly: refused'),
    ('drain', PEER, '    for (int i = 0; i < WAY_AI_DRAIN; i++) {\n'
     '        ssize_t got = recv(sock, buf, sizeof buf, MSG_DONTWAIT);\n', '    for (int i = 0; i < 0; i++) {\n'
     '        ssize_t got = recv(sock, buf, sizeof buf, MSG_DONTWAIT);\n',
     'extra-message-read-late-0: refused'),
    ('recheck-after-lock', RS, '    if let Some(bound) = &context.served { peer_check(bound)?; }\n    audit(base, context, "prepare", "intent"',
     '    audit(base, context, "prepare", "intent"',
     'a requester that turns agent while waiting for the lock'),
]


def build(folder):
    # The selected tool root's compilers (tools/toolroot-bin first, as env.sh puts them), never the machine's.
    env = dict(os.environ, PATH=os.pathsep.join([str(ROOT / 'tools/toolroot-bin'), os.environ.get('PATH', '')]))
    run = lambda *argv: subprocess.run(argv, check=True, capture_output=True, text=True, env=env)
    # A removed guard leaves unused names behind: warnings are not errors in a mutant.
    run('cc', '-std=gnu11', '-O2', '-w', '-DWAY_AI_SETUP_TEST', '-c', str(folder / PEER), '-o', str(folder / 'peer.o'))
    # The Rust wrapper on the tool root's own sh (toolroot_sh, decision 23), never the machine's.
    run('sh', '-c', 'WL=$0; . "$WL/tools/toolroot-select.sh" && toolroot_sh "$WL/tools/toolroot-bin/rustc" "$@"', str(ROOT), '--edition=2024', '--cfg', 'way_ai_setup_test', '-A', 'warnings',
        '-C', f'link-arg={folder / "peer.o"}', str(folder / RS), '-o', str(folder / 'setup'))
    run('cc', '-std=gnu11', '-O2', '-w', '-DWAY_AI_SETUP_TEST',
        str(folder / CLIENT), '-o', str(folder / 'client'))


def serve(folder):
    return subprocess.run([sys.executable, '-B', str(ROOT / 'tests/way-ask/serve_test.py'), str(BIN),
                           str(folder / 'setup'), str(folder / 'client'), str(folder / 'run')],
                          capture_output=True, text=True, timeout=900)


def prepare(name):
    # Short folder names, for the logs (serve_test.py reaches its socket by its name inside its
    # folder, so the folder's depth does not reach the 107 bytes a socket address holds).
    folder = WORK / ('m00' if name == 'unmutated' else
                     f'm{1 + [entry[0] for entry in MUTATIONS].index(name):02d}')
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    for source in (RS, PEER, CLIENT):
        shutil.copy(ROOT / 'image' / source, folder / source)
    return folder


failures = []
folder = prepare('unmutated')
build(folder)
result = serve(folder)
if result.returncode != 0:
    sys.exit(f'serve-mutations: FAIL the unmutated build fails: {result.stdout[-400:]}{result.stderr[-800:]}')
print('serve-mutations: PASS the unmutated build passes', flush=True)
for name, source, old, new, expected in MUTATIONS:
    if ONLY and name not in ONLY:
        continue
    folder = prepare(name)
    text = (folder / source).read_text()
    pairs = list(zip(old, new)) if isinstance(old, list) else [(old, new)]
    if any(text.count(o) != 1 for o, _ in pairs):
        failures.append(f'{name}: the guarded source is not there exactly once')
        print(f'serve-mutations: FAIL {name}: source not found', flush=True)
        continue
    for o, n in pairs:
        text = text.replace(o, n)
    (folder / source).write_text(text)
    build(folder)
    result = serve(folder)
    seen = result.stderr.strip().splitlines()[-1] if result.stderr.strip() else ''
    if result.returncode != 0 and expected in result.stderr:
        print(f'serve-mutations: PASS without {name}, the host test fails at: {expected}', flush=True)
    else:
        failures.append(name)
        print(f'serve-mutations: FAIL without {name}, rc={result.returncode}, last: {seen[:300]}', flush=True)
    shutil.rmtree(folder, ignore_errors=True)
shutil.rmtree(WORK / 'm00', ignore_errors=True)
if failures:
    sys.exit(f'serve-mutations: FAILED {failures}')
print(f'serve-mutations: PASS ({len(MUTATIONS) if not ONLY else len(ONLY)} guards, each seen by its check)')

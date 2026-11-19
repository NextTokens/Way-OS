# SPDX-License-Identifier: GPL-3.0-or-later
"""Host stand-ins for lag-fixture-test.sh: the Way record ring (a text file of "seq kind"), the
kernel's anchor worker (appends an anchor, kind 2, after other records unless the stand-in swtpm
is stopped), the collector (writes WAL frames in the real layout: magic, frame kind at 8, record
kind at 60, sequence number at 64; SIM_RATE caps records per 10 ms), the probe (status, emit,
many) and the verifier (way-auditlog: samples every 0.5 s, VERIFIED on any caught-up sample,
exit 3 at 60 s or after 5 s without journal progress, like services/auditlog/verify.rs)."""
import fcntl, os, struct, sys, time
D = os.environ.get('SIM', '.')
RING, WAL = D + '/ring.txt', D + '/audit.wal'
def locked(fn):
    with open(D + '/ring.lock', 'a') as l:
        fcntl.flock(l, fcntl.LOCK_EX)
        return fn()
def parse(text):
    # Whole lines only: a line without its newline is an append still being copied.
    return [tuple(map(int, x.split())) for x in text.splitlines(keepends=True) if x.endswith('\n')]
def read_ring():
    try:
        return parse(open(RING).read())
    except FileNotFoundError:
        return []
def ring():
    # Writers append under the lock, one at a time, so a reader without it sees a prefix of the
    # file whose last line may still be being copied: parse() drops it, and it is read whole
    # next time (an earlier reader parsed it and crashed the anchor role). Readers must not
    # take the lock: the fixture stops the collector and the verifier at any moment, and a
    # stopped holder would block every writer.
    return read_ring()
def append(kind, n=1):
    def go():
        r = read_ring(); s = r[-1][0] if r else 0
        with open(RING, 'a') as f:
            for i in range(n): f.write(f'{s + 1 + i} {kind}\n')
    locked(go)
def frame(kind, index, rkind=0, seq=0):
    b = bytearray(512); b[:8] = b'WAYLOG01'
    b[8:12] = struct.pack('<I', kind); b[16:24] = struct.pack('<Q', index)
    if kind == 1: b[60:64] = struct.pack('<I', rkind); b[64:72] = struct.pack('<Q', seq)
    return bytes(b)
def journal():
    out = []
    data = open(WAL, 'rb').read()
    for i in range(len(data) // 512):
        f = data[i*512:(i+1)*512]
        if struct.unpack('<I', f[8:12])[0] == 1:
            out.append((struct.unpack('<Q', f[64:72])[0], struct.unpack('<I', f[60:64])[0]))
    return out
def counts(recs):
    pending = max([s for s, k in recs if k not in (2, 3)] or [0])
    anchored = max([s - 1 for s, k in recs if k == 2] or [0])
    return pending, anchored
def tpm_stopped():
    try:
        pid = open(D + '/tpm.pid').read().strip()
        return open(f'/proc/{pid}/stat').read().rsplit(')', 1)[1].split()[0] == 'T'
    except Exception:
        return False
role = sys.argv[1] if len(sys.argv) > 1 else ""
if role == 'collector':
    open(WAL, 'ab').close()
    with open(WAL, 'ab') as w:
        if os.path.getsize(WAL) == 0: w.write(frame(0, 0)); w.flush()
        idx = os.path.getsize(WAL) // 512
        while True:
            have = journal(); last = have[-1][0] if have else 0
            rate = int(os.environ.get('SIM_RATE', '0')); n = 0
            for s, k in ring():
                if s > last and (not rate or n < rate):
                    w.write(frame(1, idx, k, s)); idx += 1; n += 1
            w.flush()
            time.sleep(0.01)
elif role == 'anchor':
    while True:
        r = ring()
        if r and r[-1][1] != 2 and not tpm_stopped():
            time.sleep(0.001); append(2)
        time.sleep(0.002)
elif role == 'status':
    r = ring(); head = r[-1][0] if r else 0
    anch = max([s - 1 for s, k in r if k == 2] or [0])
    print(f'head={head} oldest=1 anchored={anch} anchors={sum(1 for s,k in r if k==2)} dropped=0 unstated=0')
elif role == 'emit':
    append(9)
elif role == 'many':
    n = int(sys.argv[2])
    while n:
        k = min(n, 70); append(9, k); n -= k; time.sleep(0.1)
elif role == 'verify':
    start = time.monotonic(); last_p = start; prev = None
    while True:
        recs = journal(); r = ring()
        j = recs[-1][0] if recs else 0; h = r[-1][0] if r else 0
        p, a = counts(recs); now = time.monotonic()
        if prev is not None and j > prev: last_p = now
        prev = j
        if j >= h and p <= a:
            print(f'boot=x intact=yes records={j} gaps=0 dropped=0'); print('way-auditlog: VERIFIED'); sys.exit(0)
        if now - start >= 60 or now - last_p >= 5:
            print(f'boot=x intact=yes records={j} gaps=0 dropped=0'); print('way-auditlog: INCONCLUSIVE')
            print(f'way-auditlog: inconclusive: collector lag: x; journal_seq={j} kernel_head={h} pending={p} anchored={a}',
                  file=sys.stderr)
            sys.exit(3)
        print(f'way-auditlog: live check retrying; journal_seq={j} kernel_head={h} pending={p} anchored={a}',
              file=sys.stderr, flush=True)
        time.sleep(0.5)
elif role == 'wal':
    # wal <path> <frame kind>[:<record kind>:<seq>]...: a WAL of these frames
    with open(sys.argv[2], 'wb') as w:
        for i, spec in enumerate(sys.argv[3:]):
            k, *rest = [int(x) for x in spec.split(':')]
            w.write(frame(k, i, *rest))

# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent SHA-256/wire fixtures exercise the shipped CLI, without devices."""
import hashlib
import os
import pathlib
import struct
import subprocess
import sys

binary, work = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
work.mkdir(mode=0o700, parents=True, exist_ok=True)

class Log:
    def __init__(self):
        self.frames = []
        self.tip = bytes(32)
        self.head = bytes(32)
        self.seq = 0
        self.pcr = bytes(32)
        self.boot = bytes(16)

    def frame(self, kind, payload):
        f = bytearray(512)
        struct.pack_into('<8sIIQ', f, 0, b'WAYLOG01', kind, len(payload), len(self.frames))
        f[24:56] = self.tip
        f[56:56+len(payload)] = payload
        self.tip = hashlib.sha256(f[:480]).digest()
        f[480:] = self.tip
        self.frames.append(f)

    def record(self, kind, payload, actor=None, actor_subject=0, subject=None):
        r = bytearray(352)
        self.seq += 1
        struct.pack_into('<HHIQ', r, 0, 1, 320, kind, self.seq)
        r[16:32] = self.boot
        if actor is not None:
            struct.pack_into('<QII', r, 40, actor_subject, 1000, 0)
            struct.pack_into('<IIII', r, 56, actor, actor, 1000, 1000)
        if subject is not None:
            r[40:56] = subject
        struct.pack_into('<H', r, 78, len(payload))
        r[80:80+len(payload)] = payload
        self.head = hashlib.sha256(self.head + r[:320]).digest()
        r[320:] = self.head
        self.frame(1, r)

    def add_boot(self, boot, base=bytes(32), first_user=None, helper=False,
                 first_actor=123, first_subject=0, extra_drop=None, failed_anchor=False):
        previous = b'WALINK01' + self.boot + struct.pack('<Q', self.seq) + self.head + self.pcr + self.tip
        self.seq, self.head, self.pcr, self.boot = 0, bytes(32), bytes(32), boot
        self.record(1, struct.pack('<QII64s', 0, 4096, 13, b'test-kernel'))
        if helper:
            self.record(17, struct.pack('<QQ', 0xffff, 0x180), actor=123)
        if extra_drop is not None:
            pid, subject = extra_drop
            self.record(17, struct.pack('<QQ', 0xffff, 0x180), actor=pid,
                        actor_subject=subject)
        self.record(256, previous if first_user is None else first_user,
                    actor=first_actor if helper else None, actor_subject=first_subject)
        self.record(256, b'fixture')
        self.pcr = hashlib.sha256(base + self.head).digest()
        target = self.seq
        if failed_anchor:
            # The first extension failed (ANCHOR_FAILED); the next one succeeded, so no break.
            self.record(3, struct.pack('<QQ', target, 0))
        self.record(2, struct.pack('<QIIII', target, 1, 13, 1, 0) + base + self.pcr)
        status = struct.pack('<IIII Ii16s QQQQQQQ', 1,320,4096,2,13,0,self.boot,
                             self.seq,1,target,1,0,0,0)
        status += self.head + bytes(32) + self.pcr
        assert len(status) == 192
        self.frame(3, status + self.pcr + struct.pack('<iI', 0, 1))

    def raw(self):
        return b''.join(self.frames)

checks = 0
root = pathlib.Path(__file__).resolve().parents[2]
# Every installed image entry point that could run at boot or by user request.
automatic_paths = [root / name for name in (
    'image/firstboot.rs', 'image/builder.sh', 'image/secureboot/builder.sh',
    'services/auditlog/way-auditlog.service',
)] + sorted((root / 'image/guest').iterdir())
for path in automatic_paths:
    assert path.is_file(), path
    assert 'enrol-boot' not in path.read_text(), f'automatic enrolment from {path}'
checks += 1

def signed_quote(log, key, public, reset=1, boot_pcrs=None):
    log.frame(5, public)
    mask = 1 << 13
    values = log.pcr
    if boot_pcrs is not None:
        assert len(boot_pcrs) == 256
        mask |= sum(1 << i for i in (0, 2, 4, 7, 8, 9, 11, 12))
        values = boot_pcrs + log.pcr
    log.frame(6, struct.pack('<I', mask) + values)
    nonce = hashlib.sha256(b'WAYQUOTE01' + log.tip).digest()
    attest = (bytes.fromhex('ff5443478018') + bytes(2) + struct.pack('>H', 32) + nonce +
              bytes(8) + struct.pack('>I', reset) + bytes(5) + bytes(8) +
              struct.pack('>IH', 1, 11) + bytes([3]) + mask.to_bytes(3, 'little') +
              struct.pack('>H', 32) + hashlib.sha256(values).digest())
    body = work / 'quote-attest.bin'
    body.write_bytes(attest)
    signature = subprocess.check_output(['openssl', 'dgst', '-sha256', '-sign', str(key), str(body)])
    assert len(signature) == 256
    log.frame(7, struct.pack('<IH', mask, len(attest)) + attest + signature)

def check(name, raw, expected, phrase, *options):
    global checks
    path = work / (name + '.wal')
    path.write_bytes(raw)
    p = subprocess.run([str(binary), 'verify', str(path), *options],
                       capture_output=True, text=True, timeout=10)
    assert p.returncode == expected and phrase in p.stdout+p.stderr, (name, p.returncode, p.stdout, p.stderr)
    checks += 1

l = Log()
l.add_boot(b'A'*16)
check('one-boot', l.raw(), 2, 'intact=yes')
l.add_boot(b'B'*16)
check('two-boots', l.raw(), 2, 'boots=2')
q = Log()
q.add_boot(b'K'*16)
keys = []
publics = []
for i in range(2):
    key = work / f'rotated-key-{i}.pem'
    subprocess.run(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048',
                    '-out', str(key)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    modulus = subprocess.check_output(['openssl', 'rsa', '-in', str(key), '-modulus', '-noout'],
                                      stderr=subprocess.DEVNULL)
    keys.append(key)
    publics.append(bytes.fromhex(modulus.split(b'=')[1].strip().decode()))
signed_quote(q, keys[0], publics[0])
check('first-key-quoted', q.raw(), 0, 'anchored=quoted', '--ak-sha256', hashlib.sha256(publics[0]).hexdigest())
# A failed first anchor followed by a good one leaves no break; it is never quoted coverage.
failed = Log()
failed.add_boot(b'F'*16, failed_anchor=True)
signed_quote(failed, keys[0], publics[0])
failed_pin = hashlib.sha256(publics[0]).hexdigest()
check('failed-anchor-quoted', failed.raw(), 2, 'journal records failed TPM anchor extensions',
      '--ak-sha256', failed_pin)
check('failed-anchor-unquoted', failed.raw(), 2, 'anchor_failures=1', '--ak-sha256', failed_pin)
check('failed-anchor-require-quoted', failed.raw(), 1, 'required quoted coverage is missing',
      '--ak-sha256', failed_pin, '--require-quoted')
check('failed-anchor-require-quoted-reason', failed.raw(), 1,
      'journal records failed TPM anchor extensions', '--ak-sha256', failed_pin, '--require-quoted')
zeroed = Log()
zeroed.add_boot(b'Z'*16)
signed_quote(zeroed, keys[0], publics[0])
zeroed.frame(4, b'WALZERO1' + struct.pack('<QII', len(zeroed.frames), 512, 1))
zeroed.add_boot(b'Y'*16)
signed_quote(zeroed, keys[0], publics[0], reset=2)
pin = hashlib.sha256(publics[0]).hexdigest()
check('zero-tail-next-boot', zeroed.raw(), 2, 'INCOMPLETE/UNATTESTED', '--ak-sha256', pin)
check('zero-tail-offline-reason', zeroed.raw(), 2, 'power-loss tail recovered', '--ak-sha256', pin)
check('zero-tail-strict-reason', zeroed.raw(), 1, 'power-loss tail recovered',
      '--ak-sha256', pin, '--require-quoted')
result = subprocess.run([str(binary), 'verify', str(work / 'zero-tail-next-boot.wal'),
                         '--ak-sha256', pin], capture_output=True, text=True)
boots = [line for line in result.stdout.splitlines() if line.startswith('boot=')]
assert len(boots) == 2 and 'intact=partial' in boots[0] and \
    'intact=yes' in boots[1] and 'anchored=quoted' in boots[1], result.stdout
resumed = Log()
resumed.add_boot(b'X'*16)
resumed.frame(4, b'WALZERO1' + struct.pack('<QII', len(resumed.frames), 512, 1))
resumed.record(256, b'continuous')
check('zero-tail-same-boot-replayed', resumed.raw(), 2, 'intact=yes')
check('zero-tail-same-boot-recovery-count', resumed.raw(), 2, 'recoveries=1')
interposed = Log()
interposed.add_boot(b'I'*16)
interposed.frame(4, b'WALZERO1' + struct.pack('<QII', len(interposed.frames), 512, 1))
interposed.frame(3, bytes(interposed.frames[-2][56:288]))
interposed.record(256, b'late-continuation')
check('zero-tail-interposed-checkpoint', interposed.raw(), 2, 'intact=partial')
check('zero-tail-interposed-reason', interposed.raw(), 2, 'power-loss tail recovered')
audit_only_enrolment = work / 'audit-only-enrolment.txt'
audit_only_enrolment.write_text('WAYBOOT01\n' + '0' * 64 + '\n')
check('audit-only-not-enrolled', q.raw(), 1, 'required enrolled quoted coverage is missing',
      '--ak-sha256', hashlib.sha256(publics[0]).hexdigest(),
      '--boot-enrolment', str(audit_only_enrolment), '--require-enrolled')
secure = Log()
secure.add_boot(b'U'*16)
first_pcrs = bytes([0x31])*256
second_pcrs = bytes([0x42])*256
signed_quote(secure, keys[0], publics[0], boot_pcrs=first_pcrs)
enrolment = work / 'approved-boots.txt'
enrolment.write_text('WAYBOOT01\n' + hashlib.sha256(first_pcrs).hexdigest() + '\n')
ak_pin = hashlib.sha256(publics[0]).hexdigest()
check('secure-enrolled', secure.raw(), 0, 'anchored=quoted',
      '--ak-sha256', ak_pin, '--boot-enrolment', str(enrolment), '--require-enrolled')
check('secure-unenrolled-usage', secure.raw(), 64, '--require-enrolled needs --boot-enrolment',
      '--ak-sha256', ak_pin, '--require-enrolled')
check('uppercase-ak-pin-usage', secure.raw(), 64, 'lowercase hex digits',
      '--ak-sha256', ak_pin.upper())
check('duplicate-ak-pin-usage', secure.raw(), 64, 'duplicate pin',
      '--ak-sha256', ak_pin, '--ak-sha256', ak_pin)
many_pins = [item for i in range(65) for item in
             ('--ak-sha256', hashlib.sha256(str(i).encode()).hexdigest())]
check('too-many-ak-pins-usage', secure.raw(), 64, 'at most 64', *many_pins)
secure.add_boot(b'V'*16)
signed_quote(secure, keys[0], publics[0], reset=2, boot_pcrs=second_pcrs)
check('secure-update-not-enrolled', secure.raw(), 1, 'required enrolled quoted coverage is missing',
      '--ak-sha256', ak_pin, '--boot-enrolment', str(enrolment), '--require-enrolled')
enrolment.write_text(enrolment.read_text() + hashlib.sha256(second_pcrs).hexdigest() + '\n')
check('secure-update-enrolled', secure.raw(), 0, 'boots=2',
      '--ak-sha256', ak_pin, '--boot-enrolment', str(enrolment), '--require-enrolled')
enrolment.write_text('WAYBOOT01\n' + hashlib.sha256(first_pcrs).hexdigest() + '\n' * 2 +
                     hashlib.sha256(first_pcrs).hexdigest() + '\n')
check('duplicate-enrolment', secure.raw(), 1, 'duplicate boot enrolment digest',
      '--ak-sha256', ak_pin, '--boot-enrolment', str(enrolment))
enrolment.write_text('WAYBOOT01\nnot-a-digest\n')
check('malformed-enrolment', secure.raw(), 1, 'invalid boot enrolment digest',
      '--ak-sha256', ak_pin, '--boot-enrolment', str(enrolment))
for name, contents, phrase in (
    ('empty-enrolment', 'WAYBOOT01\n', 'boot enrolment has no digests'),
    ('wrong-header-enrolment', 'NOTWAY01\n' + ak_pin + '\n', 'invalid boot enrolment header'),
    ('too-many-enrolments', 'WAYBOOT01\n' + ''.join(
        hashlib.sha256(str(i).encode()).hexdigest() + '\n' for i in range(65)),
     'boot enrolment has more than 64 digests'),
    ('oversized-enrolment', 'WAYBOOT01\n' + 'a' * 8193,
     'boot enrolment exceeds 8192 bytes'),
    ('uppercase-enrolment', 'WAYBOOT01\n' + ak_pin.upper() + '\n',
     'invalid boot enrolment digest'),
    ('plus-enrolment', 'WAYBOOT01\n+' + ak_pin[1:] + '\n',
     'invalid boot enrolment digest'),
    ('crlf-enrolment', 'WAYBOOT01\r\n' + ak_pin + '\r\n',
     'boot enrolment must not contain carriage returns'),
):
    enrolment.write_text(contents)
    check(name, secure.raw(), 1, phrase, '--boot-enrolment', str(enrolment))
fifo = work / 'boot-enrolment.fifo'
fifo.unlink(missing_ok=True)
os.mkfifo(fifo, 0o600)
check('fifo-enrolment', secure.raw(), 1, 'boot enrolment must be a regular file',
      '--boot-enrolment', str(fifo))
check('device-enrolment', secure.raw(), 1, 'boot enrolment must be a regular file',
      '--boot-enrolment', '/dev/zero')
# A boot the firmware did not measure. Its quote shows a register every measured boot extends
# still at reset (here PCR 9: the kernel stub's two measurements failed). An enrolment taken
# in that boot holds its digest, yet the boot is not called quoted.
stalled_pcrs = first_pcrs[:5*32] + bytes(32) + first_pcrs[6*32:]
unmeasured = Log()
unmeasured.add_boot(b'N'*16)
signed_quote(unmeasured, keys[0], publics[0], boot_pcrs=stalled_pcrs)
weak_enrolment = work / 'unmeasured-boots.txt'
weak_enrolment.write_text('WAYBOOT01\n' + hashlib.sha256(stalled_pcrs).hexdigest() + '\n')
weak = ('--ak-sha256', ak_pin, '--boot-enrolment', str(weak_enrolment))
check('unmeasured-enrolled-reason', unmeasured.raw(), 2,
      'quoted boot-chain PCRs show a boot that was not measured', *weak)
check('unmeasured-enrolled-verdict', unmeasured.raw(), 2, 'anchored=recorded-unquoted', *weak)
check('unmeasured-enrolled-strict', unmeasured.raw(), 1,
      'required enrolled quoted coverage is missing', *weak, '--require-enrolled')
check('unmeasured-enrolled-strict-reason', unmeasured.raw(), 1,
      'quoted boot-chain PCRs show a boot that was not measured', *weak, '--require-enrolled')
# PCR 8 and 12 at reset are a valid boot path (no GRUB commands, an embedded command line).
valid_pcrs = first_pcrs[:4*32] + bytes(32) + first_pcrs[5*32:7*32] + bytes(32)
valid = Log()
valid.add_boot(b'O'*16)
signed_quote(valid, keys[0], publics[0], boot_pcrs=valid_pcrs)
weak_enrolment.write_text('WAYBOOT01\n' + hashlib.sha256(valid_pcrs).hexdigest() + '\n')
check('reset-pcr-8-12-still-quoted', valid.raw(), 0, 'anchored=quoted', *weak, '--require-enrolled')

# The enrolment decision, on firmware event logs built here: TCG2 crypto-agile records,
# replayed with this file's own SHA-256.
def event_log(events, locality=None):
    spec = (b'Spec ID Event03\0' + struct.pack('<IBBBBI', 0, 0, 2, 0, 2, 2) +
            struct.pack('<HHHH', 4, 20, 0xb, 32) + b'\0')
    log = struct.pack('<II20sI', 0, 3, bytes(20), len(spec)) + spec
    pcrs = {i: bytes(32) for i in range(24)}
    if locality is not None:
        events = [(0, 3, b'StartupLocality\0' + bytes([locality]))] + events
        pcrs[0] = bytes(31) + bytes([locality])
    for pcr, kind, data in events:
        digest = hashlib.sha256(data).digest()
        log += (struct.pack('<IIIH', pcr, kind, 2, 4) + hashlib.sha1(data).digest() +
                struct.pack('<H', 0xb) + digest + struct.pack('<I', len(data)) + data)
        if kind != 3:
            pcrs[pcr] = hashlib.sha256(pcrs[pcr] + digest).digest()
    return log, b''.join(pcrs[i] for i in (0, 2, 4, 7, 8, 9, 11, 12))

def measured(name, log, pcrs, expected, phrase):
    """log and pcrs are the bytes of the two files, or a path to name as it is."""
    global checks
    log_path, pcr_path = work / (name + '.eventlog'), work / (name + '.pcrs')
    if isinstance(log, bytes):
        log_path.write_bytes(log)
    else:
        log_path = log
    if isinstance(pcrs, bytes):
        pcr_path.write_bytes(pcrs)
    else:
        pcr_path = pcrs
    p = subprocess.run([str(binary), 'check-measured', str(log_path), str(pcr_path)],
                       capture_output=True, text=True, timeout=10)
    assert p.returncode == expected and phrase in p.stdout+p.stderr, (name, p.returncode, p.stdout, p.stderr)
    checks += 1

firmware = ([(0, 8, b'firmware version'), (7, 0x80000001, b'SecureBoot')] +
            [(i, 4, bytes(4)) for i in range(8)] +
            [(4, 0x80000003, b'shim'), (8, 0xd, b'grub_cmd: boot\0'),
             (9, 0xd, b'(hd0,gpt15)/EFI/Linux/way.efi\0'), (11, 0xd, b'.linux')])
stub_cmdline = (9, 6, struct.pack('<II', 0x8f3b22ed, 26) + b'LOADED_IMAGE::LoadOptions\0')
stub_initrd = (9, 6, struct.pack('<II', 0x8f3b22ec, 13) + b'Linux initrd\0')
leaving = [(5, 0x80000007, b'Exit Boot Services Invocation')]
good_log, good_pcrs = event_log(firmware + [stub_cmdline, stub_initrd] + leaving)
refused = 'boot enrolment requires a measured boot: '
measured('measured-boot', good_log, good_pcrs, 0,
         'measured boot_pcr_sha256=' + hashlib.sha256(good_pcrs).hexdigest())
measured('measured-boot-locality', *event_log(firmware + [stub_cmdline, stub_initrd], locality=3),
         0, 'measured boot_pcr_sha256=')
# 2026-11-17: the firmware stopped measuring. No log was handed over, and without a loader
# that measures into PCR 9 the stub's failed measurements leave that register at reset.
measured('no-event-log', b'', good_pcrs, 1, refused + 'firmware event log is empty')
bare_log, bare_pcrs = event_log([e for e in firmware if e[0] != 9] + leaving)
measured('stub-failed-pcr-9-reset', bare_log, bare_pcrs, 1,
         refused + 'boot-chain PCR 9 is at its reset value')
measured('nothing-measured', good_log, bytes(256), 1,
         refused + 'boot-chain PCR 0 is at its reset value')
# A loader's own PCR 9 events do not stand in for the stub's two measurements.
for name, kept, missing in (('stub-initrd-missing', [stub_cmdline], 'initrd'),
                            ('stub-cmdline-missing', [stub_initrd], 'command line'),
                            ('stub-both-missing', [], 'command line')):
    measured(name, *event_log(firmware + kept + leaving), 1,
             refused + "firmware event log lacks the kernel stub's measurement of the " + missing)
# The stub's events in another register, or as another event type, are not its measurements.
moved = [(8, 6, stub_cmdline[2]), (9, 0xd, stub_initrd[2])]
measured('stub-events-elsewhere', *event_log(firmware + moved + leaving), 1,
         refused + "firmware event log lacks the kernel stub's measurement")
# Registers extended by hand after the boot are not what the log describes.
by_hand = good_pcrs[:5*32] + hashlib.sha256(good_pcrs[5*32:6*32] + bytes(32)).digest() + good_pcrs[6*32:]
measured('pcr-9-extended-by-hand', good_log, by_hand, 1,
         refused + 'firmware event log does not reproduce PCR 9')
measured('pcr-0-other-locality', good_log,
         event_log(firmware + [stub_cmdline, stub_initrd], locality=3)[1], 1,
         refused + 'firmware event log does not reproduce PCR 0')
# PCR 11 and 12 can gain later measurements from user space: not compared with the log.
measured('later-pcr-11-12', good_log, good_pcrs[:6*32] + bytes([0x55])*64, 0, 'measured boot_pcr_sha256=')
measured('cut-event-log', good_log[:-10], good_pcrs, 1, refused + 'firmware event log is cut short')
measured('legacy-event-log', good_log.replace(b'Event03', b'Event02'), good_pcrs, 1,
         refused + 'firmware event log is not in the TCG2 format')
measured('short-pcr-file', good_log, good_pcrs[:255], 1, 'boot PCR file must hold the eight SHA-256 registers')
measured('long-pcr-file', good_log, good_pcrs + b'\0', 1, 'boot PCR file exceeds 256 bytes')
measured('oversized-event-log', good_log + bytes(1 << 20), good_pcrs, 1,
         'firmware event log exceeds 1048576 bytes')
# Neither file may be a FIFO (an open without O_NONBLOCK waits for a writer for ever), a
# device or a symbolic link: the timeout of 10 s above is the test of the first.
measured('fifo-event-log', fifo, good_pcrs, 1, 'firmware event log must be a regular file')
measured('fifo-pcr-file', good_log, fifo, 1, 'boot PCR file must be a regular file')
measured('device-event-log', pathlib.Path('/dev/zero'), good_pcrs, 1,
         'firmware event log must be a regular file')
measured('device-pcr-file', good_log, pathlib.Path('/dev/zero'), 1,
         'boot PCR file must be a regular file')
log_link = work / 'event-log.link'
log_link.unlink(missing_ok=True)
log_link.symlink_to(work / 'measured-boot.eventlog')
# A symbolic link is refused by the open (O_NOFOLLOW): the system's message, as documented.
measured('symlink-event-log', log_link, good_pcrs, 1,
         'FAILED: Too many levels of symbolic links')
pcr_link = work / 'pcrs.link'
pcr_link.unlink(missing_ok=True)
pcr_link.symlink_to(work / 'measured-boot.pcrs')
measured('symlink-pcr-file', good_log, pcr_link, 1, 'FAILED: Too many levels of symbolic links')
q.add_boot(b'R'*16)
signed_quote(q, keys[1], publics[1])
for i in range(2):
    pin = hashlib.sha256(publics[i]).hexdigest()
    check(f'rotated-key-pin-{i}', q.raw(), 2, 'boots=2', '--ak-sha256', pin)
    result = subprocess.run([str(binary), 'verify', str(work / f'rotated-key-pin-{i}.wal'),
                             '--ak-sha256', pin], capture_output=True, text=True)
    boots = [line for line in result.stdout.splitlines() if line.startswith('boot=')]
    assert len(boots) == 2 and 'anchored=quoted' in boots[i] and \
        'anchored=recorded-unquoted' in boots[1-i], result.stdout
check('rotated-key-pins', q.raw(), 0, 'anchored=quoted',
      '--ak-sha256', hashlib.sha256(publics[0]).hexdigest(),
      '--ak-sha256', hashlib.sha256(publics[1]).hexdigest(), '--require-quoted')
check('rotated-key-unknown-pin', q.raw(), 1, 'required quoted coverage is missing',
      '--ak-sha256', hashlib.sha256(publics[0]).hexdigest(),
      '--ak-sha256', '0' * 64, '--require-quoted')
q = Log()
q.add_boot(b'F'*16, first_user=b'WALINK01' + bytes([7])*120, helper=True)
signed_quote(q, keys[0], publics[0])
q.add_boot(b'G'*16)
signed_quote(q, keys[0], publics[0], reset=2)
pin = hashlib.sha256(publics[0]).hexdigest()
check('forged-first-link-boot-local', q.raw(), 2, 'boots=2', '--ak-sha256', pin)
result = subprocess.run([str(binary), 'verify', str(work / 'forged-first-link-boot-local.wal'),
                         '--ak-sha256', pin], capture_output=True, text=True)
boots = [line for line in result.stdout.splitlines() if line.startswith('boot=')]
assert len(boots) == 2 and 'link=mismatch' in boots[0] and \
    'intact=partial' in boots[0] and 'anchored=recorded-unquoted' in boots[0] and \
    'link=ok' in boots[1] and 'intact=yes' in boots[1] and \
    'anchored=quoted' in boots[1], result.stdout
q = Log()
q.add_boot(b'S'*16, first_user=b'WALINK01' + bytes([7])*120,
           helper=True, first_actor=321)
check('other-writer-link-race', q.raw(), 2, 'link=unknown')
q = Log()
q.add_boot(b'T'*16, helper=True, first_actor=321)
check('other-writer-copied-link', q.raw(), 2, 'link=unknown')
q = Log()
q.add_boot(b'J'*16, helper=True, first_actor=321, extra_drop=(321, 0))
check('helper-retry-new-pid', q.raw(), 2, 'link=ok')
q = Log()
q.add_boot(b'j'*16, first_user=b'WALINK01' + bytes([7])*120,
           helper=True, first_actor=321, extra_drop=(321, 0))
check('helper-retry-wrong-link', q.raw(), 2, 'link=mismatch')
q = Log()
q.add_boot(b'I'*16, helper=True, first_actor=321, first_subject=1,
           extra_drop=(321, 1))
check('ambiguous-two-drop', q.raw(), 2, 'link=unknown')
q = Log()
q.add_boot(b'N'*16, bytes([7])*32)
check('nonzero-first-anchor-base', q.raw(), 2, 'intact=partial')
q = Log()
q.add_boot(b'L'*16)
previous = b'WALINK01' + q.boot + struct.pack('<Q', q.seq) + q.head + q.pcr + q.tip
q.seq, q.head, q.pcr, q.boot = 0, bytes(32), bytes(32), b'M'*16
q.record(1, struct.pack('<QII64s', 0, 4096, 13, b'test-kernel'))
saved_tip = q.tip
q.record(256, previous)
lost_head = q.head
q.record(256, b'ordinary-after-lost-link')
visible = q.frames.pop()[56:408]
q.frames.pop()
q.tip = saved_tip
status = struct.pack('<IIII Ii16s QQQQQQQ', 1,320,4096,0,13,0,q.boot,3,3,0,0,0,0,0)
status += q.head + lost_head + bytes(32)
q.frame(2, struct.pack('<Q', 2) + status)
q.frame(1, visible)
q.frame(3, status + bytes(32) + struct.pack('<iI', -19, 1))
check('link-swallowed-by-gap', q.raw(), 2, 'link=unknown')
q = Log()
q.add_boot(b'H'*16)
q.record(256, b'visible-after-anchor')
status = bytearray(q.frames[4][56:248])
assert all(struct.unpack_from('<QQ', status, 56))  # anchored sequence and count
struct.pack_into('<QQ', status, 40, q.seq, q.seq)  # head and oldest visible record
status[96:128] = q.head
status[128:160] = q.frames[3][56+320:56+352]  # swallowed ANCHOR's hash
gapped = Log()
gapped.frame(2, struct.pack('<Q', 4) + status)
gapped.frame(3, status + q.pcr + struct.pack('<iI', 0, 1))
frames = [bytearray(q.frames[i]) for i in (0, 1, 2)] + [
    gapped.frames[0], bytearray(q.frames[5]), gapped.frames[1]]
tip = bytes(32)
for i, frame in enumerate(frames):
    struct.pack_into('<Q', frame, 16, i)
    frame[24:56] = tip
    tip = hashlib.sha256(frame[:480]).digest()
    frame[480:] = tip
check('anchor-swallowed-by-gap', b''.join(frames), 2, 'intact=partial')
q = Log()
q.add_boot(b'G'*16)
pool = struct.pack('<QII', 0, 1000, 1)
agent = struct.pack('<QII', 42, 1000, 1)
for subject, count in ((pool, 7), (agent, 3)):
    q.record(4, struct.pack('<QQQII', count, 0, 0, 0, 0), subject=subject)
check('pool-drop-total', q.raw(), 2, 'drop_subject id=0 uid=1000 flags=1 dropped=7')
check('agent-drop-total', q.raw(), 2, 'drop_subject id=42 uid=1000 flags=1 dropped=3')
check('pool-drop-mark', q.raw(), 2, 'dropped=7 pool=true')
check('agent-drop-mark', q.raw(), 2, 'dropped=3 pool=false')
for successor in ('checkpoint', 'new-boot'):
    q = Log()
    q.add_boot(b'P'*16)
    q.frame(5, bytes([1])*256)
    q.frame(6, struct.pack('<I', 1 << 13) + q.pcr)
    if successor == 'checkpoint':
        q.frame(3, q.frames[4][56:288])
    else:
        q.add_boot(b'Q'*16)
    check('orphan-pcrs-'+successor, q.raw(), 2, 'intact=yes')
raw = bytearray(l.raw())
raw[512+150] ^= 1
check('changed-record', raw, 1, 'break')
check('empty', b'', 1, 'empty log')
for n in (1, 8, 55, 56, 408, 479, 480, 511):
    check('torn-%d' % n, l.raw()+l.frames[-1][:n], 1, 'incomplete final')
check('duplicate', l.raw()+l.frames[-1], 1, 'break')
check('reordered', bytes(l.frames[1])+bytes(l.frames[0])+b''.join(l.frames[2:]), 1, 'break')
check('missing-boot', b''.join(l.frames[5:]), 1, 'break')
# Re-hash all envelopes after editing a kernel record; kernel hash must catch it.
fs = [bytearray(f) for f in l.frames]
fs[2][56+80] ^= 1
prev = bytes(32)
for f in fs:
    f[24:56] = prev
    prev = hashlib.sha256(f[:480]).digest()
    f[480:] = prev
check('rehash-envelopes', b''.join(fs), 1, 'kernel chain break')
# Hash-consistent malformed frame types still fail structural verification.
for kind, data, phrase in ((99,b'', 'unknown'), (4,b'', 'recovery without'), (2,bytes(200),'invalid'), (3,bytes(232),'invalid')):
    q = Log()
    q.frame(kind,data)
    check('malformed-%d' % kind,q.raw(),1,phrase)
q = Log()
q.add_boot(b'C'*16)
# Record 5 must chain to the previous head, regardless of its kind.
q.record(1, bytes(80))
check('repeated-start', q.raw(), 1, 'bad CHAIN_START')
# An archived prefix can be internally consistent; it has no remote attestation.
check('valid-prefix-unattested', l.raw()[:5*512], 2, 'recorded-unquoted')
# Check that the next boot binds even the previous boot's collector metadata.
fs = [bytearray(f) for f in l.frames]
struct.pack_into('<I', fs[4], 56+228, 0)
prev = bytes(32)
for f in fs:
    f[24:56] = prev
    prev = hashlib.sha256(f[:480]).digest()
    f[480:] = prev
check('alter-previous-checkpoint', b''.join(fs), 2, 'link=unknown')
# A RECOVERY cannot consume a torn slot and a complete frame after it.
q = Log()
q.add_boot(b'W'*16)
before = q.tip
torn = bytes([0xA5])*100 + bytes(412)
q.frames.append(bytearray(torn))
q.frame(3, q.frames[-2][56:288])
middle = bytes(q.frames[-1])
q.frame(4, struct.pack('<II', 1024, 100) + hashlib.sha256(torn + middle).digest())
q.frames[-1][24:56] = before
q.frames[-1][480:] = hashlib.sha256(q.frames[-1][:480]).digest()
check('recovery-wraps-valid-frame', q.raw(), 1, 'break')
# Torn-slot recovery including the rare case where zero-padding completes a
# valid frame hash. The recovery pair must take precedence over that frame.
for n in (1, 8, 56, 320, 480, 511):
    q = Log()
    q.add_boot(b'D'*16)
    data = bytearray(q.frames[-1][56:288])
    for error in range(1, 4096):
        struct.pack_into('<i', data, 224, -error)
        before = q.tip
        q.frame(3, data)
        candidate = q.frames.pop()
        q.tip = before
        if candidate[-1] == 0:
            break
    else:
        raise AssertionError('no zero-terminated hash fixture')
    partial = candidate[:n]
    q.frames.append(partial + bytes(512-n))
    q.frame(4, struct.pack('<I', n) + hashlib.sha256(partial).digest())
    q.frame(3, data)
    check('recovered-%d' % n, q.raw(), 2, 'recoveries=1')
    if n == 1:
        check('recovered-torn-partial', q.raw(), 2, 'intact=partial')
        check('recovered-torn-reason', q.raw(), 2, 'torn WAL tail recovered')
    broken = bytearray(q.raw())
    broken[5*512] ^= 1
    check('recovery-wrong-bytes-%d' % n, broken, 1, 'preserved torn bytes')
print('PASS way-auditlog host CLI/source: %d independent/adversarial checks (no kernel or TPM access)' % checks)

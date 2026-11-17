# SPDX-License-Identifier: GPL-3.0-or-later
"""Stand between QEMU and its software TPM and withhold the answer to one command.

QEMU's emulator backend talks to swtpm over a control socket, and hands it one end of a
socket pair for the TPM commands themselves. This relay passes the control channel through
as it is, keeps the command channel for itself, and withholds one answer. To the guest's
firmware that is a TPM whose command takes too long while the emulator is alive: a cancel
sent on the control channel is answered, the command's answer does not come.

With an extension withheld the boot shows the observable signature of the unmeasured boot of
2026-11-17 (what the firmware waited for that day is not known: no TPM log was kept).
Stopping the whole emulator (SIGSTOP) does not: QEMU then waits for the answer to its
cancel, the guest stands still with it, and once the emulator continues the late answer is
accepted and the boot is measured (two runs on 2026-11-17, stopped for 100 s and for 300 s).
"""
import array
import selectors
import socket
import struct
import threading
import time

CANCEL = 9  # swtpm's control command CMD_CANCEL_TPM_CMD


class Withhold(threading.Thread):
    """Relay QEMU (connecting to `listen`) to swtpm's control socket `emulator`.

    The answer to the first TPM command with TPM2 command code `code` that QEMU sends
    `after` seconds or more after it connected here is withheld until `release()` returns
    true (asked 20 times a second once the command is out) or for `longest` seconds.
    `note(text)` is called for each thing seen. Commands are told apart by the length in
    their TPM header, however the stream is cut into reads.
    """

    def __init__(self, listen, emulator, code, after, longest, release, note):
        super().__init__(daemon=True)
        self.emulator, self.code, self.after, self.longest = str(emulator), code, after, longest
        self.release, self.note = release, note
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(listen))
        self.server.listen(1)
        self.done = threading.Event()
        self.withheld = None  # None: not yet; a bytearray: being withheld; False: handed over

    def stop(self):
        self.done.set()
        self.join()

    def run(self):
        self.server.settimeout(0.1)
        while True:
            if self.done.is_set():
                self.server.close()
                return
            try:
                qemu, _ = self.server.accept()
                break
            except socket.timeout:
                continue
        self.server.close()
        connected = time.monotonic()  # QEMU's connect: the times in the notes count from here
        swtpm = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            swtpm.connect(self.emulator)
        except OSError:
            # QEMU must not be left holding a channel nobody serves.
            qemu.close()
            swtpm.close()
            raise
        channels = selectors.DefaultSelector()
        channels.register(qemu, selectors.EVENT_READ, 'qemu control')
        channels.register(swtpm, selectors.EVENT_READ, 'swtpm control')
        qemu_data = swtpm_data = None
        sent = None
        commands = 0
        command = bytearray()  # what has come of the command QEMU is sending
        try:
            while not self.done.is_set():
                for key, _ in channels.select(0.05):
                    if key.data == 'qemu control':
                        data, ancillary, _, _ = qemu.recvmsg(4096, socket.CMSG_SPACE(4 * 4))
                        if not data:
                            return
                        passed = array.array('i')
                        for level, kind, value in ancillary:
                            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                                passed.frombytes(value[:len(value) - len(value) % 4])
                        if passed:
                            # QEMU's end of the command channel stays here; swtpm gets ours.
                            qemu_data = socket.socket(fileno=passed[0])
                            swtpm_data, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                            swtpm.sendmsg([data], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                                    array.array('i', [theirs.fileno()]))])
                            theirs.close()
                            channels.register(qemu_data, selectors.EVENT_READ, 'qemu command')
                            channels.register(swtpm_data, selectors.EVENT_READ, 'swtpm answer')
                        else:
                            swtpm.sendall(data)
                        if len(data) >= 4 and struct.unpack('>I', data[:4])[0] == CANCEL and \
                                isinstance(self.withheld, bytearray):
                            self.note(f'QEMU cancels the command for the guest, '
                                      f'{time.monotonic() - sent:.1f} s after it was sent')
                    elif key.data == 'swtpm control':
                        data = swtpm.recv(4096)
                        if not data:
                            return
                        qemu.sendall(data)
                    elif key.data == 'qemu command':
                        data = qemu_data.recv(8192)
                        if not data:
                            return
                        # A TPM command: tag (2 bytes), its whole length (4), its code (4).
                        # Each goes on whole and in one piece, as QEMU writes it: the emulator
                        # takes what one read gives it for one command.
                        command += data
                        while len(command) >= 10:
                            size, code = struct.unpack('>II', command[2:10])
                            if not 10 <= size <= 8192:
                                size = len(command)  # no TPM command: pass it on as it came
                            if len(command) < size:
                                break
                            commands += 1
                            if self.withheld is None and code == self.code and \
                                    time.monotonic() - connected >= self.after:
                                self.withheld = bytearray()
                                sent = time.monotonic()
                                self.note(f'command {commands} of this boot, TPM2 code '
                                          f'0x{code:x}, sent '
                                          f'{sent - connected:.2f} s after QEMU connected: '
                                          f'its answer is withheld')
                            swtpm_data.sendall(bytes(command[:size]))
                            del command[:size]
                    else:
                        data = swtpm_data.recv(8192)
                        if not data:
                            return
                        if isinstance(self.withheld, bytearray):
                            if not self.withheld:
                                self.note(f'the emulator answered after '
                                          f'{time.monotonic() - sent:.3f} s; the answer is kept back')
                            self.withheld += data
                        else:
                            qemu_data.sendall(data)
                if isinstance(self.withheld, bytearray) and self.withheld:
                    waited = time.monotonic() - sent
                    if self.release() or waited >= self.longest:
                        qemu_data.sendall(bytes(self.withheld))
                        self.withheld = False
                        self.note(f'the answer is handed over after {waited:.1f} s' +
                                  ('' if waited < self.longest else ' (the longest wait)'))
        finally:
            if isinstance(self.withheld, bytearray) and self.withheld and qemu_data is not None:
                try:
                    qemu_data.sendall(bytes(self.withheld))
                except OSError:
                    pass
            for channel in (qemu, swtpm, qemu_data, swtpm_data):
                if channel is not None:
                    channel.close()

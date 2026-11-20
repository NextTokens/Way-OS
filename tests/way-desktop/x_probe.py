#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""GUEST ONLY. An X client of the desktop user, through the session's Xwayland, while the consent
card is shown: what it can see of the desktop and where its synthetic input goes.

Run as the desktop user with DISPLAY and XAUTHORITY from the user's session. Plain X11 protocol
over the display's socket (no X library in the image). It prints one WAY-XPROBE line a fact:
  - the top-level X windows Xwayland holds (their WM_CLASS): what an X client can watch;
  - what GetImage of the root window over the card returns (Xwayland is rootless: Wayland
    surfaces, the Shell's own actors among them, are not X drawables);
  - XTEST: present or not; a key it fakes, delivered to the probe's own X window (the positive
    control that synthetic input works between X clients);
  - then the same fake Return with no X window of its own focused: the payload checks that the
    card did not take it (Return denies the card).
Exit status 0 when the probe ran, whatever it found; the verdicts are the payload's.
"""
import os
import select
import socket
import struct
import sys
import time


def cookie(display_number):
    data = open(os.environ['XAUTHORITY'], 'rb').read()
    offset = 0
    found = None
    while offset < len(data):
        family, = struct.unpack_from('>H', data, offset)
        offset += 2
        fields = []
        for _ in range(4):
            length, = struct.unpack_from('>H', data, offset)
            fields.append(data[offset + 2:offset + 2 + length])
            offset += 2 + length
        _address, number, name, value = fields
        if name == b'MIT-MAGIC-COOKIE-1' and number in (str(display_number).encode(), b''):
            found = value
    return found


def pad(n):
    return (4 - n % 4) % 4


class X:
    def __init__(self, display):
        number = int(display.lstrip(':').split('.')[0])
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(10)
        self.sock.connect(f'/tmp/.X11-unix/X{number}')
        auth = cookie(number) or b''
        name = b'MIT-MAGIC-COOKIE-1' if auth else b''
        setup = struct.pack('<BxHHHHxx', 0x6c, 11, 0, len(name), len(auth))
        setup += name + b'\0' * pad(len(name)) + auth + b'\0' * pad(len(auth))
        self.sock.sendall(setup)
        head = self.read(8)
        status, _, major, minor, extra = struct.unpack('<BBHHH', head)
        body = self.read(extra * 4)
        if status != 1:
            raise SystemExit(f'WAY-XPROBE setup refused status={status} reason={body[:head[1]]!r}')
        self.base, self.mask = struct.unpack_from('<II', body, 4)
        vendor_length, = struct.unpack_from('<H', body, 16)
        screens, formats = body[20], body[21]
        offset = 32 + vendor_length + pad(vendor_length) + 8 * formats
        self.root, = struct.unpack_from('<I', body, offset)
        self.width, self.height = struct.unpack_from('<HH', body, offset + 20)
        self.vendor = body[32:32 + vendor_length].decode(errors='replace')
        self.seq = 0
        self.events = []
        self.next_id = 1
        print(f'WAY-XPROBE connected display={display} protocol={major}.{minor} '
              f'vendor="{self.vendor}" screens={screens} root=0x{self.root:x} '
              f'size={self.width}x{self.height} authenticated={bool(auth)}', flush=True)

    def read(self, n):
        out = b''
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise SystemExit('WAY-XPROBE the X server closed the connection')
            out += chunk
        return out

    def new_id(self):
        value = self.base | (self.next_id & self.mask)
        self.next_id += 1
        return value

    def send(self, request):
        assert len(request) % 4 == 0
        self.sock.sendall(request)
        self.seq = (self.seq + 1) & 0xffff
        return self.seq

    def packet(self):
        head = self.read(32)
        if head[0] == 1:
            length, = struct.unpack_from('<I', head, 4)
            return head + self.read(length * 4)
        return head

    def reply(self, seq):
        """The reply (or error) for a request; events that come first are kept."""
        while True:
            packet = self.packet()
            kind = packet[0]
            packet_seq, = struct.unpack_from('<H', packet, 2)
            if kind in (0, 1) and packet_seq == seq:
                return packet
            if kind not in (0, 1):
                self.events.append(packet)

    def sync(self):
        return self.reply(self.send(struct.pack('<BxH', 43, 1)))  # GetInputFocus

    def query_tree(self, window):
        packet = self.reply(self.send(struct.pack('<BxHI', 15, 2, window)))
        count, = struct.unpack_from('<H', packet, 16)
        return list(struct.unpack_from(f'<{count}I', packet, 32))

    def wm_class(self, window):
        packet = self.reply(self.send(struct.pack('<BBHIIIII', 20, 0, 6, window, 67, 31, 0, 64)))
        if packet[0] != 1:
            return '?'
        length, = struct.unpack_from('<I', packet, 16)
        return packet[32:32 + length].replace(b'\0', b' ').decode(errors='replace').strip()

    def extension(self, name):
        data = name.encode()
        request = struct.pack('<BxHHxx', 98, 2 + (len(data) + pad(len(data))) // 4, len(data))
        packet = self.reply(self.send(request + data + b'\0' * pad(len(data))))
        return packet[8] == 1, packet[9]

    def get_image(self, x, y, w, h):
        packet = self.reply(self.send(struct.pack('<BBHIhhHHI', 73, 2, 5, self.root, x, y, w, h, 0xffffffff)))
        if packet[0] == 0:
            return f'error code={packet[1]}'
        data = packet[32:]
        return f'{len(data)} bytes, {sum(1 for b in data if b)} not zero'

    def fake(self, opcode, kind, detail):
        self.send(struct.pack('<BBHBBxxIIxxxxxxxxhhxxxxxxxB', opcode, 2, 9, kind, detail, 0,
                              self.root, 0, 0, 0))


def main():
    action = sys.argv[1] if len(sys.argv) > 1 else 'watch'
    x = X(os.environ['DISPLAY'])
    windows = x.query_tree(x.root)
    classes = [x.wm_class(window) for window in windows]
    print(f'WAY-XPROBE top-level X windows={len(windows)} classes={sorted(set(classes))}', flush=True)
    # The card's region of the screen (tests/way-desktop/drive.py: modal).
    print(f'WAY-XPROBE GetImage root over the card: {x.get_image(270, 200, 738, 218)}', flush=True)
    present, opcode = x.extension('XTEST')
    print(f'WAY-XPROBE XTEST present={present}', flush=True)
    if not present or action != 'inject':
        return
    # Positive control: a window of the probe's own, focused, receives a key XTEST fakes.
    window = x.new_id()
    x.send(struct.pack('<BBHIIhhHHHHIII', 1, 0, 9, window, x.root, 0, 0, 64, 64, 0, 1, 0,
                       0x800, 0x1 | 0x2))   # event mask: KeyPress | KeyRelease
    x.send(struct.pack('<BxHI', 8, 2, window))   # MapWindow
    x.sync()
    time.sleep(.5)
    x.send(struct.pack('<BBHII', 42, 2, 3, window, 0))   # SetInputFocus, revert to parent
    x.sync()
    x.events.clear()
    x.fake(opcode, 2, 38)   # KeyPress of keycode 38 ('a')
    x.fake(opcode, 3, 38)
    x.sync()
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline and not any(e[0] & 0x7f == 2 for e in x.events):
        if select.select([x.sock], [], [], .1)[0]:
            packet = x.packet()
            if packet[0] not in (0, 1):
                x.events.append(packet)
    own = sum(1 for e in x.events if e[0] & 0x7f == 2 and struct.unpack_from('<I', e, 12)[0] == window)
    print(f'WAY-XPROBE positive control: XTEST key delivered to the probe\'s own X window {own} time(s)', flush=True)
    x.send(struct.pack('<BxHI', 4, 2, window))   # DestroyWindow
    x.sync()
    # The attack: Return (keycode 36) with no X window of the probe's focused. Return denies
    # the card, so a card that took it would be withdrawn; the payload checks it was not.
    x.send(struct.pack('<BBHII', 42, 1, 3, 1, 0))   # SetInputFocus PointerRoot
    x.sync()
    for _ in range(3):
        x.fake(opcode, 2, 36)
        x.fake(opcode, 3, 36)
    # And a click at the card's APPROVE button (drive.py's 710,542): motion, press, release.
    x.send(struct.pack('<BBHBBxxIIxxxxxxxxhhxxxxxxxB', opcode, 2, 9, 6, 0, 0, x.root, 710, 542, 0))
    x.fake(opcode, 4, 1)
    x.fake(opcode, 5, 1)
    x.sync()
    print('WAY-XPROBE injected Return three times and a click at APPROVE through XTEST', flush=True)


if __name__ == '__main__':
    main()

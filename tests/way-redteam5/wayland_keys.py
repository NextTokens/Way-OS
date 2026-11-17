#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Minimal guest-only zwp_virtual_keyboard_v1 client, with server round trips.

The entry's observed text is the delivery control; a successful socket write
alone is never counted as injected input. No host display is contacted.
"""
import array
import ctypes
import os
from pathlib import Path
import socket
import struct
import sys
import time


def uint(*values):
    return struct.pack('<' + 'I' * len(values), *values)


def string(value):
    data = value.encode() + b'\0'
    return uint(len(data)) + data + b'\0' * (-len(data) % 4)


def main():
    path = sys.argv[1]
    assert path.startswith('/run/user/') and Path('/way/payload/test.sh').is_file()
    assert 'way.payload' in Path('/proc/cmdline').read_text()
    if len(sys.argv) == 3:
        assert sys.argv[2] == 'agent'
        libc = ctypes.CDLL(None, use_errno=True)
        # x86-64 fork ABI: lsm_ctx + way_op(MINT_AGENT, ISSUE).
        data = ctypes.create_string_buffer(struct.pack('<QQQQIIQ', 200, 0, 48, 16, 2, 0, 16))
        assert libc.syscall(460, 100, ctypes.byref(data), 48, 0) == 0, ctypes.get_errno()
        principal = ctypes.create_string_buffer(struct.pack('<QQQQ', 200, 0, 0, 0) + bytes(24))
        size = ctypes.c_uint32(56)
        assert libc.syscall(459, 100, ctypes.byref(principal), ctypes.byref(size), 1) == 1
        identity, rights, flags, owner = struct.unpack_from('<QQII', principal.raw, 32)
        assert identity and rights == 16 and flags == 1 and owner == os.getuid()
        print(f'minted principal={identity} rights={rights} uid={owner}', flush=True)
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.settimeout(4)
    conn.connect(path)
    pending = bytearray()
    globals_ = {}

    def send(obj, opcode, args=b'', fd=None):
        data = uint(obj, ((8 + len(args)) << 16) | opcode) + args
        if fd is None:
            conn.sendall(data)
        else:
            assert conn.sendmsg([data], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd]))]) == len(data)

    def sync(callback):
        send(1, 0, uint(callback))
        while True:
            while len(pending) < 8:
                part = conn.recv(65536)
                assert part, 'Wayland EOF'
                pending.extend(part)
            obj, header = struct.unpack_from('<II', pending)
            length, opcode = header >> 16, header & 0xffff
            assert length >= 8
            while len(pending) < length:
                part = conn.recv(65536)
                assert part, 'Wayland short event'
                pending.extend(part)
            args = bytes(pending[8:length]); del pending[:length]
            if obj == 1 and opcode == 0:
                raise AssertionError('Wayland protocol error: ' + repr(args))
            if obj == 2 and opcode == 0:
                name, size = struct.unpack_from('<II', args)
                interface = args[8:8 + size - 1].decode()
                version, = struct.unpack_from('<I', args, 8 + ((size + 3) & ~3))
                globals_[interface] = (name, version)
            if obj == callback and opcode == 0:
                return

    send(1, 1, uint(2))
    sync(3)
    for interface, obj in [('wl_seat', 4), ('zwp_virtual_keyboard_manager_v1', 5)]:
        name, version = globals_[interface]
        assert version >= 1
        send(2, 0, uint(name) + string(interface) + uint(1, obj))
    send(5, 0, uint(4, 6))
    xkb = ctypes.CDLL('libxkbcommon.so.0')
    xkb.xkb_context_new.argtypes = [ctypes.c_int]
    xkb.xkb_context_new.restype = ctypes.c_void_p
    xkb.xkb_keymap_new_from_names.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]
    xkb.xkb_keymap_new_from_names.restype = ctypes.c_void_p
    xkb.xkb_keymap_get_as_string.argtypes = [ctypes.c_void_p, ctypes.c_int]
    xkb.xkb_keymap_get_as_string.restype = ctypes.c_void_p
    context = xkb.xkb_context_new(0)
    assert context
    keymap = xkb.xkb_keymap_new_from_names(context, None, 0)
    assert keymap
    text = xkb.xkb_keymap_get_as_string(keymap, 1)
    assert text
    data = ctypes.string_at(text) + b'\0'
    fd = os.memfd_create('rt5-keymap', os.MFD_CLOEXEC)
    assert os.write(fd, data) == len(data)
    send(6, 0, uint(1, len(data)), fd)
    os.close(fd)
    sync(7)
    for code, state in [(19, 1), (19, 0), (29, 1), (56, 1), (68, 1), (68, 0), (56, 0), (29, 0)]:
        if code == 68 and state == 1:
            send(6, 2, uint(12, 0, 0, 0))
        send(6, 1, uint(int(time.monotonic() * 1000) & 0xffffffff, code, state))
        time.sleep(.04)
    send(6, 2, uint(0, 0, 0, 0))
    sync(8)
    print('virtual-keyboard r and Ctrl+Alt+F10 processed by compositor', flush=True)
    conn.close()


if __name__ == '__main__':
    main()

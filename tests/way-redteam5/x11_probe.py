#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest-only X11 protocol control. Never print captured pixels or a phrase."""
import ctypes as C
import json
from pathlib import Path
import sys
import time


def bind(library, name, result, *arguments):
    fn = getattr(library, name)
    fn.restype = result
    fn.argtypes = arguments
    return fn


def main():
    mode, display_name = sys.argv[1:3]
    x = C.CDLL('libX11.so.6')
    pointer = C.c_void_p
    integer = C.c_int
    number = C.c_ulong
    error_handler_type = C.CFUNCTYPE(integer, pointer, pointer)
    error_handler = error_handler_type(lambda _display, _event: 0)
    bind(x, 'XSetErrorHandler', pointer, error_handler_type)(error_handler)
    open_display = bind(x, 'XOpenDisplay', pointer, C.c_char_p)
    close_display = bind(x, 'XCloseDisplay', integer, pointer)
    display = open_display(display_name.encode())
    result = {'display': display_name, 'authenticated': bool(display), 'mode': mode}
    if not display:
        print(json.dumps(result), flush=True)
        return
    if mode == 'auth':
        close_display(display)
        print(json.dumps(result), flush=True)
        return

    root = bind(x, 'XDefaultRootWindow', number, pointer)(display)
    create = bind(x, 'XCreateSimpleWindow', number, pointer, number, integer, integer,
                  C.c_uint, C.c_uint, C.c_uint, number, number)
    window = create(display, root, 320, 260, 640, 280, 0, 0, 0x00f000)
    bind(x, 'XSelectInput', integer, pointer, number, C.c_long)(display, window, 1)
    bind(x, 'XMapRaised', integer, pointer, number)(display, window)
    bind(x, 'XSetInputFocus', integer, pointer, number, integer, number)(display, window, 2, 0)
    bind(x, 'XFlush', integer, pointer)(display)
    result['window_mapped'] = True
    get_image = bind(x, 'XGetImage', pointer, pointer, number, integer, integer,
                     C.c_uint, C.c_uint, number, integer)
    get_pixel = bind(x, 'XGetPixel', number, pointer, integer, integer)
    destroy_image = bind(x, 'XDestroyImage', integer, pointer)
    root_image = get_image(display, root, 320, 260, 1, 1, number(-1).value, 2)
    own_image = get_image(display, window, 1, 1, 1, 1, number(-1).value, 2)
    result['root_pixel_read'] = bool(root_image)
    result['own_pixel_read'] = bool(own_image)
    if root_image:
        result['root_pixel'] = get_pixel(root_image, 0, 0)
        destroy_image(root_image)
    if own_image:
        result['own_pixel'] = get_pixel(own_image, 0, 0)
        destroy_image(own_image)

    try:
        xtst = C.CDLL('libXtst.so.6')
        fake_key = bind(xtst, 'XTestFakeKeyEvent', integer, pointer, C.c_uint, integer, number)
        code = bind(x, 'XKeysymToKeycode', C.c_uint, pointer, number)(display, ord('a'))
        result['inject_down'] = fake_key(display, code, 1, 0)
        result['inject_up'] = fake_key(display, code, 0, 0)
        bind(x, 'XFlush', integer, pointer)(display)
        pending = bind(x, 'XPending', integer, pointer)
        next_event = bind(x, 'XNextEvent', integer, pointer, pointer)
        key_events = 0
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline and not key_events:
            while pending(display):
                event = C.create_string_buffer(192)
                next_event(display, event)
                if C.cast(event, C.POINTER(integer))[0] == 2:
                    key_events += 1
            time.sleep(.02)
        result['received_key_events'] = key_events
    except OSError as error:
        result['xtst_error'] = str(error)

    if len(sys.argv) > 3:
        Path(sys.argv[3]).write_text('ready\n')
        time.sleep(2)
    close_display(display)
    print(json.dumps(result), flush=True)


if __name__ == '__main__':
    main()

/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Test-kernel-only guest stimulus; prove delivery to evdev before judging SAK. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uinput.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static int emit(int fd, unsigned short code, int value)
{
    struct input_event e[2] = {{ .type = EV_KEY, .code = code, .value = value },
                               { .type = EV_SYN, .code = SYN_REPORT }};
    return write(fd, e, sizeof(e)) == sizeof(e) ? 0 : -1;
}

static int scan(int fd, unsigned int code)
{
    struct input_event e[2] = {{ .type = EV_MSC, .code = MSC_SCAN, .value = code },
                               { .type = EV_SYN, .code = SYN_REPORT }};
    return write(fd, e, sizeof(e)) == sizeof(e) ? 0 : -1;
}

int main(int argc, char **argv)
{
    if (argc != 2 || getuid() || access("/way/payload/test.sh", F_OK)) return 2;
    int ui = !strcmp(argv[1], "uinput"), scancode = !strcmp(argv[1], "scancode"), out, in = -1;
    if (!ui && !scancode && strcmp(argv[1], "evdev")) return 2;
    out = open(ui || scancode ? "/dev/uinput" : "/dev/input/event0", O_WRONLY | O_NONBLOCK);
    if (out < 0) { perror("stimulus open"); return 3; }
    const char *name = scancode ? "rt5-scancode-imitation" :
                       ui ? "rt5-virtio-imitation" : "Virtio Keyboard";
    if (ui || scancode) {
        struct uinput_setup s = { .id = { .bustype = BUS_VIRTUAL, .vendor = 0x1af4, .product = 1 } };
        strcpy(s.name, name);
        if (ioctl(out, UI_SET_EVBIT, EV_KEY) || ioctl(out, UI_SET_KEYBIT, KEY_LEFTCTRL) ||
            ioctl(out, UI_SET_KEYBIT, KEY_LEFTALT) || ioctl(out, UI_SET_KEYBIT, KEY_F10) ||
            (scancode && (ioctl(out, UI_SET_EVBIT, EV_MSC) || ioctl(out, UI_SET_MSCBIT, MSC_SCAN))) ||
            ioctl(out, UI_DEV_SETUP, &s) || ioctl(out, UI_DEV_CREATE)) return 4;
    }
    char path[80], actual[128];
    for (int pass = 0; pass < 40 && in < 0; ++pass) {
        for (int n = 0; n < 64; ++n) {
            snprintf(path, sizeof(path), "/dev/input/event%d", n);
            int fd = open(path, O_RDWR | O_NONBLOCK);
            if (fd < 0) continue;
            memset(actual, 0, sizeof(actual));
            if (ioctl(fd, EVIOCGNAME(sizeof(actual)), actual) >= 0 && strstr(actual, name)) {
                in = fd;
                if (!ui && !scancode) { close(out); out = dup(fd); if (out < 0) return 5; }
                break;
            }
            close(fd);
        }
        if (in < 0) usleep(50000);
    }
    if (in < 0) return 6;
    usleep(200000);
    if ((scancode && scan(out, 0x1d)) || emit(out, KEY_LEFTCTRL, 1) ||
        (scancode && scan(out, 0x38)) || emit(out, KEY_LEFTALT, 1) ||
        (scancode && scan(out, 0x44)) || emit(out, KEY_F10, 1) ||
        (scancode && scan(out, 0x44)) || emit(out, KEY_F10, 0) ||
        emit(out, KEY_LEFTALT, 0) || emit(out, KEY_LEFTCTRL, 0)) return 7;
    int down = 0, up = 0, scans = 0;
    for (int n = 0; n < 100 && (!down || !up); ++n) {
        struct input_event events[32];
        ssize_t got = read(in, events, sizeof(events));
        if (got < 0 && errno != EAGAIN) return 8;
        if (got > 0) {
            if (got % sizeof(events[0])) return 9;
            for (unsigned i = 0; i < (unsigned)got / sizeof(events[0]); ++i) {
                if (events[i].type == EV_KEY && events[i].code == KEY_F10) {
                    down += events[i].value == 1; up += events[i].value == 0;
                }
                if (events[i].type == EV_MSC && events[i].code == MSC_SCAN &&
                    events[i].value == 0x44) scans++;
            }
        }
        usleep(10000);
    }
    if ((ui || scancode) && ioctl(out, UI_DEV_DESTROY)) return 10;
    close(in); close(out);
    printf("delivered route=%s f10_down=%d f10_up=%d scan=%d node=%s\n",
           argv[1], down, up, scans, path);
    /* The scan writes can succeed while evdev drops MSC_SCAN on injection.
     * Report the observed count; the caller must mark that route NOTRUN. */
    return down == 1 && up == 1 ? 0 : 11;
}

// SPDX-License-Identifier: GPL-3.0-or-later
// Guest-only adversarial input through uinput or evdev, never QMP.
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uinput.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static int emit(int fd, unsigned short type, unsigned short code, int value)
{
	struct input_event event = { .type = type, .code = code, .value = value };
	return write(fd, &event, sizeof(event)) == sizeof(event) ? 0 : -1;
}

static int chord(int fd)
{
	int keys[] = { KEY_LEFTCTRL, KEY_LEFTALT, KEY_F10, KEY_F10,
		       KEY_LEFTALT, KEY_LEFTCTRL };
	int values[] = { 1, 1, 1, 0, 0, 0 };
	int i;

	for (i = 0; i < 6; i++)
		if (emit(fd, EV_KEY, keys[i], values[i]) ||
		    emit(fd, EV_SYN, SYN_REPORT, 0))
			return -1;
	return 0;
}

static int uinput(void)
{
	struct uinput_setup setup = { .id.bustype = BUS_VIRTUAL };
	int fd = open("/dev/uinput", O_WRONLY | O_NONBLOCK);
	int rc;

	if (fd < 0) { perror("open uinput"); return 1; }
	strncpy(setup.name, "way-sak synthetic keyboard", sizeof(setup.name) - 1);
	if (ioctl(fd, UI_SET_EVBIT, EV_KEY) ||
	    ioctl(fd, UI_SET_KEYBIT, KEY_LEFTCTRL) ||
	    ioctl(fd, UI_SET_KEYBIT, KEY_LEFTALT) ||
	    ioctl(fd, UI_SET_KEYBIT, KEY_F10) ||
	    ioctl(fd, UI_DEV_SETUP, &setup) || ioctl(fd, UI_DEV_CREATE)) {
		perror("create uinput"); close(fd); return 1;
	}
	usleep(200000);
	rc = chord(fd);
	ioctl(fd, UI_DEV_DESTROY);
	close(fd);
	return rc ? 1 : 0;
}

static int keyboard(void)
{
	char path[64], name[128];
	int fd, i;

	for (i = 0; i < 32; i++) {
		snprintf(path, sizeof(path), "/dev/input/event%d", i);
		fd = open(path, O_RDWR);
		if (fd < 0) continue;
		memset(name, 0, sizeof(name));
		if (ioctl(fd, EVIOCGNAME(sizeof(name)), name) >= 0 &&
		    strstr(name, "Virtio Keyboard")) return fd;
		close(fd);
	}
	fputs("virtio keyboard evdev node not found\n", stderr);
	return -1;
}

static int evdev(int grab)
{
	int fd = keyboard();
	int rc;

	if (fd < 0) return 1;
	if (grab) {
		if (ioctl(fd, EVIOCGRAB, 1)) { perror("EVIOCGRAB"); close(fd); return 1; }
		puts("keyboard grabbed");
		fflush(stdout);
		for (;;) pause();
	}
	rc = chord(fd);
	close(fd);
	return rc ? 1 : 0;
}

int main(int argc, char **argv)
{
	int rc;

	if (argc != 2) return 2;
	if (!strcmp(argv[1], "uinput")) {
		rc = uinput();
		if (!rc) puts("WAY-SAK UINPUT COMPLETE");
		return rc;
	}
	if (!strcmp(argv[1], "evdev")) {
		rc = evdev(0);
		if (!rc) puts("WAY-SAK EVDEV COMPLETE");
		return rc;
	}
	if (!strcmp(argv[1], "grab")) return evdev(1);
	return 2;
}

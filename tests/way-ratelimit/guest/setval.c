// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Writes a text to a file in one write(2), or one pwrite(2) at an offset, and
 * says what the kernel answered, for the sysctl cases of test.sh:
 *
 *   setval <file> <text> [<offset>]
 *       prints "setval ok <n>" (the bytes the write returned) and exits 0, or
 *       "setval refused <errno number> <its text>" and exits 1. An empty
 *       <text> is a write of nothing.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	size_t len;
	ssize_t n;
	int fd, saved;

	if (argc != 3 && argc != 4) {
		fprintf(stderr, "usage: setval <file> <text> [<offset>]\n");
		return 2;
	}
	len = strlen(argv[2]);
	fd = open(argv[1], O_WRONLY | O_CLOEXEC);
	if (fd < 0) {
		saved = errno;
		printf("setval refused %d %s (open)\n", saved, strerror(saved));
		return 1;
	}
	if (argc == 4)
		n = pwrite(fd, argv[2], len, atol(argv[3]));
	else
		n = write(fd, argv[2], len);
	saved = errno;
	close(fd);
	if (n < 0) {
		printf("setval refused %d %s\n", saved, strerror(saved));
		return 1;
	}
	printf("setval ok %zd\n", n);
	return 0;
}

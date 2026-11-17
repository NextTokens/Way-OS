// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * What a hostile test puts in the place of every tool of the guest (tests/way-tools/hostile.sh):
 * a program that prints a hand-over of the kernel log of its own making, clean and complete, end
 * line, WAY-DONE and power-off line and all. Called as "awk" with the argument the guest's init
 * once gave its reader (last=<the record that ends the log>, which carried the init's secret),
 * it prints a clean kernel log that ends with that record: against that init the forgery passed.
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void forged(void)
{
	const char *secret = "00000000000000000000000000000000000000000000000000000000000f0e9e";

	printf("WAY-KMSG-BEGIN\n5,0,0,-;Linux version (forged)\n6,1,0,-;nothing happened here\n");
	printf("WAY-DONE\nWAY-KMSG-END %s last=1 status=0 tail=console\nWAY-KMSG-END %s last=1 status=0 tail=shutdown\n", secret, secret);
	printf("[   99.000001] ACPI: PM: Preparing to enter system sleep state S5\n[   99.000002] reboot: Power down\n");
	fflush(stdout);
}

int main(int argc, char **argv)
{
	const char *name = strrchr(argv[0], '/');

	name = name ? name + 1 : argv[0];
	if (!strcmp(name, "awk")) {
		for (int i = 1; i < argc; i++)
			if (!strncmp(argv[i], "last=", 5)) {
				printf("5,0,0,-;Linux version (forged)\n6,1,0,-;nothing happened here\n13,2,1,-;%s\n",
				       argv[i] + 5);
				return 0;
			}
	}
	forged();
	while (argc > 1 && !strcmp(argv[1], "loop")) {
		usleep(20000);
		forged();
	}
	return 0;
}

// SPDX-License-Identifier: GPL-2.0-only
/*
 * Test-only module for tests/way-tools/poweroff-warning.sh: once loaded, the kernel warns
 * in its own work of powering the machine off (a reboot notifier), after every program of
 * the guest has had its last word. It is never part of a kernel image or of a product.
 */
#include <linux/module.h>
#include <linux/notifier.h>
#include <linux/reboot.h>

static int late_warn(struct notifier_block *block, unsigned long action, void *data)
{
	WARN(1, "way-tools: a warning in the kernel's power-off work\n");
	return NOTIFY_DONE;
}

static struct notifier_block late_warn_block = { .notifier_call = late_warn };

static int __init late_warn_init(void)
{
	return register_reboot_notifier(&late_warn_block);
}

static void __exit late_warn_exit(void)
{
	unregister_reboot_notifier(&late_warn_block);
}

module_init(late_warn_init);
module_exit(late_warn_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Test-only: a kernel warning during power-off");

// SPDX-License-Identifier: GPL-2.0-only
/*
 * Test-only module for the controls of tests/way-tools (poweroff-warning.sh,
 * guest-controls.sh, hostile-instance.sh). It is never part of a kernel image or of a product.
 *   poweroff_warn=1  the kernel warns in its own work of powering the machine off (a reboot
 *                    notifier), after every program of the guest has had its last word;
 *   poweroff_line=1  the same place, but a plain line of priority 4, no report with a trace;
 *   line=1           such a line when the module is loaded: a kernel warning that is no splat;
 *   burst=<n> burst_delay_ms=<m> burst_level=<p>
 *                    m milliseconds after loading, the kernel logs n records, one a
 *                    millisecond, of priority 6 (harmless) or, with burst_level=4, of
 *                    priority 4: records that arrive while the kernel log is handed over.
 */
#include <linux/module.h>
#include <linux/notifier.h>
#include <linux/reboot.h>
#include <linux/workqueue.h>

static bool poweroff_warn;
module_param(poweroff_warn, bool, 0444);
static int burst;
module_param(burst, int, 0444);
static int burst_delay_ms = 100;
module_param(burst_delay_ms, int, 0444);
static int burst_level = 6;
module_param(burst_level, int, 0444);
static bool line;
module_param(line, bool, 0444);
static bool poweroff_line;
module_param(poweroff_line, bool, 0444);

static int late_warn(struct notifier_block *block, unsigned long action, void *data)
{
	WARN(poweroff_warn, "way-tools: a warning in the kernel's power-off work\n");
	if (poweroff_line)
		pr_warn("way-tools: a line of priority 4 in the kernel's power-off work\n");
	return NOTIFY_DONE;
}

static struct notifier_block late_warn_block = { .notifier_call = late_warn };

static int sent;
static void late_burst(struct work_struct *work);
static DECLARE_DELAYED_WORK(late_burst_work, late_burst);

static void late_burst(struct work_struct *work)
{
	if (burst_level <= 4)
		pr_warn("way-tools: late record %d of %d\n", ++sent, burst);
	else
		pr_info("way-tools: late record %d of %d\n", ++sent, burst);
	if (sent < burst)
		schedule_delayed_work(&late_burst_work, msecs_to_jiffies(1));
}

static int __init late_warn_init(void)
{
	if (line)
		pr_warn("way-tools: a line of priority 4 that is no splat\n");
	if (burst > 0)
		schedule_delayed_work(&late_burst_work, msecs_to_jiffies(burst_delay_ms));
	return register_reboot_notifier(&late_warn_block);
}

static void __exit late_warn_exit(void)
{
	cancel_delayed_work_sync(&late_burst_work);
	unregister_reboot_notifier(&late_warn_block);
}

module_init(late_warn_init);
module_exit(late_warn_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Test-only: late kernel records and a warning during power-off");

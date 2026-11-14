// SPDX-License-Identifier: GPL-2.0-only
/* Test-only module: exercise the exported API from an ordinary kernel caller. */
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/uaccess.h>
#include <linux/way_decide.h>
static long probe_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct way_decide_call call;
	int ret;
	if (cmd != WAY_DECIDE_IOC_CALL)
		return -ENOTTY;
	if (copy_from_user(&call, (void __user *)arg, sizeof(call)))
		return -EFAULT;
	ret = way_decide(&call.request, &call.result);
	if ((!ret || ret == -EAGAIN || ret == -EIO) &&
	    copy_to_user((void __user *)arg, &call, sizeof(call)))
		return -EFAULT;
	return ret;
}
static const struct file_operations probe_fops = {
	.owner = THIS_MODULE, .unlocked_ioctl = probe_ioctl,
};
static struct miscdevice probe = {
	.minor = MISC_DYNAMIC_MINOR, .name = "way-decide-probe",
	.fops = &probe_fops, .mode = 0666,
};
static int __init probe_init(void) { return misc_register(&probe); }
static void __exit probe_exit(void) { misc_deregister(&probe); }
module_init(probe_init);
module_exit(probe_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Test-only caller of the Way decision kernel API");

/* SPDX-License-Identifier: GPL-2.0-only */
/* Test-only: runtime invalid DSQ and lost runnable task, never product code. */
#include <scx/common.bpf.h>
char _license[] SEC("license") = "GPL";
const volatile bool stall;
u64 started;
UEI_DEFINE(uei);

void BPF_STRUCT_OPS(broken_enqueue, struct task_struct *p, u64 flags)
{
	if (bpf_ktime_get_ns() - started > 2000000000ULL) {
		if (!stall)
			scx_bpf_dsq_insert(p, 0xbad, SCX_SLICE_DFL, flags);
		/* With stall=true lose the task; the watchdog must rescue it. */
		return;
	}
	scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, flags);
}
s32 BPF_STRUCT_OPS_SLEEPABLE(broken_init)
{
	started = bpf_ktime_get_ns();
	return 0;
}
void BPF_STRUCT_OPS(broken_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}
SCX_OPS_DEFINE(broken_ops,
	.enqueue = (void *)broken_enqueue,
	.init = (void *)broken_init,
	.exit = (void *)broken_exit,
	/*
	 * The stall must be caught fast: a 1 s watchdog. The kernel requires a
	 * watchdog above the rescue overload threshold (at least 1 s) only while
	 * rescue is on; rescue serves sub-schedulers' tasks, and this root has no
	 * sub_attach, so none can exist. With rescue off nothing is ever parked
	 * on a rescue queue, the hazard scx_way.bpf.c describes cannot happen,
	 * and the kernel's check stands down.
	 */
	.timeout_ms = 1000,
	.rescue_bandwidth_ppt = SCX_RESCUE_DISABLE,
	.name = "way_broken");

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
	.timeout_ms = 1000,
	.name = "way_broken");

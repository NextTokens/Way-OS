/* SPDX-License-Identifier: GPL-2.0-only */
/* Fair-vtime queue adapted from Linux tools/sched_ext/scx_simple.bpf.c,
 * kernel way tip ca2816811 (Linux 7.3.4).
 * Copyright (c) 2022 Meta Platforms, Inc. and affiliates.
 * Scorer features and weights originate in WayOS a581659e:
 * kernel/core/scheduler.c:ai_sched_governor_run and
 * kernel/ai/sched_trained_weights.h. See the interface for the Linux mapping.
 */
#include <scx/common.bpf.h>
#include "way.h"

char _license[] SEC("license") = "GPL";
UEI_DEFINE(uei);
#define SHARED_DSQ 0
static u64 vtime_now;

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct way_config);
} way_cfg SEC(".maps");

struct way_state {
	struct bpf_spin_lock lock;
	u32 pad;
	struct way_observation obs;
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct way_state);
} observation SEC(".maps");

struct task_ctx {
	u64 started_ns;
	u32 class;
	bool counted;
};
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_ctx);
} tasks SEC(".maps");

static __always_inline struct way_state *get_state(void)
{
	u32 key = 0;
	return bpf_map_lookup_elem(&observation, &key);
}

static __always_inline u32 classify(struct task_struct *p)
{
	/* PR_SET_NAME labels are hints, not an authorization boundary. */
	if (p->comm[0] == 'w' && p->comm[1] == 's' && p->comm[2] == '-') {
		if (p->comm[3] == 'a' && p->comm[4] == 'i')
			return WAY_AI;
		if (p->comm[3] == 'u' && p->comm[4] == 'i')
			return WAY_UI;
	}
	return WAY_BATCH;
}

static __always_inline s32 feature(u64 n)
{
	return n > WAY_FEATURE_MAX ? WAY_FEATURE_MAX : n;
}

static __always_inline void decide(struct way_state *s, u64 now,
				    const struct way_config *cfg)
{
	struct way_observation *o = &s->obs;
	s64 best = (-9223372036854775807LL - 1);
	u32 chosen = 0;

	if (now - o->epoch_ns < WAY_PERIOD_NS)
		return;
	o->epoch_ns = now;
#pragma unroll
	for (u32 c = 0; c < WAY_CLASSES; c++) {
		s64 score = 0;
		o->features[c][0] = feature(o->used_ns[c] / 1000000);
		o->features[c][1] = c == WAY_AI ? feature(o->runnable[c]) : 0;
		o->features[c][2] = WAY_CLASSES - c;
		/* Nominal entitlement: 100 ticks per CPU, no hard quota. */
		o->features[c][3] = 100 >> 6;
#pragma unroll
		for (u32 f = 0; f < 4; f++)
			score += (s64)o->features[c][f] * cfg->weights[f];
		o->scores[c] = score;
		o->used_ns[c] = 0;
		if (score > best) {
			best = score;
			chosen = c;
		}
	}
	o->chosen = chosen;
	o->choices[chosen]++;
	o->decisions++;
}

s32 BPF_STRUCT_OPS(way_select_cpu, struct task_struct *p, s32 prev_cpu, u64 flags)
{
	bool idle = false;
	/* Enqueue also handles idle CPUs so every path has the same accounting. */
	return scx_bpf_select_cpu_dfl(p, prev_cpu, flags, &idle);
}

void BPF_STRUCT_OPS(way_enqueue, struct task_struct *p, u64 flags)
{
	struct task_ctx *t = bpf_task_storage_get(&tasks, p, 0, 0);
	struct way_state *s = get_state();
	u32 key = 0;
	struct way_config *cfg = bpf_map_lookup_elem(&way_cfg, &key);
	u64 now = bpf_ktime_get_ns();
	u64 vtime = p->scx.dsq_vtime;
	u32 c = t ? t->class : WAY_BATCH;

	if (s && cfg) {
		bpf_spin_lock(&s->lock);
		decide(s, now, cfg);
		if (c < WAY_CLASSES)
			s->obs.enqueues[c]++;
		bpf_spin_unlock(&s->lock);
	}
	if (time_before(vtime, vtime_now - WAY_SLICE_NS))
		vtime = vtime_now - WAY_SLICE_NS;
	scx_bpf_dsq_insert_vtime(p, SHARED_DSQ, WAY_SLICE_NS, vtime, flags);
}

void BPF_STRUCT_OPS(way_dispatch, s32 cpu, struct task_struct *prev)
{
	scx_bpf_dsq_move_to_local(SHARED_DSQ, 0);
}

void BPF_STRUCT_OPS(way_runnable, struct task_struct *p, u64 flags)
{
	struct task_ctx *t = bpf_task_storage_get(&tasks, p, 0, 0);
	struct way_state *s = get_state();
	if (!t || !s || t->counted)
		return;
	u32 c = classify(p);
	t->class = c;
	t->counted = true;
	bpf_spin_lock(&s->lock);
	s->obs.runnable[c]++;
	bpf_spin_unlock(&s->lock);
}

void BPF_STRUCT_OPS(way_quiescent, struct task_struct *p, u64 flags)
{
	struct task_ctx *t = bpf_task_storage_get(&tasks, p, 0, 0);
	struct way_state *s = get_state();
	if (!t || !s || !t->counted)
		return;
	u32 c = t->class;
	if (c >= WAY_CLASSES)
		return;
	bpf_spin_lock(&s->lock);
	if (s->obs.runnable[c])
		s->obs.runnable[c]--;
	bpf_spin_unlock(&s->lock);
	t->counted = false;
}

void BPF_STRUCT_OPS(way_running, struct task_struct *p)
{
	struct task_ctx *t = bpf_task_storage_get(&tasks, p, 0, 0);
	if (t)
		t->started_ns = bpf_ktime_get_ns();
	/* Same bounded, temporary multi-CPU vtime race as scx_simple. */
	if (time_before(vtime_now, p->scx.dsq_vtime))
		vtime_now = p->scx.dsq_vtime;
}

void BPF_STRUCT_OPS(way_stopping, struct task_struct *p, bool runnable)
{
	struct task_ctx *t = bpf_task_storage_get(&tasks, p, 0, 0);
	struct way_state *s = get_state();
	u32 key = 0;
	struct way_config *cfg = bpf_map_lookup_elem(&way_cfg, &key);
	u64 now = bpf_ktime_get_ns(), elapsed, delta;
	bool boost = false;
	u32 c = t ? t->class : WAY_BATCH;

	if (!t || !t->started_ns || c >= WAY_CLASSES)
		return;
	elapsed = now - t->started_ns;
	/* Bound delayed/paused-guest accounting, before any multiplication. */
	if (elapsed > 1000000000ULL)
		elapsed = 1000000000ULL;
	if (s && cfg) {
		bpf_spin_lock(&s->lock);
		s->obs.used_ns[c] += elapsed;
		s->obs.runtime_ns[c] += elapsed;
		boost = cfg->active && c == s->obs.chosen;
		if (boost)
			s->obs.boosted[c]++;
		bpf_spin_unlock(&s->lock);
	}
	delta = scale_by_task_weight_inverse(p, elapsed);
	if (boost)
		delta /= 2;
	scx_bpf_task_set_dsq_vtime(p, p->scx.dsq_vtime + delta);
	t->started_ns = 0;
}

void BPF_STRUCT_OPS(way_enable, struct task_struct *p)
{
	scx_bpf_task_set_dsq_vtime(p, vtime_now);
}

s32 BPF_STRUCT_OPS(way_init_task, struct task_struct *p, struct scx_init_task_args *args)
{
	return bpf_task_storage_get(&tasks, p, 0, BPF_LOCAL_STORAGE_GET_F_CREATE) ? 0 : -ENOMEM;
}

s32 BPF_STRUCT_OPS_SLEEPABLE(way_init)
{
	return scx_bpf_create_dsq(SHARED_DSQ, -1);
}

void BPF_STRUCT_OPS(way_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

/*
 * Stall watchdog and rescue overload threshold, kernel/sched/ext/sub.c.
 * The watchdog ejects a scheduler once one of its runnable tasks has waited
 * timeout_ms. Rescue runs sub-scheduler tasks that lack the caps for their
 * CPU at a bandwidth the root sets; a waiter parked for the overload
 * threshold, 16 funding periods (quantum / bandwidth), ejects the sub that
 * used the most rescue time. A watchdog not longer than the threshold
 * stall-kills a scheduler over its parked waiters first, which the kernel
 * warns about (scx_rescue_check_timeout). As the root we set the knobs: the
 * kernel defaults, 2% and 5 ms, a 256 ms funding period and a 4096 ms
 * threshold. After an ejection the next sub on that CPU is judged only one
 * threshold later, so a waiter can be parked for up to two thresholds: the
 * watchdog stays above that with room, and below the kernel's 30 s maximum.
 */
#define WAY_RESCUE_BW_PPT	20
#define WAY_RESCUE_QUANTUM_US	5000
/* the kernel's integer arithmetic of scx_rescue_set_knobs(), in ms */
#define WAY_RESCUE_BW_1024	(WAY_RESCUE_BW_PPT * 1024 / 1000)
#define WAY_RESCUE_OVERLOAD_MS	\
	(SCX_RESCUE_OVERLOAD_MULT * WAY_RESCUE_QUANTUM_US * 1024ULL / WAY_RESCUE_BW_1024 / 1000)
#define WAY_TIMEOUT_MS		10000
_Static_assert(WAY_RESCUE_OVERLOAD_MS >= SCX_RESCUE_MIN_OVERLOAD_MS &&
	       WAY_RESCUE_OVERLOAD_MS <= SCX_RESCUE_MAX_OVERLOAD_MS,
	       "the kernel would clamp the threshold computed here");
_Static_assert(WAY_TIMEOUT_MS > 2 * WAY_RESCUE_OVERLOAD_MS,
	       "stall watchdog must outlast two rescue overload thresholds");
_Static_assert(WAY_TIMEOUT_MS <= 30000, "above the kernel's maximum watchdog");

SCX_OPS_DEFINE(way_ops,
	.select_cpu = (void *)way_select_cpu,
	.enqueue = (void *)way_enqueue,
	.dispatch = (void *)way_dispatch,
	.runnable = (void *)way_runnable,
	.quiescent = (void *)way_quiescent,
	.running = (void *)way_running,
	.stopping = (void *)way_stopping,
	.enable = (void *)way_enable,
	.init_task = (void *)way_init_task,
	.init = (void *)way_init,
	.exit = (void *)way_exit,
	.timeout_ms = WAY_TIMEOUT_MS,
	.rescue_bandwidth_ppt = WAY_RESCUE_BW_PPT,
	.rescue_quantum_us = WAY_RESCUE_QUANTUM_US,
	.name = "way");

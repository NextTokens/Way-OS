/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef WAY_SCHED_H
#define WAY_SCHED_H

#define WAY_CLASSES 3
#define WAY_AI 0
#define WAY_UI 1
#define WAY_BATCH 2
#define WAY_PERIOD_NS 100000000ULL
#define WAY_SLICE_NS 2000000ULL
#define WAY_FEATURE_MAX 1000000

struct way_config {
	__s32 weights[4];
	__u32 active;
};

struct way_observation {
	__u64 epoch_ns;
	__u64 decisions;
	__u64 used_ns[WAY_CLASSES];
	__u64 runtime_ns[WAY_CLASSES];
	__u64 runnable[WAY_CLASSES];
	__u64 enqueues[WAY_CLASSES];
	__u64 boosted[WAY_CLASSES];
	__u64 choices[WAY_CLASSES];
	__s32 features[WAY_CLASSES][4];
	__s64 scores[WAY_CLASSES];
	__u32 chosen;
	__u32 reserved;
};

#endif

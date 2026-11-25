# The small-model engine: interface as built

Kernel branch `main`. Code in `drivers/way/engine/`; the user-space interface is
`include/uapi/linux/way_engine.h`, the in-kernel one `include/linux/way_engine.h`. This page is
what the next units code against. Where it and the headers differ, the headers are right.

Enabled by `CONFIG_WAY_ENGINE` (tristate, needs `CONFIG_WAY` and `CONFIG_RUST`); the fragment
`kernel/configs/way-engine.config` builds it as the module `way_engine`. The same fragment sets
`CONFIG_WAY_ENGINE_TEST=m`, which builds the separate `way_engine_test` module for guest tests
of `way_engine_query_file()` and `way_engine_run_file()` and also compiles the `allow_unverified`
test parameter into `way_engine` (see below).

The engine runs perceptrons: a chain of dense layers on integers. The logic is three Rust files
(`fixed.rs`, `format.rs`, `infer.rs`) that use no kernel APIs, floating point, `unsafe`,
allocation, panicking calls, or unchecked arithmetic or indexing; inference uses scratch buffers
allocated at load time, and the host tests compile the same three files.

## Arithmetic

| Quantity | Type | Note |
|---|---|---|
| Input and hidden values | `i32` | |
| Weights | `i8` or `i16`, chosen per layer | |
| Biases | `i32` | In the units of the accumulator |
| Accumulator | `i64` | |
| Outputs of the last layer | `i64` | |

One layer computes, for each of its outputs `j`:

```text
acc    = sum over i of weight[j][i] * input[i]     exact
acc    = acc + bias[j]                             saturating
value  = floor(acc / 2^shift + 1/2)                shift 0..62; halves round up
value  = min(max(value, lo), hi)                   only if the layer has a clamp
```

A hidden layer then saturates `value` to 32 bits. The last layer keeps all 64 bits.

- **The sum cannot wrap.** A layer is at most 65,536 wide, so a row is at most 2^16 products of
  a 16-bit weight and a 32-bit value: at most 2^62 in magnitude. Intermediate products are not
  saturated step by step; the width limit makes the 64-bit accumulation safe, and the validator
  enforces it.
- **The binary point is the model's business.** The file carries no scale or binary-point field.
  With weights in Q8.8 and plain integer inputs the accumulator is Q8.8; a shift of 8 gives
  integers back. Rescaling is by right shift alone: there is no multiplier, so a layer's scale
  is a power of two.
- **ReLU** is a clamp with `lo` 0 and `hi` 2^31 - 1.
- **Winner.** A run writes the outputs (when an output buffer is supplied) and returns the
  largest output with its position `row * out_dim + column`. The first of equal outputs wins.
  With one input row the position is the class a classifier chose; with a one-output model and
  several rows it is the row a scorer chose.

## Model file, version 1

Little-endian. Four contiguous parts in this order, with no gaps or trailing bytes:

| Part | Size |
|---|---|
| Header | 32 bytes |
| Layer table | 32 bytes per layer |
| Layer data | for each layer in order: its weights, then its biases |
| Checksum | 4 bytes |

Header:

| Offset | Field | Type | Value |
|---:|---|---|---|
| 0 | magic | 4 bytes | `WAYM` |
| 4 | version | u16 | 1 |
| 6 | n_layers | u16 | 1..16 |
| 8 | total_len | u32 | length of the whole file, checksum included |
| 12 | in_dim | u32 | width of an input row |
| 16 | out_dim | u32 | width of an output row |
| 20 | params | u32 | number of weights plus number of biases |
| 24 | flags | u32 | 0 |
| 28 | reserved | u32 | 0 |

Layer table entry:

| Offset | Field | Type | Value |
|---:|---|---|---|
| 0 | in_dim | u32 | 1..65536 |
| 4 | out_dim | u32 | 1..65536 |
| 8 | weight_off | u32 | offset of the weights from the start of the file |
| 12 | bias_off | u32 | offset of the biases |
| 16 | weight_bits | u8 | 8 or 16 |
| 17 | shift | u8 | 0..62 |
| 18 | flags | u16 | bit 0: clamp. Other bits 0 |
| 20 | clamp_lo | i32 | 0 unless the clamp bit is set |
| 24 | clamp_hi | i32 | 0 unless the clamp bit is set; not below clamp_lo |
| 28 | reserved | u32 | 0 |

Weights are row-major: `out_dim` rows of `in_dim` weights. Biases are `out_dim` values of type
`i32`. The checksum is CRC-32 (the Ethernet and zlib one) of every byte before it.

The validator (`format::Model::new`) runs on the copied or store-backed bytes before inference
can read them and refuses the file unless all of this holds: at least 73 and at most 16,777,216
bytes; magic and version; `total_len` equal to the number of bytes given; 1 to 16 layers; every
reserved field and unknown flag zero (including `clamp_lo` and `clamp_hi` when the clamp bit is
clear); every width 1..65536; the first layer's `in_dim` and the last layer's `out_dim` equal to
the header's, and each layer's `in_dim` equal to the `out_dim` before it; `weight_bits` 8 or 16;
`shift` at most 62; `clamp_lo` not above `clamp_hi`; every `weight_off` and `bias_off` exactly
where the layout above puts it, the last layer ending exactly at the checksum; `params` equal to
the count; the checksum. A validated model is a `format::Model` value whose sole constructor is
`Model::new`, and `infer::run_row` and `infer::run_rows` take `&Model<B>`.

The checksum catches damage. It is not a signature: who may load a model, and whether the model
is the one that was approved, is for the security module and the model store to decide.

`hosttests/way-engine/src/builder.rs` writes this format; `mkmodels` in the same crate writes
the files the tests use.

## The device

`/dev/way-engine`, a misc device, mode 0600 root by default. A model belongs to the open file it
was loaded through: other open files do not see it, and closing the file or unloading the model
drops the file's reference; the model stays alive until outstanding runs and in-kernel
snapshots release their references (for `WAY_ENGINE_LOAD_STORE`, dropping the model releases
its reference to the store's immutable backing object). Buffer allocations (`Loaded` and
scratch buffers, plus the copied model bytes for `WAY_ENGINE_LOAD`) use `GFP_KERNEL_ACCOUNT`,
charged to the memory group of the task that loaded the model.

Ioctl magic `0xBE`.

| Request | Argument | What it does |
|---|---|---|
| `WAY_ENGINE_LOAD` (`_IOW`, 1) | `struct way_engine_load` | Copies `len` bytes from `data`, validates the copy, makes it this file's model (refused under `CONFIG_WAY_STORE` without `allow_unverified=1`) |
| `WAY_ENGINE_RUN` (`_IOWR`, 2) | `struct way_engine_run` | Runs the model on `rows` input rows |
| `WAY_ENGINE_QUERY` (`_IOR`, 3) | `struct way_engine_info` | Describes the loaded model |
| `WAY_ENGINE_UNLOAD` (`_IO`, 4) | none | Frees the model |
| `WAY_ENGINE_LOAD_STORE` (`_IOW`, 5) | `struct way_engine_load_store` | Pins an immutable verified `/dev/way-store` model descriptor, validates its bytes, makes it this file's model |

```c
struct way_engine_load {        /* 16 bytes */
	__aligned_u64 data;     /* user address of the model file */
	__u32 len;
	__u32 flags;            /* 0 */
};

struct way_engine_load_store {  /* 8 bytes */
	__s32 fd;               /* immutable verified /dev/way-store descriptor */
	__u32 flags;            /* 0 */
};

struct way_engine_run {         /* 40 bytes */
	__aligned_u64 input;    /* rows * in_dim values of type __s32 */
	__aligned_u64 output;   /* room for rows * out_dim values of type __s64, or 0 */
	__u32 rows;             /* 1..256 */
	__u32 flags;            /* 0 */
	__s64 best_value;       /* out */
	__u32 best_index;       /* out: row * out_dim + column */
	__u32 pauses;           /* out: reschedule points the run passed */
};

struct way_engine_info {        /* 32 bytes */
	__u32 format;           /* 1 */
	__u32 layers;
	__u32 in_dim;
	__u32 out_dim;
	__u32 params;
	__u32 bytes;
	__u32 checksum;
	__u32 slice;            /* the module's slice setting, below */
};
```

With `output` 0 a run returns only the winner.

| Error | When |
|---|---|
| `EPERM` | Under `CONFIG_WAY_STORE`: missing required Way right, or raw `WAY_ENGINE_LOAD` without `allow_unverified=1` |
| `ENODATA` | Run, query or unload on a file with no model |
| `EBUSY` | Load on a file that has a model |
| `EBADF` | `WAY_ENGINE_LOAD_STORE` with a descriptor that is not an open `/dev/way-store` object |
| `EINVAL` | A malformed model (format refusals except `TooLong` and `BadChecksum`); a non-zero `flags` field; `rows` 0 or above 256; `WAY_ENGINE_LOAD_STORE` on a store KV buffer |
| `EBADMSG` | A model whose checksum does not match |
| `E2BIG` | A model above 16 MiB |
| `ENOMEM` | Kernel memory allocation failed during load |
| `EFAULT` | An address that cannot be read or written |
| `EINTR` | A signal arrived during a run while `slice` is non-zero; the run stopped at the next reschedule point without writing back the winner fields |
| `EIO` | Internal invariant failure during a run |
| `ENOTTY` | An unrecognised ioctl request code or wrong encoded argument size |

A refused load preserves an already loaded model; a failed first load leaves the file empty.
A run that fails may already have written the outputs of earlier rows; the winner fields are
written back at the end of a successful run. The engine does not write to the kernel log on
ioctl errors (when `CONFIG_WAY_STORE` is enabled, access refusals attempt a
`WAY_AUDIT_STORE_REFUSE` record on the Way audit chain, subject to audit admission; see
[way-audit.md](way-audit.md#the-limit-per-principal)).

Runs through one file take turns. Unloading does not wait for a run: the run finishes on the
model it started with, and that model is freed only after the last run or snapshot reference is
released.

## The in-kernel interface

For kernel code that was handed an open `/dev/way-engine`, for example by a file descriptor
from the process that loaded the model. Declared in `include/linux/way_engine.h`, exported
`EXPORT_SYMBOL_GPL`.

```c
int way_engine_query_file(struct file *file, struct way_engine_info *info);

int way_engine_run_file(struct file *file, const s32 *input, size_t input_len,
			u32 rows, s64 *output, size_t output_len,
			struct way_engine_result *result);

int way_engine_model_get(struct file *file, struct way_engine_info *info,
			 const void **model);
void way_engine_model_put(const void *model);
int way_engine_model_run_until(const void *model, const s32 *input, size_t input_len,
			       u32 rows, s64 *output, size_t output_len,
			       struct way_engine_result *result, u64 deadline_ns);

struct way_engine_result {
	s64 best_value;
	u32 best_index;         /* row * out_dim + column */
	u32 pauses;
};
```

- `input_len` must be `rows * in_dim` and `output_len` must be `rows * out_dim`; `rows` is
  1..256; null pointer arguments return `-EINVAL` without reading or writing buffers (for
  `way_engine_model_run_until()`, deadline expiry is checked before `rows` and lengths).
- `-EBADF` if `file` is not an open `/dev/way-engine`; `-ENODATA` if it has no model. Under
  `CONFIG_WAY_STORE`, `way_engine_run_file()` checks `WAY_RIGHT_MODEL_USE` on the current task
  (`-EPERM` on refusal); the other four in-kernel functions do not call `way_engine_access()`.
- The caller holds a reference to `file` for file-taking calls. `way_engine_model_get()` returns
  an owning reference to the loaded immutable model independent of later unloads or closes of
  `file`; the caller pins the `way_engine` module for the lifetime of that reference and releases
  it once with `way_engine_model_put()` after runs on it have returned.
- **The file and run calls may sleep.** Call from process context with no spinlock held and
  preemption enabled: they take a mutex and runs pass reschedule points. They are not for
  interrupt handlers or the scheduler's own paths; a scorer for those contexts belongs in
  loadable policy.
- Callers of `way_engine_run_file()` on one loaded model take turns among themselves. They never
  wait for user space: a run that user space started through the device uses separate buffers
  under a separate lock. `way_engine_model_run_until()` uses `try_lock()` on the kernel scratch
  lock and returns `-EBUSY` on contention instead of waiting. A model unloaded during a call
  stays alive until outstanding references are released.
- `way_engine_run_file()` uses the module's `slice` setting and does not stop for a pending
  signal. `way_engine_model_run_until()` checks `CLOCK_MONOTONIC` against `deadline_ns` and
  checks for pending signals every 4096 multiply-accumulates regardless of the module's `slice`
  setting, returning `-ETIMEDOUT` at expiry or `-EINTR` on a pending signal.
- The engine being a module, a caller built into the kernel image needs `CONFIG_WAY_ENGINE=y`.
- From Rust, declare the C functions in an `extern "C"` block; the engine's Rust types are not
  an interface.

## Slices

An inference is counted in multiply-accumulates. When `slice` is non-zero, `WAY_ENGINE_RUN` and
`way_engine_run_file()` pass a reschedule point after every `slice` multiply-accumulates while
more work remains (`(work - 1) / slice` pauses). `slice` is a parameter of the module, set when
it is loaded (`insmod way_engine.ko slice=N`), default 4096; 0 switches reschedule points off for
`WAY_ENGINE_RUN` and `way_engine_run_file()` and exists for the measurement below, not for use.
`way_engine_model_run_until()` uses a fixed 4096-MAC interval regardless of `slice`.

The reschedule point is `way_engine_relax()` in `glue.c`. It calls `schedule()` if either
reschedule bit of the current task is set. `cond_resched()` would not do: this kernel runs the
lazy preemption model, where `cond_resched()` is a no-op and waking an ordinary task sets
`TIF_NEED_RESCHED_LAZY`, which does not preempt kernel code until the next tick. The checksum
pass of a load passes the same point every 16 KiB.

## Measured envelope

The question for this unit was how large a model the engine can run without harming the
system, where harm means that tasks are scheduled later than they would be. Measured with
`WL_HARM_PASSES=5 WL_HARM_SECONDS=4 sh tests/way-engine/run.sh measure` on 2026-11-14,
on this branch, in a KVM guest with four processors and 2 GiB of memory; kernel 7.3.4 with a
1000 Hz tick and the lazy preemption model, which is this configuration's default. The guest
was an ordinary process on the development machine, which was running other builds and guests at the time; on the host it was allowed the
time of six processors for its four (`WL_VM_CPU_QUOTA`), so that it was not paused for using
its four virtual CPUs.

### Time per call

One call of the run ioctl on one input row unless said otherwise, system call included, default
slice. Microseconds. A sample is the average time per call in one timed batch; the median and
99th percentile describe 200 batch averages, not individual call latencies.

| Model | Parameters | Rows | Pauses | Median | 99th pct | Fastest |
|---|---:|---:|---:|---:|---:|---:|
| sched-trained | 5 | 1 | 0 | 0.12 | 0.21 | 0.10 |
| a query (no inference) |  |  | 0 | 0.06 | 0.07 | 0.06 |
| sched-trained | 5 | 8 | 0 | 0.39 | 0.42 | 0.26 |
| sched-trained | 5 | 256 | 0 | 5.70 | 8.70 | 5.56 |
| sectel | 6 | 1 | 0 | 0.10 | 0.10 | 0.10 |
| mlp-3840 | 4100 | 1 | 0 | 1.90 | 2.26 | 1.85 |
| mlp-100k | 99460 | 1 | 24 | 26.0 | 28.9 | 25.5 |
| mlp-1m-w8 | 1001732 | 1 | 244 | 254.0 | 286.6 | 250.0 |
| mlp-1m | 1001732 | 1 | 244 | 253.7 | 280.8 | 248.6 |
| mlp-4m | 4050436 | 1 | 988 | 1007.4 | 1500.6 | 979.6 |
| mlp-8m | 7984644 | 1 | 1948 | 1982.2 | 3004.1 | 1938.6 |
| mlp-16m-w8 | 15964548 | 1 | 3896 | 3912.8 | 4045.3 | 3853.0 |

About a quarter of a nanosecond per multiply-accumulate. A scorer call is dominated by the
system call: about 100 ns, of which a query call takes 60 to 95. Switching the reschedule
points off did not change these figures by more than the runs differ among themselves (4
million parameters: 1007 with them, 995 without).

### Wake-up lateness

`engine_harm` has one thread sleep to an absolute deadline at 1 ms intervals and record how
late it wakes: 4,000 wake-ups per measurement, repeated in five passes per measurement. One
thread per processor, pinned to it, meanwhile does one of three things: stays idle; counts in
user space (an ordinary busy processor); or runs a model through the engine as fast as it can,
with its own open file and its own copy of the model. The tables give the median over the five
passes of the per-pass median and 99th percentile, the largest lateness across passes, the five
(for idle, ten) 99th percentiles themselves, and how many wake-ups in total were a whole period
late. Microseconds. The original load-throughput counts included warm-up calls, so those rates
are omitted here. The harness now counts calls completed during the timer measurement window;
the lateness samples and tables below are unaffected by that correction.

Ordinary task (`SCHED_OTHER`), default slice of 4096:

| Load per processor | Parameters | Median | 99th pct | Maximum | 99th pct per pass | Late by a period |
|---|---:|---:|---:|---:|---|---:|
| idle |  | 20.0 | 56.0 | 3327.0 | 57.2 53.8 72.7 63.9 924.6 42.7 55.6 56.3 27.0 28.1 | 36 |
| user-space loop |  | 7.32 | 32.3 | 3446.7 | 28.4 32.3 1476.6 16.5 43.7 | 76 |
| engine, sched-trained | 5 | 13.3 | 29.3 | 1110.6 | 29.3 37.4 35.0 14.7 12.1 | 1 |
| engine, mlp-3840 | 4100 | 9.02 | 16.3 | 1010.6 | 24.7 16.3 14.7 24.5 11.4 | 1 |
| engine, mlp-100k | 99460 | 8.32 | 14.8 | 449.2 | 41.2 15.2 13.4 14.8 8.30 | 0 |
| engine, mlp-1m-w8 | 1001732 | 8.84 | 13.1 | 358.8 | 30.0 14.5 13.1 9.77 9.18 | 0 |
| engine, mlp-1m | 1001732 | 8.59 | 13.6 | 3127.6 | 12.7 15.0 13.6 16.9 9.85 | 1 |
| engine, mlp-4m | 4050436 | 9.24 | 23.7 | 532.0 | 23.7 24.6 16.5 26.6 12.9 | 0 |
| engine, mlp-8m | 7984644 | 8.85 | 17.5 | 1058.8 | 17.5 25.1 19.7 13.1 12.3 | 1 |
| engine, mlp-16m-w8 | 15964548 | 8.83 | 18.4 | 468.6 | 20.2 17.9 18.4 9.49 41.4 | 0 |

Real-time task (`SCHED_FIFO`, priority 50), default slice of 4096:

| Load per processor | Parameters | Median | 99th pct | Maximum | 99th pct per pass | Late by a period |
|---|---:|---:|---:|---:|---|---:|
| idle |  | 14.2 | 41.8 | 3270.6 | 29.5 28.3 53.9 649.9 45.4 38.2 56.0 15.0 30.9 46.4 | 22 |
| user-space loop |  | 6.71 | 11.3 | 2414.8 | 6.74 11.3 14.3 13.0 7.40 | 2 |
| engine, sched-trained | 5 | 5.96 | 8.11 | 765.5 | 8.11 31.6 26.3 7.61 7.62 | 0 |
| engine, mlp-3840 | 4100 | 6.27 | 8.26 | 498.9 | 8.26 12.5 10.8 7.43 7.89 | 0 |
| engine, mlp-100k | 99460 | 6.05 | 8.49 | 616.9 | 7.06 12.5 22.1 5.80 8.49 | 0 |
| engine, mlp-1m-w8 | 1001732 | 6.49 | 9.03 | 2527.9 | 7.71 12.1 9.22 9.03 8.02 | 1 |
| engine, mlp-1m | 1001732 | 6.12 | 9.53 | 4005.3 | 8.04 39.3 9.60 6.18 9.53 | 13 |
| engine, mlp-4m | 4050436 | 7.36 | 16.0 | 1921.2 | 16.1 63.5 16.0 10.5 15.0 | 2 |
| engine, mlp-8m | 7984644 | 7.02 | 16.7 | 4871.4 | 16.7 63.5 20.1 8.64 11.2 | 25 |
| engine, mlp-16m-w8 | 15964548 | 6.45 | 15.6 | 237.7 | 16.7 34.1 14.6 15.6 8.43 | 0 |

Ordinary task, reschedule points switched off (`slice=0`):

| Load per processor | Parameters | Median | 99th pct | Maximum | 99th pct per pass | Late by a period |
|---|---:|---:|---:|---:|---|---:|
| idle |  | 11.5 | 35.2 | 4124.7 | 33.2 15.1 67.4 952.9 34.7 45.9 19.6 58.0 26.4 35.8 | 45 |
| user-space loop |  | 7.33 | 20.5 | 6371.0 | 11.5 25.9 20.5 9.41 28.2 | 28 |
| engine, sched-trained | 5 | 7.34 | 11.1 | 703.8 | 16.7 33.8 11.1 9.28 10.7 | 0 |
| engine, mlp-3840 | 4100 | 8.41 | 17.6 | 518.9 | 17.6 29.3 12.1 12.8 24.1 | 0 |
| engine, mlp-100k | 99460 | 19.8 | 36.4 | 4133.0 | 44.3 229.8 36.4 31.4 31.9 | 11 |
| engine, mlp-1m-w8 | 1001732 | 138.2 | 266.4 | 3003.6 | 284.0 630.6 266.4 182.8 211.2 | 9 |
| engine, mlp-1m | 1001732 | 133.5 | 349.3 | 11989.0 | 349.3 492.8 363.3 244.2 345.3 | 17 |
| engine, mlp-4m | 4050436 | 479.5 | 893.8 | 7150.7 | 736.1 893.8 166.5 961.3 992.4 | 32 |
| engine, mlp-8m | 7984644 | 705.6 | 978.0 | 4567.9 | 984.5 1003.7 720.8 689.1 978.0 | 52 |
| engine, mlp-16m-w8 | 15964548 | 958.0 | 983.4 | 2073.4 | 983.4 989.5 240.2 983.5 978.9 | 23 |

Real-time task, reschedule points switched off:

| Load per processor | Parameters | Median | 99th pct | Maximum | 99th pct per pass | Late by a period |
|---|---:|---:|---:|---:|---|---:|
| idle |  | 17.3 | 52.5 | 3987.9 | 71.6 53.4 970.4 743.9 21.6 27.1 51.6 42.8 55.9 46.5 | 64 |
| user-space loop |  | 5.72 | 9.57 | 2678.2 | 9.57 14.4 10.3 6.72 8.18 | 1 |
| engine, sched-trained | 5 | 5.79 | 14.3 | 2441.4 | 18.5 119.1 8.88 7.89 14.3 | 4 |
| engine, mlp-3840 | 4100 | 5.51 | 12.0 | 3424.9 | 15.3 14.4 9.50 7.55 12.0 | 3 |
| engine, mlp-100k | 99460 | 5.57 | 12.1 | 5189.5 | 7.55 1419.4 17.1 8.73 12.1 | 44 |
| engine, mlp-1m-w8 | 1001732 | 6.14 | 12.9 | 2263.6 | 25.7 48.5 8.41 8.37 12.9 | 5 |
| engine, mlp-1m | 1001732 | 6.88 | 15.5 | 2715.2 | 15.5 38.0 9.80 6.58 19.2 | 7 |
| engine, mlp-4m | 4050436 | 7.55 | 19.3 | 3016.9 | 19.4 128.2 19.0 8.43 19.3 | 10 |
| engine, mlp-8m | 7984644 | 6.53 | 13.4 | 5461.6 | 16.2 190.5 13.4 7.22 10.2 | 8 |
| engine, mlp-16m-w8 | 15964548 | 6.62 | 14.6 | 6974.0 | 27.8 158.6 14.6 7.32 6.57 | 11 |

The slice length against lateness and against the time of one run, for the 4-million-parameter
model and an ordinary task; one measurement per slice. Microseconds.

| Slice | Pauses per run | Median | 99th pct | Maximum | Fastest run | Median run |
|---:|---:|---:|---:|---:|---:|---:|
| 256 | 15809 | 8.16 | 21.9 | 1601.4 | 984.7 | 1549.8 |
| 1024 | 3952 | 7.61 | 22.6 | 68.7 | 968.1 | 983.0 |
| 4096 | 988 | 8.01 | 10.6 | 38.3 | 953.8 | 960.3 |
| 16384 | 247 | 10.8 | 20.6 | 2740.4 | 962.2 | 985.8 |
| 65536 | 61 | 17.1 | 30.2 | 401.2 | 956.7 | 980.3 |
| 262144 | 15 | 60.9 | 123.1 | 399.8 | 967.1 | 999.7 |
| 1048576 | 3 | 178.4 | 480.1 | 885.9 | 961.1 | 995.3 |
| 0 | 0 | 328.5 | 345.9 | 1121.9 | 955.7 | 994.7 |

### What the numbers say

- **With its reschedule points the engine showed no wake-up lateness harm across the tested
  sizes.** The largest tested model has 15,964,548 parameters with 8-bit weights (7,984,644
  with 16-bit ones for the largest tested 16-bit model): files about 95% of the 16 MiB limit.
  With four copies of the 8-bit model running flat out, one per processor, an ordinary task
  woke 8.8 microseconds late at the median and 18.4 at the 99th percentile; with a user-space
  loop on four processors the same task woke 7.3 and 32.3 late, and on the idle guest 20.0 and
  56.0. A real-time task woke 6.5 and 15.6 late, against 6.7 and 11.3 with the user-space loop
  and 14.2 and 41.8 idle. From 5 parameters to 16 million the medians have no order by size,
  and no tested size is worse than both references in median or in 99th percentile.
- **No latency limit was found within the tested sizes.** One inference of the largest
  model takes 3.9 ms; of a million parameters a quarter of a millisecond; of the 3,840-weight
  network 1.9 microseconds; of an old scorer a tenth of a microsecond, most of it the
  system call.
- **Without reschedule points the engine does harm from about 100,000 parameters.** An ordinary
  task then waits for the inference that is running, or for the next tick: its median lateness
  goes from 7 microseconds to 20 at 100,000 parameters, 135 at a million, 480 at four million
  and 0.7 to 1 millisecond beyond, with 99th percentiles of a third of a millisecond at a
  million parameters and nearly a whole period above that. This is the lazy preemption model at work,
  not a fault in it: an ordinary wake-up sets the lazy bit, and kernel code runs on until the
  tick. The 3,840-weight network and the scorers show no measurable increase even then; they
  finish in microseconds.
- **No consistent latency increase was observed for the real-time task.** Its wake-up preempts
  kernel code at once, sliced or not; the limits of this measurement are below.
- **The default slice of 4096 is on the flat part.** In the last table lateness is level up to
  a slice of a few thousand multiply-accumulates (about a microsecond of work) and rises from
  16,384 on; the reschedule points show no measurable cost until the slice is as short as 256
  (3 % on the fastest run).

What these numbers do not establish:

- **The maximum is not evidence in this setup.** Most rows, idle and the user-space loop among
  them, have a wake-up more than a millisecond late in some pass, and whole passes were
  disturbed (an idle pass with a 99th percentile of 925 microseconds): the guest's processors
  are threads on a shared machine. The medians over five passes are stable; a single worst
  case here says more about the host than about the engine.
- **A small cost to a real-time task at the largest sizes is not excluded.** In the second
  table the 99th percentile is 8 to 10 microseconds up to a million parameters and about 16
  from four million up, against 11 for the user-space loop. In the fourth table, which for a
  real-time task is the same experiment, the tested sizes lie between 12 and 19 in no order. A
  difference of that size is within what the passes differ by, and those figures remain below
  the idle reference; cache contention from four 8 or 16 MB models would be a plausible cause,
  and it is not shown.
- Wake-up lateness alone was measured. What four large models do to the memory bandwidth and
  the caches of other work, and so to its throughput, was not.
- The tested networks do not cover arbitrary shapes or file sizes the format accepts.
- A guest with four processors, one preemption model, one machine. The figures want repeating
  on real hardware before anyone relies on the microseconds.

Under `preempt=full` (three passes of three seconds, not in the tables) the median lateness of
an ordinary task was 6 to 13 microseconds across the tested sizes, with and without reschedule
points: there kernel code is preempted for an ordinary wake-up too, which is the mechanism above
seen from the other side. In those runs measurements with busy processors had a few wake-ups
that waited for a tick, about 0.12 or 1.12 ms late: 2 to 12 of 3,000 with the user-space loop
and 3 to 15 with the engine. That puts their 99th percentiles out of comparison with the
tables. It happens without the engine as well, and was not looked into.

## The old scorers as models

`models/small/` holds the old project's kernel scorers in this format, each with a golden vector
file. Origin: the weights, the held-out scenario sets and the recorded accuracies were copied
once from the earlier WayOS tree (`kernel/ai/*_trained_weights.h`, generated there by its
training tools, and `kernel/ai/security_telemetry.c`); `hosttests/way-engine/src/old_data.rs` is
that copy, value for value, and `mkmodels` writes the files from it.

All are one layer with one output and 16-bit Q8.8 weights, run on several rows; the winner is
the chosen row.

| Files | Old decision | One row is | Features of a row, in order |
|---|---|---|---|
| `sched-handtuned`, `sched-trained` | Scheduler governor: which priority class to protect from starvation | a priority class | ticks the class used; pending inference requests (for the real-time inference class, 0 otherwise); number of classes minus the class index; the class's cap shifted right by 6 |
| `oom-handtuned`, `oom-trained` | Out-of-memory victim | a candidate process | thread count; class weight (1, 5, 10, 20, 30, 50 from the most to the least protected class); resident pages; number of mappings |
| `placement-handtuned`, `placement-trained` | Memory placement: raise, lower or hold | an action: raise, lower, hold | raise: main-memory pressure, 100 minus VRAM pressure, VRAM preference, 100 if a service objective is violated; lower: VRAM pressure, 100 minus VRAM preference, 0, 0; hold: 55, 0, 0, 0 |
| `compositor-handtuned`, `compositor-trained` | Which surface gets focus | a surface | four scores per surface (recent activity, size, interaction, age). The code that built them was in the old compositor and was not read for this unit |
| `sectel`, `sectel-uniform` | Security telemetry: anomaly score of one probe | the probe | points per signal: audit rate (0, 15, 50), new soft lockup (0, 60), capability denials (0, 15, 40), system-call filter drops (0, 10, 35), IPC send failures (0, 10, 30) |

| Model | Weights (Q8.8) | Rescale |
|---|---|---|
| `sched-handtuned` / `sched-trained` | -64, 256, 192, -32 / -28, 208, 836, -284 | shift 0, no clamp: the output is the Q8.8 dot product |
| `oom-handtuned` / `oom-trained` | 64, 256, 256, 32 / 0, 1272, 24, 4 | shift 0, no clamp |
| `placement-handtuned` / `placement-trained` | 256, 64, 64, 192 / 536, 4, 0, 364 | shift 0, no clamp |
| `compositor-handtuned` / `compositor-trained` | 384, 128, 256, 64 / 376, 48, 564, -188 | shift 0, no clamp |
| `sectel` / `sectel-uniform` | 77, 333, 384, 384, 77 / 256 five times | shift 8, clamp 0..100. The old probe called 50 and above an anomaly and 80 and above critical |

How far the models match the old computation:

- **The integer scorer: exact for 1 to 256 rows of 32-bit features.** The old tree's
  `oom_argmax_fixedpoint` took an exact 64-bit dot product per row and returned the first
  largest. Within the 1..256 row limit, the engine's output for a row is that dot product and
  its winner is that row. Checked on all 800 held-out scenarios (four sets of 200) with both
  weight sets, and at the 32-bit limits.
- **The floating-point scorers: exact where single precision was.** In normal operation the old
  kernel did not use the integer scorer. `ai_score_argmax` (scheduler governor, placement,
  compositor, and the out-of-memory path when it could allocate) and `ai_score_dot` (telemetry)
  converted features and weights to single-precision floats and ran them through the tensor
  matmul. That is exact, and so equal to the integer result, while every feature and the sum of
  a row's absolute products stay below 2^24 in Q8.8 units (`old::float_is_exact`). Every
  scenario of the four held-out sets and every feature vector the telemetry extractor could
  produce is inside that range; there the engine gives the row and the score of a transcription
  of the old floating-point code (`hosttests/way-engine/src/old.rs`), and the accuracies the old
  tree recorded against its oracles come out the same: 890 and 985 per thousand for the
  scheduler governor's hand-tuned and trained weights, 580 and 950 for the out-of-memory scorer,
  640 and 745 for placement, 705 and 995 for the compositor. With uniform weights the telemetry
  model is the old hand-written rule, and on the old six-case labelled set the trained weights
  decide six cases and the uniform ones three, as recorded.
- **Beyond that range: not reproducible, and not attempted.** Single precision rounds there,
  and what the old kernel returned also depended on the order in which its matmul summed a row:
  it had a scalar, an AVX2 and an AVX-512 kernel and picked one from the processor's features.
  The tests carry one such input: two out-of-memory candidates that differ by one resident page
  above 2^24 pages. Single precision sees a tie and keeps the first; the old integer scorer and
  the engine pick the larger. Among the features above, the out-of-memory scorer's page count
  has no small bound.
- **Not carried over:** the code that gathered the features from the old kernel, the old
  self-tests' pass and fail rules, and the choice between hand-tuned and trained weights. The
  old tree fitted the trained weights to synthetic oracles; whether these scorers earn a place
  here is for the decision core and loadable policy to show (plan, section 7).

## Tests

| What | Command | Checks |
|---|---|---|
| Host | `sh hosttests/way-engine/run.sh` | The kernel module's own logic files against a 128-bit integer reference, a floating-point forward pass, the old scorers and their recorded accuracies; the 47 malformed files and an oversized file refused for their own reasons; no panic on every truncation and single-bit flip of five valid models, 30,000 checksum-repaired mutations, or 20,000 random inputs; no allocation during validation and inference of 16 catalog models; no floating point, `unsafe` or panicking call in the logic files; clippy with unchecked arithmetic and indexing denied |
| Guest, functional | `sh tests/way-engine/run.sh test` | The 2,108 golden vectors across 21 models bit for bit through the device and through `way_engine_run_file()`, at slices 4096, 0 and 1; the 47 malformed files refused with their errors and no engine messages in the kernel log; misuse of device and file-taking in-kernel calls; four threads on one file while a fifth reloads the model; in-kernel runs beside a long device run; a signal ending a long run |
| Guest, measurements | `sh tests/way-engine/run.sh measure` | The tables above |

Store-backed `WAY_ENGINE_LOAD_STORE` and `CONFIG_WAY_STORE` right checks are exercised by
`sh tests/way-store/run.sh`; the snapshot API (`way_engine_model_get`, `way_engine_model_put`,
`way_engine_model_run_until`) is exercised by `sh tests/way-decide/run.sh`.

`WL_KERNEL_SRC` selects the kernel tree for both, `WL_KERNEL_OUT` the build to boot.

## Completion check, 2026-11-14

Kernel tip `9b2a0ce9d`, now an ancestor of `main`, includes the merge through `8af8eddab`, including
the Way security module and audit chain. The merge had no conflicts. At that check the
development configuration built with `CONFIG_SECURITY_WAY=y` and both engine modules. The
initial merge check at `a12f48842` was already up to date; the audit commits arrived during
validation and were then merged and tested too.

From the outer repository root, the checks used:

```sh
export XDG_RUNTIME_DIR=/run/user/$(id -u)
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
export WL_KERNEL_SRC=$PWD/linux
export WL_KERNEL_OUT=$(sh tools/kernel-variant.sh engine)   # built from main when absent
sh hosttests/way-engine/run.sh
sh tests/way-engine/run.sh test
WL_HARM_PASSES=3 WL_HARM_SECONDS=2 sh tests/way-engine/run.sh measure
```

The variant is built in the Debian builder guest by default (`tools/kernel-builder.sh`), whose
output holds the results and no build tree. The `W=1` pass runs make in a build tree, which only
the development mode keeps on this machine; nothing boots its output:

```sh
export WL_KERNEL_BUILDER=host-development
DEV_OUT=$(sh tools/kernel-variant.sh engine)   # local/build/kernel-engine
sh tools/kernel-variant.sh --make "$DEV_OUT" W=1 drivers/way/engine/
```

Kernel Clippy has no accepted route today. Kbuild turns it on only for `CLIPPY=1` given on make's
command line; `tools/build-kernel.sh` passes on no make variable but `M=`, `V=` and `W=` and
refuses the others (`make argument CLIPPY=1: only M=, V= and W= are passed on`), and it runs make
with an environment of its own (`env -i` with a fixed list), so `CLIPPY` set by the caller does not
reach Kbuild either. The host Clippy of the engine's logic files runs in
`sh hosttests/way-engine/run.sh` (above).

The 35 host tests and host Clippy passed with Rust 1.93.1. The kernel image and modules built;
`W=1` and kernel Clippy produced no warnings (in the unit's run, before `tools/build-kernel.sh`
held make's arguments to `M=`, `V=` and `W=`). The guest functional test reported `run-vm: PASS`
with 21 models, 2,108 golden cases and 47 malformed files at slices 4096, 0 and 1.
There were no mismatches, kernel warnings or engine log messages. Signal interruption is
intentionally skipped at slice 0, which disables the interruption hook too.

The measurement recheck at the pre-audit tip `4971b157b` also reported `run-vm: PASS`.
Its three passes of two seconds per
case exercise the eight tested sizes, both priorities, both slice settings and the slice-length
sweep.
The guest result lines are saved in
[`tests/way-engine/results/20261114-recheck.log`](../../tests/way-engine/results/20261114-recheck.log);
`python3 tests/way-engine/summarize.py tests/way-engine/results/20261114-recheck.log` reproduces
its tables. These new rates use the corrected throughput window. The earlier five-pass tables
above retain their original latency samples.

For the largest tested model with default slicing, this recheck gave ordinary-task median and
99th-percentile lateness of 9.13 and 14.75 microseconds (idle: 18.15 and 44.50; user-space loop:
7.15 and 25.37). The real-time values were 6.68 and 19.01 (idle: 18.37 and 44.06; user-space
loop: 6.12 and 15.62). This is consistent with the earlier observation against idle; a small
real-time tail cost relative to a user-space loop remains uncertain. It is not a latency
bound or a result for untested network shapes.

After the audit merge, the engine warning checks, full kernel build and functional guest
suite passed again. `WL_HARM_PASSES=1 WL_HARM_SECONDS=1 sh tests/way-engine/run.sh measure`
also reported `run-vm: PASS`, covering the 52 latency cases and the inference timings with
clean kernel logs. The result lines are saved in
[`tests/way-engine/results/20261114-merged.log`](../../tests/way-engine/results/20261114-merged.log).
This short run checks integration with the audit-enabled kernel; it does not replace the
repeated envelope measurements above. Use five passes of four seconds to repeat that envelope
on the merged kernel.

## Not done

- Way right checks (`WAY_RIGHT_MODEL_ADMIN` and `WAY_RIGHT_MODEL_USE`) and verified-store
  loading (`WAY_ENGINE_LOAD_STORE`) are gated on `CONFIG_WAY_STORE`; when `CONFIG_WAY_STORE` is
  disabled, `/dev/way-engine` relies on device permissions (`0600` root by default).
- Each open file holds its own loaded model state and scratch buffers; `WAY_ENGINE_LOAD_STORE`
  shares the store's immutable verified backing bytes across engine opens.
- No call for atomic context. The inference logic takes a validated model, two scratch buffers
  and a pause hook; the kernel front end takes mutexes and calls reschedule points.
- Dense layers alone, with right-shift rescaling and no per-layer multiplier.

# Licensing by component and ownership

This table records the project's stated terms and the boundaries visible in the source. It is not a finding that every imported asset is cleared for redistribution. Read [the provenance inventory](PROVENANCE.md) before treating an imported value, model, or port as cleared. An SPDX line describes the terms asserted for that file; it does not by itself prove ownership of its inputs.

| Component or path | Licence or terms | Ownership and basis |
|---|---|---|
| Linux base and this project's contributions exported by `kernel/series/` | Kernel as a whole GPL-2.0-only; contributions GPL-2.0-compatible. Each added file's own SPDX line stands, including `GPL-2.0-only WITH Linux-syscall-note` for exported headers that use it. | Linux has its upstream contributors; the project contributes its patches. The series carries code and design from the earlier trees as described in `PROVENANCE.md`. |
| `kernel/bpf/sched/` programs and loader | GPL-2.0-only, as their existing SPDX lines say. | The scheduler experiment is project code with a fair-vtime queue adapted from Linux `tools/sched_ext/scx_simple.bpf.c`. Its original upstream source says `GPL-2.0` and has three 2022 copyright lines, all retained in `scx_way.bpf.c`. The scorer values came from `$WAYOS_OLD_TREE`. |
| `kernel/configs/`, `kernel/variants.conf`, and kernel build fragments | GPL-2.0-compatible project configuration text, except where a file states other terms. | Project-authored settings for its Linux build; they do not alter the licence of the kernel base. |
| `services/`, `desktop/`, `tools/`, `image/`, tests under `tests/`, and `hosttests/` | GPL-3.0-or-later for separate project-owned code where eligible; individual SPDX lines control. | Project user-space code, some of which ports code, rules, or data from `$WAYOS_OLD_TREE` and `$WAYOS2_TREE`. Their origin evidence and open ownership facts are in `PROVENANCE.md`. Four files hold portions of `$WAYOS_OLD_TREE`'s Apache-2.0 interface headers; their notice is in `NOTICE`. |
| Project-authored documents, including `docs/` and Markdown files | GPL-3.0-or-later for project-authored text, subject to quoted or embedded third-party material. | Documentation maintained by the project. An external licence or attribution in a document remains effective. |
| Evidence PNGs under `tests/way-agentic/evidence/`, `tests/way-desktop/evidence/`, `tests/way-image/evidence/`, and `tests/way-prompt/evidence/` | No repository-wide GPL grant for artwork shown inside captures. | The project made guest screenshots; the guest shows distribution and desktop artwork. These are evidence of a test guest, without endorsement. See `PROVENANCE.md` before republication. |
| `models/small/*.waym`, `models/small/*.wayv`, and copied scorer data in `hosttests/way-engine/src/old_data.rs` and `old.rs` | GPL-3.0-or-later, as the generator and the copied files state. | The copied weights, scenarios, labels and scores were generated in `$WAYOS_OLD_TREE` by the owner's own fixed-seed generators from written rules (the telemetry weights and cases were written by hand); no outside data or pretrained weight went in. Evidence in `PROVENANCE.md`. |
| `LICENSES/` | The exact published licence and exception texts, unmodified. | Copyright and permission statements belong to their licensors, not this project. |
| Distribution packages, GNOME components, and downloaded build tools | Their own licences and notices, never relicensed here. | They are external components of build inputs or guest images, not project-owned source in this repository. The image inventory is separate from this source inventory. |

This table does not decide whether any particular user-space component and the kernel form one work. That depends on the design and applicable law, not on a path name or this table.

## Licence-text sources

The copies below were taken without network access and are unmodified. SHA-256 is recorded so the exact texts can be checked:

| Repository file | Authoritative local source | SHA-256 |
|---|---|---|
| `LICENSES/preferred/GPL-2.0` | local Linux kernel tree, `LICENSES/preferred/GPL-2.0` | `8780e78a1a737e127f25a65f6d95269bffd36158dc261114de7859b490bfc5aa` |
| `LICENSES/preferred/GPL-3.0` | operating system's `/usr/share/common-licenses/GPL-3` | `3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986` |
| `LICENSES/exceptions/Linux-syscall-note` | local Linux kernel tree, `LICENSES/exceptions/Linux-syscall-note` | `8e378ab93586eb55135d3bc119cce787f7324f48394777d00c34fa3d0be3303f` |
| `LICENSES/other/Apache-2.0` | operating system's `/usr/share/common-licenses/Apache-2.0` | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |

## Notices and limits

- Preserve every existing SPDX and copyright line in the kernel patches and source. `kernel/bpf/sched/scx_way.bpf.c` carries the three copyright lines from the pinned upstream Linux `tools/sched_ext/scx_simple.bpf.c` alongside its GPL-2.0-only SPDX line. The two public upstream addresses are allowed by exact digest and reason in the publish check; they are attribution, not project contact addresses.
- The earlier trees are recorded by the variables `$WAYOS_OLD_TREE` and `$WAYOS2_TREE`. Both state GPL-3.0-or-later for their first-party code (`$WAYOS_OLD_TREE` in its `LICENSE` and `REUSE.toml`, with Apache-2.0 for its public interface headers; `$WAYOS2_TREE` in its `README.md`, `LICENSE` and workspace manifest). Their histories, the authorship of every carried path and the one remaining owner question are in `PROVENANCE.md`.
- The evidence screenshots depict a test guest and may contain distribution and GNOME marks and artwork. No endorsement is claimed. Replace or clear the depicted art before publishing those images as project artwork.
- `tests/way-tools/spdx_check.py` counts as source every tracked file whose name ends in a program, build, workflow, style, unit, agent-format, schema or kernel-configuration suffix, every `Makefile*`, and every file whose first line starts with `#!`; it reads a file's first 30 lines. At this tip that is 659 tracked source files, 643 of them labelled. A missing header is a failing host check; every exception is exact-path, reasoned here, and listed in the checker.
- Exceptions (16): the kernel configuration fragments `image/kernel.config`, `image/secureboot/kernel.config` and the fourteen unlabelled ones under `kernel/configs/` (`instance`, `way-audit-test`, `way-audit-vtpm`, `way-auditquote-delay`, `way-consent-test`, `way-consent`, `way-decide`, `way-dev`, `way-engine`, `way-hook`, `way-lsm-test`, `way-lsm`, `way-store`, `way-w1`). Their bytes are an input of `tools/kernel-variant.sh`'s build stamp, so adding a comment line would force every unit's kernel outputs to rebuild; they are GPL-2.0-compatible project configuration text by the table above and get their `GPL-2.0-only` line with the next change that rebuilds anyway, when the checker's entry is removed (it fails once a listed file is labelled).
- `LICENSES/` follows the Linux kernel's layout (`preferred/`, `exceptions/`, unmodified texts; `other/` holds the Apache-2.0 text, which the kernel files only for dual licensing), not the layout REUSE tools expect (`LICENSES/<SPDX-ID>.txt`); no REUSE compliance is claimed from it.

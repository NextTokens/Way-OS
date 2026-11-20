# What held on the earlier base

The published system will be built from Debian 13 (`docs/DECISIONS.md`, decision 10). The
preview built on the earlier base, Ubuntu 26.04 LTS user space, is the baseline the Debian-based
build is compared against (decision 15). This record says what held on that baseline, case by
case, so that after the move a difference can be told from a regression. The last item of the
move, "everything proved again on the Debian-based build" (`docs/ROADMAP.md`), is judged
against it.

The record is the table `baseline-earlier-base.tsv` beside this file: one row per case or
check, 744 rows. This document explains the table. Nothing was run to make it: every row is
read from the logs and reports that earlier work left. Where no record exists, the row says
so. No gap is filled and no verdict is guessed.

## Start here: what has no record

57 suites and modes have **no run of the preview on the earlier base** (verdict `NO RECORD`,
source `none`). They are the gaps the move has to close first, because for them there is
nothing to compare against. The note of each row says what is known from before the preview
reached `main`: the preview's own pass on its branch, or the wave 13 integration run (see
`docs/STATUS.md`). Those earlier results are not baseline results: the tree they ran on did
not hold the preview as merged.

- **Image walks and image checks (20):** the recovery walks (`tests/way-recovery`, `uki` and
  `grub`); the Secure Boot refusals and regressions, and the Secure Boot walks with two CPUs
  (`bios`, `uefi`); the image's regressions, services and the three flush modes (`line`,
  `confirm`, `dialog`); two builds of the standard and of the Secure Boot image compared byte
  for byte; the reproducible-build checks of both images (`tests/way-reprobuild`); the release
  sequence (`tests/way-release/all.sh`); the brand detectors on the walks' screenshots; the
  quoted audit on the Secure Boot image (`tests/way-auditquote/secureboot.sh`) and its
  unmeasured-boot control (`secureboot-unmeasured.sh`); the whole shutdown of an installed image
  (`tests/way-tools/image-shutdown.py`).
- **Instance suites (15):** `tests/way-auditquote` (`run`, `replay`, `race`),
  `tests/way-auditload`, the audit log's regressions, `tests/way-agentic` (the instance suite,
  its regressions, `w1.sh`), `tests/way-sak` (the instance suite, its regressions, the image
  guard), the desktop layer's check (`payloads/desktop-check`), `tests/way-seats/admin-run.sh`
  and `system-run.sh`, and `tests/way-prompt/desktop-regression.sh`.
- **Small guests (20):** `tests/way-lsmorder` over every order; `tests/way-lsm` `off`, `kunit`
  and `routes`; `tests/way-audit` `normal` and `tamper`; `tests/way-consent` `off` and `audit`;
  `tests/way-decide` and `tests/way-store` (each suite and its regressions); `tests/way-hook`;
  `tests/way-engine`; `tests/way-sched`; the regression legs of `tests/way-ask`,
  `tests/way-desktop`, `tests/way-prompt` and `tests/way-w1`; the default small guest of
  `tools/run-vm.sh`.
- **The runner's own controls (2):** `tests/way-tools/long-record.sh` and
  `tests/way-tools/guest-controls.sh`.

The small guests, and most suites' regression legs, boot this project's kernel with no
distribution user space, so the base does not change what they test. They are listed so that
the move can show them unchanged.

Rows with a record differ in strength. Two columns tell them apart without this document:

- `main` says whether the run's commit is on `main` (`yes`), or is a commit of a branch that
  reached `main` later by a rebase, and which commit it became there (`as <commit>`). The
  first, third and fourth red-team batteries, the second battery's normal, debug and groups
  runs, the fifth battery's automation mode and regressions, the engine-fail check, and
  `tests/way-lsm` `normal`, `tests/way-audit` `notpm` and `tests/way-consent` `normal` ran on
  such a commit.
- `preview` is `stack` for three runs whose tree held the preview stack but not the AI setup
  service that reached `main` with it: `tests/way-auditlog`, `tests/way-lsmorder` on the
  instance, and the power-off warning control.

## The table

A tab-separated file with one header line. Columns:

| Column | What it holds |
|---|---|
| `row` | the row's number, 1 to 744 |
| `kind` | `redteam` (one case of one battery mode), `suite` (one guest suite or walk and mode), `allow` (one entry of `tools/kernel-log.allow`), `limit` (one item of `docs/LIMITATIONS.md`), `image` (one baseline image) |
| `suite` | the battery (`way-redteam` to `way-redteam5`), the suite, `tools/kernel-log.allow`, `docs/LIMITATIONS.md` or `baseline images` |
| `mode` | the battery's profile or leg as it was run, the suite's mode, the section of `docs/LIMITATIONS.md` |
| `case` | the case by the name in the battery's tracked list (`tests/way-redteam*/cases.toml` on `main`), the allow-list entry, the cases a limit bears on, the image file; `-` for a suite row |
| `verdict` | see below |
| `source` | `log`: the verdict line itself was read in a log; `doc`: the row points at a tracked document and its rows, with no run of its own; `report`: from a unit's account only; `none`: no record |
| `preview` | `yes` when the run's tree holds the preview and the AI setup service as they reached `main` (at `6920505`, or at `5918202` or `28ad88f` just before it, which differ from it in tests only); `stack` when it holds the preview stack without the AI setup service; `-` where no run is meant |
| `commit` | the outer repository's commit of the run |
| `main` | `yes` when that commit is on `main`; `as <commit>` for a commit of a branch that reached `main` by a rebase, with the commit it became there (from the units' range-diffs); `-` where no run is meant |
| `kernel` | the kernel repository's commit (`0d3c4405f` for every run) |
| `image` | the image's sha256 where a baseline image was used, else `-` |
| `note` | what the reader needs: a changed verdict and why, the listed reason of a case that is not applicable or not covered, counts the suite printed |

Where `source` is `log`, the verdict line was read. The commit, the kernel and the image of the
row are not always in that log:

- The red-team logs print the outer and kernel commits on their result lines, and the fifth
  battery's image mode prints the image's digest.
- The AI setup unit's step logs print the commit (`tip=`) but not the kernel.
- The lead's gates and the Debian base unit's runs print neither: their commit is from the gate's
  own note or the unit's step table, and the kernel from the unit's report.
- No walk prints its image's digest: that rests on the kept folder's note (see "The images").

### Verdict words

- **HELD**: the case was refused, or behaved as promised. A red-team case.
- **OPEN**: a red-team case whose attack succeeded. Both open cases of the record are stated
  limits (below); the battery names one of them `KNOWN`.
- **NOT APPLICABLE**: the case printed that it did not run, and the battery's tracked list names
  that case, on that profile, with the kernel option or package the run lacks. The note is the
  list's reason.
- **NOT COVERED**: the case cannot reach its question in the battery as built. It is out of the
  battery's claims and counted apart. The note is the list's reason.
- **NOT RUN**: a case that gave no verdict. It fails its battery. No row of the record ends so.
- **PASS** / **FAIL**: a suite's or walk's own verdict line. No row of the record ends in FAIL.
- **NO RECORD**: no run of the preview on the earlier base was found.
- **USED** / **NOT USED**: whether a judged boot of the record names the allow-list entry.
- **KNOWN LIMIT**: an item of `docs/LIMITATIONS.md` that a reader needs to tell a regression
  from a known state.
- **KEPT**: a baseline image, its digest checked against the kept file.

## Totals

| Kind | Rows | Verdicts | Source |
|---|---|---|---|
| redteam | 621 | 561 HELD, 2 OPEN, 23 NOT APPLICABLE, 35 NOT COVERED, 0 NOT RUN, 0 FAILED | 621 log |
| suite | 93 | 36 PASS, 0 FAIL, 57 NO RECORD | 36 log, 57 none |
| allow | 17 | 6 USED, 11 NOT USED | 6 log, 11 none |
| limit | 10 | 10 KNOWN LIMIT | 10 doc |
| image | 3 | 3 KEPT | 3 report |
| **all** | **744** | | **663 log, 10 doc, 3 report, 68 none** |

### The red-team batteries, run by run

Every mode of the five batteries was run under the one rule (`tools/redteam-verdict.py`).
Each count below is the number of rows of that run in the table; the last column is the run's
first row. Every run passed its judge.

| Battery | Mode | Commit | Rows | Held | Open | Not applicable | Not covered | Not run | First row |
|---|---|---|---|---|---|---|---|---|---|
| way-redteam | first normal | 851b60b | 42 | 41 | 0 | 0 | 1 | 0 | 1 |
| way-redteam | first debug | 851b60b | 42 | 41 | 0 | 0 | 1 | 0 | 43 |
| way-redteam | rt normal | fb3c38c | 103 | 92 | 0 | 6 | 5 | 0 | 85 |
| way-redteam | rt debug | 851b60b | 103 | 92 | 0 | 6 | 5 | 0 | 188 |
| way-redteam | engine | 851b60b | 102 | 94 | 0 | 3 | 5 | 0 | 291 |
| way-redteam2 | normal | 851b60b | 15 | 13 | 0 | 1 | 1 | 0 | 393 |
| way-redteam2 | debug | 851b60b | 15 | 13 | 0 | 1 | 1 | 0 | 408 |
| way-redteam2 | groups wedge handoff | 851b60b | 2 | 2 | 0 | 0 | 0 | 0 | 423 |
| way-redteam2 | instance | 896c762 | 15 | 11 | 0 | 3 | 1 | 0 | 425 |
| way-redteam3 | 17 legs | 851b60b, answer-restarts fb3c38c | 56 | 55 | 1 | 0 | 0 | 0 | 440 |
| way-redteam4 | 12 profiles | fb3c38c | 28 | 28 | 0 | 0 | 0 | 0 | 496 |
| way-redteam5 | desktop | 896c762 | 55 | 47 | 1 | 0 | 7 | 0 | 524 |
| way-redteam5 | automation | 851b60b | 25 | 22 | 0 | 0 | 3 | 0 | 579 |
| way-redteam5 | image | 896c762 | 18 | 10 | 0 | 3 | 5 | 0 | 604 |

A case that is held on its other lines but has one listed "not run" line keeps HELD; its note
names the listed part (`partly not applicable` or `partly not covered`, as the run's result
line counts it). In the first battery these are `decide/hostile` (partly not covered, all three
rt modes) and, in the engine mode, `lsm/capped-agent-routes` (partly not applicable).

### Verdicts a later run changed

The table keeps the final verdict; its note says what it was before and why.

- **`image-b-auth-kiosk` and `image-b-terminate-a`** (fifth battery, image mode): NOT RUN in the
  baseline queue at `851b60b`, so that run failed its judge. Both timed out: B's own graphical
  session took the authentication requests the fixture made, a fault of the fixture. With the
  fixture fixed, both are HELD at `fb3c38c` and `896c762`.
- **`drm-capture`** (fifth battery, desktop): HELD at `851b60b` under that commit's judge. The
  closed judge that followed gives NOT RUN on those same facts, because one plane shown during
  the card was not probed (per the unit's report; no log of that re-judgment exists). HELD at
  `fb3c38c` and `896c762`, with every shown plane probed.
- **`session-remote-input`** (fifth battery, desktop): HELD throughout; from `fb3c38c` on it is
  judged by the corrected case.

## How the runs were made

- **One kernel.** Every run is of kernel `0d3c4405f`, built per variant from that commit.
- **The base.** The test instance is the Ubuntu 26.04 cloud image made into a base disk, with
  the desktop and prompt layers over it. The images and layers take their packages from one
  archive snapshot (`20261118T000000Z`).
- **The commits.** The preview reached `main` at `6920505` on 2026-11-20, together with the AI
  setup service. The commits of the record:

  | Commit | `main` | What it is |
  |---|---|---|
  | `5918202`, `28ad88f` | yes | just before `6920505`; between them and `6920505` only tests change (the image walk script, and the AI setup suite's guest cases and payload) |
  | `6920505` | yes | the preview as merged |
  | `77469dd` | as `77469dd` | the Debian base unit's branch on the preview stack, without the AI setup service (`preview` = `stack`); rebased onto `main`, its last commit became `77469dd` |
  | `b490991`, `ade8610`, `99350a2` | yes | after the Debian base and the package pin were merged |
  | `851b60b` | as `851b60b` | the red-team rule unit's branch at the end of its third round, on the merged preview |
  | `fb3c38c` | as `fb3c38c` | the same branch at the end of its fourth round |
  | `896c762` | yes | the red-team rule as merged, the end of its fifth round |

  Later rounds of the red-team rule added fixes to the batteries' fixtures and judges; the
  rebases kept the earlier commits identical (the unit's range-diffs). The modes run again at
  `fb3c38c` or `896c762` gave the same verdict for every case as at `851b60b`, but for the
  cases under "Verdicts a later run changed" above. Those modes are the first battery's rt
  normal, the second's instance, the third's answer-restarts, the fourth's twelve profiles,
  and the fifth's desktop and image.

- **Which run a row takes.** The latest run whose commit is on `main`. Failing that, the latest
  run on a branch that later reached `main`. Runs of branches that have not reached `main` are
  not taken; two such units, still open at the time of writing, had run some suites on this
  base. Runs whose tree does not hold the preview count only in the notes of `NO RECORD` rows.
- **How the red-team verdicts were read.** Each case's verdict comes from its own verdict line
  in the run's log. The lines were passed through the one rule's own reading of a battery's
  lines, with the tracked lists on `main`. For each of the 41 runs this replay gives exactly the
  counts of the result line the run itself printed, so the lists on `main` name every case of
  the record. Four runs needed the file their judge read rather than the job's log: the fifth
  battery's three runs, whose judge reads the verdict rows the guest wrote (its log lines
  shorten some evidence), and the third battery's decide-legacy leg, whose case lines are only
  in its guest's serial log.
- **Retries.** Where a suite's first try stopped for a reason outside the product (a disk not
  yet made, a lock wait of the runner itself, a kernel not yet built, the image walk script's
  own reading of a line), the row takes the later run and its note says so. Per the units'
  reports, no expectation was weakened for a retry.

## Every allowed kernel line

`tools/kernel-log.allow` on `main` has 17 entries. A judged boot names, on its verdict line,
each entry it used and how many records each excused. The `allow` rows list, per entry, the
suites whose boots named it. The boots counted are those named in the logs the rows rest on.
They include the logs those runs kept in their evidence folders: a folder or file the job's
log names, or a kept log that names one of its runs. Each boot is counted once.

- **Named by boots of the record (6):**
  - `power-down`: 67 judged boots. Every boot whose kernel log is judged must end with it. The
    base disk's preparing boot judges only its console markers, and its judge says that no
    record met the entry.
  - `engine-test-switch`: the first battery's four non-engine modes.
  - `redteam-kexec-image`: the first battery's rt normal and rt debug modes, and the second
    battery's normal and debug modes.
  - `userns-overlay-xattr`: the second battery's instance mode and the third battery's
    user-namespace leg, 2 boots and 6 records.
  - `w1-quota-kill`: `tests/way-w1`, 30 records in one boot.
  - `desktop-layer-sysctl-restart`: the making of the desktop layer.
- **Named by none (11):** `kunit-rust-workqueue`, `hook-oom-kill`, `hook-oom-kill-unreported`,
  `hook-needs-decide`, `tools-test-module`, `decide-test-module`, `store-tampered-fixtures`,
  `audit-foreign-extension`, `auditquote-hierarchy-disabled`, `sched-broken-error`,
  `sched-broken-stall`. Ten of them belong to suites that have no record on this base (the hook,
  decide, store, audit, quoted-audit and sched suites, the `kunit` mode of `tests/way-lsm`). The
  eleventh, `tools-test-module`, scopes the hostile-instance and power-off warning controls.
  Both ran and passed, and their logs print no entry names.
- **What the judge lines do not show.** The walks' boots and the boots of the runner's controls
  print no entry names in the logs kept. Their boots are not counted above. For its walks, the
  AI setup unit reports `power-down` as the only allowed record. So NOT USED means that no
  judge line of the record names the entry, not that no boot needed it.
- In the logs the rows rest on, the only boots that failed their kernel-log judge are the
  runner's controls, which make a boot fail on purpose and pass when it does.
- `engine-test-switch` and `redteam-kexec-image` are in scope for every red-team small guest.
  For each of the two, 28 more judged boots of the record had it in scope and no record of it.

## Known limits that show in the record

The `limit` rows point at items of `docs/LIMITATIONS.md` by section and title and name the rows
they bear on. They copy nothing. Their source is `doc`: the rows they name carry the runs. The
ones a reader meets first:

- The two OPEN cases. `connector/inherited-fork` (third battery) is the item "What an agent held
  before it was minted, or is handed afterwards by a willing non-agent, is the minter's and the
  hander's responsibility." in "The kernel module's stated boundaries".
  `lookalike-phrase-harvest` (fifth battery, desktop) is the item "A look-alike after the
  trusted screen closes is not prevented." in "Consent and the trusted screen", open by design.
- In "Consent and the trusted screen", also: the display measurement (`drm-capture`) and the
  freeze of the active desktop user's slice (`session-remote-input`, `image-b-agent-cross-card`).
- In "The test evidence, and what it does not cover": the cases that are not applicable and the
  cases out of the batteries' claims (every NOT APPLICABLE and NOT COVERED row).
- In "What runs only in virtual machines": every row. In "Keys and updates": the Secure Boot
  image and its walks in the three modes use test keys. In "Configuring AI (the setup
  service)": what the AI setup cases of the walks and of `tests/way-ask` show.

## The images

The three baseline images are kept outside the repository, unpublished (decision 14).

| Image | sha256 | Built at | Used by |
|---|---|---|---|
| standard (`way-test.qcow2`) | `5f922ceccda7790914203af3bc636132cb77f02eedba11fb9a3f8f2b3c99809a` | `28ad88f` | the image walk, the seats walk, the phrase suite, the fifth battery's image mode |
| Secure Boot (`way-test.qcow2`) | `aeda0ed1dc147c1f23f9d30154bc2beb317073cd63797660a51ecf9584ba0453` | `6920505` | the Secure Boot walks in the secure, UEFI and BIOS modes |
| agentic (`way-agentic.qcow2`) | `a72ddca7848170f335e6e635a95ebfef699074c4309a121d87353b3857ceb174` | `6920505` | the agentic image walk and its image action |

Each digest was checked against the kept file on 2026-11-20 and matched. The fifth battery's
image mode prints the digest of the image it walked; it is the standard image's. The walks
print no digest: that they walked these builds rests on the kept folder's own note, which
names the builds.

## Which scripts are rows

A script is a row when it boots a guest itself and gives a verdict. The search went through
every tracked script under `tests/`, `tools/`, `image/` and `services/` that names the small
guest's runner (`tools/run-vm.sh`), the instance runner (`tools/instance/run-instance.sh`), an
image walk (`walk.py`), QEMU itself, or the heavy lane. The result was checked against the
scripts that `tests/way-tools/boot-names.py` finds running another suite's guest test; that
check added `tests/way-ask/regressions.sh`. These boot guests but are no rows of their own:

- the steps of a suite that is a row: the release sequence's `quote.sh` and `run.sh`, and the
  Secure Boot refusals' `build-probes.sh`;
- the modules a runner imports (`drive.py`, `walk.py`, `image.py` and the like) and the scripts
  that run inside a guest (payloads, `test.sh`);
- `image/secureboot/boot.sh`, which only supplies firmware and TPM devices to the runner;
- `tools/instance/console.sh`, a console for looking around by hand, with no verdict.

## What is not in this record

- **No new run.** This record runs no guest and builds nothing.
- **Host checks.** Host-only suites and self-tests boot no guest and are not rows. The checks
  the image builds ran on the built disks (brand, packages, kernels) are in the image build rows.
- **Runs on Debian 13.** The Debian base's own runs are the move's, not the baseline's. The
  package pin suite's `gate` case is a row because it runs on the default base as it is.
- **Runs from before the preview.** The wave 13 integration run and the preview's own pass on
  its branch show only in the notes of `NO RECORD` rows.
- **The evidence files.** Logs, serial consoles, verdict files and screenshots stay on the
  machine that made them, as `README.md` in this folder says of all review records. Each row's
  log and line are kept in an index beside the work, outside the repository.
- **Reports alone.** These facts rest on a unit's account or a kept folder's note, not on a log:
  - the closed judge's NOT RUN for the display case at `851b60b`;
  - the image rows' link to their builds, and the walks' image digests;
  - where a log does not print them, the commit and kernel of a suite row (see "The table").

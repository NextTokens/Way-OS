# What held on the earlier base

The published system will be built from Debian 13 (`docs/DECISIONS.md`, decision 10). The
preview built on the earlier base, Ubuntu 26.04 LTS user space, is the baseline the build based
on Debian is compared against (decision 15). This record says what held on that baseline, case
by case, so that after the move a difference can be told from a regression. The last item of
the move in `docs/ROADMAP.md`, that everything is proved again on the build based on Debian, is
judged against it.

The record is the table `baseline-earlier-base.tsv` beside this file: one row per case or
check, 745 rows. This document explains the table. It was made in two rounds. The first read
the logs and reports that earlier work left and listed what had no run on the earlier base.
The second ran each of those once, on the earlier base, at this record's own commit, and wrote
down what it gave. A fix unit then fixed four of the second round's failures and ran those rows
again, and the Debian image unit fixed the last two and built those images again. No verdict
is guessed and no failure was tuned away.

## Start here: what failed, and what had no record

No suite or mode is left without a run: every row has one. The first round found 57 suites and
modes with no run of the preview on the earlier base. The second round ran each of them once
(`note` begins "run of round 2"). Three of them, the prompt's regressions, its desktop
regression and the image guard, ran unchanged inside the sak suite's regressions. 51 passed and
6 read FAIL; none was run again or tuned. A fix unit then fixed four of the six, faults of the
tree (three in a test, one in the product), and ran those four again at its commits: `379e4d0`
for three, and `85da04b` for the seats row (it changes only that test's teardown, which now keeps
the final verifier's status). They pass now. Their `note` begins "fix unit" and keeps round 2's verdict and why.
No row reads FAIL. The last two, the image comparisons, pass since the Debian image unit
(way-debimage) fixed their cause and built each image twice at its commit `505b39e` (kernel
`b6c5e03ee`). Their `note` begins "fix unit way-debimage" and keeps round 2's verdict and why:

- **`image build`, standard and Secure Boot, each built twice and compared:** byte-identical
  now, one pair each. In round 2 they were not, with the same packages and versions; per that
  unit's account the builds of each pair differed in anacron's daily time stamp
  (`/var/spool/anacron/cron.daily`), present in the longer build. The cause: a timer, cron or
  anacron job could run in the builder guest at a time no build controls and write into the
  root. The builder guest now boots with the timers' target and the scheduler daemons masked,
  and the build stops every timer, its job and the daemons before any package moves and fails
  if one ran (`image/guest/scheduler.sh`); nothing is excluded from the comparison. The pairs
  now: standard `de6d3b91f401d719207bfb48f71731d972e6e22e2982446f62339c5f539ce362` both,
  Secure Boot `83599868da8059bbc74fb6c53b955aeadc44163d561f672081899c14792e02da` both.

The four that failed in round 2 and pass now:

- **`way-image` services** (a fault of the test): its copy of the AI suite's script moved the
  build by a line that script no longer had, so the broker was built where the copied scenarios
  did not look. The harness now runs the AI suite as it is; a rewrite of another suite's script
  that matches nothing fails its harness, and a host case checks every such rewrite.
- **`way-seats` system** (a fault of the test): the boot failed its kernel-log judge on one
  warning, the audit chain could not read the emulated TPM's register. The test stopped the TPM
  emulator while records still waited to be anchored. It now stops it last, once every record is
  anchored. Three runs, three clean boots.
- **`way-desktop` regressions** (a fault of the product): its AI host part got a connection
  reset where the AI setup service's host contract expects the refusal of an extra message. The
  service ended with the extra message unread, and the kernel resets such a connection in place
  of the reply. It now reads and drops what is queued before it ends.
- **`way-store` regressions** (a fault of the test): its decide leg stopped before a guest. The
  harness named a cargo home that nothing created; it now creates it.

**Legs that ran first in the fix unit.** Behind three of round 2's FAIL rows some legs did not
run. At `379e4d0` they ran for the first time and passed; this is their baseline:
- the decide leg (17 cases) and the engine leg (three slice settings, each 21 golden models,
  2108 cases, 0 mismatches) of `tests/way-store/regressions.sh`;
- the copied AI scenarios and the sanitizer half of `tests/way-image/services.sh`;
- the rest of the AI host part of `tests/way-desktop/regressions.sh`, and its three small guests
  (lsm normal, audit notpm, consent normal).

The flush modes' two-sided proof (`tests/way-tools/image-flush.py --old`) has no record on this
base either: the rows of `line` and `confirm` hold the current code's half only.

The small guests, and most suites' regression legs, boot this project's kernel with no
distribution user space, so the base does not change what they test. They are listed so that
the move can show them unchanged.

Rows differ in strength. Two columns tell them apart without this document:

- `main` says whether the run's commit is on `main` (`yes`) or is a commit of a branch that
  reached `main` later by a rebase, with the commit it became there (`as <commit>`). The first,
  third and fourth red-team batteries, the second battery's normal, debug and groups runs, the
  fifth battery's automation mode and regressions, the engine-fail check, and `tests/way-lsm`
  `normal`, `tests/way-audit` `notpm` and `tests/way-consent` `normal` ran on such a commit, and
  so did the second round, on this record's own branch (`80e8b2a`, as `80e8b2a`), and the fix
  unit, on its branch (`379e4d0`, as `379e4d0`; `85da04b`, as `85da04b`). Each of those commits
  became exactly one commit on `main`, with the same change (`git patch-id --stable`).
- `preview` is `stack` for three runs whose tree held the preview stack but not the AI setup
  service that reached `main` with it: `tests/way-auditlog`, `tests/way-lsmorder` on the
  instance, and the power-off warning control.

## The table

A tab-separated file with one header line. Columns:

| Column | What it holds |
|---|---|
| `row` | the row's number, 1 to 745 |
| `kind` | `redteam` (one case of one battery mode), `suite` (one guest suite or walk and mode), `allow` (one entry of `tools/kernel-log.allow`), `limit` (one item of `docs/LIMITATIONS.md`), `image` (one baseline image) |
| `suite` | the battery (`way-redteam` to `way-redteam5`), the suite, `tools/kernel-log.allow`, `docs/LIMITATIONS.md` or `baseline images` |
| `mode` | the battery's profile or leg as it was run, the suite's mode, the section of `docs/LIMITATIONS.md` |
| `case` | the case by the name in the battery's tracked list (`tests/way-redteam*/cases.toml` on `main`), the allow-list entry, the cases a limit bears on, the image file; `-` for a suite row |
| `verdict` | see below |
| `source` | `log`: the verdict line itself was read in a log; `doc`: the row points at a tracked document and its rows, with no run of its own; `report`: from a unit's account only; `none`: no record |
| `preview` | `yes` when the run's tree holds the preview and the AI setup service as they reached `main` (at `6920505`, or at `5918202` or `28ad88f` just before it, which differ from it in tests only); `stack` when it holds the preview stack without the AI setup service; `-` where no run is meant |
| `commit` | the outer repository's commit of the run |
| `main` | `yes` when that commit is on `main`; `as <commit>` for a commit of a branch that reached `main` by a rebase, with the commit it became there (from the units' range-diffs and the changes' patch-ids); `-` where no run is meant |
| `kernel` | the kernel repository's commit: `0d3c4405f` for every run but those of rows 669 and 670, which ran on `b6c5e03ee`. A cell that names two commits (`0d3c4405f, b6c5e03ee`: the `power-down` row) counts boots of both kernels; its note says which boots ran on which |
| `image` | the sha256 of the image the run used, else `-`: a baseline image for the first round's rows, an image of the second round for its rows, and for rows 669 and 670 the image both builds of the Debian image unit gave (see "The images" and "Start here") |
| `note` | what the reader needs: a changed verdict and why, the listed reason of a case that is not applicable or not covered, counts the suite printed |

Where `source` is `log`, the verdict line was read. The commit, the kernel and the image of the
row are not always in that log:

- The red-team logs print the outer and kernel commits on their result lines, and the fifth
  battery's image mode prints the image's digest.
- The AI setup unit's step logs print the commit (`tip=`) but not the kernel.
- The lead's gates and the Debian base unit's runs print neither: their commit is from the gate's
  own note or the unit's step table, and the kernel from the unit's report.
- The second round's and the fix unit's step logs print the commit (`tip=`); the kernel is the
  one each built from `0d3c4405f`.
- The Debian image unit's logs of rows 669 and 670 print neither: the commit (`505b39e`) and the
  kernel (`b6c5e03ee`, from which it built its kernels) are from the unit's report.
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
- **PASS** / **FAIL**: a suite's or walk's own verdict, by its exit status; the row's log line is
  the line the verdict rests on.
- **NO RECORD**: no run of the preview on the earlier base was found. No row of the record ends
  so after the second round.
- **USED** / **NOT USED**: whether a judged boot of the record names the allow-list entry.
- **KNOWN LIMIT**: an item of `docs/LIMITATIONS.md` that a reader needs to tell a regression
  from a known state.
- **KEPT**: a baseline image, its digest checked against the kept file.

## Totals

| Kind | Rows | Verdicts | Source |
|---|---|---|---|
| redteam | 621 | 561 HELD, 2 OPEN, 23 NOT APPLICABLE, 35 NOT COVERED, 0 NOT RUN, 0 FAILED | 621 log |
| suite | 93 | 93 PASS, 0 FAIL, 0 NO RECORD | 93 log |
| allow | 17 | 17 USED, 0 NOT USED | 17 log |
| limit | 11 | 11 KNOWN LIMIT | 11 doc |
| image | 3 | 3 KEPT | 3 report |
| **all** | **745** | | **731 log, 11 doc, 3 report** |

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

- **Two kernels.** Every run but two is of kernel `0d3c4405f`, built per variant from that
  commit. The two image comparisons (rows 669 and 670) ran at `505b39e` on kernel `b6c5e03ee`:
  `0d3c4405f` with one commit on top, the AppArmor fix that is patch 54 of `kernel/series/`.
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
  | `80e8b2a` | as `80e8b2a` | this record's own branch, the second round's runs; rebased onto `main`, it became `80e8b2a` |
  | `379e4d0` | as `379e4d0` | the fix unit's branch, its runs of the image services, store and desktop rows; it became `379e4d0` |
  | `85da04b` | as `85da04b` | the same branch one commit later, its runs of the seats row; it became `85da04b` |
  | `505b39e` | yes | the Debian image unit as merged, its two image comparisons |

  Later rounds of the red-team rule added fixes to the batteries' fixtures and judges; the
  rebases kept the earlier commits identical (the unit's range-diffs). The modes run again at
  `fb3c38c` or `896c762` gave the same verdict for every case as at `851b60b`, but for the
  cases under "Verdicts a later run changed" above. Those modes are the first battery's rt
  normal, the second's instance, the third's answer-restarts, the fourth's twelve profiles,
  and the fifth's desktop and image.

- **The second round.** At `80e8b2a`, this record's own branch (on `main` at `dee635e`, with the
  first round's two documents commits; it reached `main` as `80e8b2a`), on the default base,
  one heavy command at a time in the shared lane, each with the command its script or README gives:
  - Its own disks: a base disk prepared from the pinned cloud image, the desktop layer and the
    prompt layer, made in this round.
  - Its own kernels: every variant a suite needs, built once from `0d3c4405f`, each deleted when
    its suites were done.
  - Six setup steps ran at `86ba13e`, just before the fix list was committed: the instance,
    auditquote-delay and sak kernels, the base disk, and the desktop and prompt layers. Between
    `86ba13e` and `80e8b2a` only the record's documents changed.
  - Its own images: the standard and the Secure Boot image, each built twice. The second build
    of each is the image of every later row. Their digests are in those rows. They are not the
    kept baseline images (those were built at `28ad88f` and `6920505`).
  - No package was fetched for the host. The Secure Boot preparation and probes take five host
    packages from the distribution's archive unless their scratch already has them; copies kept
    from earlier runs were checked against the digests recorded when they were fetched and
    unpacked into this round's scratch.
  - Three setup slips of the round were fixed and the suites run again, keeping the first logs:
    a scratch folder not yet made (the engine suite), a `linux/` folder in the tree that one
    script takes its kernel headers from (the seats system suite: a link to the kernel tree for
    that one run), and an `--old` comparison whose old walk cannot walk an image of the preview
    (the flush modes).
  - While the second round ran, this table was rewritten once in the worktree. That is the only
    tracked change its step lines record as "dirty"; no product or test file was changed. The
    fix unit's step lines of its four rows read `dirty=3`: per its report, three documents being
    written meanwhile (this file, `README.md` in this folder and `docs/STATUS.md`), no code.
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

Every entry is named by at least one judged boot of the record (each row names the suites):

- `power-down`: 166 judged boots (counted in every log a row names: its own and the others its
  index line names, such as the seats row's three runs; not the round-2 logs a fixed row keeps
  as its earlier verdict). Four of them, the builder boots of the two image comparisons at
  `505b39e`, ran on kernel `b6c5e03ee`; the others on `0d3c4405f`. 158 of the 166 are read in
  kept logs, 107 of the 115, the four builder boots among them (the index beside the work names
  their four logs); the other 8, boots of the runner's own controls (`tests/way-tools`), rest on
  the index's own lines: their output files were not kept. Every boot whose kernel log is judged
  must end with it. The base disk's preparing boot judges only its console markers, and its
  judge says that no record met the entry.
- `engine-test-switch`: the first battery's four non-engine modes. `redteam-kexec-image`: the
  first battery's rt normal and rt debug modes, and the second battery's normal and debug
  modes. Both are in scope for every red-team small guest; for each, 28 more judged boots had
  it in scope and no record of it.
- `userns-overlay-xattr`: the second battery's instance mode and the third battery's
  user-namespace leg. `w1-quota-kill`: `tests/way-w1`, the agentic suite's `w1.sh` and the W1
  part of the image's services suite. `desktop-layer-sysctl-restart`: the making of the desktop
  layer.
- The second round's runs named the other eleven: `kunit-rust-workqueue` (`tests/way-lsm`
  `kunit`); `hook-oom-kill`, `hook-oom-kill-unreported` and `hook-needs-decide`
  (`tests/way-hook`); `tools-test-module` (the guest controls); `decide-test-module`
  (`tests/way-decide`, and in the fix unit the store regressions' decide leg, which its scope
  names); `store-tampered-fixtures` (`tests/way-store` and the Secure Boot
  refusals); `audit-foreign-extension` (`tests/way-audit` `normal` and `tamper`, the quoted
  audit); `auditquote-hierarchy-disabled` (the quoted audit); `sched-broken-error` and
  `sched-broken-stall` (`tests/way-sched`).
- **What the judge lines do not show.** The walks' boots and some boots of the runner's
  controls print no entry names in the logs kept, and are not counted. For its walks, the AI
  setup unit reports `power-down` as the only allowed record.
- In the logs the rows rest on, the boots that failed their kernel-log judge are those of the
  runner's controls and of the flush modes, which make a boot fail on purpose and pass when it
  does, and one more, in the round-2 log the seats row keeps as its earlier verdict: the seats
  system suite's boot, on a kernel record the allow-list does not name (see "Start here"; the
  fix unit fixed the test). No entry was added for it.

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
- In "The audit chain": the quoted audit's replay, which ends by naming its known gap (the item
  "An audit-only quote does not prove which kernel wrote the history.").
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

The second round built its own images at `80e8b2a`, each twice. They are not kept as baseline
images, and are no rows of their own. Its rows name the second build of each:

| Image | First build | Second build (the rows' image) |
|---|---|---|
| standard | `fb1ccf21ea7054be80cf3176a7c6ea4ff6145df71b070a42ad431c24e561c7ad` | `e781d582e03d51975f58c9fa5634ec70a453146474fe0ddd2f1c8f9c32d6d077` |
| Secure Boot | `ce148a2313afc83628417f16c9ff98c217612ac8aaf6a696f43d79f216fcbe44` | `0d252e37110f630b66986baabc9b4276b4301f999b52dbea1067b0b45008db34` |

Their digests differ from the baseline images': they are builds of another commit, and the
two builds of each differed from each other. The rows of the two comparisons now name the Debian
image unit's builds at `505b39e`, each pair byte-identical (their digests are under "Start here").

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

- **More than one run of a suite.** A row takes one run. The second round ran each gap once and
  did not run again what passed or failed. The fix unit ran its four rows again after their
  fixes, the seats system mode three times (its row rests on all three).
- **Host checks.** Host-only suites and self-tests boot no guest and are not rows. The checks
  the image builds ran on the built disks (brand, packages, kernels) are in the image build rows.
- **Runs on Debian 13.** The Debian base's own runs are the move's, not the baseline's. The
  package pin suite's `gate` case is a row because it runs on the default base as it is.
- **Runs from before the preview.** The wave 13 integration run and the preview's own pass on
  its branch are not in the table. The first round's notes named them for the rows that had no
  run; the second round's runs replaced those rows.
- **The evidence files.** Logs, serial consoles, verdict files and screenshots stay on the
  machine that made them, as `README.md` in this folder says of all review records. Each row's
  log and line are kept in an index beside the work, outside the repository.
- **Reports alone.** These facts rest on a unit's account or a kept folder's note, not on a log:
  - the closed judge's NOT RUN for the display case at `851b60b`;
  - the image rows' link to their builds, and the walks' image digests;
  - where a log does not print them, the commit and kernel of a suite row (see "The table").

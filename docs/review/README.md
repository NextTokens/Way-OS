# The review record

This folder holds the project's security review records: what was attacked, what was found,
what held, and what each finding's status is at the tip. The records are historical: each
describes the tree it was made on, and each opens with a status note saying how it stands in
the kernel that `kernel/series/` builds. Every finding in these files is fixed, corrected,
refuted, or recorded as a note — the index below says which is which. The reproductions the
records contain describe the kernel as it was then, not as it is now.

Two reading rules the records hold themselves to, restated here because they matter: an
open-finding line is a successful reproduction, not a passing security verdict, and a case
that did not run (`NOTRUN`) shows nothing either way — it is a coverage gap, never a pass.

## The records

| Record | What it is | Made | On tree | Status at the tip |
|---|---|---|---|---|
| `redteam.md` | First red-team review of the governance core (unit `way-redteam`; its two batteries live on as `tests/way-redteam/`) | 2026-11-15 | kernel `74626cdfd` | Fixed: RT-1, RT-2, RT-3, RT-4, RT-5, RT-6, RT-7 and RT-CO-3..5, each with a regression case in the batteries. Refuted: the first battery's early S1 (it did not reproduce). Recorded as a note: RT-clock, a guest-availability observation, not a security finding. The record's wave-12 correction says what its runs had and had not really shown, and gives the honest result on the wave-12 kernel: no open finding, no failure |
| `redteam2.md` | Second red-team pass over the governance core (unit `way-redteam2`; battery `tests/way-redteam2/`) | 2026-11-16 | kernel `b9c500eb0` (waves 9–10 merged) | Fixed: all three findings (RT2-1, RT2-2, RT2-3), their reproductions now regression tests. No finding of the battery is open |
| `redteam3.md` | Third governance red-team pass, in five legs: coverage of the wave-12 fixes, the release audit, probe review and corrected verdicts (probes in `tests/way-redteam3/`) | 2026-11-17 to 2026-11-18 | kernel `a28e212b8` (wave 12 merged) | Fixed: RT3-1 (the release reader's bounds) and RT3-4 (the live-lag verdict). Corrected: RT3-2, a documentation overstatement, now stated right. Recorded as a note: RT3-3, kernel-log hygiene, not a governance finding. The record's "not proved" and "still untested" lists are open questions about coverage, not confirmed weaknesses |
| `baseline-earlier-base.md`, with its table `baseline-earlier-base.tsv` | The record of what held on the earlier base (Ubuntu 26.04 user space), the baseline of the move to Debian 13: every red-team case, every guest suite and walk, every allowed kernel line, the known limits by reference, the three baseline images. A record of results, not of findings: first read from earlier runs, then the suites with no run run once each | 2026-11-20 | `main` `dee635e`; the runs at the commits each row names, kernel `0d3c4405f`, except rows 669 and 670 (the two image comparisons): `505b39e`, kernel `b6c5e03ee` | No new security finding. Two cases OPEN, both stated limits in `docs/LIMITATIONS.md`; no case NOT RUN or FAILED; every suite and mode has a run; round 2's 6 FAIL rows were work items of the tree, not security findings: four were fixed and pass at `379e4d0` and `85da04b` (the image services test's stale copy, the seats test's early stop of its TPM emulator, the AI setup service's reset reply, the store harness's missing folder), and the legs behind three of them ran for the first time; the last two, the image comparisons (a time stamp that a scheduled job wrote in one builder guest), were fixed in the image builder and pass at `505b39e`, each image built twice byte-identical; no row reads FAIL |

The batteries did not stop with the records. `tests/way-redteam4/` (fourth governance
coverage battery) and `tests/way-redteam5/` (image governance regressions) continue them.
What is true of their READMEs: each says what every verdict requires, which cases do not run
on a given kernel variant, and how it is run; only `tests/way-redteam4/README.md` also
states its status at the tip — all its verdicts HELD, with every guest's kernel log judged
clean, on the wave-13 integration tip it names, the fixes it found listed by kernel-series
subject. The fifth battery's README describes its cases and their reading rules; of its
cases, the desktop phrase-harvest one is open by design — a limit of guiding a person rather
than constraining them, stated as such in `docs/LIMITATIONS.md`, not an open code finding.

What the system still does not protect is not in these records (they list findings, fixed
or noted): it is stated in `docs/LIMITATIONS.md`, traceable statement by statement.

## What the public record omits or redacts, and why

- **Run identifiers.** Run directories carry the date, time and process number of their run;
  in the published records these are replaced by `<id>`, and scratch paths chosen per run by
  `<unique>`. Why: they are machine and run details of the computer that executed the
  review, of no use to a reader and not published.
- **The machines.** The records say "the development machine" and "the machine that ran it";
  no host name, user name or path of any machine is published.
- **The evidence files themselves.** The serial logs, verdict files, screenshots, scan
  manifests and manifests of runs are cited by their paths relative to the repository root,
  under the untracked `local/` directories, and the files stay on the machine that produced
  them. Why: they are large, they carry run and machine details, and publishing them serves
  no claim — every verdict the project rests on is stated in the tracked record with its
  commands, so a reader with the right machine can re-run it.
- **Private notes named by tracked documents.** `docs/STATUS.md` cites, wave by wave, a
  per-wave result file and a follow-up list that holds the waves' open items; both live
  under `local/` and are not published. The public record therefore names evidence it does
  not publish; the alternative — not naming it — would hide where the open items are kept.
  The follow-up list was read item by item on 2026-11-18, through wave 13: none of its open
  items is a security weakness at the tip, and every open item that is a limit of the
  system appears in `docs/LIMITATIONS.md`. The last of them, what a user's own `lsm=` list
  with bpf before apparmor loses for Linux audit, was added on 2026-11-19, once its tracked
  source was on `main`.
- **The per-change reviews.** Every merged change is reviewed independently of its author
  before it lands; those review discussions are internal and are not published. The change
  itself, its tests and its results are.

Nothing about the **findings** themselves is omitted or redacted: every finding, its
severity, its reproduction as it was then, its fix and its regression case are published in
the record. Where a record describes behaviour of an old kernel that a later fix changed,
the record says so at the point of description and in the status note at the top. If a
record, or a part of one, is ever withheld entirely, this file will say that it is withheld
and why, in plain words.

The complete internal evidence behind these records — the retained logs, verdicts,
screenshots, scan manifests and review discussions named in them — is kept privately by the
project. That private evidence is not what you are asked to trust: the public record states
every finding and its status, the known limitations are published in `docs/LIMITATIONS.md`,
and withholding a record is never presented as a reason to trust the system. A claim that
cannot be made from the published record and the published tests is not made.

## Reporting

These records describe findings that are closed. To report a new weakness, use the private
channel in `SECURITY.md` — not a public issue.

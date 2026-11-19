# The review record

This folder holds the project's security review records: what was attacked, what was found,
what held, and what each finding's status is at the tip. The records are historical: each
describes the tree it was made on, and each opens with a status note saying what is fixed in
the kernel that `kernel/series/` builds. A finding in these files is a *fixed* finding (or,
where marked, a documented limit or a coverage gap); the reproductions describe the kernel
as it was then, not as it is now.

Two reading rules the records hold themselves to, restated here because they matter: an
open-finding line is a successful reproduction, not a passing security verdict, and a case
that did not run (`NOTRUN`) shows nothing either way — it is a coverage gap, never a pass.

## The records

| Record | What it is | Made | On tree | Status at the tip |
|---|---|---|---|---|
| `redteam.md` | First red-team review of the governance core (unit `way-redteam`; its two batteries live on as `tests/way-redteam/`) | 2026-11-15 | kernel `74626cdfd` | Every finding it lists is fixed in the kernel that `kernel/series/` builds; each fix has a regression case in the batteries. The record's wave-12 correction says what its runs had and had not really shown, and gives the honest result on the wave-12 kernel: no open finding, no failure |
| `redteam2.md` | Second red-team pass over the governance core (unit `way-redteam2`; battery `tests/way-redteam2/`) | 2026-11-16 | kernel `b9c500eb0` (waves 9–10 merged) | Its three findings are fixed in the kernel that `kernel/series/` builds and their reproductions are regression tests; no finding of the battery is open |
| `redteam3.md` | Third governance red-team pass, in five legs: coverage of the wave-12 fixes, the release audit, probe review and corrected verdicts (probes in `tests/way-redteam3/`) | 2026-11-17 to 2026-11-18 | kernel `a28e212b8` (wave 12 merged) | RT3-1 and RT3-4 are fixed, RT3-2 was a documentation overstatement and is corrected, RT3-3 is a log-hygiene note, not a governance finding. The record's "not proved" and "still untested" lists are open questions about coverage, not confirmed weaknesses |

The batteries did not stop with the records: `tests/way-redteam4/` (fourth governance
coverage battery) and `tests/way-redteam5/` (image governance regressions) continue them,
and each battery's `README.md` states its own status at the tip, what every verdict requires
and which cases do not run on a given kernel variant. `tests/way-redteam4/README.md`
records all its verdicts HELD, with every guest's kernel log judged clean, on the wave-13
integration tip it names; the fixes it found are in the kernel series it lists by subject.

What the system still does not protect is not in these records (they list findings, fixed
or noted): it is stated in `docs/LIMITATIONS.md`, traceable statement by statement.

## What the public record omits or redacts, and why

- **Run identifiers.** Run directories carry the date, time and process number of their run;
  in the published records these are replaced by `<id>`. Why: they are machine and run
  details of the computer that executed the review, of no use to a reader and not published.
- **The machines.** The records say "the development machine" and "the machine that ran it";
  no host name, user name or path of any machine is published.
- **The evidence files themselves.** The serial logs, verdict files, screenshots, scan
  manifests and manifests of runs are cited by their paths relative to the repository root,
  under the untracked `local/` directories, and the files stay on the machine that produced
  them. Why: they are large, they carry run and machine details, and publishing them serves
  no claim — every verdict the project rests on is stated in the tracked record with its
  commands, so a reader with the right machine can re-run it.

Nothing about the **findings** themselves is omitted or redacted: every finding, its
severity, its reproduction as it was then, its fix and its regression case are published in
the record. Where a record describes behaviour of an old kernel that a later fix changed,
the record says so at the point of description and in the status note at the top. If a
record, or a part of one, is ever withheld entirely, this file will say that it is withheld
and why, in plain words.

The complete internal evidence behind these records — the retained logs, verdicts,
screenshots and scan manifests named in them — is kept privately by the project. That
private evidence is not what you are asked to trust: the public record states every finding
and its status, the known limitations are published in `docs/LIMITATIONS.md`, and with-
holding a record is never presented as a reason to trust the system. A claim that cannot be
made from the published record and the published tests is not made.

## Reporting

These records describe fixed findings. To report a new weakness, use the private channel in
`SECURITY.md` — not a public issue.

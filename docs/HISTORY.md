# The published history

The history in this repository is a sanitized export of the project's development history,
not the development repository itself.

- **What was changed.** Details that belong to the machine the project was developed on, or to
  single runs on it, were replaced in file contents and commit messages throughout the history:
  for example the paths of that machine's drives and the names of run and scratch directories,
  which carried dates, times and process numbers. A replaced run name keeps its kind and shows
  the run part as `<id>`. Commit times, and the `Date:` headers of the kernel patches in
  `kernel/series/`, keep their instant and are written in UTC. Other words of the same kind name
  one run of that machine and are replaced the same way: a run folder named by a random suffix,
  a build run named by its start time, an instance id that carries a date and time, and a scratch
  folder of one Secure Boot run. Words of that shape that name no run are kept as they are: the
  times of the public snapshot archive that the image builds pin, and the made-up dates and names
  of test fixtures. Commit signatures cannot survive the rewrite and were dropped.
- **What was removed.** The desktop screenshots taken on the earlier base are not in the
  published history: those files were removed from every commit, not only from the tip
  (`docs/DECISIONS.md`, decision 14), so an evidence note in a past commit can name a picture
  that is not there. Every commit, its author, its message, its parents and its other files are
  there, with their names and modes; every other binary file is byte for byte the same.
- **Historical files are not exactly what was run.** The replaced text is in old scripts and old
  records too: an old disk check in a test script now measures another path than it did, and an
  old record names a run directory by `<id>`. A file as it stands in a past commit is therefore
  not byte for byte the file that was run or written at that time. The private original history
  is the record for reproducing a past state exactly.
- **Commit ids.** Because contents changed, every commit id differs from the one it had during
  development. Where files and commit messages cite a commit of this repository, the citation
  was rewritten to the published id, so the history stays self-consistent. A cited commit that
  was rebased before it reached `main` is cited by its rebased copy's published id. A citation of
  a commit that has no published copy (for example one whose change was later squashed or lost
  in a rebase) was reworded into words, since its id would name nothing here. Ids of other
  repositories (the kernel tree the patch series is exported from, and the earlier projects that
  code was ported from) were left as they are.
- **Private evidence.** Internal test and review records that are not published cite the
  original ids. A private map relates every original commit to its published commit, so that
  evidence stays traceable; the map and the original history, including the removed
  screenshots, are kept, unchanged and privately, by the project.

From the export on, commits are made with the time zone set to UTC, and every refresh of the
kernel patch series writes its `Date:` headers in UTC (`tools/patch-dates-utc.py`).

The export is made by `tools/sanitize-export.py` from the rules in `tools/sanitize-rules.txt`
and checked by `tools/sanitize-verify.py`; the rules file describes what it replaces by kind and
shape only. The literal strings it replaces, the exact paths it removes and the citations it
rewords are in an untracked private file kept with the original history and its map.

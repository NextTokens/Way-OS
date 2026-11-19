# The published history

The history in this repository is a sanitized export of the project's development history,
not the development repository itself.

- **What was changed.** Details that belong to the machine the project was developed on, or to
  single runs on it, were replaced in file contents and commit messages throughout the history:
  for example the paths of that machine's drives and the names of run and scratch directories,
  which carried dates, times and process numbers. A replaced run name keeps its kind and shows
  the run part as `<id>`. Commit times, and the `Date:` headers of the kernel patches in
  `kernel/series/`, keep their instant and are written in UTC. Every commit, its author, its
  message, its parents and its files are there, with their names and modes; binary files are
  byte for byte the same.
- **Historical files are not exactly what was run.** The replaced text is in old scripts and old
  records too: an old disk check in a test script now measures another path than it did, and an
  old record names a run directory by `<id>`. A file as it stands in a past commit is therefore
  not byte for byte the file that was run or written at that time. The private original history
  is the record for reproducing a past state exactly.
- **Commit ids.** Because contents changed, every commit id differs from the one it had during
  development. Where files and commit messages cite a commit of this repository, the citation
  was rewritten to the published id, so the history stays self-consistent. Ids of other
  repositories (the kernel tree the patch series is exported from, and the earlier projects that
  code was ported from) were left as they are.
- **Private evidence.** Internal test and review records that are not published cite the
  original ids. A private map relates every original commit to its published commit, so that
  evidence stays traceable; the map and the original history are kept, unchanged, by the
  project.

From the export on, commits are made with the time zone set to UTC, and every refresh of the
kernel patch series writes its `Date:` headers in UTC (`tools/patch-dates-utc.py`).

The export is made by `tools/sanitize-export.py` from the rules in `tools/sanitize-rules.txt`
and checked by `tools/sanitize-verify.py`; the rules file describes what it replaces by kind and
shape only.

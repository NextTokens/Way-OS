# The published history

The history in this repository is a sanitized export of the project's development history,
not the development repository itself.

- **What was changed.** Details that belong to the machine the project was developed on, or to
  single runs on it, were replaced in file contents and commit messages throughout the history:
  for example the paths of that machine's drives and the names of run and scratch directories,
  which carried dates, times and process numbers. A replaced run name keeps its kind and shows
  the run part as `<id>`. Commit times keep their instant and are written in UTC. Nothing else
  was changed: every commit, its author, its message, its parents and its files are there, with
  their names and modes; binary files are byte for byte the same.
- **Commit ids.** Because contents changed, every commit id differs from the one it had during
  development. Where files and commit messages cite a commit of this repository, the citation
  was rewritten to the published id, so the history stays self-consistent. Ids of other
  repositories (the kernel tree the patch series is exported from, and the earlier projects that
  code was ported from) were left as they are.
- **Private evidence.** Internal test and review records that are not published cite the
  original ids. A private map relates every original commit to its published commit, so that
  evidence stays traceable; the map and the original history are kept, unchanged, by the
  project.

The export is made by `tools/sanitize-export.py` from the rules in `tools/sanitize-rules.txt`
and checked by `tools/sanitize-verify.py`; the rules file describes what it replaces by kind and
shape only.

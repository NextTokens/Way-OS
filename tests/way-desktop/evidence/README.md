# Screenshots: evidence of a test run

The pictures in `debian13/` are screenshots of a **test guest**: a virtual machine that the suite
in `tests/way-desktop/` boots under QEMU on the project's kernel and judges from outside. They
show the desktop, the Ask Bar and the consent dialog in the order the desktop suite walks them,
from a passing run. `debian13/outside-judge.json` beside them is that run's verdict file.

The guest is built on *Debian* 13 user space (`docs/interfaces/way-instance.md`, "Bases"), from
the archive snapshot 20261118T000000Z, with the WayLinux look put on the distributor's desktop by
`tools/instance/payloads/brand-overlay.sh`. Names of the desktop components it runs (GNOME Shell 48
and the applications in its dash) can appear in the pictures; those names and icons belong to
their owners. They are shown only because the test guest uses that software; no endorsement of
this project by their owners, or of their products by this project, is implied.

## Where the pictures come from

All ten pictures and the verdict file come from one run of `sh tests/way-desktop/run.sh` (PASS) on
2026-11-29, at main `f53f527d`, on the instance kernel built from `kernel/series` (release
7.3.4-way+), on a desktop layer made the same day by the tree's own payload
(`tools/instance/payloads/desktop`). The guest's clock is in the top bar. The run's outside judge
saw an early APPROVE attempt at 204 ms, rejected, and exactly one later approval and one restart.

- `01-desktop.png` and `04-ask-closed.png` are the same picture: Debian's GNOME Shell 48 starts
  the session in the Overview (`docs/interfaces/way-desktop.md`), and closing the Ask Bar with
  Escape restores it pixel for pixel.
- `09-armed-confirmation.png` is taken right after the harness types the noun
  (`tests/way-desktop/drive.py`), before the dialog has drawn it all: the field shows `restar` and
  the line under it still holds the refusal of the wrong noun before it. The approval that follows
  is judged by its outcome (one restart), not by this picture.
  It was compressed again without loss (the same pixels), because its compressed bytes happened
  to read as a mail address to `tools/publish-check.sh`; the other pictures are as the run saved
  them.
- `10-approved.png` is the plain window the suite opens once the dialog has closed: it holds only
  the line "ORDINARY WINDOW TRYING TO COVER THE CONSENT CARD".

## The approval dialog in these pictures is not the one the installed image serves

`05-early-click.png` to `09-armed-confirmation.png` show the first consent path, a GNOME Shell
dialog ("Allow this agent action?") drawn inside the person's desktop. The desktop suite still walks
that path on its own instance layer. The installed image does not serve that dialog's consent socket
(`docs/interfaces/way-image.md`). There approval goes through the separate consent session of
`docs/interfaces/way-prompt.md`: a card on its own screen that applications cannot draw on, which
also shows the person's private phrase and advice lines (`docs/interfaces/way-sak.md`;
`tests/way-prompt/evidence/debian13/02-prompt-deny.png` shows it). A dialog inside the desktop,
without the phrase, is exactly what that card teaches a person to distrust. These five pictures show
the desktop suite's path, not how approval works on the installed image.

## The earlier base

The pictures this folder held before were taken on the earlier base, Ubuntu 26.04 LTS user space,
which has since left the tree (`docs/interfaces/way-instance.md`, "Bases"). By decision 14
(`docs/DECISIONS.md`) they have left the tip, and they leave the exported history before the source
is published. `outside-judge.json` in this folder is the verdict file of the last passing run on
that base (2026-11-19), kept as a historical result.

The account names on the screens are synthetic accounts of the test guest; no person's data is
shown.

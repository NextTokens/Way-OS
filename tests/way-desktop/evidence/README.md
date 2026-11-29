# Screenshots: evidence of a test run

The pictures in this folder are screenshots of a **test guest**: a virtual machine that the
suite in `tests/way-desktop/` boots under QEMU on the project's kernel and judges from outside.
They show the desktop, the Ask Bar and the consent dialog in the order the desktop suite walks them,
from a passing run. `outside-judge.json` beside them is that run's verdict file.

The guest was built on Ubuntu 26.04 LTS user space, the earlier base, which has since left the
tree (`docs/interfaces/way-instance.md`, "Bases"), from the
archive snapshot 20261118T000000Z, with the WayLinux look put on the distributor's desktop by
`tools/instance/payloads/brand-overlay.sh`. Names of the desktop components it runs can appear in
the pictures; those names belong to their owners. They are shown only because the test guest uses
that software; no endorsement of this project by their owners, or of their products by this
project, is implied.

## Where each picture comes from

- `01-desktop.png` to `09-armed-confirmation.png`: the run of `sh tests/way-desktop/run.sh` (PASS)
  of 2026-11-19, in the preview stack's heavy pass (kernel main 0d3c4405f, release 7.3.4-way+), on
  the stack's own instance desktop layer described above.
- `10-approved.png`: byte for byte the picture of the run of 2026-11-14. The run of 2026-11-19 took
  the same shot and it came out identical: a plain window holding only the line "ORDINARY WINDOW
  TRYING TO COVER THE CONSENT CARD", with nothing of the desktop in it.
- `outside-judge.json`: the verdict of the run of 2026-11-19.

## The approval dialog in these pictures is not the one the installed image serves

`05-early-click.png` to `09-armed-confirmation.png` show the first consent path, a GNOME Shell
dialog ("Allow this agent action?") drawn inside the person's desktop. The desktop suite still walks
that path on its own instance layer, which is how these pictures were taken on 2026-11-19. The
installed image does not serve that dialog's consent socket (`docs/interfaces/way-image.md`). There
approval goes through the separate consent session of `docs/interfaces/way-prompt.md`: a card on its
own screen that applications cannot draw on, which also shows the person's private phrase and advice
lines (`docs/interfaces/way-sak.md`; `tests/way-image/evidence/05-consent.png` shows it). A dialog
inside the desktop, without the phrase, is exactly what that card teaches a person to distrust.
These five pictures show the desktop suite's path, not how approval works on the installed image.

The account names on the screens are synthetic accounts of the test guest; no person's
data is shown.

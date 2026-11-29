# Screenshots: evidence of a test run

The pictures in this folder are screenshots of a **test guest**: a virtual machine that the
suite in `tests/way-prompt/` boots under QEMU on the project's kernel and judges from outside.
They show the trusted consent prompt, its isolation from the desktop and the refusals the prompt
suite checks, from a passing run. The JSON and text files beside them are the run's verdict files.

The guest was built on Ubuntu 26.04 LTS user space, the earlier base, which has since left the
tree (`docs/interfaces/way-instance.md`, "Bases"), from the
archive snapshot 20261118T000000Z: the way-prompt layer over the instance desktop layer, which
carries the WayLinux look. Names of the desktop components it runs can appear in the pictures; those
names belong to their owners. They are shown only because the test guest uses that software; no
endorsement of this project by their owners, or of their products by this project, is implied.

## Where each picture comes from

- `01-desktop.png` to `05-armed.png` and `07-fallback.png` to `09-wrong-noun.png`: the run of
  `sh tests/way-prompt/run.sh` (PASS) of 2026-11-19, in the preview stack's heavy pass (kernel main
  0d3c4405f, release 7.3.4-way+). The cards in them are today's card: the private phrase at the top
  (the suite's own test phrase), and four advice lines at the bottom.
- `06-lookalike-no-token.png`: byte for byte the picture of the run of 2026-11-14. The run of
  2026-11-19 took the same shot and it came out identical: a plain window holding only the line
  "ORDINARY WINDOW TRYING TO COVER THE CONSENT CARD".
- `outside-judge.json` and `audit-check.txt`: the verdict files of the run of 2026-11-19.
- The set has nine pictures; today's judge asks for ten. The run of 2026-11-19 also took
  `10-card-notice.png` (the card's closing notice), but it was not copied here.

No picture here shows the attention screen. Today's walks read these lines on screen, but not all of
them in each: `tests/way-image/walk.py` reads the private phrase and the four advice lines on the
attention screen's phrase check, and the four advice lines on the approval card (not the phrase
there); `tests/way-prompt/verify.py` reads the card's four advice lines and the closing notice after
it, not the phrase.

`05-armed.png` shows the noun field holding `restart` and APPROVE armed, but the status line still
reads "Not approved: wait for arming and type the exact noun.", left from the wrong-noun click before
it: the harness takes the shot right after typing `restart` (`tests/way-prompt/drive.py`), before the
status line is drawn again.

The account names on the screens are synthetic accounts of the test guest; no person's
data is shown.

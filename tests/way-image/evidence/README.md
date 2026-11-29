# Screenshots: evidence of a test run

The pictures in this folder are screenshots of a **test guest**: a virtual machine that the
suite in `tests/way-image/` boots under QEMU on the project's kernel and judges from outside.
They show the installed test image's login, desktop, terminal, Ask Bar, consent card and power-off
dialog, from the outside walk. `result.json` beside them is that walk's verdict.

The image was built on Ubuntu 26.04 LTS user space, the earlier base, which has since left the
tree (`docs/interfaces/way-image.md`), from the
archive snapshot 20261118T000000Z, with the distributor's theme packages removed and the WayLinux
look installed: login logo, wallpaper, Adwaita. Names of the desktop components it runs can appear
in the pictures; those names belong to their owners. They are shown only because the test image
uses that software; no endorsement of this project by their owners, or of their products by this
project, is implied.

## Where the pictures come from

All eight pictures (`01-login.png` to `08-power-dialog.png`) were taken on 2026-11-19 in the preview
stack's heavy pass, from the standard image built twice byte-identical (kernel main 0d3c4405f,
release 7.3.4-way+). The commit hashes in `result.json` (`stack_tip` and the image's tip) are the
preview stack's hashes from before it was rebased onto main.

`05-consent.png` and `06-armed.png` show the approval card of today's image: the private phrase at
the top ("Your private phrase: ...", the walk's own throwaway phrase), the card, and the four advice
lines at the bottom. No picture here shows the attention screen. Today's walks read these lines on
screen, but not all of them in each: `tests/way-image/walk.py` reads the private phrase and the four
advice lines on the attention screen's phrase check, and the four advice lines on the approval card
(not the phrase there); `tests/way-prompt/verify.py` reads the card's four advice lines and the
closing notice after it, not the phrase.

## The walk's verdict: FAIL, on one check alone

In the active session the owner's password was accepted and pkexec ran the AI setup helper, which
stopped at once with "audit refused provider change": started from the owner's session, the helper
has no right to write its kernel audit record. Everything else in the three boots passed (first
boot, returning boot, AI turned off), including the refusal of the helper from the serial login and
the empty key folder on the disk. The pictures are of the steps that passed.

The account names on the screens are synthetic accounts of the test guest; no person's
data is shown.

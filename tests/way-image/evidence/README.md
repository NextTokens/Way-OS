# Screenshots: evidence of a test run

The pictures in `debian13/` are screenshots of a **test guest**: a virtual machine that the suite
in `tests/way-image/` boots under QEMU on the project's kernel and judges from outside. They show
the installed test image's login, desktop, terminal, Ask Bar, consent card and power-off dialog,
from the outside walk. `debian13/result.json` beside them is that walk's verdict.

The image is built on *Debian* 13 user space (`docs/interfaces/way-image.md`, "The Debian base"),
from the archive snapshot 20261118T000000Z, with the brand's packages in place of *Debian*'s
artwork and identity (`brand/README.md`): the WayLinux login logo and wallpaper. Names of the
desktop components it runs can appear in the pictures; those names belong to their owners. They
are shown only because the test image uses that software; no endorsement of this project by their
owners, or of their products by this project, is implied.

## Where the pictures come from

All eight pictures (`01-login.png` to `08-power-dialog.png`) and `result.json` come from one walk
of `sh tests/way-image/run.sh` (PASS, 164 s: first boot, returning boot, AI and agents turned off)
on 2026-11-29, at main `f53f527d`, of the standard image built that day by `sh image/build.sh` on
the image kernel built from `kernel/series` (release 7.3.4-way+). They are the walk's pictures of
those names, copied unchanged but for one: `03-terminal.png` was compressed again without
loss (the same pixels), because its compressed bytes happened to read as a temporary file's
name to the check of run names. The walk takes more pictures, which stay in its run folder.

- `02-desktop.png` and `07-approved.png` are the same picture: the desktop before the Ask Bar
  opened, and again once the approval card has closed.
- `04-ask.png` shows the Ask Bar of an image where no AI provider is set: "AI not configured".
- `05-consent.png` and `06-armed.png` show the approval card of today's image: the private phrase
  at the top ("Your private phrase: ...", the walk's own throwaway phrase), the card, and the four
  advice lines at the bottom. In `06-armed.png` the noun is typed and APPROVE is armed; the line
  under the buttons still holds the refusal of a wrong noun the walk tried before it.
- The login screen, the terminal title and the prompt show only the test guest's own synthetic
  names: the account `wayuser`, the guest host name `waylinux` and, in `03-terminal.png`, the
  path of a file in that account's home folder in the guest (`terminal-witness`, which the walk
  writes and reads back). No name, path or other data of the development machine or of any
  person is shown.

## The first-boot setup screen

`09-first-boot-setup.png` comes from a later walk, `WL_IMAGE_SETUP_SCREEN=1 sh tests/way-image/run.sh`
(PASS, 181 s: first boot answered on the VM's screen with keys alone, returning boot, and a second
installed copy answered on the serial console with AI and agents turned off), on 2026-11-30, at main
`90a4831f`, of the standard image built that day from that commit on the image kernel built from
`kernel/series`. It is the walk's picture `setup-03-done.png`, copied unchanged: the setup screen
(`docs/interfaces/way-image.md`, "The setup screen") after the walk typed the owner's password twice
(masked; the walk's own throwaway password), chose Yes, Yes and No, and pressed Finish setup. It is
the screen's last frame: the root setup program stopped the screen right after taking the answers,
so the presenter's closing message was not drawn. It shows only the synthetic account name
`wayuser`.

No picture here shows the attention screen. Today's walks read these lines on screen, but not all of
them in each: `tests/way-image/walk.py` reads the private phrase and the four advice lines on the
attention screen's phrase check, and the four advice lines on the approval card (not the phrase
there); `tests/way-prompt/verify.py` reads the card's four advice lines and the closing notice after
it, not the phrase.

## The earlier base

The pictures this folder held before were taken on the earlier base, Ubuntu 26.04 LTS user space,
which has since left the tree (`docs/interfaces/way-instance.md`, "Bases"). By decision 14
(`docs/DECISIONS.md`) they have left the tip, and they leave the exported history before the source
is published. `result.json` in this folder is the verdict of that walk (2026-11-19), kept as a
historical result: FAIL on one check alone. In the active session the owner's password was accepted
and pkexec ran the AI setup helper, which stopped at once with "audit refused provider change":
started from the owner's session, the helper had no right to write its kernel audit record.
Everything else in the three boots passed.

The account names on the screens are synthetic accounts of the test guest; no person's data is
shown.

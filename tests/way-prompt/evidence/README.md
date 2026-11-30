# Screenshots: evidence of a test run

The pictures in `debian13/` are screenshots of a **test guest**: a virtual machine that the suite
in `tests/way-prompt/` boots under QEMU on the project's kernel and judges from outside. They show
the trusted consent prompt, its isolation from the desktop and the refusals the prompt suite
checks, from a passing run. The JSON and text files beside them are the run's verdict files.

The guest is built on *Debian* 13 user space (`docs/interfaces/way-instance.md`, "Bases"), from
the archive snapshot 20261118T000000Z: the way-prompt layer over the instance desktop layer, which
carries the WayLinux look. Names of the desktop components it runs can appear in the pictures;
those names belong to their owners. They are shown only because the test guest uses that software;
no endorsement of this project by their owners, or of their products by this project, is implied.

## Where the pictures come from

All ten pictures (`01-desktop.png` to `10-card-notice.png`) and the verdict files
(`outside-judge.json`, `audit-check.txt`) come from one run of `sh tests/way-prompt/run.sh` (PASS)
on 2026-11-29, at main `f53f527d`, on the instance kernel built from `kernel/series` (release
7.3.4-way+), on way-prompt layers made the same day by the tree's own payloads
(`tools/instance/payloads/way-prompt-prepare`, `tests/way-prompt/provision-layer.sh`). The cards
in them show the private phrase at the top (the suite's own throwaway test phrase, not a person's)
and four advice lines at the bottom. They predate the card's requester identity, its state and
deadline row, its request-data panel and the state line under the closing notice
(`docs/interfaces/way-prompt.md`, "Processes and authority"): today's card adds those, and the
suite's next passing run replaces these pictures.

- `01-desktop.png`, `03-restored.png` and `07-fallback.png` show the desktop; `01` and `03` are the
  same picture, and `07` differs from them only in the clock.
- `05-armed.png` shows the noun field holding `restart` and APPROVE armed, but the line under the
  buttons still reads "Not approved: wait for arming and type the exact noun.", left from the
  wrong-noun click before it: the harness takes the shot right after typing `restart`
  (`tests/way-prompt/drive.py`), before that line is drawn again.
- `06-lookalike-no-token.png` is the plain window holding only the line "ORDINARY WINDOW TRYING TO
  COVER THE CONSENT CARD".
- `10-card-notice.png` is the card's closing notice.

No picture here shows the attention screen. Today's walks read these lines on screen, but not all of
them in each: `tests/way-image/walk.py` reads the private phrase and the four advice lines on the
attention screen's phrase check, and the four advice lines on the approval card (not the phrase
there); `tests/way-prompt/verify.py` reads the card's four advice lines, its requester identity,
state and deadline lines, and the closing notices with the REFUSED and APPROVED states, not the
phrase. `tests/way-image/walk.py` reads the identity, state and deadline lines and both closing
states on the installed image too.

## The earlier base

The pictures this folder held before were taken on the earlier base, Ubuntu 26.04 LTS user space,
which has since left the tree (`docs/interfaces/way-instance.md`, "Bases"). By decision 14
(`docs/DECISIONS.md`) they have left the tip, and they leave the exported history before the source
is published. `outside-judge.json` and `audit-check.txt` in this folder are the verdict files of
the last passing run on that base (2026-11-19), kept as a historical result.

The account names on the screens are synthetic accounts of the test guest; no person's data is
shown.

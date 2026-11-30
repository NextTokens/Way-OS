# Screenshots: evidence of a test run

The pictures in `debian13/` are screenshots of a **test guest**: a virtual machine that the suite
in `tests/way-desktop/` boots under QEMU on the project's kernel and judges from outside. They
show the desktop and the Ask Bar in the order the desktop suite walks them, from a passing run.
`debian13/outside-judge.json` beside them is that run's verdict file.

The guest is built on *Debian* 13 user space (`docs/interfaces/way-instance.md`, "Bases"), from
the archive snapshot 20261118T000000Z, with the WayLinux look put on the distributor's desktop by
`tools/instance/payloads/brand-overlay.sh`. Names of the desktop components it runs (GNOME Shell 48
and the applications in its dash) can appear in the pictures; those names and icons belong to
their owners. They are shown only because the test guest uses that software; no endorsement of
this project by their owners, or of their products by this project, is implied.

## Where the pictures come from

The four pictures and the verdict file come from one run of `sh tests/way-desktop/run.sh` (PASS)
on 2026-11-29, at main `f53f527d`, on the instance kernel built from `kernel/series` (release
7.3.4-way+), on a desktop layer made the same day by the tree's own payload
(`tools/instance/payloads/desktop`). The guest's clock is in the top bar.

- `01-desktop.png` and `04-ask-closed.png` are the same picture: Debian's GNOME Shell 48 starts
  the session in the Overview (`docs/interfaces/way-desktop.md`), and closing the Ask Bar with
  Escape restores it pixel for pixel.

## The retired desktop approval dialog

That run also walked the first consent path, a GNOME Shell dialog ("Allow this agent action?")
drawn inside the person's desktop, and its verdict file still counts that path (ten pictures, an
early APPROVE attempt, one approval). The dialog, its presenter and their pictures have left the
tree: approval goes only through the separate consent session of `docs/interfaces/way-prompt.md`,
a card on its own screen that applications cannot draw on, which shows the person's private phrase
and the requester's kernel identity. The desktop suite now walks the Ask Bar and checks that no
desktop approval endpoint is provisioned; its next passing run writes a verdict of four pictures.
An installed image that names the old dialog's program, unit or socket is refused
(`image/packages/shipguard.py`).

## The earlier base

The pictures this folder held before were taken on the earlier base, Ubuntu 26.04 LTS user space,
which has since left the tree (`docs/interfaces/way-instance.md`, "Bases"). By decision 14
(`docs/DECISIONS.md`) they have left the tip, and they leave the exported history before the source
is published. `outside-judge.json` in this folder is the verdict file of the last passing run on
that base (2026-11-19), kept as a historical result.

The account names on the screens are synthetic accounts of the test guest; no person's data is
shown.

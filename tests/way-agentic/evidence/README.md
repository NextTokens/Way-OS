# Screenshots: evidence of a test run

`debian13/action-card.png` is a screenshot of a **test guest**: the installed agentic image, which
the walk of `tests/way-agentic/image.sh` boots under QEMU on the project's kernel and judges from
outside. It shows the consent card that the exact request typed into the installed Ask Bar raised,
in the card's own session, before the noun is typed (APPROVE still waiting). Beside it are the
verdict records of that run: `debian13/walk-result.json`, the image walk's verdict file as the walk
wrote it, and `debian13/action-result.txt`, the closing PASS line the Ask Bar action step printed
(it writes no file of its own), copied from the run's log. `result.json` beside this README is a
verdict file of the earlier base (below).

The image is built on *Debian* 13 user space (`docs/interfaces/way-image.md`, "The Debian base").
The card is this project's own drawing; no distribution artwork is on it. The private phrase at the
top is the walk's own throwaway phrase, not a person's.
What branding a published image may carry is an open item of the road to the first release
(`docs/ROADMAP.md`, "The brand, and compliance with the base distribution's policy").

## Where the picture comes from

It was taken on 2026-11-26 in the clean re-proof of the Debian migration, at main `514897f7`, by
`sh tests/way-agentic/image.sh`: the image walk before the action step passed its enabled,
returning and disabled boots (`debian13/walk-result.json`), and the action step passed
(`debian13/action-result.txt`). It is the picture that walk
calls `01-action-card`, copied unchanged. It was not taken again on a later main: between
`514897f7` and `f53f527d` nothing under `desktop/` (the card's code) or `services/agentic/`
changed, and the same card, with the same lines, is in the prompt suite's pictures of 2026-11-29
(`tests/way-prompt/evidence/debian13/02-prompt-deny.png`).

The card a person sees today shows their private phrase at the top ("Your private phrase: ...")
and four advice lines at the bottom. No picture here shows the attention screen. Today's walks read
these lines on screen, but not all of them in each: `tests/way-image/walk.py` reads the private
phrase and the four advice lines on the attention screen's phrase check, and the four advice lines
on the approval card (not the phrase there); `tests/way-prompt/verify.py` reads the card's four
advice lines and the closing notice after it, not the phrase.

## The earlier base

The picture this folder held before (`consent.png`, the card of a build of 2026-11-14, from before
the private phrase existed) was taken on the earlier base, Ubuntu 26.04 LTS user space, which has
since left the tree (`docs/interfaces/way-instance.md`, "Bases"). By decision 14
(`docs/DECISIONS.md`) it has left the tip, and it leaves the exported history before the source is
published. `result.json` is the validation record of that earlier run, kept as a historical result.

# Screenshots: evidence of a test run

The pictures in this folder are screenshots of a **test guest**: a virtual machine that the
suite in `tests/way-agentic/` boots under QEMU on the project's kernel and judges from outside.
They show the consent card an agent's action raised, from a passing run of the agentic suite. The JSON and text files beside them are the run's verdict files.

The guest was built on Ubuntu 26.04 LTS user space, the earlier base, which has since left the
tree (`docs/interfaces/way-instance.md`, "Bases"), so the distribution's logo and artwork and the
names of the distribution and of its desktop components can appear in the pictures. Those names,
logos and artwork belong to their owners. They are shown only because the test guest uses that
software; no endorsement of this project by their owners, or of their products by this project,
is implied. What branding a published image may carry is an open item of the road to the first
release (`docs/ROADMAP.md`, "The brand, and compliance with the base distribution's policy").

## These pictures are from an earlier build

All the pictures in this folder were taken on 2026-11-14, from a build made **before the
private phrase existed**. `consent.png` shows the approval card of that build, without the phrase line and the
advice lines. The card a person sees today (`desktop/prompt/card.js`)
also shows their private phrase at the top ("Your private phrase: ...") and four advice lines
at the bottom, and a card without the phrase is exactly what that card teaches a person to
distrust. No picture here shows the attention screen. The pictures will be regenerated from
the current image; until then, read them as a record of that earlier build, not as the
system of today. Today's walks read these lines on screen, but not all of them in each:
`tests/way-image/walk.py` reads the private phrase and the four advice lines on the attention
screen's phrase check, and the four advice lines on the approval card (not the phrase there);
`tests/way-prompt/verify.py` reads the card's four advice lines and the closing notice after it,
not the phrase.

The account names on the screens are synthetic accounts of the test guest; no person's
data is shown.

# Screenshots: evidence of a test run

The pictures in this folder are screenshots of a **test guest**: a virtual machine that the
suite in `tests/way-desktop/` boots under QEMU on the project's kernel and judges from outside.
They show the desktop, the Ask Bar and the consent dialog in the order the desktop suite walks them, from a passing run. The JSON and text files beside them are the run's verdict files.

The guest is built on Ubuntu 26.04 LTS user space (`docs/interfaces/way-instance.md`), so
the distribution's logo and artwork and the names of the distribution and of its desktop
components can appear in the pictures. Those names, logos and artwork belong
to their owners. They are shown only because the test guest uses that software; no
endorsement of this project by their owners, or of their products by this project, is
implied. What branding a published image may carry is an open item of the road to the first
release (`docs/ROADMAP.md`, "Branding of the derived image").

## Historical: the approval dialog in these pictures is no longer served

All the pictures in this folder were taken on 2026-11-14, from a build made before the private
phrase existed. `05-early-click.png` to `09-armed-confirmation.png` show the first consent
path, a GNOME Shell dialog ("Allow this agent action?") drawn inside the person's desktop. The
installed image no longer serves that dialog's consent socket
(`docs/interfaces/way-image.md`). It was replaced by the separate consent session of
`docs/interfaces/way-prompt.md`: a card on its own screen that applications cannot draw on,
which today also shows the person's private phrase and advice lines
(`docs/interfaces/way-sak.md`). A dialog inside the desktop, without the phrase, is exactly
what that card teaches a person to distrust. These five pictures are a historical record of
the first path, not evidence of how approval works today. The other pictures (desktop, Ask Bar)
are from the same run.

The account names on the screens are synthetic accounts of the test guest; no person's
data is shown.

# WayLinux brand

The WayLinux name, mark and artwork, and the files they put into an image. **Every choice here is
PROPOSED** (the release plan's brand investigation, section 4): the owner accepts or corrects
them, and a correction is a change to `brand.conf` or to one drawing, then a rebuild. "WayLinux"
itself is the project's working name, not its settled public name (decision 13 of
`../docs/DECISIONS.md`); the owner's target for the public name is "Way-OS", and the name search
has not been done yet.

## Terms (NOT SETTLED; the proposal is investigation 4.6 option 2, awaiting the owner)

- The brand's own artwork and marks (`src/*.svg.in` and everything rendered from them: logo,
  wordmark, wallpaper, the splash's picture), the choices in `brand.conf`, and the packages'
  statement of their terms carry one placeholder identifier, `LicenseRef-waylinux-brand-proposed`. Its text
  (`../LICENSES/other/LicenseRef-waylinux-brand-proposed`): the terms are not settled; proposed, not yet confirmed by the owner,
  are CC BY-SA 4.0 for the wallpaper and decorative artwork, and the logo and wordmark reserved,
  usable under the project's trademark policy (`../docs/TRADEMARKS.md`, a draft); until the owner
  confirms, all rights are reserved.
- The scripts (`brand.py`, `svg.py`, `marker.py`, and the splash script
  `plymouth/waylinux.script.in`) are code: GPL-3.0-or-later like the rest of the project's code
  outside the kernel.

## What is here

| File | What |
|---|---|
| `brand.conf` | The one place for every choice: name forms, version, addresses, palette, accent, wallpaper stops, host name. `WL_HOME_URL` in the build environment overrides `HOME_URL`. |
| `src/logo.svg.in` | The mark, concept A "Gatepath": two Cobalt gate posts and a Lumen waypoint whose path runs through the gate. Original geometry (rounded rectangles, a circle); nothing taken from another mark. Legible at 16 px (the rendered 16 px icon keeps both posts and the waypoint apart). |
| `src/wordmark.svg.in` | The mark and the name. The letters are drawn here as monoline strokes (not set in a font), so no font ships and no font licence applies. Two inks: Lumen/Paper on dark grounds, Cobalt/Night on light ones. |
| `src/wallpaper.svg.in` | Diagonal gradient to Cobalt with a faint route and a waypoint; dark (Night) and light (Paper) variants; no logo. It is also the walks' desktop marker (`marker.py`). |
| `plymouth/waylinux.script.in` | The boot splash: Night ground, the mark centred, a Lumen progress line, Paper text. |
| `brand.py` | Fills the drawings from `brand.conf`, renders the PNG sizes, writes the identity files, and builds the two packages below. |
| `svg.py` | A small deterministic renderer for the SVG subset the drawings use (Pillow), so the build needs no SVG tool. |
| `marker.py` | The desktop marker the walk detectors use: the wallpaper as GNOME shows it at the walk's screen size. |

Tests: `sh tests/way-brand/run.sh` (host only): one copy of each choice, the renders (the 16 px
mark keeps its posts and waypoint apart), identity values, reproducible packages, the walk
detectors on new pictures and `image/brand-check.py` on stand-in disks.

`@NAME@` tokens in the drawings are filled from `brand.conf`; the filled SVG is valid SVG that any
viewer and the desktop's own loader show.

## What an image gets

This section describes the packages as built for the old-base preview (Ubuntu 26.04 LTS user space,
"the distributor" below); the published system is to be built from Debian 13 (decision 10), and
nothing in this tree builds them for that base yet.

Two packages, built on the build machine by `brand.py stage` (owned by root, every time at
`SOURCE_DATE_EPOCH`), installed in the builder guest by the image's package step with the package
list (`image/packages/own.list`, one solver run) and finished by `image/brand.sh`:

- **`waylinux-brand`**: the mark as `waylinux-logo` in the `hicolor` sizes 16 to 512 and
  scalable, `waylinux-logo-text` and `waylinux-logo-text-dark` (the wordmark; GNOME's About page
  and the login screen read these), the same files in `/usr/share/pixmaps`, the two wallpapers
  (3840x2160, rendered from SVG at build time) in `/usr/share/backgrounds/waylinux/`, their
  GNOME background entry, the Plymouth theme `waylinux` (made the default), and the GSettings
  overrides `90_waylinux-brand.gschema.override` (wallpaper, lock screen, accent, Adwaita, login
  logo, no overview at start-up, neutral favourites and key server). It conflicts with and
  replaces the distributor's wallpaper, settings and text-splash packages; it *provides* the
  wallpaper package's name because the distributor's `gnome-shell` depends on that name.
- **`waylinux-base-files`**: the identity files (`os-release`, `lsb-release`, `issue`,
  `issue.net`, `legal`, the message-of-the-day header and help text). It diverts the
  distributor's copies (`dpkg-divert --rename` to `*.distrib`), so a later upgrade of
  `base-files` writes beside them and never over them, and it keeps the distributor's logos out
  of the image (`path-exclude`). Rebuilding `base-files` itself from source (the investigation's
  first choice) would mean fetching and building third-party source, which needs the owner's
  approval; the diversion gives the same result without it.

## What waits for the owner

The logo concept and palette (A and the palette are built), the asset terms above, the project's
home address (`HOME_URL`; today the repository's planned public address, where nothing is
published yet), the attribution wording in `/etc/legal`, and whether to keep `UBUNTU_CODENAME`
(kept, not shown). See the investigation's section 6.

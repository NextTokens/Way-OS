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

Two packages, made for one base at a time by `brand.py [--base ubuntu|debian] stage` (the tree's
base selector; `ubuntu`, the earlier base, when none is given). They are built on the build
machine with its `dpkg-deb`, owned by root, every time at `SOURCE_DATE_EPOCH`, so two stagings of
one commit give the same bytes. Which base's packages an image build installs is the image
build's choice (`image/build.sh`); on the earlier base they are installed in the builder guest by
the image's package step with the package list (`image/packages/own.list`, one solver run) and
finished by `image/brand.sh`.

On both bases:

- **`waylinux-brand`**: the mark as `waylinux-logo` in the `hicolor` sizes 16 to 512 and
  scalable, `waylinux-logo-text` and `waylinux-logo-text-dark` (the wordmark; GNOME's About page
  and the login screen read these), the same files in `/usr/share/pixmaps`, the two wallpapers
  (3840x2160, rendered from SVG at build time) in `/usr/share/backgrounds/waylinux/`, their
  GNOME background entry, and the GSettings overrides `90_waylinux-brand.gschema.override`
  (wallpaper, lock screen, accent, Adwaita, login logo, neutral favourites and key server).
- **`waylinux-base-files`**: the identity files. It diverts the base's copies to `*.distrib`,
  so a later upgrade of `base-files` writes beside them and never over them. Rebuilding `base-files` itself from source (the investigation's first
  choice) would mean fetching and building third-party source, which needs the owner's
  approval; the diversion gives the same result without it.

What differs per base (`BASES` in `brand.py`):

| | Ubuntu 26.04 LTS (the earlier base) | *Debian* 13 |
|---|---|---|
| `waylinux-brand` replaces (conflicts with, replaces) | the distributor's wallpaper, settings and text-splash packages | `desktop-base`, the package of *Debian*'s artwork (wallpaper, lock and login backgrounds, the loader's background, vendor logos) |
| ... and provides | the wallpaper package's name (the distributor's `gnome-shell` depends on it) and `plymouth-theme` | `desktop-base` (*Debian*'s `gnome-control-center` depends on that name) |
| alternative registered by its `postinst`, removed by its `prerm` | `default.plymouth`: the Plymouth theme `waylinux` | `vendor-logos`: `/usr/share/images/vendor-logos` points at the brand's folder `/usr/share/waylinux/vendor-logos`, which holds the mark and the wordmark under the file names *Debian*'s packages read there (the login screen's logo among them) |
| boot splash | the Plymouth theme `waylinux` | none |
| settings override | also no overview at start-up (`start-in-overview`, a key of that base's shell) | without that key (GNOME 48's shell has none) |
| how they are diverted | `dpkg-divert --rename`: the package ships the files at their own paths | without rename (`divert_copy()` in `brand.py`): the package ships them at a private path (`/usr/share/waylinux-base-files/live/`); its preinst copies each live original aside and adds the diversion, its postinst puts our copy over the live file atomically, its prerm puts the original back atomically before the diversion is removed. No live file is ever absent, during an install, an upgrade, a removal, or after one that failed. A diversion whose saved original is lost (a damaged system) is never acted on: each step refuses, keeps it, and names the repair (`apt-get install --reinstall base-files`; for `/etc/issue` and `/etc/issue.net`, configuration files of `base-files`, with `-o Dpkg::Options::=--force-confmiss`) |
| identity files diverted and written | `os-release`, `lsb-release`, `issue`, `issue.net`, `legal`, the message-of-the-day header and help text | `os-release`, `issue`, `issue.net`, `motd`, and dpkg's `origins/default`, which points at the project's own vendor record `/etc/dpkg/origins/waylinux` (`Vendor`, `Vendor-URL` and `Bugs` from `brand.conf`, `Parent: Debian`) |
| `os-release` | `ID_LIKE="ubuntu debian"`, `UBUNTU_CODENAME` | `ID_LIKE=debian`, no codename key |
| attribution | `/etc/legal` | `/etc/motd`: "WayLinux is not affiliated with or endorsed by Debian. Debian is a registered trademark owned by Software in the Public Interest, Inc." (the disclaimer and the notice of *Debian*'s trademark policy) |
| dpkg `path-exclude` | the distributor's logos from `base-files`, its dock panel and session mode | none |

Every address in the identity files (`os-release`, the vendor record) is the project's own, from
`brand.conf`; where an image names *Debian*, the word stands on its own, never joined or hyphenated
to another word, and the not-affiliated sentence is beside it. This project is not affiliated with
*Debian*, and *Debian* does not endorse it; *Debian* is a registered trademark owned by Software in
the Public Interest, Inc.

## What the build-time check does not see (limits)

`image/brand-check.py --base debian` judges names, paths, package records and settings; it does
not prove what a screen shows:

- It does not look at a picture's content: a picture of the base's artwork copied under one of
  the brand's paths, or a loader background left under `/boot/grub`, passes it.
- Of compiled resources it reads only the settings (the compiled schemas and the dconf databases
  of the user's and the login screen's profiles); GResource bundles, icon caches and message
  catalogs are not opened.
- An existing user's account picture (AccountsService, `~/.face`) is outside it; only the
  new-user template `/etc/skel/.face*` is checked.
- Its deny rules for every wallpaper folder (`/usr/share/wallpapers/*`) and every Plymouth theme
  (`/usr/share/plymouth/themes/*`) are broader than their purpose: they also refuse artwork that
  is not the base's; the slice that adds the brand's own splash narrows them.

The walk of a built image looks at the screens themselves (the desktop, the lock screen, the login
screen's logo) and must.

## What waits for the owner

The logo concept and palette (A and the palette are built), the asset terms above, the project's
home address (`HOME_URL`; today the repository's planned public address, where nothing is
published yet; the vendor record's `Vendor-URL` and `Bugs` follow it), the attribution wording in
`/etc/legal` and `/etc/motd`, and whether to keep `UBUNTU_CODENAME` (kept, not shown). See the investigation's section 6.

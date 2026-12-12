# WayOS artwork and system identity

The operating system displays **WayOS**. The repository and package identifiers use
`waylinux`. The name in Settings, the terminal login banner and the system vendor
come from [brand.conf](brand.conf). The current symbol and palette are design choices
that can be replaced independently of the OS name.

`VERSION_ID` supplies the guest version and the two Debian package versions.
The image builder supplies a separate Git revision as `BUILD_ID`.
[Preview versions and changes](../CHANGELOG.md)

## Replacing the logo

Start with a square symbol as an editable SVG on a transparent background. If the
lettering is custom, include the horizontal symbol-and-**WayOS** version with its
letters converted to outlines. A light and a dark background preview help check
contrast. The package generates the individual icon sizes.

The artwork lives in [logo.svg.in](src/logo.svg.in) and [wordmark.svg.in](src/wordmark.svg.in).
Update the symbol in both drawings, then rebuild `waylinux-brand`. The package
renders icons from 16 through 512 pixels and places the horizontal artwork where
GNOME Settings and the login screen read it. Check the small icon and both
backgrounds in the VM. The wallpaper has its own drawing. Existing test disks
pick up a new design when their installed brand package is updated.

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

Two packages, made for the Debian base by `brand.py --base debian stage` (the tree's base
selector; there is no default, and `--base ubuntu`, the retired earlier base, is refused). They
are built with `dpkg-deb`, owned by root, every time at `SOURCE_DATE_EPOCH`, so two stagings of
one commit give the same bytes. The image build (`image/build.sh`) stages the brand's sources
for the Debian builder guest, which builds both packages there with Debian's own `python3` and
`dpkg-deb` from the archive snapshot and installs them in its target root
(`image/debian/brand.sh`).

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

What the packages are on the base (`BASES` in `brand.py`):

| | *Debian* 13 |
|---|---|
| `waylinux-brand` replaces (conflicts with, replaces) | `desktop-base`, the package of *Debian*'s artwork (wallpaper, lock and login backgrounds, the loader's background, vendor logos) |
| ... and provides | `desktop-base` (*Debian*'s `gnome-control-center` depends on that name) |
| alternative registered by its `postinst`, removed by its `prerm` | `vendor-logos`: `/usr/share/images/vendor-logos` points at the brand's folder `/usr/share/waylinux/vendor-logos`, which holds the mark and the wordmark under the file names *Debian*'s packages read there (the login screen's logo among them) |
| boot splash | none |
| settings override | no `start-in-overview` key (GNOME 48's shell has none) |
| how they are diverted | without rename (`divert_copy()` in `brand.py`): the package ships them at a private path (`/usr/share/waylinux-base-files/live/`); its preinst copies each live original aside and adds the diversion, its postinst puts our copy over the live file atomically, its prerm puts the original back atomically before the diversion is removed. No live file is ever absent, during an install, an upgrade, a removal, or after one that failed. A diversion whose saved original is lost (a damaged system) is never acted on: each step refuses, keeps it, and names the repair (`apt-get install --reinstall base-files`; for `/etc/issue` and `/etc/issue.net`, configuration files of `base-files`, with `-o Dpkg::Options::=--force-confmiss`) |
| identity files diverted and written | `os-release`, `issue`, `issue.net`, `motd`, and dpkg's `origins/default`, which points at the project's own vendor record `/etc/dpkg/origins/waylinux` (`Vendor`, `Vendor-URL` and `Bugs` from `brand.conf`, `Parent: Debian`) |
| `os-release` | `ID_LIKE=debian`, no codename key |
| attribution | `/etc/motd` identifies the OS by its configured name and includes the Debian trademark and independence notice. |
| dpkg `path-exclude` | none |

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
home address (the default URL in shipped copyright notices redirects to the
[canonical repository](https://github.com/NextTokens/Way-OS); the vendor record's
`Vendor-URL` and `Bugs` follow it), the attribution wording in
`/etc/motd`. See the investigation's section 6.

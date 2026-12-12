# WayOS artwork and system identity

The operating system displays **WayOS**. The repository and package identifiers use
`waylinux`. The name in Settings, the terminal login banner and the system vendor
come from [brand.conf](brand.conf). The owner-supplied signature artwork provides
the logo colors and lettering. The wallpaper palette is configured separately.

`VERSION_ID` supplies the guest version and the two Debian package versions.
The image builder supplies a separate Git revision as `BUILD_ID`.
[Preview versions and changes](../CHANGELOG.md)

## Replacing the logo

Keep the supplied symbol and integrated wordmark together in
[src/signature](src/signature). Their vector outlines, proportions, clear space
and colors define the artwork. Export PNG counterparts from the same design when
updating the source files. The package produces desktop icon sizes from 16 through
512 pixels with transparent padding around the wide symbol.

The olive symbol forms the W in the integrated WayOS lettering. Display the
complete supplied wordmark once wherever the name appears as artwork.

Choose artwork for its actual background. A dark desktop preference does not
change the backgrounds of every screen.

| Surface | Artwork |
|---|---|
| Login | Integrated wordmark with olive W and light lettering on the dark login background. |
| First-boot setup | Integrated wordmark with olive W and light lettering above the setup heading. |
| Desktop icons and Ask Way | Symbol alone, preserving its proportions. Ask Way keeps its descriptive heading. |
| GNOME Settings | Symbol above the native OS description. This Debian build uses one vendor image path in both appearances, so the olive symbol serves both light and dark backgrounds. |
| Trusted attention and consent | Text identifies the screen and its purpose. The private phrase remains the personal recognition cue. |
| Terminal | Plain text for the OS name and version. |

When replacing artwork, rebuild `waylinux-brand` and inspect the installed login,
setup, small icons and Settings in light and dark appearances. Check that the
lettering remains readable on the background of each screen.

## Terms (NOT SETTLED; the proposal is investigation 4.6 option 2, awaiting the owner)

- The brand's own artwork and marks (`src/` and everything rendered from it: logo,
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
| `brand.conf` | Name forms, version, addresses, desktop palette, accent, wallpaper stops and host name. `WL_HOME_URL` in the build environment overrides `HOME_URL`. |
| `src/signature/` | Owner-supplied symbol and integrated wordmark. Lettering is outlined. Light lettering is for dark backgrounds and dark lettering is for light backgrounds. |
| `src/wallpaper.svg.in` | Diagonal gradient to Cobalt with a faint route and a waypoint; dark (Night) and light (Paper) variants; no logo. It is also the walks' desktop marker (`marker.py`). |
| `plymouth/waylinux.script.in` | The boot splash: Night ground, the mark centred, a Lumen progress line, Paper text. |
| `brand.py` | Packages the supplied signature vectors, scales their PNG counterparts, renders the wallpaper, writes identity files, and builds the two packages below. |
| `svg.py` | A small deterministic Pillow renderer for the wallpaper's SVG subset. |
| `marker.py` | The desktop marker the walk detectors use: the wallpaper as GNOME shows it at the walk's screen size. |

Tests: `sh tests/way-brand/run.sh` (host only): identity values, artwork rendering,
reproducible packages, the walk
detectors on new pictures and `image/brand-check.py` on stand-in disks.

Wallpaper template tokens are filled from `brand.conf`. Signature vectors are
copied byte-for-byte from their supplied files.

## What an image gets

Two packages, made for the Debian base by `brand.py --base debian stage` (the tree's base
selector; there is no default, and `--base ubuntu`, the retired earlier base, is refused). They
are built with `dpkg-deb`, owned by root, every time at `SOURCE_DATE_EPOCH`, so two stagings of
one commit give the same bytes. The image build (`image/build.sh`) stages the brand's sources
for the Debian builder guest, which builds both packages there with Debian's own `python3` and
`dpkg-deb` from the archive snapshot and installs them in its target root
(`image/debian/brand.sh`).

- **`waylinux-brand`**: the symbol as `waylinux-logo` in the `hicolor` sizes 16 to 512 and
  scalable, `waylinux-logo-text` and `waylinux-logo-text-dark` (integrated wordmarks for
  light and dark backgrounds), the same files in `/usr/share/pixmaps`, the original
  three vectors in `/usr/share/waylinux/signature`, the symbol at GNOME Settings'
  native vendor-emblem path, the two wallpapers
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

Future artwork changes, the asset terms above, the project's
home address (the default URL in shipped copyright notices redirects to the
[canonical repository](https://github.com/NextTokens/Way-OS); the vendor record's
`Vendor-URL` and `Bugs` follow it), the attribution wording in
`/etc/motd`. See the investigation's section 6.

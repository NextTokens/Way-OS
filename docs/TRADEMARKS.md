# WayLinux trademark policy (DRAFT, PROPOSED)

**Status: proposed, not in force.** This draft follows option 2 of the release plan's brand
investigation (section 4.6). It takes effect only when the project's owner confirms it, and the
name search and any registration are separate decisions. It is not legal advice. "WayLinux" is the
project's working name, not its settled public name (decision 13 of `docs/DECISIONS.md`): the
owner's target for the public name is "Way-OS", formal clearance remains open, and where
this draft says "WayLinux" it means the working name.

## Preliminary name check

On 12 December 2026, Shenzhen Wayos Technology used “WayOS” for networking
products, including router firmware. The proposed name needs review in light of
that existing use. [Company site](https://wayos.com/en) · [Router firmware](https://www.wayos.cn/luyougujian/)

The [earlier WayOS project](https://way-os.com/) describes an operating system
built from scratch. This repository contains a Linux fork with Debian user space.
The observations establish existing use. Public naming and trademark clearance
remain open.

## What the marks are

"WayLinux" (the name) and the WayLinux logo (two gate posts and a waypoint, in `brand/src/`) are
the marks this draft proposes for the project, under its working name. The terms of the artwork *files* are not settled (`LicenseRef-waylinux-brand-proposed`,
`brand/README.md`: proposed, CC BY-SA 4.0 for the wallpaper and decorative artwork, the logo and
wordmark reserved; until the owner confirms, all rights are reserved); whatever licence the files
get covers the files, not the right to present something as WayLinux.

## What you may do without asking

- **Refer to WayLinux factually**: write about it, review it, teach it, say that your software
  runs on or works with WayLinux, link to the project.
- **Redistribute official WayLinux images unmodified**, with the name and logo as they are.
- **Use the name and logo for community and press material** about WayLinux (talks, articles,
  user groups), as long as nobody could take it for the project's own voice or endorsement.
- **Modify WayLinux** under the licences of its code, for yourself or your organisation.

## What needs the project's approval

- **Distributing a modified WayLinux under the WayLinux name or with its logo.** Remove the name
  and logo from a modified image (the brand is one directory and two packages, so this is a
  small change), or ask the project.
- Using the marks in your own product's name, or in a way that suggests the project endorses
  you.
- Using a confusingly similar name or logo.

## Other marks

The test images combine this project's own kernel and programs with *Debian* 13 packages
(decision 10); the old-base test images combined them with Ubuntu packages. The screenshots taken
on those have left the tree (decision 14); the screenshots under `tests/*/evidence/debian13/` were
taken on the *Debian* test guests and images. On the *Debian* images the brand's packages take
the place of *Debian*'s artwork and identity ([../brand/README.md](../brand/README.md)):
`waylinux-brand` replaces `desktop-base` (*Debian*'s wallpaper, lock and login backgrounds, the
loader's background and vendor logos) and points the `vendor-logos` alternative at the WayLinux
mark, and `waylinux-base-files` writes `os-release`, `issue`, `issue.net`, `motd` and dpkg's vendor
record. The build-time brand check (`image/brand-check.py --base debian`) judges names, paths,
package records and settings, not what a picture shows. Ubuntu is a registered trademark of Canonical Ltd.; WayLinux is not affiliated with or
endorsed by Canonical. Linux® is the registered trademark of Linus Torvalds in the U.S. and other
countries; by project policy, this project will not publish an identifier containing "Linux"
without the mark holder's sublicence (decision 13). *Debian* is a registered trademark owned
by Software in the Public Interest, Inc. (*Debian*'s trademark policy:
https://www.debian.org/trademark). This project is not affiliated with *Debian*, and *Debian* does
not endorse it. The *Debian* test images name *Debian* as the family their packages belong to
(`ID_LIKE=debian` in os-release, `Parent: Debian` in dpkg's vendor record), with the
not-affiliated sentence and the notice of *Debian*'s trademark in `/etc/motd`; the old-base test
images named it only as that family (`ID_LIKE` in os-release). GNOME and the GNOME logo are trademarks of the GNOME
Foundation; the image's desktop is GNOME, unmodified in name. Every other name of a program,
project or company that appears in the image or in this repository is its owner's, and names what a
component is; none of them is affiliated with or endorses WayLinux, and this policy grants nothing
about them.

## Contact

Questions about the marks go to the WayLinux project, through the contact it names where it
publishes its source. This draft names no address of its own.

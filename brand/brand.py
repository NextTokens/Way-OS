#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The WayLinux brand: its one configuration, the files it puts in an image, and their packages.

    brand.py [--base B] value KEY            one value of brand/brand.conf (after WL_HOME_URL)
    brand.py --base B identity DIR BUILD     the identity files (os-release ...) under DIR
    brand.py --base B stage DIR BUILD        both package trees and their .deb files under DIR
    brand.py svg NAME [VARIANT]              a filled SVG source on standard output
    brand.py overlay DIR                     the test instances' brand overlay (wallpaper, settings)

B is the base the packages are made for, by the tree's base selector: ubuntu (the earlier base)
or debian. There is no default: identity and stage need it, and value needs it for a value of the
base's own (BASE_KEYS). BUILD is the outer commit (12 hex digits are used as BUILD_ID). Packages
are built with the build machine's dpkg-deb, owned by root, with every time set to
SOURCE_DATE_EPOCH, so two stagings of one commit give the same bytes.
"""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import svg  # noqa: E402

ICON_SIZES = (16, 22, 24, 32, 48, 64, 128, 256, 512)
WALLPAPER = (3840, 2160)
PLYMOUTH_LOGO = 96
# Files of base-files that show the distributor's name; waylinux-base-files diverts each.
DIVERTED = ('/usr/lib/os-release', '/etc/lsb-release', '/etc/issue', '/etc/issue.net',
            '/etc/legal', '/etc/update-motd.d/00-header', '/etc/update-motd.d/10-help-text')
# Packages the brand replaces (investigation 1.2, branding and trade dress): waylinux-brand
# conflicts with and replaces each. The distributor's gnome-shell depends on its wallpaper
# package by name, so waylinux-brand also provides that one name; nothing shows it.
REPLACES = ('ubuntu-wallpapers', 'ubuntu-wallpapers-resolute', 'plymouth-theme-ubuntu-text',
            'ubuntu-settings')
PROVIDES = ('ubuntu-wallpapers', 'plymouth-theme')
# The keys of brand.conf that name the base; DEBIAN_<key> holds the Debian base's value.
BASE_KEYS = ('ID_LIKE', 'BASE_CODENAME', 'BASE_NAME', 'BASE_MARK', 'BASE_OWNER', 'BASE_PARTY')
# Where the Debian base's packages find a vendor logo: the vendor-logos alternative (a folder),
# and its files: (name, drawing, PNG height or None for the SVG source).
VENDOR_LOGOS = '/usr/share/waylinux/vendor-logos'
VENDOR_LOGO_FILES = tuple(
    [('logo.svg', 'logo', None), ('logo-text.svg', 'wordmark', None), ('logo-text-version.svg', 'wordmark', None)] +
    [(f'logo-{h}.png', 'logo', h) for h in (64, 128, 256)] +
    [(f'logo-text{v}-{h}.png', 'wordmark', h) for v in ('', '-version') for h in (64, 128, 256)])
# What the packages are on each base. diverted: the identity files waylinux-base-files diverts
# and writes; hidden: files of other packages it diverts aside and writes nothing in their place
# (a renamed icon is no longer found by its name); attribution: the one of them that carries the attribution text; codename: the
# os-release key of the base's codename (None: none); replaces: the packages waylinux-brand
# conflicts with and replaces; provides: the names it provides (the base's Settings or shell
# depend on that name); splash: the Plymouth theme; alternatives: (name, link, path, priority)
# registered by waylinux-brand's postinst and removed by its prerm; start_in_overview: the
# shell key the base's desktop has; affiliation and mark_verb: the words of the attribution's
# second paragraph (on Debian the trademark policy's own example: "X is not affiliated with
# Debian. Debian is a registered trademark owned by Software in the Public Interest, Inc.");
# brand_excludes and base_excludes: the dpkg path-exclude lines (with their comment) of each
# package, None for no file; divert: how the identity files are diverted, 'rename' or 'copy'
# (without rename, from the package's private copy, so no live file is ever absent: divert_copy).
BASES = {
    'ubuntu': dict(
        diverted=DIVERTED, hidden=(), attribution='/etc/legal', codename='UBUNTU_CODENAME',
        replaces=REPLACES, provides=PROVIDES, splash=True,
        alternatives=(('default.plymouth', '/usr/share/plymouth/themes/default.plymouth',
                       '/usr/share/plymouth/themes/waylinux/waylinux.plymouth', 150),),
        start_in_overview=True, affiliation='is not affiliated with or endorsed by', mark_verb='of',
        divert='rename',
        brand_excludes="# The distributor's Settings panel for its dock is not installed on WayLinux.\n"
                       'path-exclude=/usr/share/applications/gnome-ubuntu-panel.desktop\n'
                       "# Nor the shell mode of the distributor's session, which is not installed.\n"
                       'path-exclude=/usr/share/gnome-shell/modes/ubuntu.json\n',
        base_excludes="# The distributor's logos from base-files are not installed on WayLinux.\n"
                      'path-exclude=/usr/share/pixmaps/ubuntu-logo*\n'),
    # Debian 13: no lsb-release file, no legal file and no motd scripts in base-files; the
    # message of the day is /etc/motd. dpkg's vendor is the project's own (/etc/dpkg/origins/
    # <ID>, Parent: Debian), and the name dpkg reads, origins/default, points at it (Debian's
    # guidance for derivatives). debconf's logo (its graphical front end's, which the image does
    # not install) is diverted aside. desktop-base is the package of the base's artwork (its
    # wallpaper, lock and login backgrounds, the loader's background and the vendor logos);
    # Settings depends on it by name; gdm3 recommends it with a version (>= 10.0.0), which only a
    # versioned Provides satisfies. The version provided is that of desktop-base 13.0.4, whose
    # interface (the vendor-logos alternative and its file names, the background defaults) the
    # brand was made against on the Debian 13 desktop. No boot splash: the base's image has no
    # Plymouth.
    'debian': dict(
        diverted=('/usr/lib/os-release', '/etc/issue', '/etc/issue.net', '/etc/motd',
                  '/etc/dpkg/origins/default'),
        hidden=('/usr/share/pixmaps/debian-logo.png',), attribution='/etc/motd', codename=None,
        # base-files is Essential: these three are never left without the base's file or ours.
        essential=('/usr/lib/os-release', '/etc/issue', '/etc/issue.net'),
        # Of those, the configuration files of base-files 13.8+deb13u7 (its Conffiles field on the
        # Debian desktop): a reinstall puts a missing one back only with dpkg's confmiss switch.
        conffiles=('/etc/issue', '/etc/issue.net'),
        replaces=('desktop-base',), provides=('desktop-base (= 13.0.4)',), splash=False,
        alternatives=(('vendor-logos', '/usr/share/images/vendor-logos', VENDOR_LOGOS, 60),),
        start_in_overview=False, affiliation='is not affiliated with or endorsed by', mark_verb='owned by',
        divert='copy', brand_excludes=None, base_excludes=None),
}


def conf(path=HERE / 'brand.conf', base=None):
    """The values of brand.conf for the base B; with no base, only the values every base shares
    (the base's own BASE_KEYS are left out, so none is read as the earlier base's by omission)."""
    if base is not None and base not in BASES:
        raise ValueError(f'no base {base!r}: one of {", ".join(BASES)}')
    values = {}
    for number, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        match = re.fullmatch(r'([A-Z][A-Z0-9_]*)="([^"$`\\]*)"', line)
        if not match:
            raise ValueError(f'{path}:{number}: not KEY="value"')
        values[match[1]] = match[2]
    if base is None:
        for key in BASE_KEYS:
            values.pop(key, None)
    elif base != 'ubuntu':
        for key in BASE_KEYS:
            values[key] = values.get(f'{base.upper()}_{key}', '')
    home = os.environ.get('WL_HOME_URL')
    if home:
        if not re.fullmatch(r'https://[A-Za-z0-9.-]+(/[A-Za-z0-9._~/-]*)?', home):
            raise ValueError('WL_HOME_URL is not a plain https address')
        values['HOME_URL'] = home.rstrip('/')
    values['VERSION'] = f"{values['VERSION_ID']} {values['VARIANT']}"
    values['PRETTY_NAME'] = f"{values['NAME']} {values['VERSION']}"
    for key in ('DOCUMENTATION', 'SUPPORT', 'BUG_REPORT', 'PRIVACY_POLICY'):
        path_value = values[f'{key}_PATH']
        values[f'{key}_URL'] = values['HOME_URL'] + path_value if path_value else ''
    return values


def rgb(value):
    return svg.colour(value)


def ansi(value):
    return '38;2;{};{};{}'.format(*rgb(value))


def fill(template, values):
    text = re.sub(r'@([A-Z0-9_]+)@', lambda m: values[m[1]], template)
    if '@' in re.sub(r'<!--.*?-->', '', text, flags=re.S):
        raise ValueError('a token was left unfilled')
    return text


def source(name, values, variant=None):
    """A filled SVG source: logo, wordmark (variant dark|light) or wallpaper (dark|light)."""
    template = (HERE / 'src' / f'{name}.svg.in').read_text()
    extra = dict(values)
    if name == 'wordmark':
        extra.update(WAY=values['LUMEN'], LINUX=values['PAPER']) if variant == 'dark' else \
            extra.update(WAY=values['COBALT'], LINUX=values['NIGHT'])
    elif name == 'wallpaper':
        stops = values['WALLPAPER_DARK' if variant == 'dark' else 'WALLPAPER_LIGHT'].split()
        extra.update({f'STOP{i}': values[s] for i, s in enumerate(stops)})
    return fill(template, extra)


def os_release(values, build, base):
    build_id = build[:12]
    if not re.fullmatch(r'[0-9a-f]{12}', build_id):
        raise ValueError('BUILD must be a commit id')
    lines = [
        ('NAME', values['NAME']), ('PRETTY_NAME', values['PRETTY_NAME']), ('ID', values['ID']),
        ('ID_LIKE', values['ID_LIKE']), ('VERSION', values['VERSION']),
        ('VERSION_ID', values['VERSION_ID']), ('VARIANT', values['VARIANT']),
        ('VARIANT_ID', values['VARIANT_ID']), ('RELEASE_TYPE', values['RELEASE_TYPE']),
        ('IMAGE_ID', f"{values['ID']}-{values['VARIANT_ID']}"),
        ('IMAGE_VERSION', values['IMAGE_VERSION']), ('BUILD_ID', build_id),
        ('HOME_URL', values['HOME_URL']), ('DOCUMENTATION_URL', values['DOCUMENTATION_URL']),
        ('SUPPORT_URL', values['SUPPORT_URL']), ('BUG_REPORT_URL', values['BUG_REPORT_URL']),
        ('PRIVACY_POLICY_URL', values['PRIVACY_POLICY_URL']),
        ('VENDOR_NAME', values['VENDOR_NAME']), ('VENDOR_URL', values['HOME_URL']),
        ('LOGO', values['LOGO']), ('ANSI_COLOR', ansi(values['LUMEN'])),
        ('DEFAULT_HOSTNAME', values['DEFAULT_HOSTNAME']),
    ]
    if BASES[base]['codename']:
        lines.append((BASES[base]['codename'], values['BASE_CODENAME']))
    out = []
    for key, value in lines:
        if value:
            out.append(f'{key}={value}' if re.fullmatch(r'[A-Za-z0-9._-]+', value)
                       else f'{key}="{value}"')
    return '\n'.join(out) + '\n'


def legal(values, base):
    """The factual attribution (/etc/legal, on Debian /etc/motd), wrapped for an 80-column console."""
    import textwrap
    # True of the interim root (the distributor's cloud image plus packages) and of the root built
    # from a pinned package list alike, and true before the project's source is public: the
    # address is where the project is, not a claim that something is published there.
    first = (f"{values['NAME']} combines this project's own kernel and programs with "
             f"{values['BASE_NAME']} packages. Each program's licence is in "
             f"/usr/share/doc/*/copyright. The source of the {values['NAME']} project's own parts "
             f"is kept by the project, whose address is {values['HOME_URL']}.")
    second = (f"{values['NAME']} {BASES[base]['affiliation']} {values['BASE_PARTY']}. "
              f"{values['BASE_MARK']} is a registered trademark {BASES[base]['mark_verb']} "
              f"{values['BASE_OWNER']}")
    return '\n'.join(textwrap.fill(p, 76) for p in (first, '', second)).replace('\n\n\n', '\n\n') + '\n'


def origins(values):
    """dpkg's vendor record of the project (deb-origin(5)); its addresses are brand.conf's."""
    return (f"Vendor: {values['NAME']}\nVendor-URL: {values['HOME_URL']}\n"
            f"Bugs: {values['BUG_REPORT_URL']}\nParent: Debian\n")


def identity(values, build, base):
    """{absolute path: (mode, text)} of the identity files of the base (BASES diverted); a mode of
    None is a symbolic link to the text."""
    pretty = values['PRETTY_NAME']
    files = {
        '/usr/lib/os-release': (0o644, os_release(values, build, base)),
        '/etc/lsb-release': (0o644, f"DISTRIB_ID={values['NAME']}\nDISTRIB_RELEASE={values['VERSION_ID']}\n"
                                    f'DISTRIB_DESCRIPTION="{pretty}"\n'),
        '/etc/issue': (0o644, f'{pretty} \\n \\l\n\n'),
        '/etc/issue.net': (0o644, f'{pretty}\n'),
        '/etc/legal': (0o644, '\n' + legal(values, base) + '\n'),
        '/etc/motd': (0o644, '\n' + legal(values, base) + '\n'),
        '/etc/dpkg/origins/default': (None, values['ID']),
        '/etc/update-motd.d/00-header': (0o755, '#!/bin/sh\n# The WayLinux message-of-the-day header.\n'
            f'printf "Welcome to {pretty} (%s %s %s)\\n" "$(uname -o)" "$(uname -r)" "$(uname -m)"\n'),
        '/etc/update-motd.d/10-help-text': (0o755, '#!/bin/sh\n# Where WayLinux help is.\nprintf "\\n"\n'
            f'printf " * Documentation:  %s\\n" "{values["DOCUMENTATION_URL"]}"\n'
            f'printf " * Report problems: %s\\n" "{values["BUG_REPORT_URL"]}"\n'),
    }
    return {path: files[path] for path in BASES[base]['diverted']}


def gschema_override(values, base):
    bg = '/usr/share/backgrounds/waylinux'
    start = values['DESKTOP_WALLPAPER']
    if start not in ('dark', 'light'):
        raise ValueError('DESKTOP_WALLPAPER is dark or light')
    return f"""# {values['NAME']} desktop defaults (waylinux-brand). Plain GNOME session, Adwaita, our wallpaper and accent.
[org.gnome.desktop.background]
picture-uri='file://{bg}/waylinux-{start}.png'
picture-uri-dark='file://{bg}/waylinux-{start}.png'
picture-options='zoom'
primary-color='{values['NIGHT']}'
secondary-color='{values['NIGHT']}'
color-shading-type='solid'

[org.gnome.desktop.screensaver]
picture-uri='file://{bg}/waylinux-dark.png'
picture-options='zoom'
primary-color='{values['NIGHT']}'
secondary-color='{values['NIGHT']}'

[org.gnome.desktop.interface]
accent-color='{values['ACCENT_NAME']}'
color-scheme='{values['COLOR_SCHEME']}'
gtk-theme='Adwaita'
icon-theme='Adwaita'
cursor-theme='Adwaita'

[org.gnome.login-screen]
logo='/usr/share/pixmaps/{values['LOGO']}-text-dark.svg'

[org.gnome.shell]
favorite-apps=['org.gnome.Nautilus.desktop', 'org.gnome.Terminal.desktop', 'org.gnome.Settings.desktop', 'yelp.desktop']
{'start-in-overview=false' + chr(10) if BASES[base]['start_in_overview'] else ''}
[org.gnome.crypto.pgp]
keyservers=['hkps://keys.openpgp.org']
"""


def background_properties(values):
    bg = '/usr/share/backgrounds/waylinux'
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE wallpapers SYSTEM "gnome-wp-list.dtd">
<wallpapers>
  <wallpaper deleted="false">
    <name>{values['NAME']}</name>
    <filename>{bg}/waylinux-light.png</filename>
    <filename-dark>{bg}/waylinux-dark.png</filename-dark>
    <options>zoom</options>
    <shade_type>solid</shade_type>
    <pcolor>{values['PAPER']}</pcolor>
    <scolor>{values['NIGHT']}</scolor>
  </wallpaper>
  <wallpaper deleted="false">
    <name>{values['NAME']} Night</name>
    <filename>{bg}/waylinux-dark.png</filename>
    <filename-dark>{bg}/waylinux-dark.png</filename-dark>
    <options>zoom</options>
    <shade_type>solid</shade_type>
    <pcolor>{values['NIGHT']}</pcolor>
    <scolor>{values['NIGHT']}</scolor>
  </wallpaper>
</wallpapers>
"""


def plymouth_files(values):
    night = '{:.4f}, {:.4f}, {:.4f}'.format(*(c / 255 for c in rgb(values['NIGHT'])))
    paper = '{:.4f}, {:.4f}, {:.4f}'.format(*(c / 255 for c in rgb(values['PAPER'])))
    theme = f"""[Plymouth Theme]
Name={values['NAME']}
Description={values['PRETTY_NAME']} boot screen
ModuleName=script

[script]
ImageDir=/usr/share/plymouth/themes/waylinux
ScriptFile=/usr/share/plymouth/themes/waylinux/waylinux.script
"""
    script = (HERE / 'plymouth' / 'waylinux.script.in').read_text()
    script = fill(script, dict(values, NIGHT_RGB=night, PAPER_RGB=paper))
    return theme, script


def write(root, path, data, mode=0o644):
    target = root / path.lstrip('/')
    target.parent.mkdir(parents=True, exist_ok=True)
    if mode is None:
        target.symlink_to(data)
        return
    if isinstance(data, str):
        data = data.encode()
    target.write_bytes(data)
    target.chmod(mode)


def render_png(text, size, fit='stretch', ground=None):
    image = svg.render(text, size[0], size[1], fit)
    if ground:
        image = svg.flatten(image, ground)
    from io import BytesIO
    out = BytesIO()
    image.save(out, 'PNG', optimize=False, compress_level=9)
    return out.getvalue()


def brand_tree(root, values, base):
    logo = source('logo', values)
    dark_mark, light_mark = source('wordmark', values, 'dark'), source('wordmark', values, 'light')
    name = values['LOGO']
    for size in ICON_SIZES:
        write(root, f'/usr/share/icons/hicolor/{size}x{size}/apps/{name}.png', render_png(logo, (size, size)))
    for icon, text in ((name, logo), (f'{name}-text', light_mark), (f'{name}-text-dark', dark_mark)):
        write(root, f'/usr/share/icons/hicolor/scalable/apps/{icon}.svg', text)
        write(root, f'/usr/share/pixmaps/{icon}.svg', text)
    write(root, f'/usr/share/pixmaps/{name}.png', render_png(logo, (256, 256)))
    for variant in ('dark', 'light'):
        write(root, f'/usr/share/backgrounds/waylinux/waylinux-{variant}.png',
              render_png(source('wallpaper', values, variant), WALLPAPER, ground=rgb(values['NIGHT'])))
    write(root, '/usr/share/gnome-background-properties/waylinux.xml', background_properties(values))
    write(root, '/usr/share/glib-2.0/schemas/90_waylinux-brand.gschema.override', gschema_override(values, base))
    if base == 'debian':
        vendor_logos(root, values)
    if BASES[base]['splash']:
        splash_tree(root, values, logo)
    write(root, '/usr/share/doc/waylinux-brand/copyright', copyright_text(values, 'brand', base))
    if BASES[base]['brand_excludes']:
        # Settings lists a panel only with its desktop file: the distributor's own panel (dock and
        # desktop icons, which are gone) is not installed. Nor is the shell's mode file of the
        # distributor's session (gnome-shell-common), whose session package is purged.
        write(root, '/etc/dpkg/dpkg.cfg.d/waylinux-brand', BASES[base]['brand_excludes'])


def vendor_logos(root, values):
    """The vendor-logos folder: the brand's mark and wordmark under the file names Debian's
    packages read there (desktop-base's debian-logos), the wordmark in the ink for dark grounds
    (the login screen's). A PNG's number is its height."""
    sources = {'logo': source('logo', values), 'wordmark': source('wordmark', values, 'dark')}
    for name, drawing, height in VENDOR_LOGO_FILES:
        text = sources[drawing]
        if height is None:
            write(root, f'{VENDOR_LOGOS}/{name}', text)
            continue
        _x, _y, box_width, box_height = svg.Drawing(text).box
        width = round(box_width * height / box_height)
        write(root, f'{VENDOR_LOGOS}/{name}', render_png(text, (width, height)))
    # The alternative's link is made in this folder; desktop-base, whose place it was, is gone.
    (root / 'usr/share/images').mkdir(parents=True, exist_ok=True)


def splash_tree(root, values, logo):
    theme, script = plymouth_files(values)
    write(root, '/usr/share/plymouth/themes/waylinux/waylinux.plymouth', theme)
    write(root, '/usr/share/plymouth/themes/waylinux/waylinux.script', script)
    write(root, '/usr/share/plymouth/themes/waylinux/logo.png', render_png(logo, (PLYMOUTH_LOGO,) * 2))
    # The progress line is one Lumen pixel that the script scales.
    from io import BytesIO
    from PIL import Image
    pixel = BytesIO()
    Image.new('RGB', (1, 1), rgb(values['LUMEN'])).save(pixel, 'PNG')
    write(root, '/usr/share/plymouth/themes/waylinux/progress.png', pixel.getvalue())


def copyright_text(values, kind, base):
    head = ('Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n'
            f"Upstream-Name: {values['NAME']}\nSource: {values['HOME_URL']}\n\n")
    if kind == 'brand':
        return head + (
            'Files: *\nCopyright: The WayLinux project\nLicense: LicenseRef-waylinux-brand-proposed\n'
            " The terms of the brand's own artwork are not settled. Proposed, not yet confirmed\n"
            ' by the owner: CC BY-SA 4.0 for the wallpaper and decorative artwork, and the logo\n'
            " and wordmark reserved, usable under the project's trademark policy. Until the\n"
            ' owner confirms, all rights are reserved.\n' + (
                '\nFiles: usr/share/plymouth/themes/waylinux/waylinux.script\n'
                'Copyright: The WayLinux project\nLicense: GPL-3.0-or-later\n'
                ' On WayLinux systems the full text is in /usr/share/common-licenses/GPL-3.\n'
                if BASES[base]['splash'] else ''))
    return head + ('Files: *\nCopyright: The WayLinux project\nLicense: GPL-3.0-or-later\n'
                   ' On WayLinux systems the full text is in /usr/share/common-licenses/GPL-3.\n')


# Where waylinux-base-files keeps its identity files when it diverts without rename: the live
# path is never a file of the package (dpkg would delete it on removal, before the base's copy
# is back), only this private copy, from which postinst puts it over the live file.
PRIVATE = '/usr/share/waylinux-base-files/live'


def base_tree(root, values, build, base):
    prefix = PRIVATE if BASES[base]['divert'] == 'copy' else ''
    for path, (mode, text) in identity(values, build, base).items():
        write(root, prefix + path, text, mode)
    if base == 'debian':
        write(root, f"/etc/dpkg/origins/{values['ID']}", origins(values))
    if BASES[base]['base_excludes']:
        write(root, '/etc/dpkg/dpkg.cfg.d/waylinux-base-files', BASES[base]['base_excludes'])
    write(root, '/usr/share/doc/waylinux-base-files/copyright', copyright_text(values, 'base', base))


def control(values, package, description, extra=''):
    return (f"Package: {package}\nVersion: {values['IMAGE_VERSION']}\nArchitecture: all\n"
            f"Maintainer: {values['VENDOR_NAME']} <{values['HOME_URL']}>\nSection: misc\nPriority: optional\n"
            f"Homepage: {values['HOME_URL']}\n{extra}Description: {description}\n")


def divert_scripts(base):
    """The maintainer scripts of waylinux-base-files: {name: text}."""
    if BASES[base]['divert'] == 'copy':
        return divert_copy(base)
    paths = ' '.join(BASES[base]['diverted'] + BASES[base]['hidden'])
    preinst = f"""#!/bin/sh
# Keep the distributor's identity files aside so that its base-files upgrades write there.
set -e
if [ "$1" = install ] || [ "$1" = upgrade ]; then
    for path in {paths}; do
        dpkg-divert --package waylinux-base-files --add --rename --divert "$path.distrib" "$path"
    done
fi
"""
    # dpkg-divert --rename refuses to put the distributor's copy back over a file that is there
    # (dpkg-divert(1)). Ours are not conffiles, so dpkg has deleted them before this runs; a file
    # still at the path (made by hand since) is kept aside as .waylinux-old, not lost.
    postrm = f"""#!/bin/sh
set -e
if [ "$1" = remove ] || [ "$1" = purge ] || [ "$1" = abort-install ]; then
    for path in {paths}; do
        if [ -e "$DPKG_ROOT$path.distrib" ] && {{ [ -e "$DPKG_ROOT$path" ] || [ -L "$DPKG_ROOT$path" ]; }}; then
            mv -f "$DPKG_ROOT$path" "$DPKG_ROOT$path.waylinux-old"
            echo "waylinux-base-files: kept $path as $path.waylinux-old" >&2
        fi
        dpkg-divert --package waylinux-base-files --remove --rename --divert "$path.distrib" "$path"
    done
fi
if [ "$1" = purge ]; then
    for path in {paths}; do
        rm -f "$DPKG_ROOT$path.waylinux-old"
    done
fi
"""
    return {'preinst': preinst, 'postrm': postrm}


# Shell helpers of divert_copy(): whether a path is there (a dangling link counts), whether two
# paths hold the same file or link, an atomic put (a copy beside the target, then rename(2) over
# it, so a reader sees the old file or the new one and never none), and whether this package
# diverts a path.
COPY_HELPERS = r'''PKG=waylinux-base-files
here() { [ -e "$1" ] || [ -L "$1" ]; }
same() {
    if [ -L "$1" ] || [ -L "$2" ]; then
        [ -L "$1" ] && [ -L "$2" ] && [ "$(readlink "$1")" = "$(readlink "$2")" ]
    else
        cmp -s "$1" "$2"
    fi
}
put() { rm -f "$2.waylinux-new" && cp -P -p "$1" "$2.waylinux-new" && mv -f -T "$2.waylinux-new" "$2"; }
# A failed query stops the script: read as "not diverted", it would copy our file over the saved
# original on an upgrade.
ours() { owner=$(dpkg-divert --listpackage "$1") || exit 1; [ "$owner" = "$PKG" ]; }
# The state that must never be acted on: a diversion of ours with no saved original. Nothing is
# unlinked or copied over it; the script says what repairs it and stops.
lost() {
    echo "$PKG: $1 is diverted but its saved original $1.distrib is missing; $1 is left as it is." >&2
    # base-files writes $1.distrib while the diversion stands; a configuration file of it only
    # when dpkg is told to put missing ones back (dpkg(1): confmiss, "Always install the missing
    # conffile without prompting").
    if conffile "$1"; then
        echo "$PKG: to repair: apt-get install --reinstall -o Dpkg::Options::=--force-confmiss base-files" >&2
    else
        echo "$PKG: to repair: apt-get install --reinstall base-files" >&2
    fi
    echo "$PKG: then run the same operation again." >&2
}
'''


def divert_copy(base):
    """The scripts of waylinux-base-files diverting WITHOUT rename.

    preinst (install, upgrade): for each path this package does not divert yet, the live file
    (still the base's own) is copied aside to *.distrib, then the diversion is added with
    --no-rename; the live file stays. A path already diverted (a second install, an upgrade) is
    left alone, so the saved original is never overwritten. postinst (configure, and the abort-*
    calls that undo a failed removal or upgrade) puts the private copy over the live file
    atomically. prerm (remove) puts the saved original back over the live file atomically while
    the diversion still stands; a live file changed by hand since is kept as *.waylinux-old.
    postrm (remove, purge, abort-install) then removes the diversion with --no-rename and only
    AFTER that drops the copy aside, so a failed unregistering keeps a diversion with its
    original. A failure at any step leaves every live path present, holding the base's file or
    ours. A diversion of ours whose saved original is missing (a damaged system) is never acted
    on for an Essential path: preinst refuses to install over it, prerm refuses to remove the live
    file without it, postrm's remove and purge refuse and keep the diversion, abort-install
    keeps it; each names the repair for that path: a reinstall of base-files (which writes
    *.distrib while the diversion stands), with dpkg's confmiss switch for its configuration
    files. Rebuilding the original from the live
    file is not done: that file may be ours. The hidden paths (no replacement) are diverted with
    rename, as before."""
    spec = BASES[base]
    paths = ' '.join(spec['diverted'])
    hidden = ' '.join(spec['hidden'])
    essential = (f'essential() {{ case " {" ".join(spec["essential"])} " in *" $1 "*) return 0 ;; esac; return 1; }}\n'
                 f'conffile() {{ case " {" ".join(spec["conffiles"])} " in *" $1 "*) return 0 ;; esac; return 1; }}\n')
    head = ("#!/bin/sh\n# waylinux-base-files: the base's identity files diverted without rename "
            "(brand.py divert_copy).\nset -e\n" + COPY_HELPERS + essential)
    preinst = head + f'''if [ "$1" = install ] || [ "$1" = upgrade ]; then
    for path in {paths}; do
        live="$DPKG_ROOT$path"
        if ours "$path"; then
            # Already diverted (a second install, an upgrade): never rebuilt from the live file,
            # which may be ours.
            if essential "$path" && ! here "$live.distrib"; then
                lost "$path"
                exit 1
            fi
            continue
        fi
        if here "$live"; then
            if here "$live.distrib" && ! same "$live" "$live.distrib"; then
                mv -f -T "$live.distrib" "$live.distrib.waylinux-old"
                echo "$PKG: kept $path.distrib as $path.distrib.waylinux-old" >&2
            fi
            put "$live" "$live.distrib"
        fi
        dpkg-divert --package "$PKG" --add --no-rename --divert "$path.distrib" "$path"
    done
    for path in {hidden}; do
        dpkg-divert --package "$PKG" --add --rename --divert "$path.distrib" "$path"
    done
fi
'''
    postinst = head + f'''case "$1" in
configure|abort-remove|abort-deconfigure|abort-upgrade)
    for path in {paths}; do
        put "$DPKG_ROOT{PRIVATE}$path" "$DPKG_ROOT$path"
    done
    ;;
esac
'''
    prerm = head + f'''if [ "$1" = remove ]; then
    for path in {paths}; do
        live="$DPKG_ROOT$path"
        if ! here "$live.distrib"; then
            # An Essential file is never unlinked without its original to take its place.
            if essential "$path"; then
                lost "$path"
                exit 1
            fi
            # No original was there to keep: the base had none, so neither is one left.
            rm -f "$live"
            continue
        fi
        if here "$live" && ! same "$live" "$DPKG_ROOT{PRIVATE}$path" && ! same "$live" "$live.distrib"; then
            cp -P -p "$live" "$live.waylinux-old"
            echo "$PKG: kept $path as $path.waylinux-old" >&2
        fi
        put "$live.distrib" "$live"
    done
fi
'''
    postrm = head + f'''case "$1" in
remove|purge|abort-install)
    for path in {paths}; do
        live="$DPKG_ROOT$path"
        if ours "$path"; then
            if essential "$path" && ! here "$live.distrib"; then
                # A lost original: the diversion stays, so that the repair can put the original
                # back where it belongs; remove and purge refuse, abort-install leaves it.
                lost "$path"
                [ "$1" = abort-install ] && continue
                exit 1
            fi
            # The live file is the base's own before the diversion goes (prerm has done it on a
            # removal; an aborted install over our files has not).
            if here "$live" && ! same "$live" "$live.distrib"; then
                put "$live.distrib" "$live"
            fi
            # Unregistered BEFORE the saved original is deleted or moved: if this fails, the
            # diversion still has its original and the next install and removal find a whole state.
            dpkg-divert --package "$PKG" --remove --no-rename --divert "$path.distrib" "$path"
        fi
        if here "$live.distrib"; then
            if here "$live"; then
                rm -f "$live.distrib"
            else
                mv -f -T "$live.distrib" "$live"
            fi
        fi
    done
    for path in {hidden}; do
        dpkg-divert --package "$PKG" --remove --rename --divert "$path.distrib" "$path"
    done
    ;;
esac
if [ "$1" = purge ]; then
    for path in {paths}; do
        rm -f "$DPKG_ROOT$path.waylinux-old" "$DPKG_ROOT$path.distrib.waylinux-old" \
            "$DPKG_ROOT$path.waylinux-new" "$DPKG_ROOT$path.distrib.waylinux-new"
    done
fi
'''
    return {'preinst': preinst, 'postinst': postinst, 'prerm': prerm, 'postrm': postrm}


def brand_scripts(base):
    """postinst and prerm of waylinux-brand: each alternative of the base registered on
    configure, removed on remove."""
    install = ''.join(f'    update-alternatives --install {link} {name} \\\n        {path} {priority}\n'
                      for name, link, path, priority in BASES[base]['alternatives'])
    remove = ''.join(f'    update-alternatives --remove {name} {path}\n'
                     for name, _link, path, _priority in BASES[base]['alternatives'])
    postinst = f"""#!/bin/sh
set -e
if [ "$1" = configure ]; then
{install}fi
"""
    prerm = f"""#!/bin/sh
set -e
if [ "$1" = remove ]; then
{remove}fi
"""
    return postinst, prerm


def build_deb(tree, out, epoch):
    # Modes do not depend on the build machine's umask.
    for path in [tree, *tree.rglob('*')]:
        if path.is_dir():
            path.chmod(0o755)
    for path in sorted(tree.rglob('*'), reverse=True):
        os.utime(path, (epoch, epoch), follow_symlinks=False)
    os.utime(tree, (epoch, epoch))
    env = dict(os.environ, SOURCE_DATE_EPOCH=str(epoch))
    subprocess.run(['dpkg-deb', '--root-owner-group', '-Zxz', '--build', str(tree), str(out)],
                   check=True, env=env, stdout=subprocess.DEVNULL)


def stage(out, build, base):
    epoch = int(os.environ['SOURCE_DATE_EPOCH'])
    values = conf(base=base)
    spec = BASES[base]
    out = Path(out)
    if out.exists():
        shutil.rmtree(out)
    brand = out / 'waylinux-brand'
    identity_tree = out / 'waylinux-base-files'
    brand_tree(brand, values, base)
    base_tree(identity_tree, values, build, base)
    rel = lambda names: ', '.join(names)
    write(brand, '/DEBIAN/control', control(
        values, 'waylinux-brand', f"{values['NAME']} artwork and desktop defaults",
        f"Provides: {rel(spec['provides'])}\nConflicts: {rel(spec['replaces'])}\n"
        f"Replaces: {rel(spec['replaces'])}\n"))
    if spec['brand_excludes']:
        write(brand, '/DEBIAN/conffiles', '/etc/dpkg/dpkg.cfg.d/waylinux-brand\n')
    postinst, prerm = brand_scripts(base)
    write(brand, '/DEBIAN/postinst', postinst, 0o755)
    write(brand, '/DEBIAN/prerm', prerm, 0o755)
    summary = 'os-release, issue, legal, motd' if base == 'ubuntu' else 'os-release, issue, motd, dpkg vendor'
    # Without rename (Debian), base-files must be configured before this package's preinst adds
    # the diversions: dpkg configures a configuration file at its diverted name, so a base-files
    # unpacked in the same transaction (the fresh root's one bootstrap) would never install its
    # /etc/issue.dpkg-new nor record its checksum. Pre-Depends orders that configuration first.
    relation = 'Pre-Depends' if spec['divert'] == 'copy' else 'Depends'
    write(identity_tree, '/DEBIAN/control', control(
        values, 'waylinux-base-files', f"{values['NAME']} identity files ({summary})",
        f'{relation}: base-files\n'))
    for name, text in divert_scripts(base).items():
        write(identity_tree, f'/DEBIAN/{name}', text, 0o755)
    # The identity texts are not conffiles: they are made from brand.conf (change them there), the
    # distributor's own conffiles wait under .distrib, and a kept conffile would stand in the way of
    # putting those back on removal (divert_scripts()).
    if spec['base_excludes']:
        write(identity_tree, '/DEBIAN/conffiles', '/etc/dpkg/dpkg.cfg.d/waylinux-base-files\n')
    for tree in (brand, identity_tree):
        build_deb(tree, out / f'{tree.name}.deb', epoch)
    return out


def overlay(out):
    """The brand's look for the test instances' desktop (tools/instance/payloads/brand-overlay.sh)."""
    values = conf()
    out.mkdir(parents=True, exist_ok=True)
    (out / 'waylinux-dark.png').write_bytes(render_png(source('wallpaper', values, 'dark'), WALLPAPER,
                                                       ground=rgb(values['NIGHT'])))
    bg = 'file:///usr/share/backgrounds/waylinux/waylinux-dark.png'
    (out / '90-waylinux-brand').write_text(f"""[org/gnome/desktop/background]
picture-uri='{bg}'
picture-uri-dark='{bg}'
picture-options='zoom'
primary-color='{values['NIGHT']}'
[org/gnome/desktop/screensaver]
picture-uri='{bg}'
[org/gnome/desktop/interface]
accent-color='{values['ACCENT_NAME']}'
gtk-theme='Adwaita'
icon-theme='Adwaita'
cursor-theme='Adwaita'
[org/gnome/shell]
disabled-extensions=['ubuntu-dock@ubuntu.com', 'ding@rastersoft.com', 'ubuntu-appindicators@ubuntu.com', 'tiling-assistant@ubuntu.com']
start-in-overview=false
""")


def main(argv):
    base = None
    if len(argv) >= 2 and argv[0] == '--base':
        base, argv = argv[1], argv[2:]
        if base not in BASES:
            raise SystemExit(f'brand.py: no base {base!r}: one of {", ".join(BASES)}')
    if len(argv) >= 2 and argv[0] == 'value' and argv[1] in BASE_KEYS and base is None:
        raise SystemExit(f'brand.py: {argv[1]} is a value of the base: give --base')
    elif len(argv) >= 2 and argv[0] == 'value':
        print(conf(base=base)[argv[1]])
    elif len(argv) == 3 and argv[0] in ('identity', 'stage') and base is None:
        raise SystemExit(f'brand.py: {argv[0]} needs --base: the base its files are made for')
    elif len(argv) == 3 and argv[0] == 'identity':
        values = conf(base=base)
        for path, (mode, text) in identity(values, argv[2], base).items():
            write(Path(argv[1]), path, text, mode)
    elif len(argv) == 3 and argv[0] == 'stage':
        print(stage(argv[1], argv[2], base))
    elif len(argv) == 2 and argv[0] == 'overlay':
        overlay(Path(argv[1]))
    elif len(argv) in (2, 3) and argv[0] == 'svg':
        sys.stdout.write(source(argv[1], conf(), argv[2] if len(argv) == 3 else None))
    else:
        raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])

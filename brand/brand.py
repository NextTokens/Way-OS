#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The WayLinux brand: its one configuration, the files it puts in an image, and their packages.

    brand.py value KEY            one value of brand/brand.conf (after WL_HOME_URL)
    brand.py identity DIR BUILD   the identity files (os-release ...) under DIR
    brand.py stage DIR BUILD      both package trees and their .deb files under DIR
    brand.py svg NAME [VARIANT]   a filled SVG source on standard output
    brand.py overlay DIR          the test instances' brand overlay (wallpaper, settings) under DIR

BUILD is the outer commit (12 hex digits are used as BUILD_ID). Packages are built with the
build machine's dpkg-deb, owned by root, with every time set to SOURCE_DATE_EPOCH, so two
stagings of one commit give the same bytes.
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


def conf(path=HERE / 'brand.conf'):
    values = {}
    for number, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        match = re.fullmatch(r'([A-Z][A-Z0-9_]*)="([^"$`\\]*)"', line)
        if not match:
            raise ValueError(f'{path}:{number}: not KEY="value"')
        values[match[1]] = match[2]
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


def os_release(values, build):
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
        ('UBUNTU_CODENAME', values['BASE_CODENAME']),
    ]
    out = []
    for key, value in lines:
        if value:
            out.append(f'{key}={value}' if re.fullmatch(r'[A-Za-z0-9._-]+', value)
                       else f'{key}="{value}"')
    return '\n'.join(out) + '\n'


def legal(values):
    """The factual attribution of /etc/legal, wrapped for an 80-column console."""
    import textwrap
    # True of the interim root (the distributor's cloud image plus packages) and of the root built
    # from a pinned package list alike, and true before the project's source is public: the
    # address is where the project is, not a claim that something is published there.
    first = (f"{values['NAME']} combines this project's own kernel and programs with "
             f"{values['BASE_NAME']} packages. Each program's licence is in "
             f"/usr/share/doc/*/copyright. The source of the {values['NAME']} project's own parts "
             f"is kept by the project, whose address is {values['HOME_URL']}.")
    second = (f"{values['NAME']} is not affiliated with or endorsed by "
              f"{values['BASE_OWNER'].removesuffix(' Ltd.')}. "
              f"{values['BASE_MARK']} is a registered trademark of {values['BASE_OWNER']}")
    return '\n'.join(textwrap.fill(p, 76) for p in (first, '', second)).replace('\n\n\n', '\n\n') + '\n'


def identity(values, build):
    """{absolute path: (mode, text)} of the identity files."""
    pretty = values['PRETTY_NAME']
    return {
        '/usr/lib/os-release': (0o644, os_release(values, build)),
        '/etc/lsb-release': (0o644, f"DISTRIB_ID={values['NAME']}\nDISTRIB_RELEASE={values['VERSION_ID']}\n"
                                    f'DISTRIB_DESCRIPTION="{pretty}"\n'),
        '/etc/issue': (0o644, f'{pretty} \\n \\l\n\n'),
        '/etc/issue.net': (0o644, f'{pretty}\n'),
        '/etc/legal': (0o644, '\n' + legal(values) + '\n'),
        '/etc/update-motd.d/00-header': (0o755, '#!/bin/sh\n# The WayLinux message-of-the-day header.\n'
            f'printf "Welcome to {pretty} (%s %s %s)\\n" "$(uname -o)" "$(uname -r)" "$(uname -m)"\n'),
        '/etc/update-motd.d/10-help-text': (0o755, '#!/bin/sh\n# Where WayLinux help is.\nprintf "\\n"\n'
            f'printf " * Documentation:  %s\\n" "{values["DOCUMENTATION_URL"]}"\n'
            f'printf " * Report problems: %s\\n" "{values["BUG_REPORT_URL"]}"\n'),
    }


def gschema_override(values):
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
start-in-overview=false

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


def brand_tree(root, values):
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
    write(root, '/usr/share/glib-2.0/schemas/90_waylinux-brand.gschema.override', gschema_override(values))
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
    write(root, '/usr/share/doc/waylinux-brand/copyright', copyright_text(values, 'brand'))
    # Settings lists a panel only with its desktop file: the distributor's own panel (dock and
    # desktop icons, which are gone) is not installed. Nor is the shell's mode file of the
    # distributor's session (gnome-shell-common), whose session package is purged.
    write(root, '/etc/dpkg/dpkg.cfg.d/waylinux-brand',
          "# The distributor's Settings panel for its dock is not installed on WayLinux.\n"
          'path-exclude=/usr/share/applications/gnome-ubuntu-panel.desktop\n'
          "# Nor the shell mode of the distributor's session, which is not installed.\n"
          'path-exclude=/usr/share/gnome-shell/modes/ubuntu.json\n')


def copyright_text(values, kind):
    head = ('Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n'
            f"Upstream-Name: {values['NAME']}\nSource: {values['HOME_URL']}\n\n")
    if kind == 'brand':
        return head + (
            'Files: *\nCopyright: The WayLinux project\nLicense: LicenseRef-waylinux-brand-proposed\n'
            " The terms of the brand's own artwork are not settled. Proposed, not yet confirmed\n"
            ' by the owner: CC BY-SA 4.0 for the wallpaper and decorative artwork, and the logo\n'
            " and wordmark reserved, usable under the project's trademark policy. Until the\n"
            ' owner confirms, all rights are reserved.\n\n'
            'Files: usr/share/plymouth/themes/waylinux/waylinux.script\n'
            'Copyright: The WayLinux project\nLicense: GPL-3.0-or-later\n'
            ' On WayLinux systems the full text is in /usr/share/common-licenses/GPL-3.\n')
    return head + ('Files: *\nCopyright: The WayLinux project\nLicense: GPL-3.0-or-later\n'
                   ' On WayLinux systems the full text is in /usr/share/common-licenses/GPL-3.\n')


def base_tree(root, values, build):
    for path, (mode, text) in identity(values, build).items():
        write(root, path, text, mode)
    write(root, '/etc/dpkg/dpkg.cfg.d/waylinux-base-files',
          '# The distributor\'s logos from base-files are not installed on WayLinux.\n'
          'path-exclude=/usr/share/pixmaps/ubuntu-logo*\n')
    write(root, '/usr/share/doc/waylinux-base-files/copyright', copyright_text(values, 'base'))


def control(values, package, description, extra=''):
    return (f"Package: {package}\nVersion: {values['IMAGE_VERSION']}\nArchitecture: all\n"
            f"Maintainer: {values['VENDOR_NAME']} <{values['HOME_URL']}>\nSection: misc\nPriority: optional\n"
            f"Homepage: {values['HOME_URL']}\n{extra}Description: {description}\n")


def divert_scripts():
    paths = ' '.join(DIVERTED)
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
    return preinst, postrm


def brand_scripts():
    postinst = """#!/bin/sh
set -e
if [ "$1" = configure ]; then
    update-alternatives --install /usr/share/plymouth/themes/default.plymouth default.plymouth \\
        /usr/share/plymouth/themes/waylinux/waylinux.plymouth 150
fi
"""
    prerm = """#!/bin/sh
set -e
if [ "$1" = remove ]; then
    update-alternatives --remove default.plymouth /usr/share/plymouth/themes/waylinux/waylinux.plymouth
fi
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


def stage(out, build):
    epoch = int(os.environ['SOURCE_DATE_EPOCH'])
    values = conf()
    out = Path(out)
    if out.exists():
        shutil.rmtree(out)
    brand = out / 'waylinux-brand'
    base = out / 'waylinux-base-files'
    brand_tree(brand, values)
    base_tree(base, values, build)
    rel = lambda names: ', '.join(names)
    write(brand, '/DEBIAN/control', control(
        values, 'waylinux-brand', f"{values['NAME']} artwork and desktop defaults",
        f'Provides: {rel(PROVIDES)}\nConflicts: {rel(REPLACES)}\nReplaces: {rel(REPLACES)}\n'))
    write(brand, '/DEBIAN/conffiles', '/etc/dpkg/dpkg.cfg.d/waylinux-brand\n')
    postinst, prerm = brand_scripts()
    write(brand, '/DEBIAN/postinst', postinst, 0o755)
    write(brand, '/DEBIAN/prerm', prerm, 0o755)
    write(base, '/DEBIAN/control', control(
        values, 'waylinux-base-files', f"{values['NAME']} identity files (os-release, issue, legal, motd)",
        'Depends: base-files\n'))
    preinst, postrm = divert_scripts()
    write(base, '/DEBIAN/preinst', preinst, 0o755)
    write(base, '/DEBIAN/postrm', postrm, 0o755)
    # The identity texts are not conffiles: they are made from brand.conf (change them there), the
    # distributor's own conffiles wait under .distrib, and a kept conffile would stand in the way of
    # putting those back on removal (divert_scripts()).
    write(base, '/DEBIAN/conffiles', '/etc/dpkg/dpkg.cfg.d/waylinux-base-files\n')
    for tree in (brand, base):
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
    if len(argv) >= 2 and argv[0] == 'value':
        print(conf()[argv[1]])
    elif len(argv) == 3 and argv[0] == 'identity':
        values = conf()
        for path, (mode, text) in identity(values, argv[2]).items():
            write(Path(argv[1]), path, text, mode)
    elif len(argv) == 3 and argv[0] == 'stage':
        print(stage(argv[1], argv[2]))
    elif len(argv) == 2 and argv[0] == 'overlay':
        overlay(Path(argv[1]))
    elif len(argv) in (2, 3) and argv[0] == 'svg':
        sys.stdout.write(source(argv[1], conf(), argv[2] if len(argv) == 3 else None))
    else:
        raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])

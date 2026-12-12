#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of the brand package (brand/): one copy of each choice, the renders, the identity
files and the two packages of the Debian base, their diversions and alternatives run in scratch
roots; the retired earlier base is refused (no values, no packages, no identity files). Needs no
image and no guest."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'brand'))
import brand  # noqa: E402

BUILD = 'a' * 40
failures = []


def check(name, ok, detail=''):
    print(f'brand {name}: {"PASS" if ok else "FAIL"}{" (" + detail + ")" if detail and not ok else ""}')
    if not ok:
        failures.append(name)


def tracked_holders(value):
    """Tracked files but brand.conf holding a value; None when git cannot answer."""
    result = subprocess.run(['git', '-C', str(ROOT), 'grep', '-l', '-i', '-F', value, '--', '.',
                             ':!brand/brand.conf'], capture_output=True, text=True)
    # git grep: 0 found, 1 none found, anything else no answer (not a checkout, no git).
    if result.returncode not in (0, 1):
        return None
    return [line for line in result.stdout.splitlines() if line]


def one_place(values):
    # The one-copy checks read the tracked files: outside a git checkout they cannot pass.
    # This tree must be a checkout itself: a copy inside another repository would be searched in that one.
    inside = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', '--show-toplevel'], capture_output=True,
                            text=True).stdout.strip() == str(ROOT)
    check('one-place-git-checkout', inside, f'{ROOT} is not a git checkout; the one-copy checks need one')
    if not inside:
        return
    for key in ('NIGHT', 'SLATE', 'COBALT', 'LUMEN', 'PAPER', 'MIST', 'SIGNAL', 'HOME_URL'):
        holders = tracked_holders(values[key])
        check(f'one-place-{key}', holders == [], 'git grep gave no answer' if holders is None else ', '.join(holders))
    holders = tracked_holders(f"{values['NAME']} {values['VERSION_ID']}")
    check('one-place-version', holders == [], 'git grep gave no answer' if holders is None else ', '.join(holders))


def signature_artwork(tree, icon):
    signature = tree / 'usr/share/waylinux/signature'
    expected = {'WayOS-symbol.svg', 'WayOS-on-light.svg', 'WayOS-on-dark.svg'}
    check('signature-file-set', {path.name for path in signature.iterdir()} == expected)
    for name in sorted(expected):
        check(f'original-{name}', (signature / name).read_bytes() == (brand.SIGNATURE / name).read_bytes())
    symbol = (signature / 'WayOS-symbol.svg').read_bytes()
    symbol_path = ET.fromstring(symbol).find('{*}path')
    emblem = ET.parse(tree / brand.ABOUT_EMBLEM.lstrip('/')).getroot()
    original = ET.fromstring(symbol)
    check('native-about-sized-symbol', (emblem.get('width'), emblem.get('height')) == ('128', '70')
          and emblem.get('viewBox') == original.get('viewBox')
          and emblem.find('{*}path').attrib == symbol_path.attrib)
    for label, path in (('icon', f'usr/share/icons/hicolor/scalable/apps/{icon}.svg'),
                        ('pixmap', f'usr/share/pixmaps/{icon}.svg')):
        canvas = ET.parse(tree / path).getroot()
        nested = canvas.find('{*}svg')
        check(f'compact-{label}-square-vector', canvas.get('viewBox') == '0 0 64 64'
              and (canvas.get('width'), canvas.get('height')) == ('64', '64')
              and (nested.get('width'), nested.get('height')) == ('64', '64')
              and nested.get('viewBox') == original.get('viewBox')
              and nested.find('{*}path').attrib == symbol_path.attrib)
    # At 16px the olive symbol retains both its aspect and empty space above and below.
    with Image.open(tree / f'usr/share/icons/hicolor/16x16/apps/{icon}.png') as smallest:
        ink = smallest.getchannel('A').point(lambda a: 255 if a >= 128 else 0).getbbox()
        check('compact-symbol-proportions', ink == (1, 3, 15, 11))
    shapes = []
    for mode, suffix, ink in (('light', '', '#191C20'), ('dark', '-dark', '#F7F8F4')):
        data = (signature / f'WayOS-on-{mode}.svg').read_bytes()
        hicolor = tree / f'usr/share/icons/hicolor/scalable/apps/{icon}-text{suffix}.svg'
        check(f'theme-{mode}-signature', hicolor.read_bytes() == data)
        artwork = ET.fromstring(data)
        initial = artwork.findall('{*}path')
        letters = artwork.find('{*}g')
        check(f'theme-{mode}-single-initial', len(initial) == 1 and initial[0].get('d') == symbol_path.get('d')
              and initial[0].get('fill') == '#808A26' and letters.get('fill') == ink
              and len(letters.findall('{*}path')) == 4 and len(artwork.findall('.//{*}path')) == 5)
        shapes.append([(p.get('d'), p.get('transform')) for p in artwork.findall('.//{*}path')])
    check('same-outline-on-both-backgrounds', shapes[0] == shapes[1])
    vendor = tree / brand.VENDOR_LOGOS.lstrip('/')
    combined = signature / 'WayOS-on-dark.svg'
    check('vendor-integrated-signature', (vendor / 'logo-text.svg').read_bytes() == combined.read_bytes())
    original = ET.parse(combined).getroot()
    login = ET.parse(tree / f'usr/share/pixmaps/{icon}-text-dark.svg').getroot()
    check('login-64px-vector', (login.get('width'), login.get('height')) == ('209', '64')
          and login.get('viewBox') == original.get('viewBox')
          and [ET.tostring(e) for e in login] == [ET.tostring(e) for e in original])
    with Image.open(vendor / 'logo-text-64.png') as banner:
        ink = banner.getchannel('A').point(lambda a: 255 if a >= 128 else 0).getbbox()
        check('vendor-64px-signature-proportions', banner.size == (209, 64) and ink == (8, 7, 201, 57))


def scratch_root(scratch, tools):
    """A scratch root with an empty dpkg database, and stand-ins first on PATH that give each
    dpkg tool that root. Nothing of the host's dpkg or alternatives is read or written."""
    root, stub = scratch / 'root', scratch / 'bin'
    admin = root / 'var/lib/dpkg'
    (admin / 'info').mkdir(parents=True)
    (admin / 'updates').mkdir()
    (admin / 'alternatives').mkdir()
    (admin / 'status').write_text('')
    (root / 'etc/alternatives').mkdir(parents=True)
    stub.mkdir()
    for tool, options in tools.items():
        (stub / tool).write_text(f'#!/bin/sh\nexec /usr/bin/{tool} {options.format(root=root, admin=admin)} "$@"\n')
        (stub / tool).chmod(0o755)
    env = dict(os.environ, DPKG_ROOT=str(root), PATH=f'{stub}:{os.environ["PATH"]}')
    return root, admin, env


def alternatives(tree, scratch, kind):
    """waylinux-brand's postinst and prerm in a scratch root (update-alternatives --root): each
    alternative of the base is registered on configure, points at the brand's path, and is gone
    after remove; another package's choice of the same name is left as it was."""
    root, admin, env = scratch_root(scratch, {'update-alternatives': '--root "{root}" --instdir "{root}" --altdir "{root}/etc/alternatives" --admindir "{admin}/alternatives"'})
    run = lambda script, *args: subprocess.run(['sh', str(tree / 'DEBIAN' / script), *args], env=env,
                                               capture_output=True, text=True)
    for name, link, path, _priority in brand.BASES[kind]['alternatives']:
        if (tree / path.lstrip('/')).is_dir():
            (root / path.lstrip('/')).mkdir(parents=True, exist_ok=True)
        else:
            (root / path.lstrip('/')).parent.mkdir(parents=True, exist_ok=True)
            (root / path.lstrip('/')).write_text('ours\n')
        (root / link.lstrip('/')).parent.mkdir(parents=True, exist_ok=True)
    configured = run('postinst', 'configure')
    ok = configured.returncode == 0
    for name, link, path, _priority in brand.BASES[kind]['alternatives']:
        ok = ok and os.readlink(root / 'etc/alternatives' / name) == path and \
            os.readlink(root / link.lstrip('/')) == f'/etc/alternatives/{name}'
    check(f'{kind}-alternatives-install', ok, configured.stderr[-300:])
    removed = run('prerm', 'remove')
    check(f'{kind}-alternatives-remove', removed.returncode == 0 and not any(
        os.path.lexists(root / 'etc/alternatives' / name) or (admin / 'alternatives' / name).exists()
        for name, *_rest in brand.BASES[kind]['alternatives']), removed.stderr[-300:])


def staged(work, kind, env):
    """Two stagings of the base's packages (named with --base, as image/debian/brand.sh calls
    it); both must give the same bytes."""
    option = ['--base', kind]
    results = [subprocess.run([sys.executable, str(ROOT / 'brand/brand.py'), *option, 'stage',
                               str(work / f'{kind}-{n}'), BUILD], env=env, capture_output=True, text=True)
               for n in ('a', 'b')]
    check(f'{kind}-stage', all(r.returncode == 0 for r in results), results[0].stderr[-400:])
    for deb in ('waylinux-brand.deb', 'waylinux-base-files.deb'):
        same = (work / f'{kind}-a' / deb).read_bytes() == (work / f'{kind}-b' / deb).read_bytes()
        check(f'{kind}-reproducible-{deb}', same)
    return work / f'{kind}-a'


def main():
    values = brand.conf(base='debian')
    one_place(values)
    work = Path(os.environ['TMPDIR']) / 'brand-test'
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    env = dict(os.environ, SOURCE_DATE_EPOCH='1763400000')
    release_versions(work)
    retired(work, env)
    staging = staged(work, 'debian', env)
    artwork(staging, values, env)
    debian(staging, values, work)
    shutil.rmtree(work)
    print(f'brand: {"FAIL " + ", ".join(failures) if failures else "PASS"}')
    return 1 if failures else 0


def release_versions(work):
    source = (brand.HERE / 'brand.conf').read_text()
    check('single-release-number', source.count('\nVERSION_ID=') == 1 and '\nIMAGE_VERSION=' not in source)
    config = work / 'release.conf'
    alternate = re.sub(r'^VERSION_ID="[^"]+"$', 'VERSION_ID="1.2.3"', source, flags=re.M)
    config.write_text(alternate)
    current = brand.conf(config, base='debian')
    check('derived-image-version', current['IMAGE_VERSION'] == current['VERSION_ID'] == '1.2.3'
          and current['PRETTY_NAME'] == f"{current['NAME']} 1.2.3 Preview")
    first = brand.os_release(current, BUILD, 'debian')
    next_build = 'b' * 40
    check('rebuild-changes-only-build-id',
          brand.os_release(current, next_build, 'debian') ==
          first.replace('BUILD_ID=' + BUILD[:12], 'BUILD_ID=' + next_build[:12]))
    # Previous releases could carry a separate Debian package/image revision.
    config.write_text(alternate + 'IMAGE_VERSION="1.2.3.4"\n')
    older = brand.conf(config)
    check('legacy-image-version', older['VERSION_ID'] == '1.2.3' and older['IMAGE_VERSION'] == '1.2.3.4')


def retired(work, env):
    """The earlier base is retired: its values are read for no package, and neither the module nor
    the program makes its packages or its identity files; nothing is written."""
    try:
        brand.conf(base='ubuntu')
        refused = False
    except ValueError as error:
        refused = 'retired' in str(error)
    check('earlier-base-values-refused', refused)
    for command in ('stage', 'identity'):
        out = work / f'retired-{command}'
        done = subprocess.run([sys.executable, str(ROOT / 'brand/brand.py'), '--base', 'ubuntu', command,
                               str(out), BUILD], env=env, capture_output=True, text=True)
        check(f'earlier-base-{command}-refused', done.returncode != 0 and 'is retired' in done.stderr
              and not out.exists(), done.stderr[-300:])
    check('one-base-left', set(brand.BASES) == {'debian'}, str(sorted(brand.BASES)))


def artwork(staging, values, env):
    """What the brand's packages carry on any base: the icons, the wallpapers, the settings and
    the identity's own values; and the one address variable."""
    tree = staging / 'waylinux-brand'
    for size in brand.ICON_SIZES:
        png = tree / f'usr/share/icons/hicolor/{size}x{size}/apps/{values["LOGO"]}.png'
        check(f'icon-{size}', png.exists() and Image.open(png).size == (size, size))
    signature_artwork(tree, values['LOGO'])
    backgrounds = ET.parse(tree / 'usr/share/gnome-background-properties/waylinux.xml')
    check('wallpaper-display-names', [name.text for name in backgrounds.findall('wallpaper/name')] ==
          [values['NAME'], values['NAME'] + ' Night'])
    theme, _ = brand.plymouth_files(values)
    check('splash-display-name', f"Name={values['NAME']}" in theme.splitlines()
          and f"Description={values['PRETTY_NAME']} boot screen" in theme.splitlines())
    for variant in ('dark', 'light'):
        png = tree / f'usr/share/backgrounds/waylinux/waylinux-{variant}.png'
        check(f'wallpaper-{variant}', png.exists() and Image.open(png).size == brand.WALLPAPER)
    override = (tree / 'usr/share/glib-2.0/schemas/90_waylinux-brand.gschema.override').read_text()
    check('override-login-logo', f"logo='/usr/share/pixmaps/{values['LOGO']}-text-dark.svg'" in override)
    check('override-accent', f"accent-color='{values['ACCENT_NAME']}'" in override)
    check('override-neutral', not re.search(r'(?i)ubuntu|canonical|debian', override))
    release = (staging / 'waylinux-base-files' / brand.PRIVATE.lstrip('/') / 'usr/lib/os-release').read_text()
    fields = dict(line.split('=', 1) for line in release.splitlines())
    check('os-release-name', fields['NAME'] == 'WayOS' and
          fields['PRETTY_NAME'] == f'"WayOS {values["VERSION_ID"]} Preview"')
    release_number = values['VERSION_ID']
    check('preview-version-fields', re.fullmatch(r'\d+\.\d+\.\d+', release_number)
          and fields['VERSION_ID'] == fields['IMAGE_VERSION'] == release_number
          and fields['VERSION'] == f'"{release_number} Preview"' and fields['VARIANT_ID'] == 'preview'
          and fields['RELEASE_TYPE'] == 'development')
    check('os-release-vendor', fields['VENDOR_NAME'] == '"The WayOS project"')
    check('os-release-default-hostname', fields['DEFAULT_HOSTNAME'] == 'wayos')
    check('os-release-compatible-id', fields['ID'] == 'waylinux' and fields['IMAGE_ID'] == 'waylinux-preview'
          and fields['LOGO'] == 'waylinux-logo')
    for package in ('waylinux-brand', 'waylinux-base-files'):
        control = (staging / package / 'DEBIAN/control').read_text().splitlines()
        check(f'package-vendor-{package}', f"Maintainer: {values['VENDOR_NAME']} <{values['HOME_URL']}>" in control)
        version = subprocess.check_output(['dpkg-deb', '-f', str(staging / (package + '.deb')), 'Version'],
                                          text=True).strip()
        check(f'package-preview-version-{package}', version == release_number and
              subprocess.run(['dpkg', '--compare-versions', version, 'gt', '0.2.1']).returncode == 0)
        notice = (staging / package / 'usr/share/doc' / package / 'copyright').read_text().splitlines()
        check(f'package-upstream-{package}', f"Upstream-Name: {values['NAME']}" in notice and
              f"Copyright: {values['VENDOR_NAME']}" in notice)
    issue_root = staging / 'waylinux-base-files' / brand.PRIVATE.lstrip('/') / 'etc'
    check('console-display-name', (issue_root/'issue').read_text().startswith(values['PRETTY_NAME'] + ' ')
          and (issue_root/'issue.net').read_text().rstrip() == values['PRETTY_NAME'])
    check('os-release-build', fields['BUILD_ID'] == BUILD[:12])
    check('os-release-no-codename', 'VERSION_CODENAME' not in fields)
    moved = subprocess.run([sys.executable, '-c', 'import sys; sys.path.insert(0, sys.argv[1]); import brand; '
                            'print(brand.os_release(brand.conf(base="debian"), sys.argv[2], "debian"))', str(ROOT / 'brand'), BUILD],
                           env=dict(env, WL_HOME_URL='https://example.org/waylinux'), capture_output=True, text=True)
    urls = re.findall(r'^\w+_URL="?([^"\n]*)', moved.stdout, re.M)
    check('home-url-one-variable', urls and all(u.startswith('https://example.org/waylinux') for u in urls), str(urls))


def packaged(staging, kind):
    for deb in ('waylinux-brand.deb', 'waylinux-base-files.deb'):
        listing = subprocess.run(['dpkg-deb', '-c', str(staging / deb)], capture_output=True, text=True).stdout
        check(f'{kind}-root-owned-{deb}', listing and all(' root/root ' in line for line in listing.splitlines()))
        check(f'{kind}-directory-modes-{deb}', all(line.startswith('drwxr-xr-x') for line in listing.splitlines()
                                                   if line.startswith('d')))


# The Debian trademark policy's notice and disclaimer (its own example sentences), and a compound
# of the base's name (the policy: "neither abbreviated or hyphenated, nor combined with any other
# word").
NOTICE = 'Debian is a registered trademark owned by Software in the Public Interest, Inc.'
COMPOUND = re.compile(r'(?i)[A-Za-z0-9][-_]?debian|debian[-_]?[A-Za-z0-9]')


def debian(staging, values, work):
    """The Debian base's packages: what they replace, divert, register and write."""
    tree, base = staging / 'waylinux-brand', staging / 'waylinux-base-files'
    # Diverted without rename: the identity files ship at the private path only.
    private = base / brand.PRIVATE.lstrip('/')
    shipped = [p for p in brand.BASES['debian']['diverted'] if os.path.lexists(base / p.lstrip('/'))]
    check('debian-live-paths-not-shipped', not shipped, str(shipped))
    info = subprocess.run(['dpkg-deb', '-f', str(staging / 'waylinux-brand.deb'), 'Provides', 'Conflicts',
                           'Replaces'], capture_output=True, text=True).stdout
    check('debian-control-brand', info == 'Provides: desktop-base (= 13.0.4)\nConflicts: desktop-base\n'
          'Replaces: desktop-base\n', info)
    # gdm3 48.0-2 recommends desktop-base (>= 10.0.0): the provided version must satisfy it.
    provided = re.search(r'desktop-base \(= ([^)]+)\)', info)
    satisfies = provided and subprocess.run(['dpkg', '--compare-versions', provided[1], 'ge', '10.0.0']).returncode == 0
    check('debian-provides-satisfies-gdm3-recommends', bool(satisfies), info)
    # Pre-Depends: base-files is configured before the preinst diverts its configuration files
    # (the fresh root's one bootstrap left /etc/issue.dpkg-new and no checksum with Depends).
    info = subprocess.run(['dpkg-deb', '-f', str(staging / 'waylinux-base-files.deb'), 'Pre-Depends', 'Depends'],
                          capture_output=True, text=True).stdout
    check('debian-control-base-files', info.strip() == 'Pre-Depends: base-files', info)
    files = {str(p.relative_to(tree)) for p in tree.rglob('*')} | {str(p.relative_to(base)) for p in base.rglob('*')}
    check('debian-no-splash', not [f for f in files if 'plymouth' in f], str([f for f in files if 'plymouth' in f]))
    check('debian-no-earlier-base-files', not files & {'etc/lsb-release', 'etc/legal', 'etc/update-motd.d',
                                                        'etc/dpkg/dpkg.cfg.d'}, str(sorted(files)[:5]))
    override = (tree / 'usr/share/glib-2.0/schemas/90_waylinux-brand.gschema.override').read_text()
    check('debian-override-no-start-in-overview', 'start-in-overview' not in override)
    check('debian-override-wallpaper', "picture-uri='file:///usr/share/backgrounds/waylinux/" in override)
    release = (private / 'usr/lib/os-release').read_text()
    fields = dict(line.split('=', 1) for line in release.splitlines())
    check('debian-os-release-id', fields['ID'] == values['ID'] and fields['ID_LIKE'] == 'debian')
    check('debian-os-release-no-codename', not {'UBUNTU_CODENAME', 'VERSION_CODENAME'} & set(fields))
    urls = {k: v.strip('"') for k, v in fields.items() if k.endswith('_URL')}
    check('debian-os-release-own-addresses', urls and all(v.startswith(values['HOME_URL']) for v in urls.values()),
          str(urls))
    shown = [line for line in release.splitlines() if re.search(r'(?i)debian|ubuntu|canonical', line)
             and not line.startswith('ID_LIKE=')]
    check('debian-os-release-no-base-name', not shown, str(shown))
    for path in ('etc/issue', 'etc/issue.net'):
        text = (private / path).read_text()
        check(f'debian-identity-{path}', values['NAME'] in text and not re.search(r'(?i)debian|ubuntu', text))
    motd = ' '.join((private / 'etc/motd').read_text().split())
    # Both words of the disclaimer (the policy's example says "not affiliated"; the project's
    # texts say "not affiliated with or endorsed by"), and the notice.
    check('debian-motd-notice', NOTICE in motd and
          f"{values['NAME']} is not affiliated with or endorsed by Debian." in motd, motd)
    check('debian-motd-no-earlier-base', not re.search(r'(?i)ubuntu|canonical', motd), motd)
    origin = base / 'etc/dpkg/origins' / values['ID']
    vendor = dict(line.split(': ', 1) for line in origin.read_text().splitlines())
    check('debian-vendor-record', vendor == {'Vendor': values['NAME'], 'Vendor-URL': values['HOME_URL'],
                                              'Bugs': values['BUG_REPORT_URL'], 'Parent': 'Debian'}, str(vendor))
    default = private / 'etc/dpkg/origins/default'
    check('debian-vendor-default', default.is_symlink() and os.readlink(default) == values['ID'])
    identity = [p for p in base.rglob('*') if p.is_file() and 'DEBIAN' not in p.parts]
    compounds = [f'{p.name}: {line}' for p in identity for line in p.read_text().splitlines() if COMPOUND.search(line)]
    check('debian-no-compound-name', not compounds, str(compounds))
    for name, link, path, _priority in brand.BASES['debian']['alternatives']:
        folder = tree / path.lstrip('/')
        check(f'debian-alternative-{name}-folder', folder.is_dir() and any(folder.iterdir()))
        check(f'debian-alternative-{name}-parent', (tree / link.lstrip('/')).parent.is_dir())
    preinst = (base / 'DEBIAN/preinst').read_text()
    check('debian-diverts-every-identity-file', all(p in preinst for p in brand.BASES['debian']['diverted']))
    copy_diversions(base, work / 'debian-divert')
    alternatives(tree, work / 'debian-alternatives', 'debian')
    packaged(staging, 'debian')


# The dpkg tools the copy scripts change state with: a stand-in for each counts its calls and
# fails the one whose number is in FAIL_AT, so every step of every script can be made to fail.
FAILING = {'cp': '', 'mv': '', 'rm': '', 'dpkg-divert': '--instdir="{root}" --admindir="{admin}"'}


class CopyRoot:
    """A scratch root, a dpkg database and the stand-ins, for waylinux-base-files' copy scripts.
    unpack() and drop() do what dpkg does with the package's own files; run() runs one script."""

    def __init__(self, package, scratch):
        self.package, self.scratch = package, scratch
        self.root, self.admin, self.env = scratch_root(scratch, {})
        stub = scratch / 'bin'
        self.count = scratch / 'count'
        for tool, options in FAILING.items():
            (stub / tool).write_text(
                '#!/bin/sh\n'
                # With WAY_FAIL_MATCH, only the calls whose arguments hold that word are counted.
                'if [ -n "${WAY_FAIL_MATCH:-}" ]; then case " $* " in *" $WAY_FAIL_MATCH "*) ;; *) exec /usr/bin/' +
                tool + ' ' + options.format(root=self.root, admin=self.admin) + ' "$@" ;; esac; fi\n'
                'n=$(($(cat "$WAY_COUNT" 2>/dev/null || echo 0) + 1)); echo "$n" > "$WAY_COUNT"\n'
                '[ "$n" = "${WAY_FAIL_AT:-0}" ] && exit 1\n'
                f'exec /usr/bin/{tool} {options.format(root=self.root, admin=self.admin)} "$@"\n')
            (stub / tool).chmod(0o755)
        self.paths = brand.BASES['debian']['diverted']
        self.hidden = brand.BASES['debian']['hidden']

    def place(self, path):
        return self.root / path.lstrip('/')

    def base_install(self, tag='distributor'):
        """The base's own files at the live paths (origins/default is a link, as on Debian)."""
        for path in self.paths + self.hidden:
            target = self.place(path)
            target.parent.mkdir(parents=True, exist_ok=True)
            if path.endswith('/default'):
                target.symlink_to(tag)
            else:
                target.write_text(tag + '\n')

    def unpack(self, tag=None):
        """dpkg unpacks the package's files; tag changes the private copies (a later version)."""
        for source in sorted(self.package.rglob('*')):
            if 'DEBIAN' in source.relative_to(self.package).parts or source.is_dir():
                continue
            target = self.root / source.relative_to(self.package)
            target.parent.mkdir(parents=True, exist_ok=True)
            if os.path.lexists(target):
                target.unlink()
            if source.is_symlink():
                target.symlink_to(os.readlink(source))
            else:
                target.write_bytes(source.read_bytes() + (tag.encode() if tag else b''))

    def drop(self):
        """dpkg removes the package's files."""
        for source in self.package.rglob('*'):
            target = self.root / source.relative_to(self.package)
            if 'DEBIAN' not in source.relative_to(self.package).parts and not source.is_dir() and \
                    os.path.lexists(target):
                target.unlink()

    def run(self, script, *args, fail_at=0, match=''):
        self.count.write_text('0')
        env = dict(self.env, WAY_COUNT=str(self.count), WAY_FAIL_AT=str(fail_at), WAY_FAIL_MATCH=match)
        return subprocess.run(['sh', str(self.package / 'DEBIAN' / script), *args], env=env,
                              capture_output=True, text=True)

    def calls(self):
        return int(self.count.read_text() or 0)

    def got(self, path):
        target = self.place(path)
        if not os.path.lexists(target):
            return None
        return os.readlink(target) if target.is_symlink() else target.read_text()

    def ours(self, path):
        source = self.package / brand.PRIVATE.lstrip('/') / path.lstrip('/')
        return os.readlink(source) if source.is_symlink() else source.read_text()

    def diversions(self):
        listed = (self.admin / 'diversions').read_text() if (self.admin / 'diversions').exists() else ''
        lines = listed.splitlines()
        return {tuple(lines[i:i + 3]) for i in range(0, len(lines) - 2, 3)}

    def whole(self, allowed):
        """Every live path present and holding one of the allowed contents ('base' or 'ours')."""
        bad = []
        for path in self.paths:
            now = self.got(path)
            right = {'base': self.base_text(path), 'ours': self.ours(path)}
            if now is None or now not in {right[a] for a in allowed}:
                bad.append(f'{path}={now!r}')
        return bad

    def base_text(self, path, tag='distributor'):
        return tag if path.endswith('/default') else tag + '\n'


def copy_diversions(package, scratch):
    """waylinux-base-files on the Debian base, diverting without rename, in scratch roots: first
    install, second install, a base-files upgrade then an upgrade of ours, removal, purge, a file
    in the way at install and at removal, and a failure at every step of install and of removal.
    After each step and each failure, every live path is present and holds the base's file or
    ours; dpkg's own recovery call then gives a whole state."""
    counter = iter(range(10 ** 6))
    fresh = lambda: CopyRoot(package, scratch / f'r{next(counter)}')
    divs = lambda r: {(p, p + '.distrib', 'waylinux-base-files') for p in r.paths + r.hidden}

    def install(r, *, fail_at=0, upgrade=False):
        pre = r.run('preinst', 'upgrade' if upgrade else 'install', '0.1.0', fail_at=fail_at)
        used = r.calls()
        if pre.returncode:
            return 'preinst', pre, used
        # Between preinst and unpack, and while dpkg unpacks: the live files are the base's own.
        if r.whole({'base'} if not upgrade else {'base', 'ours'}):
            return 'gap-before-unpack', pre, used
        r.unpack()
        if r.whole({'base', 'ours'}):
            return 'gap-after-unpack', pre, used
        post = r.run('postinst', 'configure', '', fail_at=max(fail_at - used, 0) if fail_at else 0)
        return ('postinst' if post.returncode else None), post, used + r.calls()

    r = fresh()
    r.base_install()
    step, out, _ = install(r)
    check('copy-install', step is None and not r.whole({'ours'}) and r.diversions() == divs(r) and
          all(r.got(p + '.distrib') == r.base_text(p) for p in r.paths) and
          not os.path.lexists(r.place(r.hidden[0])), f'{step} {out.stderr[-300:]} {r.whole({"ours"})}')
    step, out, _ = install(r, upgrade=True)
    check('copy-second-install', step is None and not r.whole({'ours'}) and
          all(r.got(p + '.distrib') == r.base_text(p) for p in r.paths), out.stderr[-300:])
    # base-files is upgraded: dpkg writes its new files to the diverted names. Then ours is.
    for path in r.paths:
        aside = r.place(path + '.distrib')
        aside.unlink()
        if path.endswith('/default'):
            aside.symlink_to('distributor-2')
        else:
            aside.write_text('distributor-2\n')
    pre = r.run('preinst', 'upgrade', '0.1.0')
    r.unpack(tag='v2')
    post = r.run('postinst', 'configure', '0.1.0')
    check('copy-upgrade', not pre.returncode and not post.returncode and
          all(r.got(p) == r.ours(p) + ('' if p.endswith('/default') else 'v2') for p in r.paths) and
          all(r.got(p + '.distrib') == r.base_text(p, 'distributor-2') for p in r.paths),
          pre.stderr[-200:] + post.stderr[-200:])
    r.unpack()
    r.run('postinst', 'configure', '0.1.0')
    # Removal, with one live file changed by hand since: it is kept aside, not lost.
    hand = r.paths[1]
    r.place(hand).write_text('by hand\n')
    pre = r.run('prerm', 'remove')
    after_prerm = [p for p in r.paths if r.got(p) != r.base_text(p, 'distributor-2')]
    r.drop()
    # Between dpkg removing the package's files and postrm: the base's files are in place.
    after_prerm += [p for p in r.paths if r.got(p) != r.base_text(p, 'distributor-2')]
    post = r.run('postrm', 'remove')
    check('copy-remove', not pre.returncode and not post.returncode and not after_prerm and
          not r.diversions() and all(r.got(p) == r.base_text(p, 'distributor-2') for p in r.paths) and
          not any(os.path.lexists(r.place(p + '.distrib')) for p in r.paths) and
          r.got(r.hidden[0]) == 'distributor\n', pre.stderr[-200:] + post.stderr[-200:])
    check('copy-remove-keeps-a-file-in-the-way', r.got(hand + '.waylinux-old') == 'by hand\n')
    purged = r.run('postrm', 'purge')
    check('copy-purge', not purged.returncode and not os.path.lexists(r.place(hand + '.waylinux-old')),
          purged.stderr[-200:])
    # A file already at a diverted name when the package is first installed: kept aside.
    r = fresh()
    r.base_install()
    r.place(r.paths[2] + '.distrib').write_text('in the way\n')
    step, out, _ = install(r)
    check('copy-install-keeps-a-file-in-the-way', step is None and
          r.got(r.paths[2] + '.distrib.waylinux-old') == 'in the way\n' and
          r.got(r.paths[2] + '.distrib') == r.base_text(r.paths[2]), out.stderr[-200:])
    # A failure at each step of install: present after it, then dpkg's abort-install (a failed
    # preinst) gives back the base's state, or a configure run again finishes (a failed postinst).
    faults, n = [], 0
    while True:
        n += 1
        r = fresh()
        r.base_install()
        step, out, used = install(r, fail_at=n)
        if step is None:
            break
        if r.whole({'base', 'ours'}):
            faults.append(f'install step {n} ({step}): {r.whole({"base", "ours"})}')
        if step == 'preinst':
            undo = r.run('postrm', 'abort-install', '')
            if undo.returncode or r.whole({'base'}) or r.diversions() or \
                    any(os.path.lexists(r.place(p + '.distrib')) for p in r.paths) or \
                    r.got(r.hidden[0]) != 'distributor\n':
                faults.append(f'install step {n}: abort-install left {r.whole({"base"})} {r.diversions()}')
        else:
            again = r.run('postinst', 'configure', '')
            if again.returncode or r.whole({'ours'}):
                faults.append(f'install step {n}: configure again left {r.whole({"ours"})}')
    check('copy-install-fails-at-every-step', n > 10 and not faults, f'{n - 1} steps; ' + '; '.join(faults[:3]))
    # A failure at each step of removal: present after it; dpkg's abort-remove (a failed prerm)
    # gives back the installed state; a failed postrm leaves the base's files in place.
    faults, n = [], 0
    while True:
        n += 1
        r = fresh()
        r.base_install()
        install(r)
        pre = r.run('prerm', 'remove', fail_at=n)
        used = r.calls()
        if pre.returncode:
            if r.whole({'base', 'ours'}):
                faults.append(f'remove step {n} (prerm): {r.whole({"base", "ours"})}')
            undo = r.run('postinst', 'abort-remove')
            if undo.returncode or r.whole({'ours'}) or r.diversions() != divs(r):
                faults.append(f'remove step {n}: abort-remove left {r.whole({"ours"})}')
            continue
        r.drop()
        post = r.run('postrm', 'remove', fail_at=n - used)
        if not post.returncode and n - used > 0:
            break
        if r.whole({'base'}):
            faults.append(f'remove step {n} (postrm): {r.whole({"base"})}')
        if not post.returncode:
            break
    check('copy-remove-fails-at-every-step', n > 10 and not faults, f'{n} steps; ' + '; '.join(faults[:3]))
    for how in ('remove', 'purge', 'abort-install'):
        failed_unregister(fresh, how)
    lost_original(fresh)


ESSENTIAL = ('/usr/lib/os-release', '/etc/issue', '/etc/issue.net')


# The repair each lost original's refusal must name (base-files' Conffiles: /etc/issue and
# /etc/issue.net; a configuration file comes back on a reinstall only with dpkg's confmiss).
REPAIR = {'/usr/lib/os-release': 'apt-get install --reinstall base-files',
          '/etc/issue': 'apt-get install --reinstall -o Dpkg::Options::=--force-confmiss base-files',
          '/etc/issue.net': 'apt-get install --reinstall -o Dpkg::Options::=--force-confmiss base-files'}


def lost_original(fresh):
    """For each Essential path, a diversion of ours whose saved original is gone (a damaged
    system): an upgrade, a removal (prerm, and postrm's remove and purge) and dpkg's
    abort-install refuse to act on it, keep the diversion and leave the live file, each naming
    the repair for that path; once the original is back (what the repair does: base-files
    writes it to *.distrib) the removal succeeds. The repair itself is run in the guest cycle."""
    faults = []
    for path in ESSENTIAL:
        r = fresh()
        r.base_install()
        r.run('preinst', 'install')
        r.unpack()
        r.run('postinst', 'configure', '')
        r.place(path + '.distrib').unlink()
        said = f'waylinux-base-files: to repair: {REPAIR[path]}'

        def refused(step, out):
            if r.got(path) is None:
                faults.append(f'{path} {step}: the live file is gone')
            if path not in {d[0] for d in r.diversions()}:
                faults.append(f'{path} {step}: the diversion is gone')
            if out is not None and (not out.returncode or said not in out.stderr.splitlines()):
                faults.append(f'{path} {step}: no refusal naming {REPAIR[path]!r}: {out.stderr[-160:]!r}')

        refused('preinst upgrade', r.run('preinst', 'upgrade', '0.1.0'))
        refused('prerm remove', r.run('prerm', 'remove'))
        if r.got(path) != r.ours(path):
            faults.append(f'{path} prerm remove: the live file changed: {r.got(path)!r}')
        r.run('postinst', 'abort-remove')
        refused('postinst abort-remove', None)
        # The repair's effect: base-files writes its file to the diverted name. Then the removal.
        r.place(path + '.distrib').write_text(r.base_text(path))
        pre = r.run('prerm', 'remove')
        r.drop()
        post = r.run('postrm', 'remove')
        if pre.returncode or post.returncode or any(r.got(p) != r.base_text(p) for p in ESSENTIAL) or r.diversions():
            faults.append(f'{path}: after the repair the removal is not whole: {pre.stderr[-120:]!r} {r.diversions()}')
        # postrm's remove and purge reached with the original lost (prerm passed over): both refuse.
        for how in ('remove', 'purge'):
            r = fresh()
            r.base_install()
            r.run('preinst', 'install')
            r.unpack()
            r.run('postinst', 'configure', '')
            r.place(path + '.distrib').unlink()
            r.drop()
            refused(f'postrm {how}', r.run('postrm', how))
        # An aborted install over the lost original keeps its diversion; the other paths end whole.
        r = fresh()
        r.base_install()
        r.run('preinst', 'install')
        r.unpack()
        r.run('postinst', 'configure', '')
        r.place(path + '.distrib').unlink()
        out = r.run('postrm', 'abort-install', '')
        refused('postrm abort-install', None)
        if said not in out.stderr.splitlines():
            faults.append(f'{path} postrm abort-install: no repair named')
        others = [p for p in ESSENTIAL if p != path and (r.got(p) != r.base_text(p) or os.path.lexists(r.place(p + '.distrib')))]
        if others or {d[0] for d in r.diversions()} != {path}:
            faults.append(f'{path} postrm abort-install: the other paths are not the base\'s: {others} {r.diversions()}')
    check('copy-saved-original-missing', not faults, '; '.join(faults[:4]))


def failed_unregister(fresh, how):
    """postrm (remove, purge, abort-install) whose unregistering of a diversion fails, then an
    install again and a removal again. After EVERY step: each Essential live file is there and is
    the base's or ours, and while this package diverts an Essential path its saved original is
    the base's own; at the end the base's files are back and nothing is diverted."""
    r = fresh()
    r.base_install()
    faults = []

    def look(step):
        owned = {d[0] for d in r.diversions()}
        for path in ESSENTIAL:
            now = r.got(path)
            if now not in (r.base_text(path), r.ours(path)):
                faults.append(f'{step}: {path} is {now!r}')
            if path in owned and r.got(path + '.distrib') != r.base_text(path):
                faults.append(f'{step}: {path} diverted, its saved original {r.got(path + ".distrib")!r}')

    def go(step, script, *args, **fail):
        out = r.run(script, *args, **fail)
        look(f'{step} ({"failed" if out.returncode else "ok"})')
        return out

    if how == 'abort-install':
        go('preinst install', 'preinst', 'install')
        go('postrm abort-install, unregister fails', 'postrm', 'abort-install', '', fail_at=1, match='--remove')
    else:
        go('preinst install', 'preinst', 'install')
        r.unpack()
        look('unpack')
        go('postinst configure', 'postinst', 'configure', '')
        go('prerm remove', 'prerm', 'remove')
        r.drop()
        look('files removed')
        go(f'postrm {how}, unregister fails', 'postrm', how, fail_at=1, match='--remove')
    # Installed again, then removed again (dpkg's recovery after a refused preinst included).
    pre = go('preinst install again', 'preinst', 'install')
    if pre.returncode:
        go('postrm abort-install after the refusal', 'postrm', 'abort-install', '')
    else:
        r.unpack()
        look('unpack again')
        go('postinst configure again', 'postinst', 'configure', '')
        pre = go('prerm remove again', 'prerm', 'remove')
        if pre.returncode:
            go('postinst abort-remove', 'postinst', 'abort-remove')
        else:
            r.drop()
            look('files removed again')
            go('postrm remove again', 'postrm', 'remove')
            if r.diversions() or any(r.got(p) != r.base_text(p) for p in ESSENTIAL):
                faults.append(f'end: diversions {sorted(d[0] for d in r.diversions())}, '
                              f'{[(p, r.got(p)) for p in ESSENTIAL]}')
    check(f'copy-unregister-fails-at-{how}', not faults, '; '.join(faults[:4]))


if __name__ == '__main__':
    sys.exit(main())

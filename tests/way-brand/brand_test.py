#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of the brand package (brand/): one copy of each choice, the renders, the identity
files and the two packages on each base (ubuntu, debian), their diversions and alternatives run
in scratch roots. Needs no image and no guest."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'brand'))
import brand  # noqa: E402
import svg  # noqa: E402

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


def sixteen_pixels(png):
    """The 16 px mark keeps two Cobalt posts apart from the Lumen waypoint."""
    image = Image.open(png).convert('RGB')
    cobalt, lumen = svg.colour(brand.conf()['COBALT']), svg.colour(brand.conf()['LUMEN'])
    near = lambda p, c: max(abs(a - b) for a, b in zip(p, c)) <= 40
    column = lambda x, c: sum(near(image.getpixel((x, y)), c) for y in range(16))
    posts = [x for x in range(16) if column(x, cobalt) >= 6]
    way = [x for x in range(16) if column(x, lumen) >= 4]
    left, right = [x for x in posts if x < 8], [x for x in posts if x >= 8]
    gaps = left and way and right and max(left) < min(way) - 1 and max(way) < min(right) - 1
    return bool(left and right and way and gaps), f'posts={posts} waypoint={way}'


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


def diversions(base, scratch, kind):
    """The package's preinst and postrm, run in a scratch root: dpkg-divert is given that root
    (--instdir, --admindir) by a stand-in first on PATH, and the scripts reach files through
    $DPKG_ROOT as dpkg gives it to them. A diverted path that is a symbolic link in the package
    (dpkg's origins/default) is one in the distributor's root too."""
    paths = brand.BASES[kind]['diverted'] + brand.BASES[kind]['hidden']
    hidden = set(brand.BASES[kind]['hidden'])
    root, admin, env = scratch_root(scratch, {'dpkg-divert': '--instdir="{root}" --admindir="{admin}"'})
    run = lambda script, *args: subprocess.run(['sh', str(base / 'DEBIAN' / script), *args], env=env,
                                               capture_output=True, text=True)
    place = lambda path: root / path.lstrip('/')
    links = {path for path in paths if (base / path.lstrip('/')).is_symlink()}

    def put(path, text):
        if path in links:
            place(path).symlink_to(text)
        else:
            place(path).write_text(text + '\n')

    def got(path):
        target = place(path)
        return os.readlink(target) if target.is_symlink() else target.read_text().rstrip('\n')

    for path in paths:
        place(path).parent.mkdir(parents=True, exist_ok=True)
        put(path, 'distributor')
    added = run('preinst', 'install')
    for path in paths:
        if path not in hidden:
            put(path, 'ours')  # dpkg unpacks the package
    check(f'{kind}-divert-install', added.returncode == 0 and all(
        got(path + '.distrib') == 'distributor' for path in paths) and
        not any(os.path.lexists(place(path)) for path in hidden), added.stderr[-300:])
    # dpkg remove: the package's files (none of the diverted ones is a conffile) go before postrm.
    # One stays, as if made again by hand: it must be kept aside, not block the removal.
    kept = paths[1]
    for path in paths:
        if path != kept and path not in hidden:
            place(path).unlink()
    removed = run('postrm', 'remove')
    listed = (admin / 'diversions').read_text() if (admin / 'diversions').exists() else ''
    check(f'{kind}-divert-remove', removed.returncode == 0 and not listed.strip() and all(
        got(path) == 'distributor' and not os.path.lexists(place(path + '.distrib'))
        for path in paths), removed.stderr[-300:])
    check(f'{kind}-divert-remove-keeps-a-file-in-the-way', got(kept + '.waylinux-old') == 'ours')
    purged = run('postrm', 'purge')
    check(f'{kind}-divert-purge', purged.returncode == 0 and not place(kept + '.waylinux-old').exists(),
          purged.stderr[-300:])
    conffiles = (base / 'DEBIAN/conffiles').read_text().split() if (base / 'DEBIAN/conffiles').exists() else []
    check(f'{kind}-identity-not-conffiles', not set(conffiles) & set(paths), str(conffiles))
    shipped = [path for path in hidden if os.path.lexists(base / path.lstrip('/'))]
    check(f'{kind}-hidden-not-shipped', not shipped, str(shipped))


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
    """Two stagings of the base's packages (the default base without --base, as
    image/brand-stage.sh calls it); both must give the same bytes."""
    option = [] if kind == 'ubuntu' else ['--base', kind]
    results = [subprocess.run([sys.executable, str(ROOT / 'brand/brand.py'), *option, 'stage',
                               str(work / f'{kind}-{n}'), BUILD], env=env, capture_output=True, text=True)
               for n in ('a', 'b')]
    check(f'{kind}-stage', all(r.returncode == 0 for r in results), results[0].stderr[-400:])
    for deb in ('waylinux-brand.deb', 'waylinux-base-files.deb'):
        same = (work / f'{kind}-a' / deb).read_bytes() == (work / f'{kind}-b' / deb).read_bytes()
        check(f'{kind}-reproducible-{deb}', same)
    return work / f'{kind}-a'


def main():
    values = brand.conf()
    one_place(values)
    work = Path(os.environ['TMPDIR']) / 'brand-test'
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    env = dict(os.environ, SOURCE_DATE_EPOCH='1763400000')
    earlier(staged(work, 'ubuntu', env), values, env, work)
    debian(staged(work, 'debian', env), brand.conf(base='debian'), work)
    shutil.rmtree(work)
    print(f'brand: {"FAIL " + ", ".join(failures) if failures else "PASS"}')
    return 1 if failures else 0


def earlier(staging, values, env, work):
    """The earlier base's packages, as they were before the base selector (same names, same files)."""
    tree = staging / 'waylinux-brand'
    for size in brand.ICON_SIZES:
        png = tree / f'usr/share/icons/hicolor/{size}x{size}/apps/{values["LOGO"]}.png'
        check(f'icon-{size}', png.exists() and Image.open(png).size == (size, size))
    ok, detail = sixteen_pixels(tree / f'usr/share/icons/hicolor/16x16/apps/{values["LOGO"]}.png')
    check('icon-16-legible', ok, detail)
    for name in (values['LOGO'], f'{values["LOGO"]}-text', f'{values["LOGO"]}-text-dark'):
        text = (tree / f'usr/share/icons/hicolor/scalable/apps/{name}.svg').read_text()
        body = re.sub(r'<!--.*?-->', '', text, flags=re.S)
        check(f'outlined-{name}', '<text' not in body and 'font' not in body.lower() and '@' not in body)
        svg.Drawing(text)
    for variant in ('dark', 'light'):
        png = tree / f'usr/share/backgrounds/waylinux/waylinux-{variant}.png'
        check(f'wallpaper-{variant}', png.exists() and Image.open(png).size == brand.WALLPAPER)
    override = (tree / 'usr/share/glib-2.0/schemas/90_waylinux-brand.gschema.override').read_text()
    check('override-login-logo', f"logo='/usr/share/pixmaps/{values['LOGO']}-text-dark.svg'" in override)
    check('override-accent', f"accent-color='{values['ACCENT_NAME']}'" in override)
    check('override-neutral', not re.search(r'(?i)ubuntu|canonical', override))
    script = (tree / 'usr/share/plymouth/themes/waylinux/waylinux.script').read_text()
    check('plymouth-filled', '@' not in script and 'Window.SetBackgroundTopColor(0.0588' in script)
    base = staging / 'waylinux-base-files'
    release = (base / 'usr/lib/os-release').read_text()
    fields = dict(line.split('=', 1) for line in release.splitlines())
    check('os-release-name', fields['NAME'] == '"WayLinux"' or fields['NAME'] == 'WayLinux')
    check('os-release-id', fields['ID'] == values['ID'] and fields['LOGO'] == values['LOGO'])
    check('os-release-build', fields['BUILD_ID'] == BUILD[:12])
    shown = [line for line in release.splitlines()
             if re.search(r'(?i)ubuntu|canonical', line) and not re.match(r'(ID_LIKE|UBUNTU_CODENAME)=', line)]
    check('os-release-no-distributor', not shown, str(shown))
    check('os-release-no-codename', 'VERSION_CODENAME' not in fields)
    for path in ('etc/issue', 'etc/issue.net', 'etc/lsb-release', 'etc/update-motd.d/00-header',
                 'etc/update-motd.d/10-help-text'):
        text = (base / path).read_text()
        check(f'identity-{path}', values['NAME'] in text and not re.search(r'(?i)ubuntu|canonical', text))
    legal = (base / 'etc/legal').read_text()
    check('legal-attribution', 'not affiliated with or endorsed by' in legal and values['HOME_URL'] in legal)
    moved = subprocess.run([sys.executable, '-c', 'import sys; sys.path.insert(0, sys.argv[1]); import brand; '
                            'print(brand.os_release(brand.conf(), sys.argv[2]))', str(ROOT / 'brand'), BUILD],
                           env=dict(env, WL_HOME_URL='https://example.org/waylinux'), capture_output=True, text=True)
    urls = re.findall(r'^\w+_URL="?([^"\n]*)', moved.stdout, re.M)
    check('home-url-one-variable', urls and all(u.startswith('https://example.org/waylinux') for u in urls), str(urls))
    for deb, wanted in (('waylinux-brand.deb', ('Provides: ubuntu-wallpapers, plymouth-theme',
                                               'Conflicts: ', 'Replaces: ')),
                        ('waylinux-base-files.deb', ('Depends: base-files',))):
        info = subprocess.run(['dpkg-deb', '-I', str(staging / deb)], capture_output=True, text=True).stdout
        check(f'control-{deb}', all(w in info for w in wanted), info[-300:])
    diversions(base, work / 'ubuntu-divert', 'ubuntu')
    alternatives(tree, work / 'ubuntu-alternatives', 'ubuntu')
    preinst = (base / 'DEBIAN/preinst').read_text()
    check('diverts-every-identity-file', all(p in preinst for p in brand.DIVERTED))
    packaged(staging, 'ubuntu')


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
    info = subprocess.run(['dpkg-deb', '-f', str(staging / 'waylinux-brand.deb'), 'Provides', 'Conflicts',
                           'Replaces'], capture_output=True, text=True).stdout
    check('debian-control-brand', info == 'Provides: desktop-base\nConflicts: desktop-base\n'
          'Replaces: desktop-base\n', info)
    info = subprocess.run(['dpkg-deb', '-f', str(staging / 'waylinux-base-files.deb'), 'Depends'],
                          capture_output=True, text=True).stdout
    check('debian-control-base-files', info.strip() == 'base-files', info)
    files = {str(p.relative_to(tree)) for p in tree.rglob('*')} | {str(p.relative_to(base)) for p in base.rglob('*')}
    check('debian-no-splash', not [f for f in files if 'plymouth' in f], str([f for f in files if 'plymouth' in f]))
    check('debian-no-earlier-base-files', not files & {'etc/lsb-release', 'etc/legal', 'etc/update-motd.d',
                                                        'etc/dpkg/dpkg.cfg.d'}, str(sorted(files)[:5]))
    override = (tree / 'usr/share/glib-2.0/schemas/90_waylinux-brand.gschema.override').read_text()
    check('debian-override-no-start-in-overview', 'start-in-overview' not in override)
    check('debian-override-wallpaper', "picture-uri='file:///usr/share/backgrounds/waylinux/" in override)
    release = (base / 'usr/lib/os-release').read_text()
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
        text = (base / path).read_text()
        check(f'debian-identity-{path}', values['NAME'] in text and not re.search(r'(?i)debian|ubuntu', text))
    motd = ' '.join((base / 'etc/motd').read_text().split())
    check('debian-motd-notice', NOTICE in motd and f"{values['NAME']} is not affiliated with Debian." in motd, motd)
    check('debian-motd-no-earlier-base', not re.search(r'(?i)ubuntu|canonical', motd), motd)
    origin = base / 'etc/dpkg/origins' / values['ID']
    vendor = dict(line.split(': ', 1) for line in origin.read_text().splitlines())
    check('debian-vendor-record', vendor == {'Vendor': values['NAME'], 'Vendor-URL': values['HOME_URL'],
                                              'Bugs': values['BUG_REPORT_URL'], 'Parent': 'Debian'}, str(vendor))
    default = base / 'etc/dpkg/origins/default'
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
    diversions(base, work / 'debian-divert', 'debian')
    alternatives(tree, work / 'debian-alternatives', 'debian')
    packaged(staging, 'debian')


if __name__ == '__main__':
    sys.exit(main())

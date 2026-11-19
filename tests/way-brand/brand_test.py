#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of the brand package (brand/): one copy of each choice, the renders, the identity
files and the two packages. Needs no image and no guest."""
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


def diversions(base, scratch):
    """The package's preinst and postrm, run in a scratch root: dpkg-divert is given that root
    (--instdir, --admindir) by a stand-in first on PATH, and the scripts reach files through
    $DPKG_ROOT as dpkg gives it to them. Nothing of the host's dpkg is read or written."""
    root, stub = scratch / 'root', scratch / 'bin'
    admin = root / 'var/lib/dpkg'
    (admin / 'info').mkdir(parents=True)
    (admin / 'updates').mkdir()
    (admin / 'status').write_text('')
    stub.mkdir()
    (stub / 'dpkg-divert').write_text(f'#!/bin/sh\nexec /usr/bin/dpkg-divert --instdir="{root}" '
                                      f'--admindir="{admin}" "$@"\n')
    (stub / 'dpkg-divert').chmod(0o755)
    env = dict(os.environ, DPKG_ROOT=str(root), PATH=f'{stub}:{os.environ["PATH"]}')
    run = lambda script, *args: subprocess.run(['sh', str(base / 'DEBIAN' / script), *args], env=env,
                                               capture_output=True, text=True)
    place = lambda path: root / path.lstrip('/')
    for path in brand.DIVERTED:
        place(path).parent.mkdir(parents=True, exist_ok=True)
        place(path).write_text('distributor\n')
    added = run('preinst', 'install')
    for path in brand.DIVERTED:
        place(path).write_text('ours\n')  # dpkg unpacks the package
    check('divert-install', added.returncode == 0 and all(
        place(path + '.distrib').read_text() == 'distributor\n' for path in brand.DIVERTED), added.stderr[-300:])
    # dpkg remove: the package's files (none of the diverted ones is a conffile) go before postrm.
    # One stays, as if made again by hand: it must be kept aside, not block the removal.
    kept = brand.DIVERTED[1]
    for path in brand.DIVERTED:
        if path != kept:
            place(path).unlink()
    removed = run('postrm', 'remove')
    listed = (admin / 'diversions').read_text() if (admin / 'diversions').exists() else ''
    check('divert-remove', removed.returncode == 0 and not listed.strip() and all(
        place(path).read_text() == 'distributor\n' and not place(path + '.distrib').exists()
        for path in brand.DIVERTED), removed.stderr[-300:])
    check('divert-remove-keeps-a-file-in-the-way', place(kept + '.waylinux-old').read_text() == 'ours\n')
    purged = run('postrm', 'purge')
    check('divert-purge', purged.returncode == 0 and not place(kept + '.waylinux-old').exists(), purged.stderr[-300:])
    conffiles = (base / 'DEBIAN/conffiles').read_text().split()
    check('identity-not-conffiles', not set(conffiles) & set(brand.DIVERTED), str(conffiles))


def main():
    values = brand.conf()
    one_place(values)
    work = Path(os.environ['TMPDIR']) / 'brand-test'
    if work.exists():
        shutil.rmtree(work)
    env = dict(os.environ, SOURCE_DATE_EPOCH='1763400000')
    out = subprocess.run([sys.executable, str(ROOT / 'brand/brand.py'), 'stage', str(work / 'a'), BUILD],
                         env=env, capture_output=True, text=True)
    check('stage', out.returncode == 0, out.stderr[-400:])
    again = subprocess.run([sys.executable, str(ROOT / 'brand/brand.py'), 'stage', str(work / 'b'), BUILD],
                           env=env, capture_output=True, text=True)
    for deb in ('waylinux-brand.deb', 'waylinux-base-files.deb'):
        same = (work / 'a' / deb).read_bytes() == (work / 'b' / deb).read_bytes()
        check(f'reproducible-{deb}', again.returncode == 0 and same)
    tree = work / 'a' / 'waylinux-brand'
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
    base = work / 'a' / 'waylinux-base-files'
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
        info = subprocess.run(['dpkg-deb', '-I', str(work / 'a' / deb)], capture_output=True, text=True).stdout
        check(f'control-{deb}', all(w in info for w in wanted), info[-300:])
    diversions(base, work / 'divert')
    preinst = (base / 'DEBIAN/preinst').read_text()
    check('diverts-every-identity-file', all(p in preinst for p in brand.DIVERTED))
    listing = subprocess.run(['dpkg-deb', '-c', str(work / 'a' / 'waylinux-brand.deb')],
                             capture_output=True, text=True).stdout
    check('root-owned', listing and all(' root/root ' in line for line in listing.splitlines()))
    check('directory-modes', all(line.startswith('drwxr-xr-x') for line in listing.splitlines()
                                 if line.startswith('d')))
    shutil.rmtree(work)
    print(f'brand: {"FAIL " + ", ".join(failures) if failures else "PASS"}')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())

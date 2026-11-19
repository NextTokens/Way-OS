#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of tools/preview-kernels.py on small GPT disks made by an ordinary user.

A good disk of each kind (uki: systemd-boot at the removable path and the two UKI slots;
grub: an empty EFI partition and a BIOS GRUB menu) must pass, and each deliberately wrong
disk must fail with the row its rule names. Nothing is mounted and nothing boots.
"""
from pathlib import Path
import secrets
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests/way-release'))
import fixtures  # noqa: E402

TOOL = ROOT / 'tools/preview-kernels.py'
RELEASE = '7.3.4-way+'
VENDOR = '7.0.0-38-generic'
EPOCH = 1700000000
PIN = (ROOT / 'image/guest/way-boot.pref').read_bytes()


def bz(version, filler=b''):
    """A fixture bzImage (and PE image) whose setup header names `version`."""
    image = bytearray(fixtures.kernel(filler=b'kernel ' + version.encode() + filler))
    text = version.encode() + b' (fixture) #1 SMP\0'
    image[0x300:0x300 + len(text)] = text
    struct.pack_into('<H', image, 0x20e, 0x100)
    return bytes(image)


OURS = bz(RELEASE)
UKI = fixtures.uki(RELEASE, OURS)
SDBOOT = fixtures.pe_image({'.text': b'loader', '.sdmagic': b'#### LoaderInfo: systemd-boot fixture ####'})
CONF = b'default way.efi\ntimeout 0\neditor no\nauto-entries no\nauto-firmware no\n'
GRUB = (f"menuentry 'Fixture' {{\n\tlinux\t/vmlinuz-{RELEASE} root=UUID=x ro quiet\n"
        f"\tinitrd\t/initrd.img-{RELEASE}\n}}\n").encode()
STATUS = b'Package: bash\nStatus: install ok installed\nVersion: 5\n\n'


def layout(kind):
    esp = {} if kind == 'grub' else {
        'EFI/BOOT/BOOTX64.EFI': SDBOOT, 'EFI/Linux/way.efi': UKI, 'EFI/Linux/way-previous.efi': UKI,
        'loader/loader.conf': CONF}
    boot = {f'vmlinuz-{RELEASE}': OURS, f'initrd.img-{RELEASE}': b'initrd\n',
            f'config-{RELEASE}': b'CONFIG_X=y\n', f'System.map-{RELEASE}': b'0 T x\n',
            'grub/grub.cfg': GRUB}
    root = {'etc/os-release': b'ID=fixture\n', 'etc/apt/preferences.d/way-boot.pref': PIN,
            'var/lib/dpkg/status': STATUS, f'usr/lib/modules/{RELEASE}/kernel/a.ko': fixtures.module(),
            'usr/bin/tool': b'#!/bin/sh\n'}
    return {'esp': esp, 'boot': boot, 'root': root, 'links': {}}


def disk(work, name, parts):
    folder = work / name
    files = {'esp': fixtures.fat_image(work / f'{name}.esp', parts['esp'])}
    for kind in ('boot', 'root'):
        source = fixtures.tree(folder / kind, parts[kind], EPOCH)
        for link, target in parts['links'].get(kind, {}).items():
            (source / link).symlink_to(target)
        files[kind] = fixtures.ext4_image(work / f'{name}.{kind}', source,
                                          (32 if kind == 'boot' else 48) * fixtures.MIB, EPOCH)
    files['bios'] = work / f'{name}.bios'
    files['bios'].write_bytes(bytes(fixtures.MIB))
    image = fixtures.disk(work / f'{name}.qcow2', [(kind, files[kind]) for kind in ('esp', 'boot', 'root', 'bios')])
    for path in files.values():
        path.unlink()
    shutil.rmtree(folder)
    return image


def judge(work, image, kind, *more):
    # Without the checked kernel file the tool refuses to run unless told to compare versions.
    if '--kernel' not in more and '--bare' not in more:
        more = ('--version-only', *more)
    more = tuple(word for word in more if word != '--bare')
    result = subprocess.run([sys.executable, str(TOOL), str(image), '--release', RELEASE,
                             '--kind', kind, *map(str, more)], capture_output=True, text=True,
                            env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'TMPDIR': str(work)})
    return result.returncode, result.stdout + result.stderr


def main():
    usage = shutil.disk_usage(ROOT)
    assert usage.used * 100 <= usage.total * 85, 'drive above 85%; stopping'
    work = ROOT / 'local/tmp' / ('preview-kernels-test-' + secrets.token_hex(4))
    work.mkdir(parents=True)
    failures = 0

    def case(name, kind, change, expected, *more):
        nonlocal failures
        parts = layout(kind)
        change(parts)
        image = disk(work, name, parts)
        code, text = judge(work, image, kind, *more)
        image.unlink()
        if expected == 'bare':
            good = code == 2 and 'give --kernel' in text and 'PASS' not in text
        elif expected is None:
            good = code == 0 and 'preview-kernels: PASS' in text
            # A run without the kernel file says, loudly, that bytes were not compared.
            if '--kernel' not in more:
                good = good and 'WARNING --version-only' in text and 'NOT compared' in text
        else:
            # FAT short names read back in capitals: compare without case.
            good = code == 1 and all(item.casefold() in text.casefold() for item in expected)
        failures += not good
        print(f"preview-kernels test: {'ok' if good else 'FAIL'} {name} (exit {code})")
        if not good:
            print(text[-2500:])

    def kernel_file(path, version):
        (work / 'expected.bin').write_bytes(bz(version))
        return work / 'expected.bin'

    try:
        nothing = lambda parts: None  # noqa: E731
        case('good-uki', 'uki', nothing, None)
        case('good-grub', 'grub', nothing, None)
        case('good-uki-checked-kernel', 'uki', nothing, None, '--kernel', kernel_file(work, RELEASE))
        case('other-kernel-bytes', 'uki', nothing, ['FOREIGN kernel', 'not the checked kernel byte for byte',
                                                  'FOREIGN uki'],
             '--kernel', kernel_file(work, RELEASE + 'x'))

        def vendor_kernel(parts):
            parts['boot'].update({f'vmlinuz-{VENDOR}': bz(VENDOR), f'initrd.img-{VENDOR}': b'i\n'})
            parts['boot']['grub/grub.cfg'] += (f"menuentry 'Vendor' {{\n\tlinux /vmlinuz-{VENDOR}\n"
                                               f"\tinitrd /initrd.img-{VENDOR}\n}}\n").encode()
        case('vendor-kernel-and-entry', 'grub', vendor_kernel,
             [f"FOREIGN kernel p2:/vmlinuz-{VENDOR} (Linux kernel '{VENDOR}')",
              f'FOREIGN file p2:/initrd.img-{VENDOR}', f'linux /vmlinuz-{VENDOR}', f'initrd /initrd.img-{VENDOR}'])
        case('kernel-under-another-name', 'uki',
             lambda parts: parts['root'].update({'opt/rescue/kernel.bin': bz(VENDOR)}),
             [f"FOREIGN kernel p3:/opt/rescue/kernel.bin (Linux kernel '{VENDOR}')"])
        case('foreign-module-tree-and-module', 'grub',
             lambda parts: parts['root'].update({f'usr/lib/modules/{VENDOR}/modules.dep': b'',
                                                 'opt/drivers/x.ko': fixtures.module(b'x')}),
             [f'FOREIGN modules p3:/usr/lib/modules/{VENDOR}', 'FOREIGN module p3:/opt/drivers/x.ko'])
        case('kernel-package-installed', 'uki',
             lambda parts: parts['root'].update({'var/lib/dpkg/status': STATUS + (
                 f'Package: linux-image-{VENDOR}\nStatus: install ok installed\nVersion: 1\n\n'
                 'Package: shim-signed\nStatus: install ok installed\nVersion: 1\n\n').encode()}),
             [f'FOREIGN package p3:/var/lib/dpkg/status:linux-image-{VENDOR}',
              'FOREIGN package p3:/var/lib/dpkg/status:shim-signed'])
        case('pin-missing', 'grub',
             lambda parts: parts['root'].pop('etc/apt/preferences.d/way-boot.pref'), ['FOREIGN hold'])
        case('pin-altered', 'grub',
             lambda parts: parts['root'].update({'etc/apt/preferences.d/way-boot.pref': PIN + b'#\n'}),
             ['FOREIGN hold'])
        case('grub-command-by-variable', 'grub',
             lambda parts: parts['boot'].update({'grub/custom.cfg': b'linux $kernel\n'}),
             ['FOREIGN grub p2:/grub/custom.cfg:1 (linux $kernel)'])
        case('grub-chainloader', 'grub',
             lambda parts: parts['boot'].update({'grub/grub.cfg': GRUB + b'chainloader /EFI/other.efi\n'}),
             ['FOREIGN grub p2:/grub/grub.cfg:5 (chainloader /EFI/other.efi)'])
        case('shim-at-removable-path', 'uki',
             lambda parts: parts['esp'].update({'EFI/BOOT/BOOTX64.EFI': fixtures.shim(b'vendor-ca')}),
             ['FOREIGN efi p1:/EFI/BOOT/BOOTX64.EFI (a shim with an embedded vendor certificate)'])
        case('distributor-loader-directory', 'uki',
             lambda parts: parts['esp'].update({'EFI/ubuntu/grubx64.efi': SDBOOT,
                                                'EFI/ubuntu/grub.cfg': b'configfile $prefix/grub.cfg\n'}),
             ['FOREIGN efi p1:/EFI/ubuntu/grubx64.efi', 'FOREIGN efi p1:/EFI/ubuntu/grub.cfg'])
        case('loader-entry-file', 'uki',
             lambda parts: parts['esp'].update({'loader/entries/other.conf': b'linux /vmlinuz\n'}),
             ['FOREIGN efi p1:/loader/entries/other.conf'])
        case('loader-conf-auto-entries', 'uki',
             lambda parts: parts['esp'].update({'loader/loader.conf': b'default way.efi\n'}),
             ['FOREIGN entry p1:/loader/loader.conf'])
        case('previous-slot-missing', 'uki',
             lambda parts: parts['esp'].pop('EFI/Linux/way-previous.efi'),
             ['not both UKI slots of ours', '1 found'])
        case('uki-of-another-release', 'uki',
             lambda parts: parts['esp'].update({'EFI/Linux/way-previous.efi': fixtures.uki(VENDOR, bz(VENDOR))}),
             [f"FOREIGN uki p1:/EFI/Linux/way-previous.efi (.uname '{VENDOR}'"])
        case('uki-elsewhere', 'uki',
             lambda parts: parts['esp'].update({'EFI/Linux/extra.efi': UKI}),
             ['FOREIGN uki p1:/EFI/Linux/extra.efi', 'FOREIGN efi p1:/EFI/Linux/extra.efi'])
        case('uki-on-a-grub-image', 'grub',
             lambda parts: parts['esp'].update({'EFI/Linux/way.efi': UKI}),
             ['FOREIGN uki p1:/EFI/Linux/way.efi'])
        case('boot-link-to-vendor', 'grub',
             lambda parts: parts['links'].update({'boot': {'vmlinuz': f'vmlinuz-{VENDOR}'}}),
             [f'FOREIGN link p2:/vmlinuz (-> vmlinuz-{VENDOR})'])
        case('memtest-in-boot', 'grub',
             lambda parts: parts['boot'].update({'memtest86+x64.bin': b'memtest\n'}),
             ['FOREIGN file p2:/memtest86+x64.bin'])
        case('bare-run-refused', 'uki', nothing, 'bare', '--bare')
        case('loader-conf-missing', 'uki', lambda parts: parts['esp'].pop('loader/loader.conf'),
             ['no loader/loader.conf of ours on the EFI partition'])
        case('grub-reads-its-own-scripts', 'grub',
             lambda parts: parts['boot'].update({
                 'grub/grub.cfg': GRUB + b'if [ -f ${config_directory}/custom.cfg ]; then\n'
                 b'  source ${config_directory}/custom.cfg\nfi\nsource "$prefix/custom.cfg"\n'
                 b'configfile /boot/grub/menu2.cfg\nnormal\n',
                 'grub/x86_64-efi/load.cfg': b'search.fs_uuid x root\nset prefix=($root)/grub\n'}), None)
        case('grub-source-outside', 'grub',
             lambda parts: parts['boot'].update({'grub/grub.cfg': GRUB + b'source (hd0,gpt3)/home/u/menu.txt\n'}),
             ['FOREIGN grub p2:/grub/grub.cfg:5 (source (hd0,gpt3)/home/u/menu.txt: a script the check does not read)'])
        case('grub-source-climbs-out', 'grub',
             lambda parts: parts['boot'].update({'grub/grub.cfg': GRUB + b'source /grub/../etc/x.cfg\n'}),
             ['FOREIGN grub p2:/grub/grub.cfg:5 (source /grub/../etc/x.cfg'])
        case('grub-configfile-by-variable', 'grub',
             lambda parts: parts['boot'].update({'grub/grub.cfg': GRUB + b'configfile $here/x.cfg\n'}),
             ['FOREIGN grub p2:/grub/grub.cfg:5 (configfile $here/x.cfg'])
        case('grub-normal-outside', 'grub',
             lambda parts: parts['boot'].update({'grub/grub.cfg': GRUB + b'normal /opt/x.cfg\n'}),
             ['FOREIGN grub p2:/grub/grub.cfg:5 (normal /opt/x.cfg'])
        case('grub-legacy-configuration', 'grub',
             lambda parts: parts['boot'].update({'grub/grub.cfg': GRUB + b'legacy_configfile /boot/grub/menu.lst\n'}),
             ['FOREIGN grub p2:/grub/grub.cfg:5 (legacy_configfile: GRUB text the check cannot read)'])
        case('grub-prefix-moved', 'grub',
             lambda parts: parts['boot'].update({'grub/grub.cfg': GRUB + b'set prefix=(hd0,gpt3)/home/u\n'}),
             ['FOREIGN grub p2:/grub/grub.cfg:5 (set prefix=(hd0,gpt3)/home/u: sets the folder'])
        case('grub-loader-after-keyword', 'grub',
             lambda parts: parts['boot'].update({'grub/grub.cfg': GRUB + f'if true; then linux /vmlinuz-{VENDOR}; fi\n'.encode()}),
             [f'FOREIGN grub p2:/grub/grub.cfg:5 (linux /vmlinuz-{VENDOR})'])
        case('no-kernel-of-ours', 'grub',
             lambda parts: parts['boot'].pop(f'vmlinuz-{RELEASE}'), [f'no /boot/vmlinuz-{RELEASE} of ours'])
    finally:
        shutil.rmtree(work)
    print('preview-kernels test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())

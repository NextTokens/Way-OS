#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host test of the module signing in the kernel's guest build.

tools/key-absent.py: a folder without the key passes; a file that holds the key's private
exponent, or a line of its PEM text, anywhere below the folder fails, naming the file. The
staging (tools/build-kernel-guest.sh): with WL_KERNEL_GUEST_MODULE_KEY the key goes to the
payload's sign/ and the certificate, not a key, to the build's input; a private key in a file
the build would read from its output is refused. image/secureboot/build-kernel.sh on a guest
build copies no key into the output and signs nothing on this machine, nor does
tools/release/build-kernel.sh; both hold the builder's boot kernel before the keys. The guest's signing pass
itself (tools/guest/build-kernel.sh) is shown by a guest build, not here.
"""
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests/way-release'))
import fixtures  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402


def absent(key, folder):
    done = subprocess.run([sys.executable, '-B', str(ROOT / 'tools/key-absent.py'), str(key), str(folder)],
                          capture_output=True, text=True, timeout=120)
    return done.returncode, done.stdout + done.stderr


def main():
    work = ROOT / 'local/tmp' / ('ksign-test-' + secrets.token_hex(4))
    work.mkdir(parents=True)
    failures = 0

    def check(label, good, detail=''):
        nonlocal failures
        failures += not good
        print(f"ksign test: {'ok' if good else 'FAIL'} {label}" + ('' if good else f': {detail}'))

    try:
        key, cert = fixtures.identity(work / 'module', 'Way ksign fixture')
        folder = work / 'output'
        (folder / 'drivers').mkdir(parents=True)
        (folder / 'drivers/a.ko').write_bytes(b'module' + b'~Module signature appended~\n')
        shutil.copy(cert, folder / 'cert.pem')
        code, text = absent(key, folder)
        check('a folder without the key passes', code == 0 and 'PASS' in text, text)
        numbers = serialization.load_pem_private_key(key.read_bytes(), None).private_numbers()
        (folder / 'drivers/b.ko').write_bytes(b'x' * 100 + numbers.d.to_bytes((numbers.d.bit_length() + 7) // 8, 'big'))
        code, text = absent(key, folder)
        check('the private exponent in a module is found', code == 1 and 'drivers/b.ko' in text and 'exponent' in text, text)
        (folder / 'drivers/b.ko').unlink()
        body = [line for line in key.read_text().splitlines() if line and not line.startswith('-----')]
        (folder / 'notes.txt').write_text('before\n' + body[len(body) // 2] + '\nafter\n')
        code, text = absent(key, folder)
        check('a line of the PEM text is found', code == 1 and 'notes.txt' in text, text)
        def cert_only(path):
            done = subprocess.run([sys.executable, '-B', str(ROOT / 'tools/key-absent.py'), '--certificate-only', str(path)],
                                  capture_output=True, text=True, timeout=60)
            return done.returncode
        check('a certificate file passes the certificate-only check', cert_only(cert) == 0)
        check('a PEM private key fails it', cert_only(key) == 1)
        der = work / 'key.der'
        der.write_bytes(serialization.load_pem_private_key(key.read_bytes(), None).private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        check('a DER private key fails it', cert_only(der) == 1)
        private = serialization.load_pem_private_key(key.read_bytes(), None)
        pkcs1 = work / 'key-pkcs1.pem'
        pkcs1.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                                serialization.NoEncryption()))
        check('a PKCS#1 PEM private key fails it', cert_only(pkcs1) == 1)
        encrypted = work / 'key-encrypted.pem'
        encrypted.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.BestAvailableEncryption(b'way test')))
        check('an encrypted private key fails it', cert_only(encrypted) == 1)
        from cryptography.hazmat.primitives.asymmetric import ec
        sec1 = work / 'key-sec1.der'
        sec1.write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
        check('a SEC1 DER private key fails it', cert_only(sec1) == 1)
        junk = work / 'junk.bin'
        junk.write_bytes(b'\x30\x82\x01\x00not a certificate')
        check('an unparseable file fails it', cert_only(junk) == 1)
        from cryptography import x509
        der_cert = work / 'cert.der'
        der_cert.write_bytes(x509.load_pem_x509_certificate(cert.read_bytes()).public_bytes(serialization.Encoding.DER))
        check('a DER certificate passes it', cert_only(der_cert) == 0)
        mixed = work / 'mixed.pem'
        mixed.write_bytes(cert.read_bytes() + key.read_bytes())
        check('a certificate followed by a key fails it', cert_only(mixed) == 1)
        def stage(*args):
            done = subprocess.run([sys.executable, '-B', str(ROOT / 'tools/key-absent.py'), '--stage', *map(str, args)],
                                  capture_output=True, text=True, timeout=60)
            return done.returncode, done.stdout + done.stderr
        code, text = stage(cert, work / 'staged.pem')
        check('a certificate is staged byte for byte', code == 0 and (work / 'staged.pem').read_bytes() == cert.read_bytes(), text)
        (work / 'link.pem').symlink_to(cert)
        code, text = stage(work / 'link.pem', work / 'staged-link.pem')
        check('a link to a valid certificate is refused, nothing staged',
              code == 1 and not (work / 'staged-link.pem').exists(), text)
        base = work / 'base'
        (base / 'real').mkdir(parents=True)
        shutil.copy(cert, base / 'real/cert.pem')
        (base / 'linked').symlink_to(base / 'real')
        code, text = stage('--below', base, base / 'real/cert.pem', work / 'staged-below.pem')
        check('a certificate below the output folder is staged', code == 0, text)
        code, text = stage('--below', base, base / 'linked/cert.pem', work / 'staged-component.pem')
        check('a linked folder below the output folder is refused, nothing staged',
              code == 1 and not (work / 'staged-component.pem').exists(), text)
        code, text = stage('--below', base, base / 'real', work / 'staged-folder.pem')
        check('a folder is refused (not a regular file)', code == 1 and not (work / 'staged-folder.pem').exists(), text)
        code, text = stage(key, work / 'staged-key.pem')
        check('a private key is refused, nothing staged', code == 1 and not (work / 'staged-key.pem').exists(), text)
        # The source swapped for a key after it was read and before the check ends: the staged
        # bytes are the ones checked, read once from one descriptor.
        import importlib.util
        spec = importlib.util.spec_from_file_location('key_absent', ROOT / 'tools/key-absent.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        swapped = work / 'swapped.pem'
        shutil.copy(cert, swapped)
        checked = module.certificate_only

        def swap_then_check(path, data=None):
            swapped.write_bytes(key.read_bytes())
            return checked(path, data)
        module.certificate_only = swap_then_check
        try:
            module.stage(str(swapped), str(work / 'staged-swap.pem'))
        except SystemExit:
            pass
        check('a source swapped after it was read: the staged bytes are the checked certificate',
              (work / 'staged-swap.pem').read_bytes() == cert.read_bytes())
        guest = (ROOT / 'tools/build-kernel-guest.sh').read_text()
        check('the guest build stages the key on the payload only and the certificate as the input',
              'install -m 600 "$sign_key" "$payload/sign/key.pem"' in guest and
              'install -m 644 "$sign_cert" "$payload/out-inputs/$value"' in guest and
              '--stage --below "$OUT" "$OUT/$value" "$payload/out-inputs/$value"' in guest and
              '--stage "$sign_cert" "$staged_cert"' in guest and 'cp "$OUT/$value"' not in guest)
        script = (ROOT / 'image/secureboot/build-kernel.sh').read_text()
        opening = 'if [ "${WL_KERNEL_BUILDER:-host}" = guest ]; then\n    # The guest build signs'
        branch = script[script.index(opening):script.index('\nfi\n', script.index(opening))]
        check('the Secure Boot kernel script copies no key into a guest output and signs nothing there',
              'module.pem' not in branch and 'scripts/sign-file' not in branch and 'exit 0' in branch, branch[:200])
        release = (ROOT / 'tools/release/build-kernel.sh').read_text()
        start = release.index('if [ "${WL_KERNEL_BUILDER:-host}" = guest ]; then')
        branch = release[start:release.index('\nfi\n', start)]
        check('the release kernel script copies no file into a guest output and has the gate sign nothing there',
              'cp ' not in branch and 'sign-module' not in branch and 'exit 0' in branch and
              start < release.index('cp "$release/module.crt" "$WL_KERNEL_OUT/way-module-signing.pem"'), branch[:200])
        check('a guest build holds the boot kernel before the Secure Boot keys (both scripts)',
              script.index('kernel_hold "${WL_KERNEL_GUEST_BOOT') < script.index('\nsecureboot_keys\n') and
              (ROOT / 'tools/release/build-test-image.sh').read_text().index('kernel_hold "${WL_KERNEL_GUEST_BOOT') <
              (ROOT / 'tools/release/build-test-image.sh').read_text().index('\nsecureboot_keys\n'))
        signer = (ROOT / 'tools/guest/build-kernel.sh').read_text()
        check('the guest removes the key from its tmpfs before the export',
              signer.index('rm -rf -- "$keys"\n    [ ! -e "$keys" ]') < signer.index('# The results: the files of export.list'))
    finally:
        shutil.rmtree(work)
    print('ksign test: ' + ('PASS' if not failures else f'FAIL ({failures})'))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())

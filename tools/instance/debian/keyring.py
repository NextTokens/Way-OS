# SPDX-License-Identifier: GPL-3.0-or-later
# GUEST ONLY, for tools/instance/debian/apt-snapshot.sh (on the payload disk as
# .way-apt-keyring.py). Writes a keyring that holds exactly one OpenPGP certificate: the one
# whose primary key has the given fingerprint, taken from the keyrings the image carries. APT
# given that file as an archive's Signed-By accepts that archive's indexes only when that key
# (or one of its subkeys) signed them, not when any other key of the image's keyrings did.
# No gpg is needed (Debian 13's APT verifies with sqv; the image carries no gpg).
#
# Usage: python3 -I keyring.py <fingerprint> <output> <keyring>...
#   Keyrings may be binary or ASCII-armoured. Prints "<fingerprint> <first user id>".
#   Exit 1 when no keyring holds the certificate.
#        python3 -I keyring.py --list <keyring>...
#   Prints "<keyring> <fingerprint> <first user id>" for each certificate (for the record).
import base64
import hashlib
import sys


def dearmour(data):
    """The packets of a keyring, binary or ASCII-armoured; each armoured block is decoded by
    itself (their base64 cannot be joined: a block's padding would end the whole)."""
    if not data.lstrip().startswith(b'-----BEGIN PGP'):
        return data
    blocks, out, body, started = [], [], False, False
    for line in data.decode('ascii', 'replace').splitlines():
        if line.startswith('-----BEGIN PGP'):
            started, body, out = True, False, []
            continue
        if line.startswith('-----END PGP'):
            if started:
                blocks.append(base64.b64decode(''.join(out)))
            started = False
            continue
        if not started:
            continue
        if not body:
            body = line.strip() == ''
            continue
        if not line.startswith('='):
            out.append(line.strip())
    return b''.join(blocks)


def packets(data):
    """(tag, header and body bytes, body bytes) of each packet."""
    i = 0
    while i < len(data):
        start, b = i, data[i]
        if not b & 0x80:
            raise ValueError(f'not an OpenPGP packet at offset {i}')
        if b & 0x40:
            if i + 1 >= len(data):
                raise ValueError(f'a truncated packet at offset {i}')
            tag, o = b & 0x3f, data[i + 1]
            if o < 192:
                n, i = o, i + 2
            elif o < 224:
                if i + 2 >= len(data):
                    raise ValueError(f'a truncated packet at offset {i}')
                n, i = ((o - 192) << 8) + data[i + 2] + 192, i + 3
            elif o == 255:
                n, i = int.from_bytes(data[i + 2:i + 6], 'big'), i + 6
            else:
                raise ValueError('a partial body length in a keyring')
        else:
            tag, kind = (b >> 2) & 0x0f, b & 3
            if kind == 3:
                raise ValueError('an indeterminate length in a keyring')
            size = (1, 2, 4)[kind]
            n, i = int.from_bytes(data[i + 1:i + 1 + size], 'big'), i + 1 + size
        if i + n > len(data):
            raise ValueError(f'a truncated packet at offset {start}')
        yield tag, data[start:i + n], data[i:i + n]
        i += n


def fingerprint(body):
    if not body:
        raise ValueError('a key packet with no body')
    if body[0] == 4:
        return hashlib.sha1(b'\x99' + len(body).to_bytes(2, 'big') + body).hexdigest().upper()
    if body[0] == 6:
        return hashlib.sha256(b'\x9b' + len(body).to_bytes(4, 'big') + body).hexdigest().upper()
    return None


def certificates(data):
    """(fingerprint, first user id, packet bytes) of each certificate."""
    current = None
    for tag, raw, body in packets(data):
        if tag == 6:
            if current:
                yield current
            current = [fingerprint(body), '', bytearray(raw)]
        elif current:
            if tag == 13 and not current[1]:
                current[1] = body.decode('utf-8', 'replace')
            current[2] += raw
    if current:
        yield current


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == '--list':
        for path in sys.argv[2:]:
            try:
                with open(path, 'rb') as f:
                    for fpr, uid, _ in certificates(dearmour(f.read())):
                        print(f'{path} {fpr} {uid}')
            except (OSError, ValueError) as error:
                print(f'keyring: {path}: {error}', file=sys.stderr)
        return 0
    if len(sys.argv) < 4:
        print('usage: keyring.py <fingerprint> <output> <keyring>...', file=sys.stderr)
        return 2
    want, output = sys.argv[1].replace(' ', '').upper(), sys.argv[2]
    for path in sys.argv[3:]:
        try:
            with open(path, 'rb') as f:
                data = dearmour(f.read())
            found = [c for c in certificates(data) if c[0] == want]
        except (OSError, ValueError) as error:
            print(f'keyring: {path}: {error}', file=sys.stderr)
            continue
        if found:
            with open(output, 'wb') as f:
                f.write(found[0][2])
            print(f'{want} {found[0][1]}')
            return 0
    print(f'keyring: no keyring holds {want}', file=sys.stderr)
    return 1


sys.exit(main())

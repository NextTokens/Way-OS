#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Say who signed a PE file or a kernel module, strictly.

sbverify is not used to attribute a signature: whatever --cert names, it accepts
an embedded chain of two or more certificates whose root is absent. The checks
here verify the signature bytes and walk each chain to an explicit anchor.
"""
import hashlib
import lzma
import re
from pathlib import Path
import struct
import sys
import zlib

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.serialization import Encoding

MODULE_MARKER = b'~Module signature appended~\n'
OID_SIGNED_DATA = bytes.fromhex('2a864886f70d010702')
OID_DATA = bytes.fromhex('2a864886f70d010701')
OID_SPC_INDIRECT_DATA = bytes.fromhex('2b060104018237020104')
OID_CONTENT_TYPE = bytes.fromhex('2a864886f70d010903')
OID_MESSAGE_DIGEST = bytes.fromhex('2a864886f70d010904')
DIGESTS = {bytes.fromhex('608648016503040201'): hashes.SHA256(),
           bytes.fromhex('608648016503040202'): hashes.SHA384(),
           bytes.fromhex('608648016503040203'): hashes.SHA512()}
MAX_EXPANDED = 1024 ** 3
# What one file may carry. The files of an image hold one signature, two when two
# vendors signed, and a handful of certificates beside each; a file's size allows
# hundreds of thousands, each of them a digest over the whole file or a chain to try.
MAX_SIGNATURES = 16
MAX_EMBEDDED = 64


def element(data, offset, end=None):
    """One definite-length DER element: (tag, value start, value end)."""
    end = len(data) if end is None else end
    if offset + 2 > end:
        raise ValueError('truncated DER element')
    tag, first = data[offset], data[offset + 1]
    if tag & 0x1f == 0x1f:
        raise ValueError('unsupported DER tag')
    start = offset + 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7f
        if not 1 <= count <= 4 or start + count > end:
            raise ValueError('unsupported DER length')
        length = int.from_bytes(data[start:start + count], 'big')
        start += count
    if start + length > end:
        raise ValueError('truncated DER element')
    return tag, start, start + length


def elements(data, start, end):
    """The elements between two offsets: (tag, element start, value start, end)."""
    result = []
    while start < end:
        tag, value, stop = element(data, start, end)
        result.append((tag, start, value, stop))
        start = stop
    return result


def expect(condition, message):
    if not condition:
        raise ValueError(message)


class Signer:
    """One SignerInfo, kept as the bytes that were signed and compared."""

    def __init__(self, blob, start, end):
        parts = elements(blob, start, end)
        expect(len(parts) >= 5 and parts[0][0] == 0x02, 'malformed signer')
        tag, begin, value, stop = parts[1]
        self.issuer = self.serial = self.key_id = None
        if tag == 0x30:
            name, serial = elements(blob, value, stop)
            expect(name[0] == 0x30 and serial[0] == 0x02, 'malformed signer identifier')
            self.issuer = blob[name[1]:name[3]]
            self.serial = int.from_bytes(blob[serial[2]:serial[3]], 'big', signed=True)
        elif tag == 0x80:
            self.key_id = blob[value:stop]
        else:
            raise ValueError('unsupported signer identifier')
        expect(parts[2][0] == 0x30, 'malformed signer digest')
        oid = elements(blob, parts[2][2], parts[2][3])[0]
        expect(oid[0] == 0x06, 'malformed signer digest')
        self.digest = DIGESTS.get(blob[oid[2]:oid[3]])
        expect(self.digest is not None, 'unsupported signature digest')
        index = 3
        self.attributes = None
        if parts[index][0] == 0xa0:
            self.attributes = blob[parts[index][1]:parts[index][3]]
            index += 1
        expect(len(parts) >= index + 2 and parts[index][0] == 0x30 and
               parts[index + 1][0] == 0x04, 'malformed signer signature')
        self.signature = blob[parts[index + 1][2]:parts[index + 1][3]]
        expect(all(part[0] == 0xa1 for part in parts[index + 2:]) and
               len(parts) <= index + 3, 'malformed signer tail')

    def describe(self):
        if self.issuer is None:
            return 'key id ' + self.key_id.hex()
        return f'serial {self.serial:x}'


class SignedData:
    """A PKCS#7 SignedData block; trailing bytes are allowed only as zero padding."""

    def __init__(self, blob):
        tag, start, end = element(blob, 0)
        expect(tag == 0x30 and not any(blob[end:]), 'not PKCS#7 signed data')
        outer = elements(blob, start, end)
        expect(len(outer) == 2 and outer[0][0] == 0x06 and outer[1][0] == 0xa0 and
               blob[outer[0][2]:outer[0][3]] == OID_SIGNED_DATA, 'not PKCS#7 signed data')
        inner = elements(blob, outer[1][2], outer[1][3])
        expect(len(inner) == 1 and inner[0][0] == 0x30, 'malformed signed data')
        fields = elements(blob, inner[0][2], inner[0][3])
        expect(len(fields) >= 4 and fields[0][0] == 0x02 and fields[1][0] == 0x31 and
               fields[2][0] == 0x30 and fields[-1][0] == 0x31, 'malformed signed data')
        content = elements(blob, fields[2][2], fields[2][3])
        expect(content and content[0][0] == 0x06 and len(content) <= 2,
               'malformed signed content')
        self.content_type = blob[content[0][2]:content[0][3]]
        # For Authenticode the signature covers the value of this element only.
        self.content = None
        if len(content) == 2:
            expect(content[1][0] == 0xa0, 'malformed signed content')
            held = elements(blob, content[1][2], content[1][3])
            expect(len(held) == 1, 'malformed signed content')
            self.content = blob[held[0][2]:held[0][3]]
        self.certificates = []
        for tag, _, value, stop in fields[3:-1]:
            if tag == 0xa0:
                for item in elements(blob, value, stop):
                    expect(item[0] == 0x30, 'malformed embedded certificate')
                    expect(len(self.certificates) < MAX_EMBEDDED,
                           'signature carries too many certificates')
                    self.certificates.append(
                        x509.load_der_x509_certificate(blob[item[1]:item[3]]))
            else:
                expect(tag == 0xa1, 'malformed signed data')
        self.signers = [Signer(blob, value, stop) for tag, _, value, stop
                        in elements(blob, fields[-1][2], fields[-1][3])]
        expect(all(tag == 0x30 for tag, _, _, _
                   in elements(blob, fields[-1][2], fields[-1][3])), 'malformed signer')


def der(certificate):
    return certificate.public_bytes(Encoding.DER)


def identity(certificate):
    """The issuer bytes and serial exactly as the certificate carries them."""
    blob = der(certificate)
    _, start, end = element(blob, 0)
    body = elements(blob, start, end)[0]
    fields = elements(blob, body[2], body[3])
    if fields[0][0] == 0xa0:
        fields = fields[1:]
    expect(fields[0][0] == 0x02 and fields[2][0] == 0x30, 'malformed certificate')
    return (blob[fields[2][1]:fields[2][3]],
            int.from_bytes(blob[fields[0][2]:fields[0][3]], 'big', signed=True))


def key_id(certificate):
    try:
        return certificate.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier).value.digest
    except x509.ExtensionNotFound:
        return None


def signing_certificate(signer, candidates):
    found = {}
    for certificate in candidates:
        if signer.issuer is not None:
            match = identity(certificate) == (signer.issuer, signer.serial)
        else:
            match = key_id(certificate) == signer.key_id
        if match:
            found[der(certificate)] = certificate
    if not found:
        raise LookupError('no known certificate for signer ' + signer.describe())
    expect(len(found) == 1, 'ambiguous signer certificate')
    return next(iter(found.values()))


def check_signature(signed, signer, certificate, content):
    """Verify the signer's signature over the content bytes."""
    name = signer.digest.name
    digest = hashlib.new(name, content).digest()
    if signer.attributes is not None:
        attributes = signer.attributes
        _, start, end = element(attributes, 0)
        stated = {}
        for tag, _, value, stop in elements(attributes, start, end):
            parts = elements(attributes, value, stop)
            expect(tag == 0x30 and len(parts) == 2 and parts[0][0] == 0x06 and
                   parts[1][0] == 0x31, 'malformed signed attribute')
            oid = attributes[parts[0][2]:parts[0][3]]
            expect(oid not in stated, 'repeated signed attribute')
            values = elements(attributes, parts[1][2], parts[1][3])
            expect(len(values) == 1, 'malformed signed attribute')
            stated[oid] = (values[0][0], attributes[values[0][2]:values[0][3]])
        expect(stated.get(OID_CONTENT_TYPE) == (0x06, signed.content_type),
               'signed content type does not match')
        expect(stated.get(OID_MESSAGE_DIGEST) == (0x04, digest),
               'signature is for different content')
        # The signature is over the attributes as a SET, not as the [0] they travel in.
        digest = hashlib.new(name, b'\x31' + attributes[1:]).digest()
    public = certificate.public_key()
    try:
        if isinstance(public, rsa.RSAPublicKey):
            public.verify(signer.signature, digest, padding.PKCS1v15(),
                          utils.Prehashed(signer.digest))
        elif isinstance(public, ec.EllipticCurvePublicKey):
            public.verify(signer.signature, digest, ec.ECDSA(utils.Prehashed(signer.digest)))
        else:
            raise ValueError('unsupported signing key type')
    except InvalidSignature:
        raise ValueError('signature does not verify') from None


def issued_by(certificate, issuer):
    try:
        certificate.verify_directly_issued_by(issuer)
        return issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except (ValueError, TypeError, InvalidSignature, x509.ExtensionNotFound):
        return False


def anchor_of(certificate, pool, anchors):
    """The anchor a certificate is or chains to, else None.

    Validity dates and key usages are not judged, as the firmware and the kernel
    do not judge them for these signatures.
    """
    seen = set()
    for _ in range(8):
        blob = der(certificate)
        for anchor in anchors:
            if der(anchor) == blob:
                return anchor
        if blob in seen:
            return None
        seen.add(blob)
        certificate = next((candidate for candidate in (*anchors, *pool)
                            if issued_by(certificate, candidate)), None)
        if certificate is None:
            return None
    return None


class Layout:
    """The parts of a PE file that the Authenticode digest and signatures use, parsed whole:
    the headers, the data directories within the optional header, the section table and every
    section within the file, no two sections overlapping, and the certificate table, if any, at
    the end of the file. Anything else is a ValueError, a header cut short included.

    With require_directory (the release audit's form) a file without a certificate directory is
    refused too; without it (tools/preview-kernels.py, and the boot-packages derivation, which
    carries this file into its guest) such a file, once parsed whole, has no certificate table
    and so no signature: `directory` says which."""

    def __init__(self, data, require_directory=True):
        try:
            self._parse(data, require_directory)
        except struct.error as error:
            raise ValueError(f'PE header cut short ({error})') from error

    def _parse(self, data, require_directory):
        expect(len(data) >= 0x40 and data[:2] == b'MZ', 'not a PE image')
        pe = struct.unpack_from('<I', data, 0x3c)[0]
        expect(pe + 24 <= len(data) and data[pe:pe + 4] == b'PE\0\0', 'not a PE image')
        count, = struct.unpack_from('<H', data, pe + 6)
        optional_size, = struct.unpack_from('<H', data, pe + 20)
        self.optional = pe + 24
        table = self.optional + optional_size
        expect(1 <= count <= 96 and table + 40 * count <= len(data), 'invalid PE section table')
        magic, = struct.unpack_from('<H', data, self.optional)
        expect(magic in (0x10b, 0x20b), 'unsupported PE format')
        directories = self.optional + (112 if magic == 0x20b else 96)
        named_directories, = struct.unpack_from('<I', data, directories - 4)
        expect(directories <= table and directories + 8 * named_directories <= table,
               'PE data directories outside the optional header')
        self.entry = directories + 4 * 8
        self.directory = named_directories >= 5
        expect(self.directory or not require_directory, 'PE image has no certificate directory')
        self.headers, = struct.unpack_from('<I', data, self.optional + 60)
        self.table_offset, self.table_size = struct.unpack_from('<II', data, self.entry) \
            if self.directory else (0, 0)
        expect(table + 40 * count <= self.headers <= len(data), 'invalid PE header size')
        self.sections = {}
        self.spans = []
        named = []
        strings = None
        symbols, symbol_count = struct.unpack_from('<II', data, pe + 12)
        if symbols:
            strings = symbols + symbol_count * 18
        for index in range(count):
            offset = table + 40 * index
            name = data[offset:offset + 8].rstrip(b'\0')
            virtual, _, size, start = struct.unpack_from('<IIII', data, offset + 8)
            expect(start + size <= len(data), 'PE section lies outside the file')
            if name[:1] == b'/' and name[1:].isdigit() and strings is not None:
                # A long name is an offset into the string table after the symbols.
                place = strings + int(name[1:])
                stop = data.find(b'\0', place, place + 64)
                expect(strings <= place < len(data) and stop > 0, 'invalid PE section name')
                name = data[place:stop]
            if size:
                self.spans.append((start, size))
            named.append((name, start, min(virtual, size)))
        self.spans.sort()
        expect(all(left[0] + left[1] <= right[0]
                   for left, right in zip(self.spans, self.spans[1:])) and
               (not self.spans or self.spans[0][0] >= self.headers),
               'overlapping PE sections')
        # Copied only now: sections that do not overlap are together no larger than the file.
        for name, start, size in named:
            expect(name not in self.sections, 'repeated PE section name')
            self.sections[name] = data[start:start + size]
        if self.table_size:
            # Bytes after the table would be signed by nobody.
            expect(self.table_offset >= self.headers and not self.table_offset % 8 and
                   self.table_offset + self.table_size == len(data),
                   'PE certificate table is not at the end of the file')
        else:
            expect(not self.table_offset, 'invalid PE certificate directory')

    def digest(self, data, name):
        """The Authenticode digest, computed the way the firmware computes it."""
        state = hashlib.new(name)
        checksum = self.optional + 64
        state.update(data[:checksum])
        state.update(data[checksum + 4:self.entry])
        state.update(data[self.entry + 8:self.headers])
        hashed = self.headers
        for start, size in self.spans:
            state.update(data[start:start + size])
            hashed += size
        end = len(data) - self.table_size
        if end > hashed:
            state.update(data[hashed:end])
        return state.digest()

    def blobs(self, data):
        offset, end = self.table_offset, self.table_offset + self.table_size
        count = 0
        while offset < end:
            count += 1
            expect(count <= MAX_SIGNATURES, 'PE file carries too many signatures')
            expect(offset + 8 <= end, 'truncated PE certificate table')
            length, revision, kind = struct.unpack_from('<IHH', data, offset)
            expect(8 < length <= end - offset, 'invalid PE certificate entry')
            expect(revision == 0x200 and kind == 2, 'unsupported PE certificate entry')
            yield data[offset + 8:offset + length]
            offset += (length + 7) & ~7


def pe_sections(data):
    return Layout(data).sections


def pe_signers(data):
    """For each signature on a PE file: (signing certificate, embedded certificates).

    Each signature has been verified over this file's bytes; whether its
    certificate is trusted is the caller's question.
    """
    layout = Layout(data)
    result = []
    digests = {}
    for blob in layout.blobs(data):
        signed = SignedData(blob)
        expect(signed.content_type == OID_SPC_INDIRECT_DATA and signed.content is not None,
               'signature is not Authenticode')
        expect(len(signed.signers) == 1, 'signature block has more than one signer')
        fields = elements(signed.content, 0, len(signed.content))
        expect(len(fields) == 2 and fields[1][0] == 0x30, 'malformed Authenticode content')
        stated = elements(signed.content, fields[1][2], fields[1][3])
        expect(len(stated) == 2 and stated[0][0] == 0x30 and stated[1][0] == 0x04,
               'malformed Authenticode digest')
        oid = elements(signed.content, stated[0][2], stated[0][3])[0]
        algorithm = DIGESTS.get(signed.content[oid[2]:oid[3]])
        expect(algorithm is not None, 'unsupported Authenticode digest')
        # One pass over the file for each digest in use, however many signatures use it.
        if algorithm.name not in digests:
            digests[algorithm.name] = layout.digest(data, algorithm.name)
        expect(signed.content[stated[1][2]:stated[1][3]] == digests[algorithm.name],
               'signature is for different image bytes')
        certificate = signing_certificate(signed.signers[0], signed.certificates)
        check_signature(signed, signed.signers[0], certificate, signed.content)
        result.append((certificate, signed.certificates))
    return result


def module_parts(data):
    """Split a module into its body and its appended signature blocks, innermost first."""
    blocks = []
    # The end moves; the module is not copied once for each block it claims to carry.
    stop = len(data)
    while data.endswith(MODULE_MARKER, 0, stop):
        expect(len(blocks) < MAX_SIGNATURES, 'module carries too many signatures')
        end = stop - len(MODULE_MARKER) - 12
        expect(end > 0, 'truncated module signature')
        algo, digest, kind, signer, key, length = struct.unpack_from('>BBBBB3xI', data, end)
        expect(kind == 2 and not (algo or digest or signer or key) and 0 < length <= end,
               'unsupported module signature')
        blocks.append(data[end - length:end])
        stop = end - length
    return data[:stop], blocks[::-1]


def relocatable(head):
    """Whether these first bytes open a relocatable ELF object, which is what a module is."""
    return (len(head) >= 18 and head[:4] == b'\x7fELF' and head[4] in (1, 2) and head[5] == 1 and
            head[16:18] == b'\x01\x00')


def module_object(data):
    """Whether a file is a kernel module by its content, whatever it is called.

    A relocatable ELF object with the `.gnu.linkonce.this_module` section: the loader
    refuses an object without it, and the objects of a compiler or of GRUB have none.
    An appended signature does not matter here.
    """
    if not relocatable(data):
        return False
    wide = data[4] == 2
    try:
        if wide:
            table, = struct.unpack_from('<Q', data, 0x28)
            size, count, names = struct.unpack_from('<HHH', data, 0x3a)
        else:
            table, = struct.unpack_from('<I', data, 0x20)
            size, count, names = struct.unpack_from('<HHH', data, 0x2e)
        if size != (64 if wide else 40) or not count or names >= count or \
                table + size * count > len(data):
            return False
        place = table + size * names
        start, length = (struct.unpack_from('<QQ', data, place + 0x18) if wide else
                         struct.unpack_from('<II', data, place + 0x10))
        strings = data[start:start + length]
        for index in range(count):
            offset, = struct.unpack_from('<I', data, table + size * index)
            if strings[offset:offset + 26] == b'.gnu.linkonce.this_module\0':
                return True
    except struct.error:
        return False
    return False


def pe_image(data):
    """Whether a file is a PE image by its content: the DOS stub leads to a PE header."""
    if len(data) < 0x40 or data[:2] != b'MZ':
        return False
    offset, = struct.unpack_from('<I', data, 0x3c)
    return data[offset:offset + 4] == b'PE\0\0'


def module_signer(body, block, candidates):
    """The candidate certificate whose key signed this module body."""
    signed = SignedData(block)
    expect(signed.content_type == OID_DATA and signed.content is None,
           'module signature is not detached data')
    expect(len(signed.signers) == 1, 'signature block has more than one signer')
    certificate = signing_certificate(signed.signers[0], (*candidates, *signed.certificates))
    check_signature(signed, signed.signers[0], certificate, body)
    return certificate


def packed(data):
    return (data[:4] == b'\x28\xb5\x2f\xfd' or data[:2] == b'\x1f\x8b' or
            data[:6] == b'\xfd7zXZ\x00')


def decompressor(data):
    if data[:4] == b'\x28\xb5\x2f\xfd':
        # Python 3.14 and later.
        try:
            from compression import zstd  # Python 3.14 and later
        except ImportError:  # Debian 13's Python 3.13: the shared stand-in, on the path only now
            sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/py313'))
            from compression import zstd
        return zstd.ZstdDecompressor()
    if data[:2] == b'\x1f\x8b':
        return zlib.decompressobj(31)
    if data[:6] == b'\xfd7zXZ\x00':
        return lzma.LZMADecompressor()
    raise ValueError('unknown or unsupported compression')


def opening(data, size=64):
    """The first bytes of data, read through one layer of zstd, gzip or xz when it has one.

    Enough to tell what a file is without expanding it; damaged data opens as nothing.
    """
    if not packed(data):
        return data[:size]
    try:
        return decompressor(data).decompress(data, size)[:size]
    except Exception:  # each library raises its own error for damaged data
        return b''


def expand_stream(data, limit=MAX_EXPANDED, check=None):
    """Undo one zstd, gzip or xz stream: (its contents, the compressed bytes it took).

    The stream is fed in pieces that start small, so that what follows a stream is not
    copied once for each stream before it, and `check` (which raises when time is up)
    is called between pieces.
    """
    view = memoryview(data)
    engine = decompressor(bytes(view[:6]))
    parts, total, fed, piece = [], 0, 0, 4096
    try:
        while not engine.eof:
            if check is not None:
                check()
            # zlib hands back the input it has not used; the others keep it.
            given = getattr(engine, 'unconsumed_tail', b'')
            if not given and getattr(engine, 'needs_input', True):
                given = view[fed:fed + piece]
                expect(len(given), 'compressed data is truncated or too large')
                fed += len(given)
                piece = min(2 * piece, 1024 ** 2)
            parts.append(engine.decompress(given, min(limit + 1 - total, 64 * 1024 ** 2)))
            total += len(parts[-1])
            expect(total <= limit, 'compressed data is truncated or too large')
    except (zlib.error, lzma.LZMAError, EOFError) as error:
        raise ValueError('damaged compressed data') from error
    except Exception as error:  # compression.zstd raises its own ZstdError
        if type(error).__name__ != 'ZstdError':
            raise
        raise ValueError('damaged compressed data') from error
    return b''.join(parts), fed - len(engine.unused_data)


def expand(data, limit=MAX_EXPANDED):
    """Undo one layer of zstd, gzip or xz; other data is returned as it is."""
    if data[:4] == b'\x04\x22\x4d\x18':
        raise ValueError('unsupported compression (lz4)')
    return expand_stream(data, limit)[0] if packed(data) else data


def kernel_payload(data):
    """The decompressed kernel inside an x86 bzImage."""
    expect(len(data) >= 0x250 and data[0x202:0x206] == b'HdrS' and
           data[0x1fe:0x200] == b'\x55\xaa', 'not a bzImage')
    offset = ((data[0x1f1] or 4) + 1) * 512 + struct.unpack_from('<I', data, 0x248)[0]
    length, = struct.unpack_from('<I', data, 0x24c)
    expect(length and offset + length <= len(data), 'invalid bzImage payload')
    expect(packed(data[offset:offset + length]), 'unsupported kernel compression')
    return expand_stream(memoryview(data)[offset:offset + length])[0]


def kernel_certificates(data):
    """Every X.509 certificate built into a bzImage, trusted or revoked alike."""
    payload = kernel_payload(data)
    found = {}
    for match in re.finditer(rb'\x30\x82(..)\x30\x82..\xa0\x03\x02\x01\x02', payload, re.S):
        blob = payload[match.start():match.start() + int.from_bytes(match[1], 'big') + 4]
        try:
            found[blob] = x509.load_der_x509_certificate(blob)
        except ValueError:
            continue
    return list(found.values())


def shim_vendor_certificates(data):
    """The certificates a shim binary accepts for its second stage."""
    table = Layout(data).sections.get(b'.vendor_cert')
    if table is None:
        return []
    expect(len(table) >= 16, 'malformed shim vendor table')
    size, _, offset, _ = struct.unpack_from('<IIII', table, 0)
    expect(offset + size <= len(table), 'malformed shim vendor table')
    if not size:
        return []
    # One DER certificate; a signature-list database here is not supported.
    return [x509.load_der_x509_certificate(table[offset:offset + size])]


def load_certificates(path):
    return x509.load_pem_x509_certificates(open(path, 'rb').read())

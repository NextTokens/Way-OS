#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Debian 13 cdebconf 0.280 preseed linter, hygiene gate, crypt hasher, and cpio packer.

Mirrors Debian 13 (trixie) cdebconf 0.280 debconf-set-selections and rfc822db
STRESCAPE_822 round-trip rules so preseed mistakes fail closed on the host
before any guest starts.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
import secrets
import stat
from typing import Any

KNOWN_TYPES = frozenset({
    'select',
    'boolean',
    'string',
    'multiselect',
    'note',
    'password',
    'text',
    'title',
    'seen',
})

MAX_PRESEED_BYTES = 256 * 1024
PASSWORD_PLACEHOLDER = '@DISPOSABLE_USER_PASSWORD_CRYPT@'
EMPTY_VALUE_PLACEHOLDER = '@EMPTY@'
_EMPTY_VALUE_RE = re.compile(r'([ \t])' + re.escape(EMPTY_VALUE_PLACEHOLDER) + r'(?=\r?\n|$)')

# Standard Ulrich Drepper SHA-512 crypt alphabet (glibc $6$).
_CRYPT_B64 = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'

_FORBIDDEN_PATTERNS = (
    ('home_path', re.compile(r'(?<![\w.-])/(?:home|Users)/[A-Za-z0-9_.-]+')),
    ('local_mount_path', re.compile(r'(?<![\w.-])/(?:data|mnt|media|Volumes)/[A-Za-z0-9_.-]+')),
    ('scratch_path', re.compile(r'local/tmp')),
    ('hardcoded_crypt', re.compile(r'\$[156y]\$[A-Za-z0-9./]{4,}')),
    ('plaintext_pw_key', re.compile(r'passwd/(?:root|user)-password\s+password\b')),
    ('private_key_block', re.compile(r'BEGIN [A-Z ]*PRIVATE' + r' KEY')),
    ('external_http_url', re.compile(r'https?://')),
    ('root_autologin', re.compile(r'autologin\s+root')),
)

_REQUIRED_LINES = (
    'd-i netcfg/enable boolean false',
    'd-i clock-setup/ntp boolean false',
    'd-i hw-detect/load_firmware boolean false',
    'd-i hw-detect/firmware-lookup string never',
    'd-i partman-partitioning/default_label string gpt',
    'd-i partman-basicfilesystems/no_swap boolean false',
    'd-i passwd/root-login boolean false',
    'd-i passwd/username string debian',
    f'd-i passwd/user-password-crypted password {PASSWORD_PLACEHOLDER}',
    'd-i apt-setup/use_mirror boolean false',
    'd-i apt-setup/no_mirror boolean true',
    'd-i apt-setup/disable-cdrom-entries boolean true',
    'd-i pkgsel/run_tasksel boolean false',
    'd-i grub-installer/bootdev string /dev/vda',
    'd-i debian-installer/exit/poweroff boolean true',
)


class PreseedError(ValueError):
    """Fail-closed preseed template, lint, or initramfs cpio error."""


def _is_cdebconf_space(ch: str) -> bool:
    return ch in (' ', '\t')


def read_regular_text(path: Path, limit: int = MAX_PRESEED_BYTES) -> tuple[str, str]:
    """Read a regular non-symlink UTF-8 file within limit and return (text, sha256)."""
    try:
        st = path.lstat()
    except OSError as exc:
        raise PreseedError(f'cannot stat {path}: {exc.strerror or exc}') from exc
    if not stat.S_ISREG(st.st_mode):
        raise PreseedError(f'not a regular file (symlinks refused): {path}')
    if st.st_size > limit:
        raise PreseedError(f'preseed file exceeds {limit} byte limit: {path}')
    raw = path.read_bytes()
    if len(raw) > limit:
        raise PreseedError(f'preseed file grew past {limit} byte limit: {path}')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise PreseedError(f'preseed file is not valid UTF-8: {path}') from exc
    return text, hashlib.sha256(raw).hexdigest()


def cdebconf_strescape_822(value: str) -> str:
    """Mirror cdebconf 0.280 strescape(..., STRESCAPE_822): escapes LF, not backslashes."""
    return ''.join('\\n' if ch == '\n' else ch for ch in value)


def cdebconf_strunescape_822(value: str) -> str:
    """Mirror cdebconf 0.280 strunescape(..., STRESCAPE_822): turns literal \\n into LF."""
    out: list[str] = []
    i = 0
    n = len(value)
    while i < n:
        if value[i] == '\\' and i + 1 < n and value[i + 1] == 'n':
            out.append('\n')
            i += 2
        else:
            out.append(value[i])
            i += 1
    return ''.join(out)


def parse_cdebconf_preseed(text: str) -> dict[str, Any]:
    """Parse preseed text using exact cdebconf 0.280 debconf-set-selections rules."""
    raw_lines = text.splitlines(keepends=True)
    logical_records: list[tuple[int, str]] = []
    idx = 0
    lineno = 0
    while idx < len(raw_lines):
        start_line = lineno + 1
        buf = ''
        while idx < len(raw_lines):
            part = raw_lines[idx]
            idx += 1
            lineno += 1
            if part.endswith('\r\n'):
                part = part[:-2] + '\n'
            if part.endswith('\\\n'):
                buf += part[:-2]
                continue
            buf += part
            break
        # CHOMP removes CR/LF only and preserves trailing spaces required by empty values.
        buf = buf.rstrip('\r\n')
        logical_records.append((start_line, buf))

    entries: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []

    for start_line, line_str in logical_records:
        i = 0
        n = len(line_str)
        while i < n and _is_cdebconf_space(line_str[i]):
            i += 1
        if i >= n or line_str[i] == '#':
            continue

        fields: list[str | None] = [None, None, None, None]
        cur_start = i
        field_idx = 0
        while i < n and field_idx < 3:
            if _is_cdebconf_space(line_str[i]):
                fields[field_idx] = line_str[cur_start:i]
                field_idx += 1
                cur_start = i + 1
                if field_idx == 3:
                    fields[3] = line_str[cur_start:]
                    break
            i += 1
        if field_idx < 3:
            fields[field_idx] = line_str[cur_start:i]

        owner, label, qtype, content = fields
        if not (owner and label and qtype and content is not None):
            errors.append({
                'line': start_line,
                'code': 'cdebconf_silently_dropped_line',
                'owner': owner,
                'label': label,
                'type': qtype,
                'content_is_none': content is None,
                'detail': (
                    'cdebconf requires whitespace after type so content is non-NULL '
                    '(empty values require one trailing space)'
                ),
            })
            continue

        if qtype not in KNOWN_TYPES:
            errors.append({
                'line': start_line,
                'code': 'cdebconf_unknown_type',
                'owner': owner,
                'label': label,
                'type': qtype,
                'detail': f'unknown debconf type {qtype!r}',
            })
            continue

        saved = cdebconf_strescape_822(content)
        reloaded = cdebconf_strunescape_822(saved)
        if reloaded != content or '\n' in reloaded:
            errors.append({
                'line': start_line,
                'code': 'cdebconf_rfc822db_newline_corruption',
                'owner': owner,
                'label': label,
                'type': qtype,
                'raw_newline_count_after_reload': reloaded.count('\n'),
                'detail': (
                    'value contains literal \\n which cdebconf rfc822db unescapes to raw LF '
                    'on reload, desynchronizing non-escaped db_get replies'
                ),
            })

        if label.endswith('_command') and '\\' in content:
            errors.append({
                'line': start_line,
                'code': 'command_contains_backslash',
                'owner': owner,
                'label': label,
                'type': qtype,
                'detail': 'preseed command value must not contain backslashes',
            })

        entries.append({
            'line': start_line,
            'owner': owner,
            'label': label,
            'type': qtype,
            'content': content,
            'reloaded': reloaded,
        })

    return {
        'ok': not errors,
        'entry_count': len(entries),
        'error_count': len(errors),
        'errors': errors,
        'entries': entries,
    }


def expand_empty_placeholders(text: str) -> str:
    """Expand end-of-line @EMPTY@ template tokens on non-comment lines to the trailing space cdebconf requires."""
    out: list[str] = []
    for line in text.splitlines(keepends=True):
        if line.lstrip(' \t').startswith('#'):
            out.append(line)
            continue
        expanded = _EMPTY_VALUE_RE.sub(r'\1', line)
        if EMPTY_VALUE_PLACEHOLDER in expanded:
            raise PreseedError(
                f'malformed {EMPTY_VALUE_PLACEHOLDER} placeholder (must appear after whitespace at end of line)'
            )
        out.append(expanded)
    return ''.join(out)


def lint_preseed_file(path: Path) -> dict[str, Any]:
    """Run exact cdebconf 0.280 lint without exposing secret/password content."""
    text, sha256 = read_regular_text(path)
    res = parse_cdebconf_preseed(expand_empty_placeholders(text))
    redacted_entries = [
        {
            'line': e['line'],
            'owner': e['owner'],
            'label': e['label'],
            'type': e['type'],
            'value_length': len(e['content']),
            'reloaded_newlines': e['reloaded'].count('\n'),
        }
        for e in res['entries']
    ]
    return {
        'ok': res['ok'],
        'path': str(path),
        'sha256': sha256,
        'entry_count': res['entry_count'],
        'error_count': res['error_count'],
        'errors': res['errors'],
        'entries_summary': redacted_entries,
    }


def check_preseed_hygiene(path: Path) -> dict[str, Any]:
    """Verify template hygiene and required offline/GPT/ordinary-auth preseed directives."""
    text, sha256 = read_regular_text(path)
    violations = [label for label, rx in _FORBIDDEN_PATTERNS if rx.search(text)]
    missing_lines = [line for line in _REQUIRED_LINES if line not in text]
    if text.count(PASSWORD_PLACEHOLDER) != 1:
        violations.append('password_placeholder_count')
    return {
        'ok': not violations and not missing_lines,
        'template_path': str(path),
        'template_sha256': sha256,
        'violations': violations,
        'missing_required_lines': missing_lines,
    }


def validate_preseed_template(path: Path) -> dict[str, Any]:
    """Run both hygiene and exact cdebconf 0.280 lint fail-closed."""
    hygiene = check_preseed_hygiene(path)
    cdebconf = lint_preseed_file(path)
    return {
        'ok': bool(hygiene['ok'] and cdebconf['ok']),
        'template_sha256': hygiene['template_sha256'],
        'hygiene': hygiene,
        'cdebconf_lint': cdebconf,
    }


def generate_disposable_password() -> str:
    """Generate a high-entropy disposable ASCII password strictly in memory."""
    alphabet = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    return 'WayTmp-' + ''.join(secrets.choice(alphabet) for _ in range(20))


def sha512_crypt(password: str, salt: str | None = None, rounds: int = 5000) -> str:
    """Pure-Python glibc-compatible SHA-512 crypt ($6$) password hash.

    Avoids removed stdlib crypt in Python 3.13+ and never passes secrets to subprocesses.
    """
    if salt is None:
        salt = ''.join(secrets.choice(_CRYPT_B64) for _ in range(16))
    if not salt or len(salt) > 16 or any(ch not in _CRYPT_B64 for ch in salt):
        raise ValueError('invalid SHA-512 crypt salt')
    if rounds < 1000 or rounds > 999_999_999:
        raise ValueError('invalid SHA-512 crypt rounds')

    pw_b = password.encode('utf-8')
    salt_b = salt.encode('ascii')
    pw_len = len(pw_b)
    salt_len = len(salt_b)

    b = hashlib.sha512(pw_b + salt_b + pw_b).digest()

    ctx_a = hashlib.sha512()
    ctx_a.update(pw_b)
    ctx_a.update(salt_b)
    q, r = divmod(pw_len, 64)
    ctx_a.update(b * q + b[:r])
    n = pw_len
    while n > 0:
        ctx_a.update(b if (n & 1) else pw_b)
        n >>= 1
    a = ctx_a.digest()

    ctx_dp = hashlib.sha512()
    for _ in range(pw_len):
        ctx_dp.update(pw_b)
    dp = ctx_dp.digest()
    q, r = divmod(pw_len, 64)
    p = dp * q + dp[:r]

    ctx_ds = hashlib.sha512()
    for _ in range(16 + a[0]):
        ctx_ds.update(salt_b)
    ds = ctx_ds.digest()
    q, r = divmod(salt_len, 64)
    s = ds * q + ds[:r]

    c = a
    for i in range(rounds):
        ctx_c = hashlib.sha512()
        ctx_c.update(p if (i & 1) else c)
        if i % 3:
            ctx_c.update(s)
        if i % 7:
            ctx_c.update(p)
        ctx_c.update(c if (i & 1) else p)
        c = ctx_c.digest()

    def _b64_24(b2: int, b1: int, b0: int, count: int) -> str:
        val = (b2 << 16) | (b1 << 8) | b0
        out = []
        for _ in range(count):
            out.append(_CRYPT_B64[val & 0x3F])
            val >>= 6
        return ''.join(out)

    groups = (
        (0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45),
        (25, 46, 4), (47, 5, 26), (6, 27, 48), (28, 49, 7),
        (50, 8, 29), (9, 30, 51), (31, 52, 10), (53, 11, 32),
        (12, 33, 54), (34, 55, 13), (56, 14, 35), (15, 36, 57),
        (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19),
        (62, 20, 41),
    )
    encoded = ''.join(_b64_24(c[i2], c[i1], c[i0], 4) for i2, i1, i0 in groups)
    encoded += _b64_24(0, 0, c[63], 2)
    if rounds == 5000:
        return f'$6${salt}${encoded}'
    return f'$6$rounds={rounds}${salt}${encoded}'


def render_preseed_cfg(disposable_password_crypt: str, template_path: Path) -> bytes:
    """Render preseed.cfg strictly in memory from a validated template."""
    if (
        not disposable_password_crypt.startswith('$6$')
        or '\n' in disposable_password_crypt
        or ' ' in disposable_password_crypt
    ):
        raise PreseedError('disposable_password_crypt must be a single-line $6$ SHA-512 crypt hash')
    tpl, _sha = read_regular_text(template_path)
    if tpl.count(PASSWORD_PLACEHOLDER) != 1:
        raise PreseedError(f'preseed template must contain exactly one {PASSWORD_PLACEHOLDER}')
    rendered = expand_empty_placeholders(tpl.replace(PASSWORD_PLACEHOLDER, disposable_password_crypt))
    if PASSWORD_PLACEHOLDER in rendered or any(
        EMPTY_VALUE_PLACEHOLDER in ln for ln in rendered.splitlines() if not ln.lstrip(' \t').startswith('#')
    ):
        raise PreseedError('unsubstituted placeholder in rendered preseed.cfg')
    linted = parse_cdebconf_preseed(rendered)
    if not linted['ok']:
        raise PreseedError(f'rendered preseed.cfg failed cdebconf lint: {linted["errors"]}')
    return rendered.encode('utf-8')


def list_cpio_newc_names(cpio_bytes: bytes) -> set[str]:
    """Parse SVR4 newc cpio archive(s) and return all non-TRAILER member names."""
    names: set[str] = set()
    pos = 0
    n = len(cpio_bytes)
    while pos + 110 <= n:
        magic = cpio_bytes[pos:pos + 6]
        if magic not in (b'070701', b'070702'):
            if cpio_bytes[pos] == 0:
                pos += 1
                continue
            raise PreseedError(f'invalid cpio magic at offset {pos}: {magic!r}')
        filesize = int(cpio_bytes[pos + 54:pos + 62], 16)
        namesize = int(cpio_bytes[pos + 94:pos + 102], 16)
        pos += 110
        raw_name = cpio_bytes[pos:pos + namesize].rstrip(b'\x00').decode('utf-8', 'replace')
        pos += namesize
        pos = (pos + 3) & ~3
        pos += filesize
        pos = (pos + 3) & ~3
        if raw_name == 'TRAILER!!!':
            continue
        names.add(raw_name.lstrip('./'))
    return names


def build_cpio_newc_single_file(filename: str, content: bytes, *, mode: int = 0o100600) -> bytes:
    """Build a deterministic SVR4 newc cpio archive containing one top-level regular file."""
    if '/' in filename or filename in ('', '.', '..'):
        raise PreseedError(f'invalid top-level initrd filename: {filename!r}')

    def _entry(name: str, data: bytes, st_mode: int, ino: int) -> bytes:
        name_b = name.encode('ascii') + b'\x00'
        hdr = (
            b'070701'
            + f'{ino:08x}'.encode('ascii')
            + f'{st_mode:08x}'.encode('ascii')
            + b'00000000'  # uid
            + b'00000000'  # gid
            + b'00000001'  # nlink
            + b'00000000'  # mtime (deterministic)
            + f'{len(data):08x}'.encode('ascii')
            + b'00000000' * 4
            + f'{len(name_b):08x}'.encode('ascii')
            + b'00000000'  # check
        )
        out = bytearray(hdr)
        out.extend(name_b)
        while len(out) % 4:
            out.append(0)
        out.extend(data)
        while len(out) % 4:
            out.append(0)
        return bytes(out)

    archive = bytearray()
    archive.extend(_entry(filename, content, mode, 1))
    archive.extend(_entry('TRAILER!!!', b'', 0, 0))
    while len(archive) % 512:
        archive.append(0)
    return bytes(archive)
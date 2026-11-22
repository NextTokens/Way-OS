#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host cases for the masked timer file fallback, using only scratch unit trees."""
import os
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'image/guest/scheduler.sh'


def fallback_source():
    script = SOURCE.read_text()
    start = script.index("dirs='")
    end = script.index('\n[ "${1:-}" != stop ]', start)
    body = script[start:end]
    body = re.sub(r'^dirs=.*$', 'dirs=$TEST_DIRS', body, count=1, flags=re.M)
    body = re.sub(r'^resolved=.*$', 'resolved=$TEST_RESOLVED', body, count=1, flags=re.M)
    return 'set -eu\nfail() { echo "$*" >&2; exit 1; }\n' + body + '\njob_of "$1"\n'


def main():
    count = 0
    with tempfile.TemporaryDirectory(dir=ROOT / 'local/tmp') as temporary:
        root = Path(temporary)
        high, low, binary = (root / name for name in ('high', 'low', 'bin'))
        for folder in (high, low, binary):
            folder.mkdir()
        systemctl = binary / 'systemctl'
        systemctl.write_text('#!/bin/sh\n'
                             '[ "$1" = show ] && [ "$2" = -P ] || exit 2\n'
                             'case "$3:$4" in\n'
                             'LoadState:*) echo "${TEST_LOAD:-masked}" ;;\n'
                             'Triggers:*) echo live.service ;;\n'
                             'Id:fail.service) exit 1 ;;\n'
                             'Id:*) echo "$4" ;;\n'
                             '*) exit 2 ;;\n'
                             'esac\n')
        systemctl.chmod(0o755)
        env = dict(os.environ, PATH=str(binary) + ':' + os.environ['PATH'],
                   TEST_DIRS=str(high) + ' ' + str(low), TEST_RESOLVED=str(root / 'jobs'))
        shell = fallback_source()

        def check(label, timer, expected=None, error=None, loaded=False):
            nonlocal count
            local = dict(env, TEST_LOAD='loaded' if loaded else 'masked')
            done = subprocess.run(['sh', '-c', shell, 'test', timer], env=local,
                                  capture_output=True, text=True)
            got = sorted(done.stdout.splitlines())
            good = ((done.returncode == 0 and got == sorted(expected)) if expected is not None
                    else done.returncode != 0 and error in done.stderr)
            if not good:
                raise AssertionError(f'{label}: status={done.returncode}, output={got}, error={done.stderr}')
            count += 1
            print(f'scheduler-host: ok {label}')

        (high / 'foo.timer.d').mkdir()
        (low / 'foo.timer.d').mkdir()
        (high / 'foo.timer.d/override.conf').symlink_to('/dev/null')
        (low / 'foo.timer.d/override.conf').write_text('[Timer]\nUnit=lower.service\n')
        check('a null-link drop-in does not hide the lower file', 'foo.timer',
              ['foo.service', 'lower.service'])
        (high / 'foo.timer').write_text('[Timer]\nUnit=main.service')
        (low / 'foo.timer').write_text('[Timer]\nUnit=lower-main.service\n')
        (high / 'foo.timer.d/other.conf').write_text('[Timer]\nUnit=drop.service\n')
        check('a main file without a final newline leaves both jobs', 'foo.timer',
              ['foo.service', 'main.service', 'lower-main.service', 'lower.service', 'drop.service'])
        (low / 'foo@.timer').write_text('[Timer]\nUnit=template@%i.service\n')
        check('a masked template instance reads its template', 'foo@bar.timer',
              ['foo@bar.service', 'template@bar.service'])
        (low / 'foo@.timer').write_text('[Timer]\nUnit=template@%U.service\n')
        check('an unexpanded specifier names its file', 'foo@bar.timer', error='foo@.timer')
        (low / 'foo@.timer').unlink()
        (high / 'foo.timer.d/bad.conf').mkdir()
        check('a nonregular drop-in names its file', 'foo.timer', error='bad.conf')
        (high / 'foo.timer.d/bad.conf').rmdir()
        (high / 'foo.timer.d/bad.conf').write_text('[Timer]\nUnit=two services\n')
        check('an unparseable job names its file', 'foo.timer', error='bad.conf')
        (high / 'foo.timer.d/bad.conf').unlink()
        (high / 'foo.timer.d/fail.conf').write_text('[Timer]\nUnit=fail.service\n')
        check('a failed manager identity query is a failure', 'foo.timer', error='')
        check('a loaded timer uses only the manager answer', 'foo.timer', ['live.service'], loaded=True)
    print(f'scheduler-host: PASS ({count} cases)')


if __name__ == '__main__':
    main()

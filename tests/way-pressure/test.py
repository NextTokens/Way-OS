#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only PSI questions using Linux-format samples and no induced load."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'image/guest/way-pressure'
PSI = runpy.run_path(str(SCRIPT))
ZERO = ('0.00', '0.00', '0.00')


def row(kind, values):
    return (kind + ' ' + ' '.join(k+'='+v for k, v in zip(('avg10','avg60','avg300'), values))
            + ' total=12345678\n').encode()


def sample(some=ZERO, full=ZERO):
    return row('some', some) + row('full', full)


def run(sources, args=None):
    seen = []
    def read(name):
        seen.append(name)
        value = sources.get(name, FileNotFoundError())
        if isinstance(value, OSError):
            raise value
        return value
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        rc = PSI['main']([] if args is None else args, read)
    return rc, stdout.getvalue(), stderr.getvalue(), seen


class Pressure(unittest.TestCase):
    def test_zero(self):
        rc, text, errors, seen = run(dict.fromkeys(('cpu','memory','io'), sample()))
        self.assertEqual((rc, errors, seen), (0, '', ['cpu','memory','io']))
        self.assertIn('System-wide Linux pressure', text)
        self.assertIn('0.00%. Short stalls', text)
        self.assertNotIn('unknown', text)
        self.assertNotIn('12345678', text)
        self.assertNotIn('tasks waited to run', text)

    def test_recent_cpu_compared_with_both_longer_windows(self):
        rc, text, *_ = run({'cpu': sample(('81.30','20.10','5.14'))})
        self.assertEqual(rc, 0)
        self.assertIn('81.30%', text)
        self.assertIn('CPU: tasks waited to run on a CPU', text)
        self.assertIn('Higher than both longer averages.', text)
        self.assertNotIn('application is', text)

    def test_memory_with_full_stalls_across_windows(self):
        rc, text, *_ = run({'memory': sample(('18.02','18.14','18.03'), ('6.11','6.03','5.87'))})
        self.assertEqual(rc, 0)
        self.assertRegex(text, r'Memory full\s+6.11%\s+6.03%\s+5.87%')
        self.assertIn('Memory: tasks stalled on memory', text)
        self.assertIn('Stalls appear in all three averages.', text)

    def test_io_pressure_eased(self):
        _, text, *_ = run({'io': sample(('2','21.15','9.04'), ('0.5','0.75','1'))})
        self.assertIn('I/O: tasks stalled on I/O', text)
        self.assertIn('Lower than both longer averages.', text)
        self.assertRegex(text, r'I/O full\s+0.50%\s+0.75%\s+1.00%')

    def test_zero_shorter_positive_longer(self):
        _, text, *_ = run({'cpu': sample(('0','0','1'))})
        self.assertIn('a longer average records stalls', text)
        self.assertNotIn('All available averages round', text)
        self.assertNotIn('Lower than both', text)

    def test_missing_files_and_permission_error(self):
        rc, text, _, seen = run({'memory': PermissionError('confidential name')})
        self.assertEqual(rc, 1)
        self.assertEqual(seen, ['cpu','memory','io'])
        self.assertIn('No usable pressure averages', text)
        self.assertNotIn('0.00%', text)
        self.assertNotIn('confidential', text)
        self.assertNotIn('higher', text)

    def test_malformed_values_remain_unknown(self):
        data = b'some avg10=-1 avg60=101.0 avg300=NaN total=9\nfull avg10=inf avg60=12345 avg300=0.0000'
        rc, text, *_ = run({'memory':data})
        self.assertEqual(rc, 1)
        self.assertNotIn('0.00%', text)
        self.assertNotIn('NaN', text)
        self.assertNotIn('128', text)

    def test_partial_rows_and_new_fields_keep_only_observed_windows(self):
        data = b'some avg300=5.25 future=8 avg10=42.33\nfull avg10=0.00 avg60=invalid'
        rc, text, *_ = run({'io':data})
        self.assertEqual(rc, 0)
        self.assertRegex(text, r'I/O some\s+42.33%\s+unknown\s+5.25%')
        self.assertRegex(text, r'I/O full\s+0.00%\s+unknown\s+unknown')
        self.assertNotIn('longer averages.', text)

    def test_duplicate_or_inconsistent_observations(self):
        data = b'some avg10=4 avg10=8 avg60=3 avg300=95\nfull avg10=2 avg60=7 avg300=20'
        _, text, *_ = run({'memory':data})
        self.assertRegex(text, r'Memory some\s+unknown\s+unknown\s+95.00%')
        self.assertRegex(text, r'Memory full\s+2.00%\s+unknown\s+20.00%')
        rc, text, *_ = run({'cpu': row('some', ZERO) + row('some', ZERO)})
        self.assertEqual(rc, 1)

    def test_kernel_cpu_full_is_undefined(self):
        rc, text, *_ = run({'cpu': row('full', ('100','100','100'))})
        self.assertEqual(rc, 1)
        self.assertIn('CPU full is undefined', text)
        self.assertNotIn('100.00%', text)
        self.assertNotIn('All available averages', text)

    def test_measurement_without_some_does_not_guess_it(self):
        _, text, *_ = run({'memory':row('full',('4.82','0.1','1.00'))})
        self.assertIn('all non-idle tasks stalled together in at least one reported average', text)
        self.assertRegex(text, r'Memory some\s+unknown\s+unknown\s+unknown')

    def test_oversize_and_strings_are_not_emitted(self):
        rc, text, *_ = run({'cpu': row('some', ZERO)+b'x'*PSI['MAX_BYTES'],
                             'memory':b'full avg10=1\x1b[2J avg60=1\xff avg300=secret'})
        self.assertEqual(rc, 1)
        self.assertNotIn('secret', text)
        self.assertTrue(all(c == '\n' or ' ' <= c <= '~' for c in text))

    def test_bad_usage_does_not_read(self):
        rc, text, err, seen = run({}, ['/proc/other'])
        self.assertEqual((rc,text,seen), (2,'',[]))
        self.assertIn('Usage: way-pressure', err)

    def test_packaging(self):
        self.assertIn('install -m 755 guest/way-pressure /usr/local/bin/way-pressure',
                      (ROOT/'image/debian/root.sh').read_text())
        self.assertIn('git ls-files -z guest', (ROOT/'image/build.sh').read_text())
        result = subprocess.run([SCRIPT,'--extra'], capture_output=True, timeout=2)
        self.assertEqual(result.returncode, 2)


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

path = Path(__file__).resolve().parents[2] / 'image/guest/way_assist_state.py'
spec = importlib.util.spec_from_file_location('way_assist_state', path)
state = importlib.util.module_from_spec(spec)
spec.loader.exec_module(state)


class Receipts(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        variables = patch.dict(os.environ, XDG_STATE_HOME=self.work.name)
        variables.start()
        self.addCleanup(variables.stop)
        self.base = state.private_directory()
        self.addCleanup(os.close, self.base)

    def journal(self):
        journal = state.Journal.open()
        self.addCleanup(os.close, journal.fd)
        return journal

    def test_pending_survives_before_running_and_finished_status_is_distinct(self):
        journal = self.journal()
        index = journal.begin('fixture command', 'delegated')
        self.assertIsNone(state.read_steps(self.base, journal.id)[index]['status'])
        journal.end(index, 23)
        self.assertEqual(state.read_steps(self.base, journal.id)[index]['status'], 23)
        p = Path(self.work.name) / 'way-assist' / journal.id / 'receipt'
        self.assertNotIn('fixture command', p.read_text())
        self.assertEqual(p.stat().st_mode & 0o777, 0o600)

    def test_new_receipts_bind_scope_and_old_receipts_remain_readable(self):
        journal = self.journal()
        journal.begin('fixture command', 'ordinary')
        path = Path(self.work.name) / 'way-assist' / journal.id / 'receipt'
        doc = json.loads(path.read_bytes())
        self.assertEqual(doc['version'], 2)
        self.assertEqual(state.read_steps(self.base, journal.id)[0]['scope'], 'ordinary')
        del doc['steps'][0]['scope']
        path.write_text(json.dumps(doc))
        with self.assertRaises(ValueError):
            state.read_steps(self.base, journal.id)
        doc['version'] = 1
        path.write_text(json.dumps(doc))
        self.assertNotIn('scope', state.read_steps(self.base, journal.id)[0])

    def test_private_persistent_review_preference(self):
        self.assertEqual(state.load_review(), 'together')
        for mode in ('each', 'together'):
            state.save_review(mode)
            self.assertEqual(state.load_review(), mode)
        path = Path(self.work.name) / 'way-assist/review-mode'
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        path.write_bytes(b'unrecognized')
        self.assertEqual(state.load_review(), 'each')
        with self.assertRaises(ValueError):
            state.save_review('unknown')

    def test_sharing_is_opt_in_private_and_independent_of_command_review(self):
        self.assertEqual(state.load_sharing(), 'ask')
        state.save_sharing('requests')
        state.save_review('each')
        self.assertEqual(state.load_sharing(), 'requests')
        path = Path(self.work.name) / 'way-assist/sharing'
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        path.write_text('requests-extra')
        self.assertEqual(state.load_sharing(), 'ask')
        path.write_text('requests\n')
        path.chmod(0o644)
        self.assertEqual(state.load_sharing(), 'ask')
        self.assertEqual(state.load_review(), 'each')

    def test_independent_sessions_and_corrupt_entries(self):
        a, b = self.journal(), self.journal()
        a.begin('one', 'ordinary')
        b.begin('two', 'delegated')
        b.end(0, 0)
        self.assertNotEqual(a.id, b.id)
        self.assertIsNone(state.read_steps(self.base, a.id)[0]['status'])
        with self.assertRaises(ValueError):
            state.read_steps(self.base, '../other')
        receipt = Path(self.work.name) / 'way-assist' / a.id / 'receipt'
        receipt.write_text('invalid')
        with self.assertRaises(ValueError):
            state.read_steps(self.base, a.id)
        receipt.unlink()
        receipt.symlink_to('/dev/null')
        with self.assertRaises(OSError):
            state.read_steps(self.base, a.id)


if __name__ == '__main__':
    unittest.main()

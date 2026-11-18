#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Keep the shared image walk's kiosk probe coupled to each caller."""
import ast
import importlib.util
import os
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE_REF = os.environ.get('WAY_PROBE_SOURCE_REF')
WALKS = ('tests/way-image/walk.py', 'tests/way-secureboot/walk.py')


def source(path):
    if SOURCE_REF:
        return subprocess.check_output(['git', '-C', str(ROOT), 'show',
                                        f'{SOURCE_REF}:{path}'], text=True)
    return (ROOT / path).read_text()


def named_call(call, name):
    function = call.func
    return isinstance(function, (ast.Name, ast.Attribute)) and \
        (function.id if isinstance(function, ast.Name) else function.attr) == name


class ProbeContract(unittest.TestCase):
    def test_on_walk_requires_probe(self):
        tree = ast.parse(source(WALKS[0]))
        function = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                        and node.name == 'on_walk')
        args = function.args.posonlyargs + function.args.args
        self.assertEqual([arg.arg for arg in args], ['boot', 'password', 'probe'])
        self.assertFalse(function.args.defaults)

    def test_each_caller_passes_probe_from_combined_installer(self):
        for path in WALKS:
            with self.subTest(path=path):
                tree = ast.parse(source(path))
                main = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                            and node.name == 'main')
                calls = [node for node in ast.walk(main) if isinstance(node, ast.Call)
                         and named_call(node, 'on_walk')]
                self.assertEqual(len(calls), 1)
                call = calls[0]
                self.assertEqual(len(call.args), 3, f'{path}: on_walk needs an installed probe')
                self.assertIsInstance(call.args[2], ast.Name)
                token = call.args[2].id
                assignments = [node for node in main.body if isinstance(node, ast.Assign)
                               and any(isinstance(target, ast.Name) and target.id == token
                                       for target in node.targets) and node.lineno < call.lineno]
                self.assertEqual(len(assignments), 1, f'{path}: probe must be installed before boot')
                installer = assignments[0].value
                self.assertIsInstance(installer, ast.Call)
                self.assertTrue(named_call(installer, 'install_with_kiosk_probe'))
                self.assertGreaterEqual(len(installer.args), 2)
                self.assertIsInstance(installer.args[1], ast.Name)
                self.assertEqual(installer.args[1].id, 'disk')

    @unittest.skipIf(bool(SOURCE_REF), 'runtime binding is checked on this worktree')
    def test_probe_is_bound_to_boot_disk_before_setup(self):
        spec = importlib.util.spec_from_file_location('image_walk_probe_contract', ROOT / WALKS[0])
        walk = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(walk)

        class UnstartedBoot:
            disk = Path('/probe-contract/disk')
            setup_called = False

            def setup(self, *_args):
                self.setup_called = True
                raise AssertionError('setup must not run without this disk\'s probe')

        boot = UnstartedBoot()
        with self.assertRaises(ValueError):
            walk.on_walk(boot, 'unused', object())
        with self.assertRaises(ValueError):
            walk.on_walk(boot, 'unused', walk.KioskProbe(Path('/probe-contract/other')))
        self.assertFalse(boot.setup_called)


if __name__ == '__main__':
    unittest.main()

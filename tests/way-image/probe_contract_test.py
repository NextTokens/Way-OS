#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Keep the shared image walk's kiosk probe coupled to every caller.

Limits: callers are found by the NAME on_walk, in Python files under tests/ only. A caller in a
shell script or outside tests/ is not seen. A reference to on_walk that is not a direct call (an
alias, `runner = walk.on_walk; runner(...)`) fails test_no_alias_of_on_walk, except the one
statement OLD_CODE names, once: the image-flush control's old-code leg runs a past commit's
walk, whose on_walk predates the probe token. Any other reference there fails too. The runtime check in on_walk itself (a token for this
boot's disk, and the disk's shutdown flush unit) is the primary guard; this test catches a
caller that would only fail at run time.
"""
import ast
import importlib.util
import os
from pathlib import Path
import subprocess
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SOURCE_REF = os.environ.get('WAY_PROBE_SOURCE_REF')
WALKS = ('tests/way-image/walk.py', 'tests/way-secureboot/walk.py')
SELF = 'tests/way-image/probe_contract_test.py'
# (path, function, statement): the one reference to on_walk that is not a call and is expected,
# once: the image-flush control binds an old commit's walk, whose on_walk takes no probe token.
OLD_CODE = {('tests/way-tools/image-flush.py', 'walk_old', 'old_walk = module.on_walk')}


def source(path):
    if SOURCE_REF:
        return subprocess.check_output(['git', '-C', str(ROOT), 'show',
                                        f'{SOURCE_REF}:{path}'], text=True)
    return (ROOT / path).read_text()


def named_call(call, name):
    function = call.func
    return isinstance(function, (ast.Name, ast.Attribute)) and \
        (function.id if isinstance(function, ast.Name) else function.attr) == name


def callers(tree):
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call) or not named_call(call, 'on_walk'):
            continue
        owner = parents.get(call)
        while owner is not None and not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
            owner = parents.get(owner)
        yield owner, call


def aliases(tree):
    """(function, line, statement) of every reference to on_walk that is not the callee of a
    direct call and not its definition; statement is the source of the statement it is in."""
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    for node in ast.walk(tree):
        named = (isinstance(node, ast.Name) and node.id == 'on_walk') or \
                (isinstance(node, ast.Attribute) and node.attr == 'on_walk')
        if not named:
            continue
        parent = parents.get(node)
        if isinstance(parent, ast.Call) and parent.func is node:
            continue
        statement = parent
        while statement is not None and not isinstance(statement, ast.stmt):
            statement = parents.get(statement)
        owner = parent
        while owner is not None and not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
            owner = parents.get(owner)
        yield (owner.name if owner else None), node.lineno, ast.unparse(statement) if statement else ''


def unexpected_aliases(path, tree):
    """The references aliases() finds in this file, but the one OLD_CODE allows, once."""
    allowed = {(function, statement) for where, function, statement in OLD_CODE if where == path}
    seen, refused = set(), []
    for owner, line, statement in aliases(tree):
        if (owner, statement) in allowed and (owner, statement) not in seen:
            seen.add((owner, statement))
            continue
        refused.append((owner, line, statement))
    return refused


class ProbeContract(unittest.TestCase):
    def test_on_walk_requires_probe(self):
        tree = ast.parse(source(WALKS[0]))
        function = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                        and node.name == 'on_walk')
        args = function.args.posonlyargs + function.args.args
        self.assertEqual([arg.arg for arg in args], ['boot', 'password', 'probe'])
        self.assertFalse(function.args.defaults)

    def test_every_caller_passes_probe_from_combined_installer(self):
        paths = (WALKS if SOURCE_REF else
                 sorted(path.relative_to(ROOT).as_posix() for path in ROOT.glob('tests/**/*.py')
                        if path.relative_to(ROOT).as_posix() != SELF))
        found = []
        for path in paths:
            content = source(path)
            if 'on_walk(' not in content:
                continue
            tree = ast.parse(content, filename=path)
            for owner, call in callers(tree):
                found.append(path)
                with self.subTest(path=path, line=call.lineno):
                    self.assertIsNotNone(owner)
                    self.assertEqual(len(call.args), 3, f'{path}: on_walk needs an installed probe')
                    self.assertIsInstance(call.args[2], ast.Name)
                    token = call.args[2].id
                    assignments = [node for node in owner.body if isinstance(node, ast.Assign)
                                   and any(isinstance(target, ast.Name) and target.id == token
                                           for target in node.targets) and node.lineno < call.lineno]
                    self.assertEqual(len(assignments), 1,
                                     f'{path}: probe must be installed before boot')
                    installer = assignments[0].value
                    self.assertIsInstance(installer, ast.Call)
                    self.assertTrue(named_call(installer, 'install_with_kiosk_probe'))
                    self.assertGreaterEqual(len(installer.args), 2)
                    self.assertIsInstance(installer.args[1], ast.Name)
                    self.assertEqual(installer.args[1].id, 'disk')
        self.assertTrue(set(WALKS).issubset(found))

    def test_no_alias_of_on_walk(self):
        paths = (WALKS if SOURCE_REF else
                 sorted(path.relative_to(ROOT).as_posix() for path in ROOT.glob('tests/**/*.py')
                        if path.relative_to(ROOT).as_posix() != SELF))
        for path in paths:
            content = source(path)
            if 'on_walk' not in content:
                continue
            for owner, line, statement in unexpected_aliases(path, ast.parse(content, filename=path)):
                with self.subTest(path=path, line=line):
                    self.fail(f'{path}:{line}: on_walk referred to without a call: {statement}')

    def test_alias_detection(self):
        caught = list(aliases(ast.parse('def f(walk, boot):\n    runner = walk.on_walk\n    runner(boot, "x")\n')))
        self.assertEqual(caught, [('f', 2, 'runner = walk.on_walk')])
        self.assertEqual(list(aliases(ast.parse('def f(walk, boot, probe):\n    walk.on_walk(boot, "x", probe)\n'))), [])
        self.assertEqual([found[:2] for found in aliases(ast.parse('def g(boot):\n    return map(on_walk, [boot])\n'))],
                         [('g', 2)])
        control = 'tests/way-tools/image-flush.py'
        deliberate = 'def walk_old(module, boot):\n    old_walk = module.on_walk\n'
        # The deliberate statement, once, is allowed; nothing else there is.
        self.assertEqual(unexpected_aliases(control, ast.parse(deliberate)), [])
        self.assertEqual([found[:2] for found in unexpected_aliases(
            control, ast.parse(deliberate + '    other = module.on_walk\n'))], [('walk_old', 3)])
        self.assertEqual([found[:2] for found in unexpected_aliases(
            control, ast.parse(deliberate + '    old_walk = module.on_walk\n'))], [('walk_old', 3)])
        self.assertEqual([found[:2] for found in unexpected_aliases(
            'tests/way-tools/other.py', ast.parse(deliberate))], [('walk_old', 2)])
        self.assertEqual([found[:2] for found in unexpected_aliases(
            control, ast.parse('def walk_current(module, boot):\n    old_walk = module.on_walk\n'))], [('walk_current', 2)])

    @unittest.skipIf(bool(SOURCE_REF), 'runtime binding is checked on this worktree')
    def test_installer_adds_probe_before_returning_disk_token(self):
        walk = self.load_walk()
        disk = Path('/probe-contract/disk')
        events = []
        with mock.patch.object(walk, 'install', side_effect=lambda *_: events.append('install')), \
             mock.patch.object(walk, 'install_kiosk_probe',
                               side_effect=lambda *_: events.append('probe')), \
             mock.patch.object(walk, 'flush_token_of',
                               side_effect=lambda *_: events.append('flush unit') or '0' * 16):
            token = walk.install_with_kiosk_probe(Path('/probe-contract/medium'), disk,
                                                  Path('/probe-contract/run'))
        self.assertEqual(events, ['install', 'probe', 'flush unit'])
        self.assertEqual(token, walk.KioskProbe(disk))

    def test_combined_installer_installs_the_shutdown_flush_unit(self):
        # install() writes the shutdown flush unit into every private walk disk, so the combined
        # installer's disk carries both; its token is checked before the probe token is returned.
        tree = ast.parse(source(WALKS[0]))
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        calls = lambda name: [call for call in ast.walk(functions[name]) if isinstance(call, ast.Call)]
        self.assertTrue(any(named_call(call, 'install_flush_at_stop') for call in calls('install')))
        names = [call.func.id for call in calls('install_with_kiosk_probe') if isinstance(call.func, ast.Name)]
        self.assertEqual([name for name in names if name in ('install', 'install_kiosk_probe', 'flush_token_of')],
                         ['install', 'install_kiosk_probe', 'flush_token_of'])

    @unittest.skipIf(bool(SOURCE_REF), 'runtime binding is checked on this worktree')
    def test_on_walk_refuses_a_disk_without_the_shutdown_flush_unit(self):
        walk = self.load_walk()

        class UnstartedBoot:
            disk = Path('/probe-contract/disk-without-unit')
            setup_called = False

            def setup(self, *_args):
                self.setup_called = True

        boot = UnstartedBoot()
        with self.assertRaises(ValueError):
            walk.on_walk(boot, 'unused', walk.KioskProbe(boot.disk))
        self.assertFalse(boot.setup_called)

    @unittest.skipIf(bool(SOURCE_REF), 'runtime binding is checked on this worktree')
    def test_probe_is_bound_to_boot_disk_before_setup(self):
        walk = self.load_walk()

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

    @staticmethod
    def load_walk():
        spec = importlib.util.spec_from_file_location('image_walk_probe_contract', ROOT / WALKS[0])
        walk = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(walk)
        return walk


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Ordinary-user runner checks. All writable files and fake account settings are private."""
import json
import os
from pathlib import Path
import runpy
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / 'image/guest/way_assist_run.py'
ON = b'recorded=1\nai=enabled\nagents=enabled\n'


def python(code):
    return '/usr/bin/python3 -I -c ' + shlex.quote(code)


@unittest.skipIf(os.geteuid() == 0, 'run as an ordinary user')
class Runner(unittest.TestCase):
    def setUp(self):
        scratch = ROOT / 'local/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        private = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(private.cleanup)
        self.base = Path(private.name)
        self.work = self.base / 'approved'
        self.work.mkdir(mode=0o700)
        self.setup = self.base / 'setup'
        self.setup.write_bytes(ON)
        self.setup.chmod(0o600)
        # Only the disposable uninstalled copy has fixture paths/ownership.
        # The production module exposes no environment or CLI policy override.
        source = MODULE.read_text()
        self.assertEqual(source.count("SETUP = '/etc/way/setup'"), 1)
        self.assertEqual(source.count('SETUP_OWNER = 0'), 1)
        self.module = self.base / 'runner.py'
        self.module.write_text(source.replace("SETUP = '/etc/way/setup'", 'SETUP = ' + repr(str(self.setup)))
                               .replace('SETUP_OWNER = 0', f'SETUP_OWNER = {os.getuid()}'))
        self.runner = runpy.run_path(str(self.module))['run_command']
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(self.work)

    def command(self, command, delegated=False, timeout=5):
        return self.runner(command, delegated=delegated, timeout=timeout)

    def isolated(self, command):
        rc, out = self.command(command, delegated=True)
        if rc == 125 and 'bwrap:' in out:
            self.skipTest('host did not admit ordinary bubblewrap: ' + out)
        self.assertEqual(rc, 0, out)
        return out

    def test_guided_changes_user_file_with_no_privileged_or_interactive_context(self):
        code = ('import json,os; from pathlib import Path; '
                's=Path("/proc/self/status").read_text(); '
                'print(json.dumps([os.getuid(),os.getcwd(),os.isatty(0),'
                'os.read(0,1).decode(),os.environ.get("SSH_AUTH_SOCK"),'
                'os.environ.get("WAY_ASSIST_PRIVATE_TEST"),"NoNewPrivs:\\t1" in s])); '
                'Path("ordinary-output").write_text("done")')
        with patch.dict(os.environ, {'SSH_AUTH_SOCK':'unused-synthetic-agent','WAY_ASSIST_PRIVATE_TEST':'private'}):
            rc, out = self.command(python(code))
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out), [os.getuid(),str(self.work),False,'',None,None,True])
        self.assertEqual((self.work/'ordinary-output').read_text(), 'done')
        rc, _ = self.command('test -t 0 || test ! -r /dev/tty || ! ( : </dev/tty ) 2>/dev/null')
        self.assertEqual(rc, 0)

    def test_delegated_snapshot_scratch_and_namespaces(self):
        (self.work/'sample').write_text('visible sample\n')
        (self.work/'.private').write_text('outside scope')
        (self.work/'elsewhere').symlink_to(self.setup)
        code = ('import os,socket,resource; from pathlib import Path; '
                'assert os.getuid()!=0 and os.getcwd()=="/work"; '
                'assert not any(Path("/dev").iterdir()) and not any(Path("/proc").iterdir()) '
                'and not any(Path("/run").iterdir()); '
                'assert not Path(".private").exists() and not Path("elsewhere").exists(); '
                'assert resource.getrlimit(resource.RLIMIT_NPROC)==(8,8); '
                'assert resource.getrlimit(resource.RLIMIT_AS)[0]<=64*1024**2; '
                'print(Path("sample").read_text().strip()); '
                'Path("/home/user/ephemeral").write_text("ok"); Path("/tmp/example").write_text("temporary"); '
                '\ntry: Path("sample").write_text("changed")\nexcept OSError: pass\nelse: raise AssertionError("writable sample")'
                '\ntry: Path("new").write_text("changed")\nexcept OSError: pass\nelse: raise AssertionError("writable directory")'
                '\ntry: socket.socket(socket.AF_UNIX)\nexcept PermissionError: pass\nelse: raise AssertionError("socket available")'
                '\ntry: socket.socket(socket.AF_INET)\nexcept PermissionError: pass\nelse: raise AssertionError("network available")')
        self.assertEqual(self.isolated(python(code)).strip(), 'visible sample')
        self.assertEqual((self.work/'sample').read_text(), 'visible sample\n')
        self.assertFalse((self.work/'new').exists())
        self.assertEqual(self.isolated('test ! -e /tmp/example && test ! -e /home/user/ephemeral'), '')

    def test_installed_alternative_in_delegated_shell(self):
        (self.work / 'sample.txt').write_text('apples 3\npears 4\n')
        self.assertEqual(self.isolated(
            """test ! -e /etc/passwd && test ! -e /etc/os-release && awk '{total += $2} END {print total}' sample.txt"""
        ).strip(), '7')

    def test_alternative_links_only_select_trusted_executables_in_the_runtime(self):
        links = self.runner.__globals__['alternative_links']
        directory = self.base / 'alternatives'
        binaries = self.base / 'binaries'
        directory.mkdir(mode=0o755)
        binaries.mkdir(mode=0o755)
        tool = binaries / 'tool'
        tool.write_text('fixture')
        tool.chmod(0o755)
        (binaries / 'chain').symlink_to('tool')
        (directory / 'selection').symlink_to(binaries / 'chain')
        (directory / 'document').symlink_to(self.setup)
        (directory / 'missing').symlink_to(binaries / 'missing')
        (binaries / 'manual').write_text('text')
        (directory / 'manual').symlink_to(binaries / 'manual')
        (binaries / 'outside').symlink_to(self.setup)
        (directory / 'outside').symlink_to(binaries / 'outside')
        (binaries / 'cycle').symlink_to('cycle')
        (directory / 'cycle').symlink_to(binaries / 'cycle')
        self.assertEqual(links(directory, binaries, os.getuid()), [
            '--symlink', '/usr/bin/tool', '/etc/alternatives/selection'])
        self.assertEqual(links(directory, binaries, 0), [])
        tool.chmod(0o777)
        self.assertEqual(links(directory, binaries, os.getuid()), [])
        tool.chmod(0o755)
        directory.chmod(0o777)
        self.assertEqual(links(directory, binaries, os.getuid()), [])

    def test_runtime_entry_refused_before_shell_execution(self):
        with socket.socket(socket.AF_UNIX) as fixture:
            fixture.bind('fixture.sock')
            rc, out = self.command('printf command-ran', delegated=True)
        self.assertEqual(rc,125)
        self.assertNotIn('command-ran', out)
        self.assertIn('guided mode', out)
        os.chdir('/')
        rc, out = self.command('printf command-ran', delegated=True)
        self.assertEqual(rc,125)
        self.assertIn('project subdirectory',out)

    def test_hardlink_and_size_bound(self):
        (self.work/'input').hardlink_to(self.setup)
        rc, out = self.command('printf ran', delegated=True)
        self.assertEqual(rc,125)
        self.assertIn('multiply linked',out)
        (self.work/'input').unlink()
        with (self.work/'input').open('wb') as f:
            f.truncate(2*1024**2+1)
        self.assertIn('snapshot byte limit',self.command('printf ran',delegated=True)[1])

    def test_missing_bubblewrap_never_retries_in_guided_mode(self):
        source = self.module.read_text()
        self.assertEqual(source.count("'/usr/bin/bwrap'"), 1)
        self.module.write_text(source.replace("'/usr/bin/bwrap'", "'/nonexistent/way-fixture/bwrap'"))
        rc, out = self.command('touch forbidden', delegated=True)
        self.assertEqual(rc, 125)
        self.assertIn('review and approve the exact command again', out)
        self.assertFalse((self.work / 'forbidden').exists())

    def test_background_group_stops_when_leading_command_finishes(self):
        rc, out = self.command('sleep 8 & echo $!')
        self.assertEqual(rc, 0, out)
        pid = int(out)
        status = Path(f'/proc/{pid}/stat')
        for _ in range(20):
            if not status.is_file() or status.read_text().split(') ', 1)[1][0] == 'Z':
                return
            time.sleep(.01)
        self.fail('background process outlived its ordinary shell')

    def test_policy_before_both_modes_even_on_missing_or_insecure_setup(self):
        for value in (ON.replace(b'agents=enabled', b'agents=disabled'), ON.replace(b'ai=enabled',b'ai=disabled'),
                      ON + b'junk', b'', ON[:-1]):
            self.setup.write_bytes(value)
            for mode in (False,True):
                rc, out = self.command('touch forbidden', delegated=mode)
                self.assertEqual(rc,125)
                self.assertIn('Manual control',out)
                self.assertFalse((self.work/'forbidden').exists())
        self.setup.write_bytes(ON)
        self.setup.chmod(0o666)
        self.assertEqual(self.command('touch forbidden')[0],125)
        self.setup.unlink()
        self.assertEqual(self.command('touch forbidden')[0],125)
        target = self.base/'other'
        target.write_bytes(ON)
        self.setup.symlink_to(target)
        self.assertEqual(self.command('touch forbidden')[0],125)
        self.assertFalse((self.work/'forbidden').exists())

    def test_commands_exit_and_safe_bounded_text(self):
        rc,out=self.command(python('import os; os.write(1,b"OK\\x1b[2J\\r\\xff\\n"); raise SystemExit(7)'))
        self.assertEqual(rc,7)
        self.assertEqual(out,'OK\\x1b[2J\\r\\xff\n')
        rc,out=self.command(python('print("line"*9000)'))
        self.assertEqual(rc,125)
        self.assertLessEqual(len(out.encode()),16384)
        self.assertIn('exceeded',out)

    def test_timeout_and_interrupt_stop_started_group(self):
        for interrupt in (False,True):
            marker=self.work/'child-pid'
            command='sleep 8 & echo $! >child-pid; wait'
            call='import runpy; print(runpy.run_path(%r)["run_command"](%r,delegated=False,timeout=%s)[0],flush=True)' % (str(self.module),command,5 if interrupt else 1)
            proc=subprocess.Popen([sys.executable,'-I','-c',call],stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                                  start_new_session=True)
            try:
                deadline=time.monotonic()+3
                while not marker.exists() and time.monotonic()<deadline:
                    time.sleep(.01)
                self.assertTrue(marker.exists())
                pid=int(marker.read_text())
                if interrupt: proc.send_signal(signal.SIGINT)
                out,err=proc.communicate(timeout=5)
                self.assertEqual((proc.returncode,err,out.strip()),(0,b'',b'130' if interrupt else b'124'))
                status=Path(f'/proc/{pid}/stat')
                for _ in range(20):
                    if not status.is_file() or status.read_text().split(') ',1)[1][0]=='Z': break
                    time.sleep(.01)
                else: self.fail('command descendant still running')
            finally:
                if proc.poll() is None: proc.kill(); proc.wait()
                marker.unlink(missing_ok=True)

    def test_refusals_and_read_only_policy_owner(self):
        for cmd,timeout in [('',2),('echo\0bad',2),('echo valid',0),('echo valid',121)]:
            self.assertEqual(self.runner(cmd,delegated=False,timeout=timeout)[0],125)
        cfg=self.runner.__globals__
        with patch.dict(cfg, {'SETUP_OWNER':os.getuid()+1}):
            self.assertEqual(self.command('touch forbidden')[0],125)
        with patch('os.getuid',return_value=0):
            self.assertEqual(self.command('touch forbidden')[0],125)
        self.assertFalse((self.work/'forbidden').exists())


if __name__ == '__main__':
    unittest.main()

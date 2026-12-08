#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Physical admission fixtures for the signed installer; none starts a VM."""
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("installer", ROOT / "tools/install-debian-builder.py")
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)
admission = installer.admission
MIB = 1024**2


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.locks = self.root / "local/locks"
        self.locks.mkdir(parents=True)

    def test_exact_ceiling(self):
        total = 10**18
        self.assertEqual(admission.ceiling_bytes(total, 70), 7*10**17-1)
        self.assertEqual(admission.ceiling_bytes(total, 69.965), 69965*10**13-1)
        for percent in (70.001, float("inf"), float("nan"), 0):
            with self.subTest(percent=percent), self.assertRaises(admission.guard.GuardError):
                admission.ceiling_bytes(total, percent)

    def test_distinct_process_owns_lane(self):
        # A child is not our ancestor. Use a real exclusive flock on the fixture.
        program = """import fcntl,sys
with open(sys.argv[1], 'w') as fp:
    fcntl.flock(fp, fcntl.LOCK_EX)
    print('held', flush=True)
    sys.stdin.readline()
"""
        with subprocess.Popen([sys.executable, "-c", program, self.locks/"lane-heavy.lock"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as owner:
            try:
                self.assertEqual(owner.stdout.readline().strip(), "held")
                with self.assertRaises(admission.guard.GuardError):
                    with admission.heavy_lane(self.root):
                        self.fail("competing independent caller entered the lease")
            finally:
                owner.communicate("\n")
        with admission.heavy_lane(self.root) as fd:
            self.assertIsInstance(fd, int)

    def test_verified_inherited_and_sibling_mutex(self):
        with (self.locks/"lane-heavy.lock").open('w') as existing:
            fcntl.flock(existing, fcntl.LOCK_EX)
            with admission.heavy_lane(self.root, existing.fileno()) as fd:
                self.assertEqual(fd, existing.fileno())
                path = self.locks / "signed-installer.lock"
                with installer._exclusive_lock(path), self.assertRaises(installer.Refusal):
                    with installer._exclusive_lock(path):
                        self.fail("nested caller with borrowed lease entered the installer")
            with (self.locks/"different.lock").open('w') as wrong:
                with self.assertRaises(admission.guard.GuardError):
                    with admission.heavy_lane(self.root, wrong.fileno()):
                        self.fail("unrelated descriptor was accepted")

    def test_reclaim_verified_duplicate_before_allocation(self):
        subprocess.run(["git", "init", "-q", self.root], check=True)
        (self.root/".gitignore").write_text("local/\n")
        tmp = self.root/"local/tmp/closed"
        tmp.mkdir(parents=True)
        downloads = self.root/"local/downloads"
        downloads.mkdir()
        retained, copy = downloads/"original", tmp/"duplicate"
        value = b"x" * MIB
        for path in (retained, copy):
            path.write_bytes(value)
        unlisted = tmp/"unlisted"
        unlisted.write_bytes(b"preserve me")
        receipt = tmp/"receipt.json"
        receipt.write_text(json.dumps({"state":"closed"}))
        pins, manifest = self.root/"pins", self.root/"manifest"
        sha = hashlib.sha256(value).hexdigest()
        pins.write_text(json.dumps({"schema_version":1,"pins":[{
            "path":"local/downloads/original", "kind":"file", "sha256":sha}]}))
        manifest.write_text(json.dumps({"schema_version":1,"entries":[{
            "id":"fixture", "mode":"verified-duplicate","path":"local/tmp/closed/duplicate",
            "duplicate_of":"local/downloads/original", "expected_sha256":sha,
            "closed_receipt":"local/tmp/closed/receipt.json","closed_receipt_expect":{"state":"closed"}}]}))

        def volume(_path):
            # Only measured capacity is synthetic. Reclaim, checksums, protected
            # pins, active-file checks, lock ownership and unlink use the real guard.
            used = (69 if copy.exists() else 68)*MIB
            return {"total_bytes":100*MIB,"used_bytes":used,"free_bytes":100*MIB-used,"available_bytes":100*MIB-used}

        env = {"WL_PREFLIGHT_RECLAIM_EXPECTED_MIB":"1","WL_PREFLIGHT_RECLAIM_BUFFER_MIB":"0",
               "WL_PREFLIGHT_RECLAIM_PINS":str(pins),"WL_PREFLIGHT_RECLAIM_MANIFEST":str(manifest),
               "PATH":os.environ["PATH"]}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(admission.guard, "measure_fs", side_effect=volume):
            with admission.heavy_lane(self.root) as fd:
                report = admission.prepare(self.root, tmp, "1G", 70, fd)
        self.assertEqual(report["action"], "reclaimed_and_admitted")
        self.assertFalse(copy.exists())
        self.assertEqual(hashlib.sha256(retained.read_bytes()).hexdigest(), sha)
        self.assertTrue(unlisted.exists())

    def test_no_inventories_refuses_projection_without_cleanup(self):
        used = 69*MIB
        volume = {"used_bytes":used, "total_bytes":100*MIB,"free_bytes":31*MIB,"available_bytes":31*MIB}
        with mock.patch.dict(os.environ, {"WL_PREFLIGHT_RECLAIM_BUFFER_MIB":"0"}, clear=True), \
             mock.patch.object(admission.guard, "measure_fs", return_value=volume), admission.heavy_lane(self.root) as fd:
            with self.assertRaisesRegex(admission.guard.GuardError,"no_reclaim_manifest"):
                admission.prepare(self.root, self.root,"1M",70,fd)
            volume["used_bytes"] -= 1
            self.assertEqual(admission.prepare(self.root,self.root,"1M",70,fd)["action"],"noop_sufficient_headroom")

    def test_both_boot_paths_recheck_immediately_before_dispatch(self):
        options = dict(argv=["unused"], env={}, serial_log_path=self.root/"serial",
                       timeout_seconds=5, memory_mib=1, cpus=1, secret_needles=[])
        ordering = []
        def before():
            ordering.append("gate")
            raise installer.Refusal("admission","simulated occupancy at dispatch")

        with admission.heavy_lane(self.root), \
             mock.patch.object(installer, "_wrap_systemd_scope", side_effect=lambda argv,**kw: ordering.append("scope") or argv), \
             mock.patch.object(installer.subprocess, "Popen", side_effect=AssertionError("a guest was dispatched")):
            with self.assertRaises(installer.Refusal):
                installer._run_boot1_installer(**options,before_launch=before)
            with self.assertRaises(installer.Refusal):
                installer._run_boot2_normal_check(**options,before_launch=before,username="reader",disposable_password="unused")
        self.assertEqual(ordering, ["scope","gate","scope","gate"])


if __name__ == "__main__":
    unittest.main()

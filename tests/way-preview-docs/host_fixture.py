#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the preview VM recipe through the last host-only command, without a boot.

The fixture signs a tiny standalone qcow2 and a dummy variable asset with a
throwaway key. The recipe must verify both, refuse a tampered asset, check the
copied digests, fill a fresh 12 GiB disk, and compare the virtual contents.
"""

from hashlib import sha256
from pathlib import Path
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.append(str(Path(__file__).resolve().parents[2] / "tools"))
import toolroot_path  # noqa: E402,F401  select the pinned tool root before qemu-img

ROOT = Path(__file__).resolve().parents[2]


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def record(path):
    data = path.read_bytes()
    return f"{len(data)} {sha256(data).hexdigest()}"


def main():
    if not os.access("/dev/kvm", os.W_OK):
        raise AssertionError("the VM recipe fixture requires writable /dev/kvm")
    local = ROOT / "local/tmp"
    local.mkdir(parents=True, exist_ok=True)
    fixture = Path(tempfile.mkdtemp(prefix="preview-docs-fixture.", dir=local))
    vm_runs = []
    try:
        release = fixture / "release"
        release.mkdir()
        image = release / "way-preview-fixture.qcow2"
        run("qemu-img", "create", "-f", "qcow2", str(image), "12G",
            stdout=subprocess.DEVNULL)
        variables = release / "way-preview-fixture-vars.fd"
        variables.write_bytes(b"fixture-only-vars\n")
        manifest = release / "MANIFEST"
        manifest.write_text(
            "WAYPREVIEW01\nversion fixture\nform qcow2\n"
            f"image {image.name} {record(image)}\ngroups 2\ngroup image\nassets 1\n"
            f"asset {image.name} {record(image)}\ngroup vars\nassets 1\n"
            f"asset {variables.name} {record(variables)}\n"
        )
        key = fixture / "key"
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture",
            "-f", str(key), stdout=subprocess.DEVNULL)
        run("ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "way-preview",
            str(manifest), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        fingerprint = subprocess.check_output(
            ["ssh-keygen", "-lf", str(key) + ".pub"], text=True
        ).split()[1]

        document = (ROOT / "docs/preview-vm.md").read_text()
        blocks = re.findall(r"(?ms)^```sh\n(.*?)^```\s*$", document)
        if len(blocks) != 2 or 'mkdir "$work/tpm"' not in blocks[0]:
            raise AssertionError("install and returning-boot recipes with a TPM boundary are required")
        host_only = blocks[0].split('mkdir "$work/tpm"', 1)[0]
        args = ["sh", "-s", "--", str(release), str(key) + ".pub", fingerprint]
        environment = {**os.environ, "OVMF_CODE": str(variables)}

        def play(arguments, env):
            result = subprocess.run(arguments, input=host_only, text=True,
                                    capture_output=True, cwd=ROOT, env=env, check=False)
            match = re.search(r"^Keep this run folder: (.+)$", result.stdout, re.M)
            if match:
                vm_runs.append(Path(match.group(1)))
            return result

        bad_code = play(args, {**environment, "OVMF_CODE": str(fixture / "missing-ovmf")})
        if bad_code.returncode == 0 or "Keep this run folder:" in bad_code.stdout:
            raise AssertionError("missing OVMF code did not stop before disk creation")
        wrong_key = play(args[:-1] + ["SHA256:wrong"], environment)
        if wrong_key.returncode == 0 or "fingerprint differs" not in wrong_key.stderr:
            raise AssertionError("wrong signing-key fingerprint did not stop the install")
        if vm_runs and (vm_runs[-1] / "medium.qcow2").exists():
            raise AssertionError("wrong fingerprint still copied the image")
        result = play(args, environment)
        if (result.returncode or "Tampered asset refused: PASS" not in result.stdout
                or "Images are identical." not in result.stdout
                or result.stdout.count(": OK") < 2):
            raise AssertionError(result.stdout[-1000:] + "\n" + result.stderr[-1000:])
        print("preview VM host fixture: PASS (OVMF and fingerprint refusals, verified assets, "
              "tamper refusal, copied digests, fresh disk and comparison; no boot)")
    finally:
        shutil.rmtree(fixture)
        for vm_run in vm_runs:
            if (vm_run.is_dir() and vm_run.parent == local
                    and vm_run.name.startswith("preview-vm.")):
                shutil.rmtree(vm_run)


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, OSError, subprocess.CalledProcessError) as error:
        print(f"preview VM host fixture: FAIL: {error}", file=sys.stderr)
        raise SystemExit(1)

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
import stat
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
        for item in (manifest, release / "MANIFEST.sig", image, variables):
            item.chmod(0o444)  # Reader-in files are read-only; cp preserves this mode.
        signed_image = image.read_bytes()
        signed_hash = sha256(signed_image).hexdigest()
        signed_mode = stat.S_IMODE(image.stat().st_mode)
        signed_vars = variables.read_bytes()
        signed_vars_hash = sha256(signed_vars).hexdigest()
        signed_vars_mode = stat.S_IMODE(variables.stat().st_mode)
        fingerprint = subprocess.check_output(
            ["ssh-keygen", "-lf", str(key) + ".pub"], text=True
        ).split()[1]

        document = (ROOT / "docs/preview-vm.md").read_text()
        blocks = re.findall(r"(?ms)^```sh\n(.*?)^```\s*$", document)
        if len(blocks) != 2 or 'mkdir "$work/tpm"' not in blocks[0]:
            raise AssertionError("install and returning-boot recipes with a TPM boundary are required")
        host_only = blocks[0].split('mkdir "$work/tpm"', 1)[0]
        tamper_chmod = 'chmod u+w "$work/tampered/$image_asset"\n'
        vars_chmod = 'chmod u+w "$work/vars.fd"\n'
        vars_check = 'test -w "$work/vars.fd" || { echo \'Private vars copy is not writable\' >&2; exit 1; }\n'
        cleanup_line = 'rm -rf -- "$work/tampered"\n'
        boot_scripts = re.findall(r"(?ms)^cat > \"\$work/boot\.sh\" <<'BOOT'\n(.*?)^BOOT$", blocks[0])
        if (host_only.count(tamper_chmod) != 1 or host_only.count(vars_chmod) != 1
                or host_only.count(vars_check) != 1 or host_only.count(cleanup_line) != 1
                or len(boot_scripts) != 1 or boot_scripts[0].count(vars_check) != 1
                or boot_scripts[0].index(vars_check) > boot_scripts[0].index('qemu-system-x86_64')):
            raise AssertionError("private image and vars copies need writable preflight checks")
        args = ["sh", "-s", "--", str(release), str(key) + ".pub", fingerprint]
        environment = {**os.environ, "LC_ALL": "C", "OVMF_CODE": str(variables)}

        def play(arguments, env, script=host_only):
            result = subprocess.run(arguments, input=script, text=True,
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

        # Removing the chmod must reproduce the reader's EACCES before verify.
        without_chmod = play(args, environment, host_only.replace(tamper_chmod, "", 1))
        denied_run = vm_runs[-1]
        denied_copy = denied_run / "tampered" / image.name
        if (without_chmod.returncode == 0 or "Permission denied" not in without_chmod.stderr
                or (denied_run / "tamper.log").exists()
                or not denied_copy.is_file() or denied_copy.read_bytes() != signed_image
                or stat.S_IMODE(denied_copy.stat().st_mode) & stat.S_IWUSR):
            raise AssertionError("removing private-copy chmod did not stop before verification")

        # Retain only this fixture run's private copy to inspect the exact mutation.
        retained = play(args, environment, host_only.replace(cleanup_line, ":\n", 1))
        retained_run = vm_runs[-1]
        tampered_copy = retained_run / "tampered" / image.name
        expected_refusal = (f"verify: FAIL asset '{image.name}' has {len(signed_image) + 1} bytes; "
                            f"the manifest says {len(signed_image)}")
        if (retained.returncode or not tampered_copy.is_file()
                or tampered_copy.read_bytes() != signed_image + b"x"
                or expected_refusal not in (retained_run / "tamper.log").read_text()):
            raise AssertionError("private 0444 copy was not changed by exactly one byte and refused")

        # A tester runs the saved recipe with a terminal as stdin. Exercise the
        # recipe's actual cleanup on the retained one-byte mutation; a default
        # answer to any unexpected prompt for a read-only file declines removal.
        for name in ("MANIFEST", "MANIFEST.sig"):
            private = retained_run / "tampered" / name
            if private.stat().st_mode & 0o222 or private.read_bytes() != (release / name).read_bytes():
                raise AssertionError(f"expected a read-only private copy of {name}")
        master, terminal = os.openpty()
        try:
            os.write(master, b"\n\n")
            cleanup = subprocess.run(["sh", "-c", "exec " + cleanup_line],
                                     stdin=terminal, text=True, capture_output=True,
                                     env={**environment, "work": str(retained_run)}, timeout=10)
        finally:
            os.close(master)
            os.close(terminal)
        if cleanup.returncode or cleanup.stderr or (retained_run / "tampered").exists():
            raise AssertionError("terminal cleanup of the read-only manifest copies failed: "
                                 + cleanup.stderr.strip())

        # Stop after the copied-byte SHA checks to inspect vars before its chmod.
        before_vars = play(args, environment, host_only.split(vars_chmod, 1)[0])
        before_run = vm_runs[-1]
        before_copy = before_run / "vars.fd"
        if (before_vars.returncode or not before_copy.is_file()
                or sha256(before_copy.read_bytes()).hexdigest() != signed_vars_hash
                or stat.S_IMODE(before_copy.stat().st_mode) & stat.S_IWUSR
                or before_vars.stdout.count(": OK") < 2):
            raise AssertionError("private vars did not match signed bytes in read-only mode")

        # A later boot must refuse a vars copy that became read-only before QEMU.
        (before_run / "installed.qcow2").touch()
        boot_denied = subprocess.run(["sh", "-s", "--", str(before_run)],
                                     input=boot_scripts[0], text=True, capture_output=True,
                                     cwd=ROOT, env=environment, check=False)
        if boot_denied.returncode == 0 or "Private vars copy is not writable" not in boot_denied.stderr:
            raise AssertionError("boot preflight did not refuse read-only private vars")

        without_vars_chmod = play(args, environment, host_only.replace(vars_chmod, "", 1))
        denied_vars = vm_runs[-1] / "vars.fd"
        if (without_vars_chmod.returncode == 0
                or "Private vars copy is not writable" not in without_vars_chmod.stderr
                or not denied_vars.is_file()
                or (vm_runs[-1] / "installed.qcow2").exists()
                or sha256(denied_vars.read_bytes()).hexdigest() != signed_vars_hash
                or stat.S_IMODE(denied_vars.stat().st_mode) & stat.S_IWUSR):
            raise AssertionError("removing private-vars chmod did not fail before disk creation")

        result = play(args, environment)
        private_vars = vm_runs[-1] / "vars.fd"
        if (result.returncode or "Tampered asset refused: PASS" not in result.stdout
                or "Images are identical." not in result.stdout
                or result.stdout.count(": OK") < 2
                or expected_refusal not in (vm_runs[-1] / "tamper.log").read_text()
                or (vm_runs[-1] / "tampered").exists()
                or not private_vars.is_file()
                or sha256(private_vars.read_bytes()).hexdigest() != signed_vars_hash
                or not stat.S_IMODE(private_vars.stat().st_mode) & stat.S_IWUSR):
            raise AssertionError(result.stdout[-1000:] + "\n" + result.stderr[-1000:])
        if (sha256(image.read_bytes()).hexdigest() != signed_hash
                or stat.S_IMODE(image.stat().st_mode) != signed_mode
                or sha256(variables.read_bytes()).hexdigest() != signed_vars_hash
                or stat.S_IMODE(variables.stat().st_mode) != signed_vars_mode):
            raise AssertionError("a signed source asset changed")
        print("preview VM host fixture: PASS (OVMF and fingerprint refusals, verified assets, "
              "0444 image and vars private-copy checks and chmod negative controls, "
              "terminal cleanup of read-only manifests, signed sources intact, copied digests, "
              "fresh disk and comparison; no boot)")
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

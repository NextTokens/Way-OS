#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the preview VM recipe's host install and stopped-QEMU path checks.

The fixture signs a tiny standalone qcow2 and a synthetic 64 KiB variable asset
with a throwaway key. The recipe must verify both, refuse a tampered asset,
check the copied digests, fill a fresh 12 GiB disk, compare the virtual
contents, and pass normal, comma/space, and returning-boot paths cleanly
through the real Debian swtpm and stopped QEMU option parsers without booting.
"""

from hashlib import sha256
import json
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
STOPPED_QEMU_SHIM = r'''#!/usr/bin/env python3
import json
import os
import subprocess
import sys

real_qemu = os.environ["WAY_FIXTURE_REAL_QEMU"]
log_path = os.environ["WAY_FIXTURE_QEMU_LOG"]
argv = sys.argv[1:]
forwarded = [
    real_qemu, "-S", "-display", "none", "-monitor", "stdio",
    "-machine", "q35,accel=tcg,smm=on", "-smp", "1", "-m", "128M",
]
skip_value = {"-machine", "-cpu", "-smp", "-m", "-display", "-serial"}
i = 0
while i < len(argv):
    tok = argv[i]
    if tok in skip_value:
        i += 2
        continue
    if tok in ("-nodefaults", "-no-reboot"):
        forwarded.append(tok)
        i += 1
        continue
    if tok.startswith("-") and i + 1 < len(argv):
        forwarded.extend([tok, argv[i + 1]])
        i += 2
        continue
    forwarded.append(tok)
    i += 1
res = subprocess.run(
    forwarded, input="info block\ninfo tpm\nquit\n",
    text=True, capture_output=True, timeout=20,
)
with open(log_path, "w", encoding="utf-8") as fh:
    json.dump({"argv": argv, "returncode": res.returncode,
               "stdout": res.stdout, "stderr": res.stderr}, fh)
sys.stdout.write(res.stdout)
sys.stderr.write(res.stderr)
raise SystemExit(res.returncode)
'''


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def record(path):
    data = path.read_bytes()
    return f"{len(data)} {sha256(data).hexdigest()}"


def make_release(release, key):
    release.mkdir(parents=True, exist_ok=True)
    image = release / "way-preview-fixture.qcow2"
    run("qemu-img", "create", "-f", "qcow2", str(image), "12G",
        stdout=subprocess.DEVNULL)
    variables = release / "way-preview-fixture-vars.fd"
    variables.write_bytes(b"fixture-only-vars\n".ljust(65536, b"\x00"))
    manifest = release / "MANIFEST"
    manifest.write_text(
        "WAYPREVIEW01\nversion fixture\nform qcow2\n"
        f"image {image.name} {record(image)}\ngroups 2\ngroup image\nassets 1\n"
        f"asset {image.name} {record(image)}\ngroup vars\nassets 1\n"
        f"asset {variables.name} {record(variables)}\n"
    )
    run("ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "way-preview",
        str(manifest), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for item in (manifest, release / "MANIFEST.sig", image, variables):
        item.chmod(0o444)  # Reader-in files are read-only; cp preserves this mode.
    return image, variables, manifest


def parse_block_devices(stdout):
    devices = {}
    for line in stdout.splitlines():
        match = re.match(
            r"^(pflash0|pflash1|virtio0) \(#[^)]+\): (.+) \((raw, read-only|raw|qcow2)\)$",
            line.strip(),
        )
        if match:
            devices[match.group(1)] = (match.group(2), match.group(3))
    return devices


def check_stopped_boot(label, result, log_path, expected_code, work, runtime_dir):
    if result.returncode != 0 or not log_path.is_file():
        raise AssertionError(
            f"{label}: boot failed (rc={result.returncode}): "
            f"{result.stderr.strip()[-600:]}"
        )
    data = json.loads(log_path.read_text(encoding="utf-8"))
    devices = parse_block_devices(data["stdout"])
    argv = data["argv"]
    nic_idx = argv.index("-nic") if "-nic" in argv else -1
    permall = work / "tpm/tpm2-00.permall"
    if (data["returncode"] != 0
            or nic_idx < 0 or argv[nic_idx + 1] != "none"
            or devices.get("pflash0") != (expected_code, "raw, read-only")
            or devices.get("pflash1") != (str(work / "vars.fd"), "raw")
            or devices.get("virtio0") != (str(work / "installed.qcow2"), "qcow2")
            or "model=tpm-tis" not in data["stdout"]
            or "waytpm: type=emulator,chardev=waytpm" not in data["stdout"]
            or not permall.is_file() or permall.stat().st_size == 0
            or list(runtime_dir.glob("waytpm.*"))):
        raise AssertionError(
            f"{label}: unexpected parser readback: devices={devices} "
            f"stderr={data['stderr'].strip()[-400:]}"
        )
    return sha256(permall.read_bytes()).hexdigest()


def short_runtime_dir(candidates, prefix, cleanup):
    for base in candidates:
        if base is None or not base.is_dir():
            continue
        path = Path(tempfile.mkdtemp(prefix=prefix, dir=base))
        if len(os.fsencode(path / "waytpm.XXXXXX" / "s")) <= 107:
            cleanup.append(path)
            return path
        path.rmdir()
    return None


def main():
    if not os.access("/dev/kvm", os.W_OK):
        raise AssertionError("the VM recipe fixture requires writable /dev/kvm")
    local = ROOT / "local/tmp"
    local.mkdir(parents=True, exist_ok=True)
    fixture = Path(tempfile.mkdtemp(prefix="preview-docs-fixture.", dir=local))
    vm_runs = []
    extra_cleanup = []
    try:
        key = fixture / "key"
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture",
            "-f", str(key), stdout=subprocess.DEVNULL)
        release = fixture / "release"
        image, variables, manifest = make_release(release, key)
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

        # Exercise the real Debian swtpm and stopped QEMU option parsers on
        # normal paths, comma/space paths, and returning-boot commands from a
        # different working directory (including relative overrides).
        real_qemu = (
            shutil.which("qemu-system-x86_64")
            if toolroot_path.in_builder_guest()
            else str(ROOT / "tools/toolroot-bin/qemu-system-x86_64")
        )
        if not real_qemu or not Path(real_qemu).is_file():
            raise AssertionError("real qemu-system-x86_64 binary is required")
        shim_bin = fixture / "bin"
        shim_bin.mkdir()
        qemu_shim = shim_bin / "qemu-system-x86_64"
        qemu_shim.write_text(STOPPED_QEMU_SHIM, encoding="utf-8")
        qemu_shim.chmod(0o755)
        boot_path = (
            f"{shim_bin}:{os.environ['PATH']}"
            if toolroot_path.in_builder_guest()
            else f"{shim_bin}:{toolroot_path.BIN}:{os.environ['PATH']}"
        )
        boot_env = {**environment, "PATH": boot_path, "WAY_FIXTURE_REAL_QEMU": real_qemu}
        boot_env.pop("WAY_PREVIEW_NET", None)
        tmpdir = Path(os.environ["TMPDIR"]) if os.environ.get("TMPDIR") else None

        # Normal path through boot.sh (real swtpm + stopped QEMU).
        normal_run = vm_runs[-1]
        (normal_run / "tpm").mkdir()
        normal_rt = short_runtime_dir([fixture, local, tmpdir], "rt-", extra_cleanup)
        normal_log = fixture / "qemu-normal.json"
        normal_boot_env = {**boot_env, "WAY_FIXTURE_QEMU_LOG": str(normal_log)}
        if normal_rt is not None:
            normal_boot_env["XDG_RUNTIME_DIR"] = str(normal_rt)
            normal_rt_check = normal_rt
        else:
            rel_norm_rt = fixture / "rn"
            rel_norm_rt.mkdir()
            normal_boot_env["XDG_RUNTIME_DIR"] = "rn"
            normal_rt_check = rel_norm_rt
        normal_boot = subprocess.run(
            ["sh", "-s", "--", str(normal_run)],
            input=boot_scripts[0], text=True, capture_output=True,
            cwd=ROOT if normal_rt is not None else fixture,
            env=normal_boot_env, timeout=30, check=False,
        )
        check_stopped_boot("normal-path", normal_boot, normal_log,
                           str(variables), normal_run, normal_rt_check)

        # Ordinary path with spaces and a comma in checkout, release, OVMF_CODE,
        # and XDG_RUNTIME_DIR, running the full first-use recipe through boot.sh.
        comma_root = fixture / "Release builds, December"
        comma_repo = comma_root / "repo"
        (comma_repo / "tools/preview").mkdir(parents=True)
        shutil.copy2(ROOT / "tools/preview/verify", comma_repo / "tools/preview/verify")
        comma_release = comma_root / "release"
        make_release(comma_release, key)
        comma_signers = comma_root / "allowed_signers.pub"
        shutil.copyfile(str(key) + ".pub", comma_signers)
        comma_code = comma_root / "OVMF_CODE_4M.secboot.fd"
        comma_code.write_bytes(b"fixture-ovmf-code\n".ljust(65536, b"\x00"))
        comma_code.chmod(0o444)
        comma_rt_abs = short_runtime_dir([fixture, local, tmpdir], "r, ", extra_cleanup)
        if comma_rt_abs is not None:
            comma_rt_val = str(comma_rt_abs)
            comma_rt_check = comma_rt_abs
        else:
            comma_rt_check = comma_repo / "r, d"
            comma_rt_check.mkdir()
            comma_rt_val = "r, d"
        comma_log = fixture / "qemu-comma.json"
        comma_install = subprocess.run(
            ["sh", "-s", "--", str(comma_release), str(comma_signers), fingerprint],
            input=blocks[0], text=True, capture_output=True, cwd=comma_repo,
            env={**boot_env, "OVMF_CODE": str(comma_code),
                 "XDG_RUNTIME_DIR": comma_rt_val,
                 "WAY_FIXTURE_QEMU_LOG": str(comma_log)},
            timeout=60, check=False,
        )
        match = re.search(r"^Keep this run folder: (.+)$", comma_install.stdout, re.M)
        if (comma_install.returncode != 0 or not match
                or "Release builds, December" not in match.group(1)
                or "Tampered asset refused: PASS" not in comma_install.stdout
                or "Images are identical." not in comma_install.stdout):
            raise AssertionError(
                "comma/space first-use recipe failed: "
                + comma_install.stdout[-600:] + "\n" + comma_install.stderr[-600:]
            )
        comma_work = Path(match.group(1))
        first_permall_sha = check_stopped_boot(
            "comma-space-install", comma_install, comma_log,
            str(comma_code), comma_work, comma_rt_check,
        )

        # Returning-boot snippet from a different working directory: reuse the
        # saved disk, vars, and TPM state with absolute and relative overrides.
        other_cwd = fixture / "other cwd, 2"
        other_cwd.mkdir()
        return_cmd = blocks[1].replace(
            "/absolute/path/printed/by/the/first/run", str(comma_work)
        )
        if return_cmd == blocks[1]:
            raise AssertionError("returning-boot recipe placeholder missing")
        if comma_rt_abs is not None:
            saved_abs_log = fixture / "qemu-saved-abs.json"
            saved_abs = subprocess.run(
                ["sh", "-s"], input=return_cmd, text=True, capture_output=True,
                cwd=other_cwd,
                env={**boot_env, "OVMF_CODE": str(comma_code),
                     "XDG_RUNTIME_DIR": str(comma_rt_abs),
                     "WAY_FIXTURE_QEMU_LOG": str(saved_abs_log)},
                timeout=30, check=False,
            )
            second_permall_sha = check_stopped_boot(
                "saved-different-cwd-abs", saved_abs, saved_abs_log,
                str(comma_code), comma_work, comma_rt_abs,
            )
            if second_permall_sha != first_permall_sha:
                raise AssertionError("returning boot did not reuse saved TPM state")

        rel_code_dir = other_cwd / "rel:ovmf, 1"
        rel_code_dir.mkdir()
        rel_code = rel_code_dir / "OVMF_CODE.fd"
        rel_code.write_bytes(b"fixture-rel-code\n".ljust(65536, b"\x00"))
        rel_code.chmod(0o444)
        rel_rt = other_cwd / "rt, Dec"
        rel_rt.mkdir()
        saved_rel_log = fixture / "qemu-saved-rel.json"
        saved_rel = subprocess.run(
            ["sh", "-s"], input=return_cmd, text=True, capture_output=True,
            cwd=other_cwd,
            env={**boot_env, "OVMF_CODE": "rel:ovmf, 1/OVMF_CODE.fd",
                 "XDG_RUNTIME_DIR": "rt, Dec",
                 "WAY_FIXTURE_QEMU_LOG": str(saved_rel_log)},
            timeout=30, check=False,
        )
        rel_permall_sha = check_stopped_boot(
            "saved-different-cwd-rel", saved_rel, saved_rel_log,
            "rel:ovmf, 1/OVMF_CODE.fd", comma_work, rel_rt,
        )
        if rel_permall_sha != first_permall_sha:
            raise AssertionError("relative-override returning boot did not reuse saved TPM state")

        print("preview VM host fixture: PASS (OVMF and fingerprint refusals, verified assets, "
              "0444 image and vars private-copy checks and chmod negative controls, "
              "terminal cleanup of read-only manifests, signed sources intact, copied digests, "
              "fresh disk and comparison, normal and comma/space swtpm and stopped-QEMU path "
              "readbacks, and returning boot from another directory; no boot)")
    finally:
        shutil.rmtree(fixture, ignore_errors=True)
        for path in extra_cleanup:
            shutil.rmtree(path, ignore_errors=True)
        for vm_run in vm_runs:
            if (vm_run.is_dir() and vm_run.parent == local
                    and vm_run.name.startswith("preview-vm.")):
                shutil.rmtree(vm_run, ignore_errors=True)


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, OSError, subprocess.CalledProcessError) as error:
        print(f"preview VM host fixture: FAIL: {error}", file=sys.stderr)
        raise SystemExit(1)

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the long-card load walk with virtual display input only."""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import uuid

sys.dont_write_bytecode = True
root = Path(os.path.abspath(__file__)).parents[2]
spec = importlib.util.spec_from_file_location("desktop_qmp", root / "tests/way-desktop/drive.py")
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)
variant = sys.argv[1] if len(sys.argv) > 1 else "current"
if variant not in ("baseline", "current"):
    raise SystemExit("usage: run.py [baseline|current]")
scratch = root / "local/tmp/way-auditload"
scratch.mkdir(parents=True, exist_ok=True)
# The Rust wrapper on the tool root's own sh (toolroot_sh, decision 23), never the machine's.
RUSTC = ["sh", "-c", "WL=$0; . \"$WL/tools/toolroot-select.sh\" && toolroot_sh \"$WL/tools/toolroot-bin/rustc\" \"$@\"", str(root)]
# The selected tool root's compilers (tools/toolroot-bin first, as env.sh puts them), never the machine's.
env = dict(os.environ, TMPDIR=str(scratch),
           PATH=os.pathsep.join([str(root / "tools/toolroot-bin"), os.environ.get("PATH", "")]),
           XDG_RUNTIME_DIR=f"/run/user/{os.getuid()}",
           DBUS_SESSION_BUS_ADDRESS=f"unix:path=/run/user/{os.getuid()}/bus",
           WL_PROMPT_SCRATCH=str(scratch / "prompt"),
           WL_PROMPT_OUT=str(root / "local/build/way-auditload-prompt"),
           WL_AUDITLOG_OUT=str(root / "local/build/way-auditload-auditlog"))
# The services are built against the kernel's headers: the tree at linux/, or WL_KERNEL_SRC.
kernel = Path(os.environ.get("WL_KERNEL_SRC", root / "linux"))
if not (kernel / "include/uapi/linux/way.h").is_file():
    raise SystemExit(f"way-auditload: no kernel tree with the project's headers at {kernel}: "
                     "tools/fetch-kernel.sh makes linux/, or set WL_KERNEL_SRC to one")
source = Path(subprocess.check_output(["sh", str(root / "tests/way-prompt/build.sh")],
                                      env=env, text=True).strip())
subprocess.run(["make", "-C", str(root / "services/auditlog"),
                f"OUT={env['WL_AUDITLOG_OUT']}", f"KERNEL_SRC={kernel}"], env=env, check=True)
payload = scratch / f"payload-{variant}"
if payload.exists():
    shutil.rmtree(payload)
shutil.copytree(source, payload)
(payload / "audit-bin").mkdir()
shutil.copy2(Path(env["WL_AUDITLOG_OUT"]) / "way-auditlog", payload / "audit-bin")
subprocess.run(["cc", "-static", "-O2", "-Wall", "-Wextra", "-Werror",
                "-I", str(Path(env["WL_AUDITLOG_OUT"]) / "include"),
                str(root / "tests/way-auditlog/probe.c"), "-o", str(payload / "audit-bin/probe")], check=True, env=env)
shutil.copy2(root / "services/auditlog/way-auditlog.sysusers", payload)
shutil.copy2(root / "services/auditlog/way-auditlog.service", payload / "systemd")
shutil.copy2(root / "tests/way-auditload/test.sh", payload / "test.sh")
shutil.copy2(root / "tests/way-auditload/check.py", payload / "check.py")
if variant == "baseline":
    baseline = scratch / "baseline"
    baseline.mkdir(exist_ok=True)
    # The parent of this unit's change has the per-poll launcher and per-frame sync.
    commit = "5811e39"
    for source, target in (("desktop/prompt/main.rs", "prompt-main.rs"),
                           ("services/auditlog/main.rs", "main.rs"),
                           ("services/auditlog/collect.rs", "collect.rs"),
                           ("services/auditlog/journal.rs", "journal.rs"),
                           ("services/auditlog/verify.rs", "verify.rs")):
        with (baseline / target).open("wb") as output:
            subprocess.run(["git", "show", f"{commit}:{source}"], cwd=root, stdout=output, check=True)
    subprocess.run([*RUSTC, "--edition=2024", "-D", "warnings", "-C", "opt-level=2",
                    "-C", "target-feature=+crt-static", "-L", env["WL_PROMPT_OUT"],
                    "-l", "static=prompt", str(baseline / "prompt-main.rs"),
                    "-o", str(baseline / "way-prompt")], env=env, check=True)
    library = Path(env["WL_AUDITLOG_OUT"])
    raw_tr = os.environ.get("WL_TOOLROOT")
    tr_root = Path(raw_tr) if raw_tr and Path(raw_tr).is_absolute() else root / (raw_tr or "local/toolroot-debian")
    tr_lib = tr_root / "usr/lib/x86_64-linux-gnu"
    jitter = ["-l", "static=jitterentropy"] if (tr_lib / "libjitterentropy.a").is_file() else []
    subprocess.run([*RUSTC, "--edition=2021", "-D", "warnings", "-O",
                    "-C", "target-feature=+crt-static", "-L", f"native={library}",
                    "-l", "static=auditlog", "-L", f"native={tr_lib}",
                    "-l", "static=crypto", "-l", "static=z", "-l", "static=zstd",
                    *jitter, str(baseline / "main.rs"),
                    "-o", str(baseline / "way-auditlog")], env=env, check=True)
    shutil.copy2(baseline / "way-prompt", payload / "bin/way-prompt")
    shutil.copy2(baseline / "way-auditlog", payload / "audit-bin/way-auditlog")
    (payload / "measurement-only").touch()
token = uuid.uuid4().hex
(payload / "run-id").write_text(token + "\n")
env.update(WL_INSTANCE_BASE="way-prompt", WL_INSTANCE_DISPLAY="1",
           WL_INSTANCE_RESULTS_SIZE="128M", WL_VM_MEMORY="2048", WL_VM_SECONDS="400")
process = subprocess.Popen(["sh", str(root / "tools/instance/run-instance.sh"), str(payload)],
                           env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
run = qmp = None
complete = False
for line in process.stdout:
    print(line, end="", flush=True)
    if "WAY-AUDITLOAD PASS " in line:
        complete = True
    if f"WAY-AUDITLOAD RUN {token}" in line:
        for path in desktop.instance_scratch().glob("run-*/serial.log"):
            if token in path.read_text(errors="replace"):
                run = path.parent
                break
        assert run is not None
        qmp = desktop.QMP(run / "qmp.sock")
    if "WAY-AUDITLOAD STEP " not in line:
        continue
    step = line.strip().split()[-1]
    if step == "long":
        qmp.shot(run, "long-start")
        time.sleep(105)
        qmp.shot(run, "long-105s")
    elif step.startswith("card-"):
        qmp.shot(run, step)
        qmp.keys("ret")
rc = process.wait()
if qmp:
    qmp.file.close()
    qmp.sock.close()
if rc or not complete:
    raise SystemExit(f"audit load walk failed: instance={rc}, complete={complete}, run={run}")
print(f"audit load {variant}: PASS ({run})")

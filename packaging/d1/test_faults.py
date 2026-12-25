# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Isolated TCG boot refusals and owned manager or emulator failure recovery.
# SPDX-AI-Date: 2026-12-25

"""Run only with a verified standalone tree and its sibling runtime/."""
import json
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import tempfile
import time
import uuid

from build import require
from test_guest import ctl, FLAGS
from test_memory import check_host, docker


def rejected(folder, with_nic, role, extra, expected):
    rt = folder / "runtime"
    with tempfile.TemporaryDirectory() as tmp:
        image = Path(tmp) / "initrd"
        image.write_bytes((folder / "core.cpio").read_bytes() + (rt / "drivers.cpio").read_bytes())
        args = [rt / "lib/ld-linux-x86-64.so.2", "--inhibit-cache", "--library-path", rt / "lib", rt / "qemu",
                "-L", rt / "firmware", "-bios", rt / "bios", "-accel", "tcg", "-cpu", "max",
                "-m", "1024", "-smp", "2", "-no-reboot", "-nodefaults", "-display", "none",
                "-monitor", "none", "-serial", "stdio", "-kernel", rt / "kernel", "-initrd", image, "-nic", "none"]
        if with_nic:
            args += ["-device", "e1000,romfile=,mac=52:54:00:00:01:07"]
        args += ["-append", "console=ttyS0 loglevel=3 panic=-1 ipv6.disable=1 random.trust_cpu=on mapsim.nonce="
                 + uuid.uuid4().hex + " mapsim.role=" + role + " " + extra]
        p = sp.run(args, env={"LANG": "C"}, stdout=sp.PIPE, stderr=sp.STDOUT, stdin=sp.DEVNULL,
                   text=True, timeout=62, cwd=rt)
        require(expected in p.stdout and '"state":"failed"' in p.stdout and '"state":"ready"' not in p.stdout,
                p.stdout[-1200:])
        print("PASS real boot refusal", expected)


def crash(folder, target):
    name = "fail-" + uuid.uuid4().hex[:12]
    p = sp.Popen([folder / "control", "serve"], env={"MAPSIM_INSTANCE": name},
                 stdout=sp.PIPE, stderr=sp.DEVNULL, text=True)
    try:
        for _ in range(450):
            require(p.poll() is None, "early controller exit")
            try:
                s = json.loads(ctl(folder, name, "status"))
                if s["state"] == "passed":
                    break
            except ValueError:
                pass
            time.sleep(.08)
        else:
            raise ValueError("not ready")
        children = set()
        for path in Path(f"/proc/{p.pid}/task").glob("*/children"):
            children.update(path.read_text().strip().split())
        require(len(children) == 1, "cannot identify unique owned child")
        pid = int(children.pop())
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        require(os.fsencode(folder / "runtime/qemu") in cmdline, "not our emulator")
        if target == "emulator":
            os.kill(pid, signal.SIGKILL)
        else:
            p.kill()
        out = p.communicate(timeout=8)[0]
        require(p.returncode != 0, "did not fail")
        if target == "emulator":
            last = json.loads(out.splitlines()[-1])
            require(last["state"] == "failed" and last["cleanup"] == "reaped", "bad error status")
        for _ in range(50):
            if not Path(f"/proc/{pid}").exists():
                break
            time.sleep(.1)
        require(not Path(f"/proc/{pid}").exists(), "orphaned VM")
        print("PASS kill", target, "no orphan")
    finally:
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=18)
        ctl(folder, name, "cleanup")


def main(folder, image):
    baseline = check_host()
    r = json.loads(ctl(folder, "audit", "preflight"))
    pin = "mapsim.sctp_lab=1 mapsim.kernel=" + r["kernel"]
    rejected(folder, False, "loop", "", "missing kernel parameter mapsim.sctp_lab")
    rejected(folder, False, "loop", "mapsim.sctp_lab=1 mapsim.kernel=invalid", "guest identity mismatch")
    rejected(folder, False, "listener", pin + " mapsim.ipsp_sha256=" + "0" * 64, "pair digest")
    rejected(folder, True, "loop", pin, "loopback-only lab kernel")
    for target in ("emulator", "controller"):
        crash(folder, target)
    opts = [*FLAGS, "--mount", f"type=bind,src={folder}/runtime,dst=/opt/mapsim/runtime,readonly"]
    cid = docker("run", "-d", *opts, image)
    try:
        for _ in range(100):
            if docker("inspect", "-f", "{{.State.Health.Status}}", cid) == "healthy":
                break
            time.sleep(.6)
        else:
            raise ValueError("not healthy before kill")
        docker("kill", cid)
        require(docker("inspect", "-f", "{{.State.ExitCode}} {{.State.Pid}}", cid) == "137 0", "kill state")
        print("PASS container SIGKILL")
    finally:
        docker("rm", "-f", cid)
    require(check_host() == baseline, "host drift")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), sys.argv[2])

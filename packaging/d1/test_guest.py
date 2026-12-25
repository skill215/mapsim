# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Separate Guest core integrity gates from mandatory live QEMU qualification.
# SPDX-AI-Date: 2026-12-25

"""By default real TCG boot is required. --core-only tests packaging, never boot."""
import argparse
import fcntl
import io
import json
import os
from pathlib import Path
import subprocess as sp
import tarfile
import tempfile
import shutil
import time
import uuid

from build import approved, require, sha
from test_memory import check_host, docker, CTL

FLAGS = ["--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
         "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=3g", "--cpus=2",
         "--tmpfs=/tmp:rw,nosuid,nodev,noexec,mode=1777,size=96m"]


def unpack_cpio(data):
    f = io.BytesIO(data)
    found = {}
    while True:
        h = f.read(110)
        require(h[:6] == b"070701", "newc header")
        name = f.read(int(h[94:102], 16))[:-1].decode()
        f.seek((-f.tell()) % 4, 1)
        if name == "TRAILER!!!":
            break
        require(name not in found, "duplicate entry")
        found[name] = f.read(int(h[54:62], 16))
        f.seek((-f.tell()) % 4, 1)
    require(not any(f.read()), "trailing data")
    return found


def ctl(folder, name, action, ok=True, **env):
    p = sp.run([folder / "control", action], capture_output=True, text=True, timeout=130,
               env=dict(PATH="/usr/bin", MAPSIM_INSTANCE=name, **env))
    if (p.returncode == 0) != ok:
        reason = (p.stderr + p.stdout)[-300:]
        if p.stdout.strip():
            try:
                event = json.loads(p.stdout.splitlines()[-1])
                reason = event.get("failure") or event.get("state") or reason
            except (ValueError, AttributeError):
                pass
        raise ValueError(f"{action} exited {p.returncode}: {reason}")
    return p.stdout.strip()


def validate_run(text, pair):
    rows = [json.loads(line) for line in text.splitlines()]
    last = rows[-1]
    require(last["state"] == "stopped" and last["cleanup"] == "reaped" and last["outcome"] == "result"
            and last["bootId"] and len(set(r["runId"] for r in rows)) == 1, "incomplete guest run")
    for state in ("booted", "sigtran-ready", "passed"):
        require(any(r["state"] == state for r in rows), "missing " + state)
    if pair:
        require(last["listenerKernelBootId"] != last["peerKernelBootId"], "same kernel")
    print("TCG", "pair" if pair else "loop", last["bootId"], last["startupMs"], last["latencyMs"])
    return last["bootId"]


def live(folder, name, image):
    ctl(folder, name, "preflight")
    ids = {validate_run(ctl(folder, name, "smoke"), False), validate_run(ctl(folder, name, "pair"), True)}
    require("timeout" in ctl(folder, name, "smoke", False, MAPSIM_TIMEOUT="1s"), "timeout not observed")
    p = sp.Popen([folder / "control", "serve"], env=dict(MAPSIM_INSTANCE=name), stdout=sp.PIPE, text=True)
    try:
        for _ in range(160):
            if p.poll() is not None:
                raise ValueError("early exit")
            try:
                status = json.loads(ctl(folder, name, "status"))
                if status["state"] == "passed":
                    break
            except ValueError:
                pass
            time.sleep(.5)
        else:
            raise ValueError("standalone not ready")
        ctl(folder, name, "serve", False)
        ctl(folder, name, "cleanup", False)
        ids.add(validate_run(ctl(folder, name + "b", "smoke"), False))
        ctl(folder, name, "stop")
        ids.add(validate_run(p.communicate(timeout=20)[0], False))
        require(p.returncode == 0, "controller failure")
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        if (Path("/tmp") / f"mapsim-{os.getuid()}-{name}b").exists():
            ctl(folder, name + "b", "cleanup")
    require(len(ids) == 4, "boot reused")
    opts = [*FLAGS, "--mount", f"type=bind,src={folder.resolve()}/runtime,dst=/opt/mapsim/runtime,readonly"]
    for mode in ("smoke", "pair"):
        validate_run(docker("run", "--rm", *opts, image, mode, timeout=150), mode == "pair")
    cid = docker("run", "-d", *opts, image)
    try:
        for _ in range(140):
            if docker("inspect", "-f", "{{.State.Health.Status}}", cid) == "healthy":
                break
            time.sleep(1)
        else:
            raise ValueError("container not healthy")
        actual = json.loads(docker("inspect", cid))[0]
        host = actual["HostConfig"]
        require(not host["Privileged"] and not host["Devices"] and host["NetworkMode"] == "none" and
                host["PidMode"] != "host" and host["ReadonlyRootfs"] and host["CapDrop"] == ["ALL"]
                and actual["Config"]["User"] == "65532:65532", "container isolation")
        print("TCG stats", docker("stats", "--no-stream", "--format", "{{.CPUPerc}} {{.MemUsage}}", cid))
        docker("stop", "-t", "18", cid)
        require(docker("inspect", "-f", "{{.State.ExitCode}} {{.State.Pid}}", cid) == "0 0", "container cleanup")
        rows = [line for line in docker("logs", cid).splitlines() if line.startswith("{")]
        validate_run("\n".join(rows), False)
    finally:
        docker("rm", "-f", cid)


def test(release, output, core_only, runtime):
    before = check_host()
    _, raw = approved(release)
    record = json.loads((output / "image.json").read_bytes())
    image = record["imageId"]
    arch = output / (record["image"].replace(":", "-") + ".tar")
    require(sha(arch.read_bytes()) == record["archiveSha256"], "bad container archive")
    require(docker("image", "inspect", record["image"], "--format", "{{.Id}}") == image, "unexpected local tag")
    docker("load", "-i", arch)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        package, = output.glob("mapsim-guest-*.tar.gz")
        with tarfile.open(package) as tar:
            tar.extractall(folder, filter="data")
        name = "test-" + uuid.uuid4().hex[:14]
        own = Path("/tmp") / f"mapsim-{os.getuid()}-{name}"
        core = folder / "core.cpio"
        data = core.read_bytes()
        items = unpack_cpio(data)
        require(items["mapsim-guest"] == raw["bin/mapsim-guest"] and
                sha(items["pair.json"]) == record["endpointDigest"], "guest executable or pair mismatch")
        for key, digest in json.loads((folder / "core.json").read_bytes()).items():
            require(sha(items[key]) == digest, "core hash " + key)
        r = json.loads(ctl(folder, name, "verify"))
        require(r["buildId"] == record["buildId"] and r["guestManifest"] == record["assets"], "identity")
        require(ctl(folder, name, "--version") == "mapsim {version} {revision} {contract}".format(**record), "version")
        core.write_bytes(data[:-10])
        require("integrity failure" in ctl(folder, name, "verify", False), "corruption")
        core.write_bytes(data)
        ctl(folder, "../not-valid", "create", False)
        ctl(folder, name, "-netdev", False)
        ctl(folder, name, "create")
        try:
            lock = os.open(own, os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX)
                ctl(folder, name, "cleanup", False)
                ctl(folder, name, "serve", False)
            finally:
                os.close(lock)
            marker = own / "foreign"
            marker.write_text("keep")
            ctl(folder, name, "cleanup", False)
            require(marker.read_text() == "keep", "unrelated file removed")
            marker.unlink()
            require("core-verified" in docker("run", "--rm", *FLAGS, image, "verify"), "container verify")
            if record["variant"] == "pinned-runtime":
                ctl(folder, name, "preflight", False)
                ctl(folder, name, "serve", False)
                ctl(folder, name, "status", False)
                (folder / "runtime").mkdir()
                (folder / "runtime/runtime.json").write_text("{}")
                require("runtime manifest mismatch" in ctl(folder, name, "preflight", False,
                                                             MAPSIM_RUNTIME_SHA256=record["runtimeManifest"]), "digest rejection")
                require("mount approved runtime" in docker("run", "--rm", *FLAGS, image, "smoke", fail=True), "missing runtime")
            print("PASS core packaging only, exact executable, cpio, locks, failure paths and container integrity")
            if not core_only:
                require(runtime is not None and sha((runtime / "runtime.json").read_bytes()) == record["runtimeManifest"], "approved --runtime required")
                (folder / "runtime/runtime.json").unlink()
                shutil.copytree(runtime, folder / "runtime", dirs_exist_ok=True)
                ctl(folder, name, "preflight", False, MAPSIM_RUNTIME_SHA256="0" * 64)
                live(folder, name, image)
        finally:
            ctl(folder, name, "cleanup")
        require(not own.exists(), "stale instance")
    require(check_host() == before, "host baseline changed")
    print("PASS ownership and host baseline")
    if core_only:
        print("NOT RUN: QEMU, kernel, SCTP, SIGTRAN and pair. This is not live qualification.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--core-only", action="store_true")
    parser.add_argument("--runtime", type=Path)
    args = parser.parse_args()
    test(args.release, args.output, args.core_only, args.runtime)

# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Verify trusted release and exercise the exported Memory image without network access.
# SPDX-AI-Date: 2026-12-25

"""Arguments: approved release directory, Memory output directory."""
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

from build import V, PREFIX, approved, require, sha

FLAGS = ["--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
         "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=192m", "--cpus=1"]
CTL = "/opt/mapsim/control"


def docker(*args, data=None, fail=False, timeout=60):
    result = sp.run(["docker", *args], input=data, stdout=sp.PIPE, stderr=sp.PIPE, timeout=timeout)
    require((result.returncode != 0) == fail and result.returncode != 125,
            f"{args[0]} failed: {result.stderr[-300:]!r} {result.stdout[-300:]!r}")
    return (result.stdout + (result.stderr if args[0] == "logs" else b"")).decode().strip()


def verify_release(root, tmp):
    m, raw = approved(root)
    for change in ("version", "archive", "releaseManifest"):
        old = V[change]
        try:
            V[change] = "0" * len(old)
            if change == "version":
                V[change] = "v0.1.1"
            try:
                approved(root)
            except ValueError:
                continue
            raise ValueError("negative case accepted")
        finally:
            V[change] = old
    files = {n: (root / n).read_bytes() for n in
             ["SHA256SUMS", PREFIX + ".manifest.json", PREFIX + ".tar.gz"]}
    for name, data in files.items():
        (tmp / name).write_bytes(data)
    path = tmp / (PREFIX + ".tar.gz")
    path.write_bytes(path.read_bytes()[:-1])
    try:
        approved(tmp)
    except ValueError:
        pass
    else:
        raise ValueError("truncated archive accepted")
    home = tmp / "original"
    for name, data in raw.items():
        p = home / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        p.chmod(0o755 if name.startswith("bin/") else 0o644)
    (home / "manifest.json").write_bytes(files[PREFIX + ".manifest.json"])
    verify = [sys.executable, "-IB", home / "scripts/verify-install.py", "--revision"]
    sp.run(verify + [V["revision"], "--smoke"], check=True, timeout=210)
    require(sp.run(verify + ["0" * 40], capture_output=True).returncode != 0, "wrong revision")
    (home / "bin/mapsim").write_bytes(b"broken")
    require(sp.run(verify + [V["revision"]], capture_output=True).returncode != 0, "broken binary")
    print("PASS release, manifest, version, revision, truncation and damage", flush=True)
    return raw


def check_host():
    require(not Path("/proc/net/sctp/assocs").exists() and
            not any(row.lower().startswith("sctp ") for row in Path("/proc/modules").read_text().splitlines()),
            "host SCTP precondition")
    return [Path(p).read_bytes() for p in ("/proc/net/route", "/proc/net/ipv6_route")], sorted(p.name for p in Path("/sys/class/net").iterdir())


def boot(image, args, expected, abrupt=False):
    start = time.monotonic()
    cid = docker("run", "-d", *FLAGS, *args, image, *(["profile"] if args else []))
    try:
        cfg = json.loads(docker("inspect", cid))[0]
        h = cfg["HostConfig"]
        require(cfg["Config"]["User"] == "65532:65532" and h["CapDrop"] == ["ALL"]
                and h["NetworkMode"] == "none" and h["ReadonlyRootfs"] and not h["Privileged"]
                and "no-new-privileges" in h["SecurityOpt"][0] and not h["PortBindings"], "isolation")
        for retry in range(50):
            try:
                status = json.loads(docker("exec", cid, CTL, "status"))
                break
            except ValueError:
                if docker("inspect", "--format", "{{.State.Running}}", cid) != "true":
                    raise ValueError(docker("logs", cid)[-400:])
                time.sleep(.1)
        else:
            raise ValueError(docker("logs", cid)[-400:])
        elapsed = time.monotonic() - start
        require(status["ready"] and status["buildId"] == expected and status["bootId"], "identity")
        status["imageId"] = cfg["Image"]
        print("READY", round(elapsed, 3), status["bootId"], status["imageId"], flush=True)

        def api(method, path, **kwargs):
            q = dict(method=method, path=path, **kwargs)
            r = json.loads(docker("exec", "-i", cid, CTL, "api", data=json.dumps(q).encode()))
            require(r["http"] in (200, 202), "REST operation")
            return r["body"]

        require(api("GET", "capabilities")["bootId"] == status["bootId"], "boot mismatch")
        if args:
            docker("exec", cid, CTL, "rules")
            require(api("GET", "nodes/hlr-a/rules")["revision"] == 2, "rules")
            require(api("GET", "links")["links"][0]["ready"], "link")
        else:
            docker("exec", "-i", cid, CTL, "api", data=b'{"method":"GET","path":"//example.invalid"}', fail=True)
            print("STATS", docker("stats", "--no-stream", "--format", "{{.CPUPerc}} {{.MemUsage}}", cid))
        docker("kill", "-s", "KILL", cid) if abrupt else docker("stop", "-t", "10", cid)
        result = json.loads(docker("inspect", cid))[0]["State"]
        require(not result["Running"] and result["Pid"] == 0 and
                result["ExitCode"] == (137 if abrupt else 0), "shutdown")
        return status["bootId"]
    finally:
        docker("rm", "-f", cid)


def main(root, out):
    baseline = check_host()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        raw = verify_release(root, tmp)
        doc = json.loads((out / "image.json").read_bytes())
        image = doc["imageId"]
        expected = sha(raw["bin/mapsim"])
        archive = out / (doc["image"].replace(":", "-") + ".tar")
        require(sha(archive.read_bytes()) == doc["archiveSha256"], "image archive")
        require(docker("image", "inspect", doc["image"], "--format", "{{.Id}}") == image, "local tag drift")
        run = ["run", "--rm", *FLAGS, image]
        require(docker(*run, "--version") == f'mapsim {V["version"]} {V["revision"]} {V["contract"]}', "version")
        require(json.loads(docker(*run, "verify"))["buildId"] == expected, "verify")
        for arg in ("-sigtran", "-isolated-sctp", "-listen", "shell", "profile"):
            docker(*run, arg, fail=True)
        require(json.loads(docker(*run, "smoke"))["state"] == "memory-passed", "smoke")
        config = tmp / "config"
        config.mkdir()
        config.chmod(0o755)
        for name, src in [("profile", "gmsc-profile"), ("rules", "hlr-rules")]:
            path = config / (name + ".json")
            path.write_bytes(raw["examples/" + src + ".json"])
            path.chmod(0o644)
        mount = ["--mount", f"type=bind,src={config},dst=/config,readonly"]
        ids = {boot(image, [], expected), boot(image, mount, expected, abrupt=True)}
        docker("load", "-i", archive)
        require(docker("image", "inspect", doc["image"], "--format", "{{.Id}}") == image, "loaded image")
        ids.add(boot(image, [], expected))
        require(len(ids) == 3, "reused boot")
    require(check_host() == baseline, "host changed")
    print("PASS memory, restrictions, repeat, SIGTERM, KILL, load, cleanup and host baseline")


if __name__ == "__main__":
    main(*(Path(p).resolve() for p in sys.argv[1:]))

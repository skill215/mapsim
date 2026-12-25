# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Offline Docker lifecycle client pinned to a trusted local catalog, no daemon mount.
# SPDX-AI-Date: 2026-12-25

"""Execute on the Docker host. Verify the offline catalog independently first."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

LABEL = "io.mapsim.d1.assets"
CONTROL = "/opt/mapsim/control"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def docker(*args, data=None):
    result = subprocess.run(["docker", *args], stdout=subprocess.PIPE, input=data, timeout=190)
    if result.returncode:
        if result.stdout:
            sys.stderr.buffer.write(result.stdout)
        raise ValueError("Docker action failed: " + args[0])
    return result.stdout.decode().strip()


def main(a, result):
    path = a.folder / "image.json"
    require(sha(path) == a.sha256, "untrusted image.json")
    rec = json.loads(path.read_bytes())
    result.update({k: rec[k] for k in ("mode", "image", "imageId", "version", "revision", "releaseManifest",
                                       "contract", "platform", "mapkit", "buildId")})
    image = rec["imageId"]
    signature = rec["assets"]
    require(sha(a.folder / "assets.json") == signature, "manifest drift")
    meta = json.loads((a.folder / "assets.json").read_bytes())
    require(sha(a.folder / "sbom.cdx.json") == meta["files"]["sbom.cdx.json"], "SBOM drift")
    result.update(assetManifest=signature, guestManifest=signature if rec["mode"] == "sigtran" else None)
    op = a.action
    if op in ("verify", "load"):
        archive = a.folder / (rec["image"].replace(":", "-") + ".tar")
        require(sha(archive) == rec["archiveSha256"], "archive drift")
        if op == "verify":
            result.update(state="archive-verified")
            return
        old = docker("image", "ls", "--filter", "reference=" + rec["image"], "--no-trunc", "--format", "{{.ID}}")
        require(not old or old == image, "local tag conflict")
        docker("load", "-i", archive)
    obj = json.loads(docker("image", "inspect", image))[0]
    require(obj["Id"] == image and obj["Config"]["Labels"]["io.mapsim.assets.sha256"] == signature,
            "missing or unexpected image")
    guest = rec["mode"] == "sigtran"
    opts = ["--pull=never", "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--pids-limit=128", "--label", LABEL + "=" + signature]
    if guest:
        opts.extend(["--memory=3g", "--cpus=2", "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=96m,mode=1777"])
    else:
        opts.extend(["--memory=192m", "--cpus=1"])
    if op == "load":
        v = json.loads(docker("run", "--rm", *opts, image, "verify"))
        require(v["assetManifest"] == signature and v["buildId"] == rec["buildId"], "install rejected")
        result.update(state="image-installed" if guest else "installed")
        return
    if a.config:
        require(not guest and op == "create", "config only for Memory create")
        for name in ["profile.json", "rules.json"]:
            p = a.config / name
            require(p.is_file() and not p.is_symlink() and "," not in str(p.resolve()), "invalid file " + name)
            opts.extend(["--mount", f"type=bind,src={p.resolve()},dst=/config/{name},readonly"])
    if guest and op in ("create", "smoke", "pair", "preflight"):
        runtime = (a.runtime or a.folder.parent / "runtime").resolve()
        require(rec.get("variant") == "pinned-runtime" and "," not in str(runtime)
                and (a.runtime_sha is None or a.runtime_sha == rec["runtimeManifest"])
                and sha(runtime / "runtime.json") == rec["runtimeManifest"], "runtime approval required")
        opts.extend(["--mount", f"type=bind,src={runtime},dst=/opt/mapsim/runtime,readonly"])
        result["runtimeManifest"] = rec["runtimeManifest"]
    if op == "preflight":
        v = json.loads(docker("run", "--rm", *opts, image, "preflight" if guest else "verify"))
        require(v["state"] == "verified" and v["assetManifest"] == signature, "preflight rejected")
        result.update(v, imageId=image)
        return
    if op in ("create", "smoke", "pair"):
        require(guest or op != "pair", "pair requires SIGTRAN")
        if op == "create":
            cid = docker("create", *opts, image, "profile" if a.config else "serve")
            result.update(instanceId=cid, state="created")
        else:
            lines = docker("run", "--rm", *opts, image, op).splitlines()
            v = json.loads(lines[-1])
            require(v["outcome"] == "result" and v["bootId"] and v["buildId"] == rec["buildId"]
                    and (not guest or v["cleanup"] == "reaped"), "invalid outcome")
            result.update(v, imageId=image, cleanup="removed")
        return
    cid = a.id or ""
    require(re.fullmatch("[a-f0-9]{64}", cid), "full container ID required")
    obj = json.loads(docker("inspect", "--type=container", cid))[0]
    require(obj["Id"] == cid and obj["Image"] == image and obj["Config"]["Labels"].get(LABEL) == signature,
            "instance ownership mismatch")
    if op == "start":
        require(obj["State"]["Status"] in ("created", "exited"), "already running")
        docker("start", cid)
        result.update(state="starting")
    elif op == "stop":
        docker("stop", "-t", "20", cid)
        s = json.loads(docker("inspect", cid))[0]["State"]
        require(not s["Running"] and not s["Pid"] and s["ExitCode"] == 0, "unclean exit")
        result.update(state="stopped", cleanup="reaped")
    elif op == "remove":
        docker("rm", cid)
        result.update(state="removed", cleanup="removed")
    elif op in ("api", "rules"):
        require(not guest, "Memory control only")
        data = sys.stdin.buffer.read(1 << 20) if op == "api" else None
        require(data is None or len(data) < 1 << 20, "request too large")
        response = json.loads(docker("exec", "-i", cid, CONTROL, op, data=data))
        result.update(state="response", response=response)
    elif obj["State"]["Running"]:
        v = json.loads(docker("exec", cid, CONTROL, "status"))
        require(v["buildId"] == rec["buildId"] and v["assetManifest"] == signature, "runtime drift")
        result.update(v, imageId=image)
    else:
        result.update(state=obj["State"]["Status"], exitCode=obj["State"]["ExitCode"])
    result.update(instanceId=cid)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("sha256", help="approved SHA256 of image.json")
    parser.add_argument("action", choices="verify load preflight create start smoke pair status api rules stop remove".split())
    parser.add_argument("--id")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--runtime", type=Path)
    parser.add_argument("--runtime-sha")
    args = parser.parse_args()
    result = dict(lifecycle="mapsim.runtime.v1", ready=False, bootId=None, instanceId=None, cleanup=None, failure=None)
    try:
        main(args, result)
    except (OSError, ValueError, KeyError, IndexError, subprocess.TimeoutExpired) as error:
        result.update(state="failed", failure=str(error))
        print(json.dumps(result))
        sys.exit(1)
    print(json.dumps(result))

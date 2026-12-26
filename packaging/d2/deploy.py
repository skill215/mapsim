# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Local-only Docker build from a verified payload and non-root, read-only channel deployment.
# SPDX-AI-Date: 2026-12-25

"""Run from an independently verified extracted preview. Only a local Docker daemon is supported."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess as sp
import tarfile

HERE = Path(__file__).resolve().parent
DOCKER = ["docker", "--host=unix:///var/run/docker.sock"]
CONTROL = "4bd35e41d4cda3187c50d68d7fa176cb3b2944f37414d0437a774766b58c7fab"
RECORDS = ("mapsim-peer", "LICENSE", "licenses/go/LICENSE", "AI_DISCLOSURE.md")


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def approved(name):
    path = HERE / name
    check(path.resolve() == path and path.is_file() and path.stat().st_size <= 16 << 20, "bad asset")
    raw = path.read_bytes()
    sums = (HERE / "SHA256SUMS").read_text().splitlines()
    check(sums.count(sha(raw) + "  " + name) == 1, "asset digest mismatch")
    return raw


def image_id(image, tool):
    check(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "full local image ID required")
    meta, = json.loads(sp.check_output([*DOCKER, "image", "inspect", image], timeout=12))
    check(meta["Id"] == image and meta["Architecture"] == "amd64" and meta["Os"] == "linux"
          and meta["Config"]["Labels"].get("io.mapsim.peer.sha256") == tool
          and meta["Config"]["Entrypoint"] == ["/opt/mapsim/mapsim-peer"], "unexpected controller image")
    return image


def build():
    files = {"payload/" + name: approved(name) for name in RECORDS}
    files["Dockerfile"] = approved("Dockerfile")
    tool = sha(files["payload/mapsim-peer"])
    buf = io.BytesIO()
    # Supply exactly five entries to BuildKit. Never use the workspace as context.
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in sorted(files.items()):
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            entry.mode = 0o755 if name == "payload/mapsim-peer" else 0o644
            archive.addfile(entry, io.BytesIO(data))
    cmd = [*DOCKER, "build", "--quiet", "--network=none", "--pull=false", "--platform=linux/amd64",
           "--build-arg", "TOOL_SHA256=" + tool, "-"]
    image = sp.check_output(cmd, input=buf.getvalue(), timeout=150).decode().strip()
    print(image_id(image, tool))


def mount(path, target, directory=False):
    path = path.absolute()
    check(path.resolve() == path and not any(c in str(path) for c in ',\n\r"')
          and (path.is_dir() if directory else path.is_file()), "invalid bind source")
    return ["--mount", f"type=bind,source={path},target=/{target},readonly,bind-recursive=disabled"]


def command(image, guest, profile, endpoint, channel, mac, approval, timeout, name):
    check(os.getuid() != 0 and os.getgid() != 0, "run as an ordinary user")
    check(re.fullmatch(r"mapsim-peer-[a-z0-9-]{1,50}", name), "invalid container name")
    check(re.fullmatch(r"[0-9a-f]{64}", approval), "invalid approval")
    image_id(image, sha(approved("mapsim-peer")))
    check((guest / "control").is_file() and not (guest / "control").is_symlink()
          and sha((guest / "control").read_bytes()) == CONTROL, "expected a standalone D1 installation")
    check(channel.is_dir() and channel.stat().st_uid == os.getuid() and stat.S_IMODE(channel.stat().st_mode) == 0o700
          and list(channel.iterdir()) == [channel / "peer.sock"] and (channel / "peer.sock").is_socket()
          and not (channel / "peer.sock").is_symlink(), "dedicated private channel directory required")
    return [*DOCKER, "run", "--rm", "-i", "--pull=never", "--name", name, "--network=none",
            "--log-driver=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--user", f"{os.getuid()}:{os.getgid()}", "--cpus=2", "--memory=2g", "--pids-limit=128",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=96m,mode=1777",
            *mount(guest, "guest", True), *mount(channel, "channel", True),
            *mount(profile, "profile.json"), *mount(endpoint, "endpoint.json"),
            image, "attach", "--guest", "/guest", "--profile", "/profile.json", "--endpoint", "/endpoint.json",
            "--peer-mac", mac, "--channel-dir", "/channel", "--approved", approval, "--timeout", timeout]


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    actions = cli.add_subparsers(dest="action", required=True)
    actions.add_parser("image")
    run = actions.add_parser("run")
    for option in ("guest", "profile", "endpoint", "channel-dir"):
        run.add_argument("--" + option, required=True, type=Path)
    for option in ("image", "peer-mac", "approved"):
        run.add_argument("--" + option, required=True)
    run.add_argument("--timeout", default="5m")
    run.add_argument("--name", default="mapsim-peer-" + secrets.token_hex(8))
    args = cli.parse_args()
    if args.action == "image":
        build()
    else:
        argv = command(args.image, args.guest, args.profile, args.endpoint, args.channel_dir,
                       args.peer_mac, args.approved, args.timeout, args.name)
        os.execvp(argv[0], argv)

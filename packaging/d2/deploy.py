# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Launch the integrated SIGTRAN image by immutable ID with a read-only runtime.
# SPDX-AI-Date: 2026-12-26

"""Use the integrated SIGTRAN image. The local Docker daemon must already be available."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess as sp

HERE = Path(__file__).resolve().parent
DOCKER = ["docker", "--host=unix:///var/run/docker.sock"]
RUNTIME = "39b9bb58cc6a1a54340fe1c668ace9341c2e0a74d1f13df0f3b79a2c476373f4"
VERSION = "0.1.0-r2-sigtran"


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


def image_id(image):
    check(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "full local image ID required")
    meta, = json.loads(sp.check_output([*DOCKER, "image", "inspect", image], timeout=12, stderr=sp.DEVNULL))
    labels = meta["Config"]["Labels"]
    check(meta["Id"] == image and meta["Architecture"] == "amd64" and meta["Os"] == "linux"
          and labels.get("org.opencontainers.image.version") == VERSION
          and labels.get("org.opencontainers.image.title") == "mapsim-sigtran"
          and labels.get("io.mapsim.peer.contract") == "mapsim.peer.v1"
          and re.fullmatch(r"[0-9a-f]{64}", labels.get("io.mapsim.peer.sha256", ""))
          and meta["Config"]["Entrypoint"] == ["/opt/mapsim/mapsim-peer"], "unexpected SIGTRAN image")
    return image


def mount(path, target, directory=False):
    path = Path(path).absolute()
    check(path.resolve() == path and not any(c in str(path) for c in ',\n\r"')
          and (path.is_dir() if directory else path.is_file()), "invalid bind source")
    return ["--mount", f"type=bind,source={path},target=/{target},readonly,bind-recursive=disabled"]


def base(image, profile, endpoint, name):
    check(os.getuid() != 0 and os.getgid() != 0, "run as an ordinary user")
    check(re.fullmatch(r"mapsim-peer-[a-z0-9-]{1,50}", name), "invalid container name")
    image_id(image)
    return [*DOCKER, "run", "--rm", "-i", "--pull=never", "--name", name, "--network=none",
            "--log-driver=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--user", f"{os.getuid()}:{os.getgid()}", "--cpus=2", "--memory=2g", "--pids-limit=128",
            "--no-healthcheck", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=96m,mode=1777",
            *mount(profile, "profile.json"), *mount(endpoint, "endpoint.json")]


def inputs(mac):
    return ["--profile", "/profile.json", "--endpoint", "/endpoint.json", "--peer-mac", mac]


def plan(image, profile, endpoint, mac):
    name = "mapsim-peer-" + secrets.token_hex(8)
    return [*base(image, profile, endpoint, name), image, "peer", "plan", *inputs(mac)]


def command(image, runtime, profile, endpoint, channel, mac, approval, timeout, name):
    check(re.fullmatch(r"[0-9a-f]{64}", approval), "invalid approval")
    runtime = Path(runtime)
    channel = Path(channel)
    manifest = runtime / "runtime.json"
    check(manifest.is_file() and not manifest.is_symlink() and manifest.stat().st_size <= 1 << 20
          and sha(manifest.read_bytes()) == RUNTIME, "expected the approved runtime")
    check(channel.is_dir() and channel.stat().st_uid == os.getuid() and stat.S_IMODE(channel.stat().st_mode) == 0o700
          and list(channel.iterdir()) == [channel / "peer.sock"] and (channel / "peer.sock").is_socket()
          and not (channel / "peer.sock").is_symlink(), "dedicated private channel directory required")
    return [*base(image, profile, endpoint, name), *mount(runtime, "opt/mapsim/runtime", True),
            *mount(channel, "channel", True), image, "peer", "attach", *inputs(mac),
            "--channel-dir", "/channel", "--approved", approval, "--timeout", timeout]


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("action", choices=("run",))
    for option in ("runtime", "profile", "endpoint", "channel-dir"):
        cli.add_argument("--" + option, required=True, type=Path)
    for option in ("image", "peer-mac", "approved"):
        cli.add_argument("--" + option, required=True)
    cli.add_argument("--timeout", default="5m")
    cli.add_argument("--name", default="mapsim-peer-" + secrets.token_hex(8))
    args = cli.parse_args()
    argv = command(args.image, args.runtime, args.profile, args.endpoint, args.channel_dir,
                   args.peer_mac, args.approved, args.timeout, args.name)
    os.execvp(argv[0], argv)

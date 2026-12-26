# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Check both image roles and the runtime-free, offline SIGTRAN peer kit.
# SPDX-AI-Date: 2026-12-26

"""Exercise the two pinned image IDs with local, synthetic inputs only."""
import io
import json
from pathlib import Path
import subprocess as sp
import sys
import tarfile
import tempfile

from build import require, sha
from test_memory import docker, check_host, FLAGS


def verify(root):
    baseline = check_host()
    m, g = (json.loads((root / part / "image.json").read_bytes()) for part in ("memory", "guest"))
    mem = ["run", "--rm", *FLAGS, m["imageId"]]
    sig = ["run", "--rm", *FLAGS, g["imageId"]]
    for cmd in (("peer", "plan"), ("peer-kit",)):
        docker(*mem, *cmd, fail=True)
    for cmd in (("peer",), ("peer", "serve"), ("peer", "plan"), ("peer", "attach", "--guest", "/tmp"),
                ("peer", "attach", "--peer-fd", "3")):
        docker(*sig, *cmd, fail=True)
    raw = sp.check_output(["docker", *sig, "peer-kit"], timeout=20)
    require(sha(raw) == g["peerKit"] and raw == (root / "guest/peer-kit.tar").read_bytes(), "kit digest")
    files = {"SHA256SUMS", "external.py", "deploy.py", "LICENSE", "AI_DISCLOSURE.md"}
    files.update(f"examples/{side}/{file}.json" for side in ("inbound", "outbound")
                 for file in ("endpoint", "profile", "peer"))
    with tempfile.TemporaryDirectory() as temp:
        home = Path(temp)
        with tarfile.open(fileobj=io.BytesIO(raw)) as stream:
            entries = [m for m in stream if not m.isdir()]
            require(len(entries) == len(files) and set(m.name for m in entries) == files, "kit inventory")
            for item in entries:
                require(item.isreg(), "kit member")
                path = home / item.name
                path.parent.mkdir(exist_ok=True, parents=True)
                path.write_bytes(stream.extractfile(item).read())
        sums = "".join(f"{sha((home / n).read_bytes())}  {n}\n" for n in sorted(files - {"SHA256SUMS"}))
        require(sums == (home / "SHA256SUMS").read_text(), "kit checksums")
        for side in ("outbound", "inbound"):
            src = home / "examples" / side
            flags = ["--image", g["imageId"], "--channel-dir", home / "line",
                     "--profile", src / "profile.json", "--endpoint", src / "endpoint.json",
                     "--peer-mac", "52:54:00:00:01:02", "--peer", src / "peer.json"]
            tool = [sys.executable, "-IB", home / "external.py"]
            result = json.loads(sp.check_output([*tool, "plan", *flags], timeout=45))
            require(result["state"] == "planned" and result["checks"] == 7, "plan")
            stale = sp.run([*tool, "verify", *flags, "--approved", "0" * 64], capture_output=True, timeout=45)
            require(stale.returncode == 1 and json.loads(stale.stdout)["reason"] == "approval_mismatch", "drift")
            flags[1] = m["imageId"]
            wrong = sp.run([*tool, "plan", *flags], capture_output=True, timeout=45)
            require(wrong.returncode == 1 and json.loads(wrong.stdout)["state"] == "rejected", "wrong role")
            require(not (home / "line").exists(), "offline plan created a channel")
    require(check_host() == baseline, "host drift")
    print("PASS isolated roles, exported kit, both offline plans, drift rejection and host baseline")


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve())

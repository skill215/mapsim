# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Rebuild the minimal preview twice and test the offline install without Guest assets.
# SPDX-AI-Date: 2026-12-26

"""Check a controller built from this checkout. No imported archive or provider is used."""
import hashlib
import json
import re
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
FILES = {
    "AI_DISCLOSURE.md", "Dockerfile", "LICENSE", "README.md", "SHA256SUMS", "channel.md",
    "deploy.py", "external.md", "external.py", "full-guest.md", "licenses/go/LICENSE",
    "manifest.json", "mapsim-peer", "pair.md", "release.md", "test_external.py", "test_peer.py",
    "examples/endpoint.json", "examples/gmsc-sri.json", "examples/hlr-rules.json",
    "examples/ipsp-hlr-cs.json", "examples/profile.json",
} | {f"examples/external/{direction}/{item}.json" for direction in ("inbound", "outbound")
     for item in ("profile", "endpoint", "peer")}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify(archive, home):
    with tarfile.open(archive, "r:gz") as tar:
        require(tar.getnames() == sorted(FILES), "unexpected controller inventory")
        for item in tar.getmembers():
            mode = 0o755 if item.name == "mapsim-peer" else 0o644
            require(item.isfile() and item.mode == mode and item.uid == item.gid == item.mtime == 0
                    and 0 < item.size <= 16 << 20, "invalid archive metadata")
            target = home / item.name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(tar.extractfile(item).read())
            target.chmod(mode)
    for doc in home.glob("*.md"):
        for link in re.findall(r"\]\(([^)]*)\)", doc.read_text()):
            name = link.split("#", 1)[0]
            if name and not name.startswith("https://"):
                require(name in FILES, "missing documentation target in " + doc.name)
    expected = "".join(f"{sha((home / name).read_bytes())}  {name}\n"
                       for name in sorted(FILES - {"SHA256SUMS"}))
    require((home / "SHA256SUMS").read_text() == expected, "checksum mismatch")
    m = json.loads((home / "manifest.json").read_bytes())
    code = runpy.run_path(str(HERE / "external.py"))
    require(m["role"] == "controller" and m["stage"] == "D2.8" and m["peerVersion"] == "0.1.0-dev.d2.8"
            and m["status"] == "local-preview" and m["mapsim"] == "v0.1.0" and m["mapkit"] == "v0.4.0"
            and m["guest"] == "1.0.0" and m["contract"] == "mapsim.ta.v1"
            and m["external"]["schema"] == "mapsim.external.v1"
            and m["external"]["procedures"] == sorted(code["PROCEDURES"])
            and m["toolDigest"] == code["TOOL_SHA"] == sha((home / "mapsim-peer").read_bytes())
            and m["external"]["digest"] == sha((home / "external.py").read_bytes()), "wrong preview identity")


def main(work):
    first, second, home = work / "first.tar.gz", work / "second.tar.gz", work / "install"
    for path in (first, second):
        subprocess.run([sys.executable, "-IB", HERE / "preview.py", path], cwd=work, check=True, timeout=180)
    require(first.read_bytes() == second.read_bytes(), "different preview bytes")
    verify(first, home)
    reply = subprocess.check_output([sys.executable, "-IB", home / "test_external.py", "--offline"],
                                    cwd=work, timeout=90)
    require(json.loads(reply) == {"state": "passed", "offlineRejected": 37}, "offline coverage")
    print(json.dumps(dict(state="passed", files=len(FILES), offlineRejected=37,
                          reproducible=True, sha256=sha(first.read_bytes()))))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        main(Path(tmp))

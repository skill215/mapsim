# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Verify an extracted distribution and run loopback-only acceptance without Go.
# SPDX-AI-Date: 2026-12-25

"""Verify an installation. Check the external archive checksum before executing this file."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

HOME = Path(__file__).resolve().parents[1]
VERSION = "v0.1.0"
CONTRACT = "mapsim.ta.v1"


def require(ok, reason):
    if not ok:
        raise SystemExit("FAIL " + reason)


def verify(revision):
    require(sys.platform == "linux" and platform.machine() == "x86_64", "requires linux-amd64")
    m = json.loads((HOME / "manifest.json").read_bytes())
    require(m["schema"] == "mapsim.release.v1" and m["platform"] == "linux-amd64" and
            m["contract"] == CONTRACT and m["api"] == "/sim/v1" and
            m["version"] == VERSION == (HOME / "VERSION").read_text().strip() and
            m["dependencies"]["github.com/skill215/mapkit"]["version"] == "v0.4.0" and
            re.fullmatch("[a-f0-9]{40}", m["revision"]) and
            (revision is None or revision == m["revision"]), "manifest mismatch")
    files = {}
    for p in HOME.rglob("*"):
        require(not p.is_symlink() and (p.is_file() or p.is_dir()), "unexpected file type")
        if p.is_file() and p != HOME / "manifest.json":
            files[str(p.relative_to(HOME))] = hashlib.sha256(p.read_bytes()).hexdigest()
    require(files == m["files"] and not any(f.endswith(".go") for f in files), "payload mismatch")
    for name in ("mapsim", "mapsim-guest"):
        binary = HOME / "bin" / name
        require("bin/" + name in files and os.access(binary, os.X_OK), "missing executable")
        version = subprocess.check_output([binary, "--version"], text=True, timeout=5).strip()
        require(version == f"mapsim {VERSION} {m['revision']} {CONTRACT}", "wrong executable")
    print("PASS", VERSION, m["revision"], CONTRACT, "buildId", files["bin/mapsim"], flush=True)


def smoke():
    binary = HOME / "bin/mapsim"
    for script, args in (("test-waiting-memory.py", [binary]),
                         ("test-lookup-memory.py", ["--binary", binary]),
                         ("test-delivery-memory.py", [binary])):
        result = subprocess.run([sys.executable, "-EsB", HOME / "scripts" / script, *args],
                                stdout=subprocess.PIPE, text=True, timeout=120, check=True)
        print(result.stdout.strip().splitlines()[-1], flush=True)
    print("PASS private Memory acceptance")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision")
    parser.add_argument("--smoke", action="store_true")
    options = parser.parse_args()
    verify(options.revision)
    if options.smoke:
        smoke()

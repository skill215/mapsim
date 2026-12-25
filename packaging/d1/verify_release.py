# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Run the complete unmodified release verifier in an isolated preloaded Python image.
# SPDX-AI-Date: 2026-12-25

import io
from pathlib import Path
import subprocess
import sys
import tarfile

from build import approved, V, PREFIX

PYTHON = "python@sha256:a5a7017efc5969e00ae2b91c8eb0631049a569652aa4ffc4501769049ae45c72"
CHECK = """
from pathlib import Path
import os, shutil, subprocess, sys, tarfile
if os.geteuid() == 0 or shutil.which("go") or os.listdir("/sys/class/net") != ["lo"]:
    sys.exit("unexpected environment")
os.chdir("/tmp")
with tarfile.open(mode="r|",fileobj=sys.stdin.buffer) as tar:
    tar.extractall(filter="data")
subprocess.run(["sha256sum", "-c", "SHA256SUMS"], check=True)
prefix, revision = sys.argv[1:]
with tarfile.open(prefix + ".tar.gz") as tar:
    tar.extractall(filter="data")
home = Path(prefix)
if (home / "manifest.json").read_bytes() != Path(prefix + ".manifest.json").read_bytes():
    sys.exit("manifest mismatch")
subprocess.run([sys.executable, "-IB", home / "scripts/verify-install.py", "--revision", revision, "--smoke"],
               check=True, timeout=210)
"""


def smoke(root):
    approved(root)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as tar:
        for name in ("SHA256SUMS", PREFIX + ".manifest.json", PREFIX + ".tar.gz"):
            tar.add(root / name, arcname=name, recursive=False)
    subprocess.run(["docker", "run", "--rm", "-i", "--pull=never", "--network=none", "--user=65534:65534",
                    "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=160",
                    "--tmpfs=/tmp:rw,exec,nosuid,nodev,size=220m,mode=1777",
                    PYTHON, "python3", "-IBu", "-c", CHECK, PREFIX, V["revision"]],
                   input=stream.getvalue(), check=True, timeout=250)


if __name__ == "__main__":
    smoke(Path(sys.argv[1]))

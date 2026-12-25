# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Regenerate the candidate input lock from a locally signed Ubuntu amd64 index.
# SPDX-AI-Date: 2026-12-25

"""No download. Inspect before approving any third-party inputs."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

kernel = "7.0.0-14-generic"
prefix = "/var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_resolute"
index = Path(prefix + "_main_binary-amd64_Packages").read_bytes()
signed = Path(prefix + "_InRelease")
subprocess.run(["gpgv", "--keyring", "/usr/share/keyrings/ubuntu-archive-keyring.gpg", signed], check=True)
checksum = hashlib.sha256(index).hexdigest()
if not re.search(r"^ " + checksum + r"\s+" + str(len(index)) + r" main/binary-amd64/Packages$",
                 signed.read_text(), re.M):
    raise ValueError("untrusted index")
records = {}
for raw in index.decode().split("\n\n"):
    fields = dict(line.split(": ", 1) for line in raw.splitlines() if not line.startswith(" ") and ": " in line)
    if "Package" in fields:
        records[fields["Package"]] = fields
todo = ["busybox-static", "linux-image-" + kernel, "linux-modules-" + kernel,
        "qemu-system-x86", "qemu-system-data", "seabios"]
packages = {}
while todo:
    name = todo.pop()
    if name in packages:
        continue
    p = records[name]
    packages[name] = dict(source=p.get("Source", name), url="https://archive.ubuntu.com/ubuntu/" + p["Filename"],
                          sha256=p["SHA256"], version=p["Version"], size=int(p["Size"]))
    if name == "qemu-system-x86" or name.startswith("lib"):
        for v in (p.get("Depends", "") + ", " + p.get("Pre-Depends", "")).split(", "):
            k = v.split(" ")[0].split(":")[0]
            if k.startswith(("lib", "zlib")) and k in records:
                todo.append(k)
print(json.dumps(dict(kernel=kernel, packages=packages, origin="Ubuntu resolute/main amd64", index=checksum),
                 sort_keys=True, indent=2))

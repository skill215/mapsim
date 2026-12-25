# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Optional preparation-host fetcher for digest-locked Ubuntu binary packages only.
# SPDX-AI-Date: 2026-12-25

"""Use on an authorized connected Linux staging host, never inside a guest."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

LOCK = "dadc271c184da06eaeaa959bd7280272e78b379ebb27beea6ebcc4a5181ce72c"


def sha(p):
    with p.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def fetch(directory, item):
    url = item["url"]
    if not re.fullmatch(r"https://archive\.ubuntu\.com/ubuntu/pool/main/[A-Za-z0-9_+./~-]+\.deb", url) or ".." in url:
        raise ValueError("invalid origin")
    path = directory / Path(url).name

    def valid(p):
        return p.is_file() and not p.is_symlink() and p.stat().st_size == item["size"] and sha(p) == item["sha256"]

    if not valid(path):
        if path.exists() or path.is_symlink():
            raise ValueError("existing file failed approval " + path.name)
        with tempfile.TemporaryDirectory(dir=directory) as tmp:
            stage = Path(tmp) / path.name
            subprocess.run(["curl", "-q", "--proto", "=https", "--fail", "--silent", "--show-error",
                            "--max-filesize", str(item["size"]), "--connect-timeout", "20",
                            "--max-time", "360", "--retry", "3", "-o", stage, url], check=True)
            if not valid(stage):
                raise ValueError("incorrect digest " + path.name)
            os.link(stage, path)
    return path.name


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    lock = Path(__file__).resolve().parent / "ubuntu.json"
    if sha(lock) != LOCK:
        raise ValueError("unapproved index")
    args.directory.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(4) as pool:
        for name in pool.map(lambda x: fetch(args.directory, x), json.loads(lock.read_bytes())["packages"].values()):
            print("verified", name, flush=True)

# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Test standalone Guest packaging upgrade and rollback using temporary versioned trees.
# SPDX-AI-Date: 2026-12-25

import json
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import uuid

from build import build, V, require
from test_guest import ctl, validate_run
from test_memory import docker, check_host


def main(release, current, runtime):
    baseline = check_host()
    original = dict(V)
    label = "-drill-" + uuid.uuid4().hex[:10]
    V["imageVersion"] += label
    V["guestVersion"] += label
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / "upgrade"
        try:
            build(release, stage, "sigtran")
            ids = []
            boots = set()
            for n, folder in enumerate((current, stage, current)):
                path = Path(tmp) / ("v" + str(n))
                archive, = folder.glob("mapsim-guest-*.tar.gz")
                with tarfile.open(archive) as tar:
                    tar.extractall(path, filter="data")
                shutil.copytree(runtime, path / "runtime")
                name = "roll" + label + str(n)
                ids.append(json.loads(ctl(path, name, "preflight"))["guestManifest"])
                try:
                    boots.add(validate_run(ctl(path, name, "smoke"), False))
                finally:
                    ctl(path, name, "cleanup")
            require(len(boots) == 3 and ids[0] != ids[1] and ids[0] == ids[2], "rollback failure")
        finally:
            if (stage / "image.json").is_file():
                docker("image", "rm", "mapsim:" + V["imageVersion"] + "-sigtran")
            V.update(original)
    require(check_host() == baseline, "host changed")
    print("PASS standalone Guest upgrade, rollback and cleanup")


if __name__ == "__main__":
    main(*(Path(p).resolve() for p in sys.argv[1:]))

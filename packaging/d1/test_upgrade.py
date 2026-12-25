# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Exercise a disposable offline packaging revision, roll back, and verify boot isolation.
# SPDX-AI-Date: 2026-12-25

import json
from pathlib import Path
import sys
import tempfile
import uuid

from build import V, build, require
from test_memory import docker, boot, check_host


def rehearse(release, current):
    base = check_host()
    old = json.loads((current / "image.json").read_bytes())
    version = V["imageVersion"]
    V["imageVersion"] = version + "-drill-" + uuid.uuid4().hex[:12]
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / "stage"
        try:
            build(release, stage, "memory")
            new = json.loads((stage / "image.json").read_bytes())
            require(new["buildId"] == old["buildId"] and new["imageId"] != old["imageId"], "upgrade isolation")
            boots = [boot(x["imageId"], [], x["buildId"]) for x in (old, new, old)]
            require(len(set(boots)) == 3, "reused boot")
        finally:
            if (stage / "image.json").exists():
                docker("image", "rm", "mapsim:" + V["imageVersion"] + "-memory")
            V["imageVersion"] = version
    require(check_host() == base, "host changed")
    print("PASS distinct wrapper upgrade and rollback with unchanged release")


if __name__ == "__main__":
    rehearse(*(Path(a) for a in sys.argv[1:]))

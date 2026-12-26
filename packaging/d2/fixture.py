# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Build the test-only second Guest overlay without changing the D1 core or its sources.
# SPDX-AI-Date: 2026-12-26

"""The D1 init validates the original manifest. Only the synthetic peer routine varies."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
D1 = HERE.parent / "d1"
MANIFEST = "48059c154a3ea5efb68cf0d6e3f4c2476017d45c240144e34d55baff67fa7d23"


def build(work, multi=False, transport=False):
    env = dict(os.environ, GOFLAGS="", GOEXPERIMENT="", GOENV="off", GOWORK="off", GOTOOLCHAIN="local",
               GOOS="linux", GOARCH="amd64", GOAMD64="v1", CGO_ENABLED="0", GOPROXY="off", GONOPROXY="none")
    if subprocess.check_output(["go", "env", "GOVERSION"], cwd=D1, env=env).strip() != b"go1.27.5":
        raise ValueError("expected go1.27.5")
    peer = "multi.go" if multi else "peer.go"
    if transport:
        peer = "transport.go"
    overlay = work / "overlay.json"
    overlay.write_text(json.dumps({"Replace": {str(D1 / "peer.go"): str(HERE / "testdata" / peer),
                                               str(D1 / "pair_sctp.go"): str(HERE / "testdata/native.go")}}))
    target = work / "test-init"
    args = ["-mod=readonly", "-tags=d1init", "-overlay=" + str(overlay)]
    subprocess.run(["go", "vet", *args, "."], check=True, env=env, cwd=D1)
    subprocess.run(["go", "build", *args, "-trimpath", "-buildvcs=false", "-ldflags",
                    "-s -w -buildid= -X main.pin=" + MANIFEST, "-o", target, "."], check=True, env=env, cwd=D1)
    cpio = runpy.run_path(str(D1 / "guest.py"))["cpio"]
    return cpio({"init": target.read_bytes()}, executables=["init"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    cli.add_argument("--multi", action="store_true", help="build the fixed multi-procedure responder")
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as work:
        data = build(Path(work), args.multi)
    with args.output.open("xb") as out:
        out.write(data)
    print(hashlib.sha256(data).hexdigest(), args.output.name, sep="  ")

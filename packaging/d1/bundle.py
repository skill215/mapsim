# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Create an offline kit from named, locked outputs, without copying the working tree.
# SPDX-AI-Date: 2026-12-26

"""Run from a reviewed source tree after both reproducibility comparisons."""
import gzip
import json
import tarfile
from pathlib import Path
import sys

from build import HERE, PREFIX, V, approved, archive, require, sha


def assemble(release, outputs, dest, runtime=None):
    _, raw = approved(release)
    files = {}

    def include(src, name):
        require(name not in files and src.is_file() and not src.is_symlink(), "invalid input " + name)
        files[name] = src.read_bytes()

    for name in ["run.py", "guest.py", "fetch.py", "runtime.py", "USAGE.txt", "ubuntu.json", "versions.json", "images.lock.json",
                 "README.md", "README.zh-CN.md", "supply-chain.md", "acceptance.md", "acceptance-r2.md",
                 "integrated.md", "images.r1.lock.json", "channel.md", "external.md"]:
        source = HERE.parent / "d2" if name in ("channel.md", "external.md") else HERE
        include(source / name, name)
    files["integrated.md"] = files["integrated.md"].replace(b"](../d2/", b"](")
    files["release.md"] = files["integrated.md"]
    for name in ["LICENSE", "AI_DISCLOSURE.md"]:
        files[name] = raw[name]
    for name, key in ((PREFIX + ".tar.gz", "archive"), (PREFIX + ".manifest.json", "releaseManifest"),
                      ("SHA256SUMS", "checksums")):
        include(release / name, "release/" + name)
        require(sha(files["release/" + name]) == V[key], "unexpected release file")
    files["examples/profile.json"] = raw["examples/gmsc-profile.json"]
    files["examples/rules.json"] = raw["examples/hlr-rules.json"]
    lock = json.loads(files["images.lock.json"])
    for directory, expected in zip(["memory", "guest"], lock["images"], strict=True):
        folder = outputs / directory
        tag = expected["tag"]
        image = tag.replace(":", "-") + ".tar"
        checks = {"image.json": expected["recordSha256"], image: expected["archiveSha256"]}
        if directory == "guest":
            name = "mapsim-guest-" + V["guestVersion"] + "-linux-amd64.tar.gz"
            checks[name] = lock["guest"]["archiveSha256"]
        for name, digest in checks.items():
            include(folder / name, directory + "/" + name)
            require(sha(files[directory + "/" + name]) == digest, "unapproved " + name)
        record = json.loads(files[directory + "/image.json"])
        require(record["imageId"] == expected["dockerId"] and record["image"] == tag, "incorrect ID")
        for name in ("assets.json", "sbom.cdx.json"):
            include(folder / name, directory + "/" + name)
        meta = files[directory + "/assets.json"]
        require(sha(meta) == record["assets"] and sha(files[directory + "/sbom.cdx.json"]) ==
                json.loads(meta)["files"]["sbom.cdx.json"], "metadata mismatch")
        files[directory + "/SHA256SUMS"] = "".join(
            f"{sha(b)}  {k.split('/')[1]}\n" for k, b in sorted(files.items())
            if k.startswith(directory + "/")).encode()
    executable = set()
    if runtime is not None:
        include(runtime / "runtime.json", "runtime/runtime.json")
        manifest = files["runtime/runtime.json"]
        require(sha(manifest) == lock["guest"]["runtimeManifest"], "unapproved runtime")
        for name, expected in json.loads(manifest)["files"].items():
            include(runtime / name, "runtime/" + name)
            require(sha(files["runtime/" + name]) == expected, "runtime drift: " + name)
        executable.update({"runtime/lib/ld-linux-x86-64.so.2", "runtime/qemu"})
        files["LOCAL-ONLY.txt"] = b"Local runtime included. Do not publish this kit. See supply-chain.md.\n"
    files["SHA256SUMS"] = "".join(f"{sha(b)}  {name}\n" for name, b in sorted(files.items())).encode()
    if runtime is not None:
        # Emit a sibling standalone archive only on this staging host.
        core = outputs / "guest" / ("mapsim-guest-" + V["guestVersion"] + "-linux-amd64.tar.gz")
        with tarfile.open(core) as tar:
            standalone = {m.name: tar.extractfile(m).read() for m in tar if m.isreg()}
        standalone.update({n: b for n, b in files.items() if n.startswith("runtime/") or n == "LOCAL-ONLY.txt"})
        standalone["SHA256SUMS"] = "".join(f"{sha(b)}  {n}\n" for n, b in sorted(standalone.items())).encode()
        guest_file = dest.with_name("mapsim-guest-" + V["guestVersion"] + "-local-linux-amd64.tar.gz")
        data = gzip.compress(archive(standalone, executable | {"control"}), compresslevel=6, mtime=0)
        with guest_file.open("xb") as out:
            out.write(data)
        print(sha(data), " ", guest_file.name, sep="")
    payload = archive(files, executable)
    with dest.open("xb") as out:
        out.write(payload)
    print(sha(payload), " ", dest.name, sep="")


if __name__ == "__main__":
    assemble(*(Path(p) for p in sys.argv[1:]))

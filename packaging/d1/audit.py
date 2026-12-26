# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Fail closed on extra image files, local runtime leakage, incorrect provenance or missing license texts.
# SPDX-AI-Date: 2026-12-26

"""Use the builder's verified local module cache. Does not contact a registry."""
import io
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import tarfile

from build import HERE, V, approved, layer_check, require, sha, image_peer, peer_kit
from test_guest import unpack_cpio


def check_notices(manifest, raw):
    records = sp.check_output(["go", "list", "-mod=readonly", "-deps", "-tags",
                               "mapkit_sctp,mapsim_guest_lab,d1init", "-f",
                               "{{with .Module}}{{.Path}} {{.Version}} {{.Dir}}{{end}}",
                               "../../cmd/mapsim", "."], cwd=HERE, text=True)
    modules = {line.split()[0]: line.split()[1:] for line in records.splitlines() if len(line.split()) == 3}
    require(modules.keys() == manifest["dependencies"].keys(), "module set")
    for name, (version, path) in modules.items():
        require(version == manifest["dependencies"][name]["version"], name)
        for entry in ("LICENSE", "NOTICE", "GO_LICENSE"):
            p = Path(path) / entry
            if entry != "LICENSE" and not p.exists():
                continue
            require(raw["licenses/" + name + "/" + entry] == p.read_bytes(), name + "/" + entry)
    goroot = Path(sp.check_output(["go", "env", "GOROOT"], text=True).strip())
    require((goroot / "LICENSE").read_bytes() == raw["licenses/go/LICENSE"], "Go license")
    require((HERE.parents[1] / "LICENSE").read_bytes() == raw["LICENSE"], "wrapper license")
    print("PASS license and notice bytes", len(modules), "modules plus Go and mapsim")


def check_image(directory, mode, raw):
    info = json.loads((directory / "image.json").read_bytes())
    tag = "mapsim:" + V["imageVersion"] + "-" + mode
    require(info["image"] == tag, "tag")
    entry = "mapsim-peer" if mode == "sigtran" else "control"
    path = directory / (tag.replace(":", "-") + ".tar")
    require(sha(path.read_bytes()) == info["archiveSha256"], "archive")
    meta = (directory / "assets.json").read_bytes()
    require(sha(meta) == info["assets"], "asset manifest")
    with tarfile.open(path) as tar:
        row, = json.load(tar.extractfile("manifest.json"))
        config = json.load(tar.extractfile(row["Config"]))
        require(len(config["rootfs"]["diff_ids"]) == 1 and config["os"] == "linux"
                and config["architecture"] == "amd64", "unexpected platform or layers")
        c = config["config"]
        require(not c.get("ExposedPorts") and not c.get("Volumes") and c["User"] == "65532:65532"
                and c["Entrypoint"] == ["/opt/mapsim/" + entry] and c["Cmd"] == ["serve"]
                and c["Labels"]["io.mapsim.assets.sha256"] == info["assets"], "OCI configuration")
        layer, = row["Layers"]
        with tarfile.open(fileobj=tar.extractfile(layer), mode="r|*") as fs:
            contents = {m.name.removeprefix("opt/mapsim/"): fs.extractfile(m).read()
                        for m in fs if m.isreg()}
    notices = {p: v for p, v in raw.items() if p.startswith("licenses/") or p in ("LICENSE", "AI_DISCLOSURE.md")}
    allowed = {*notices, "NOTICE.txt", "sbom.cdx.json", "control", "assets.json"}
    for name, data in notices.items():
        require(contents[name] == data, name)
    if mode == "memory":
        allowed.update(["mapsim", "hlr-rules.json", "sri-sm.json"])
        require(contents["mapsim"] == raw["bin/mapsim"], "Memory executable")
    else:
        allowed.update(["ubuntu.json", "core.cpio", "core.json", "runtime-kit.tar", "mapsim-peer", "peer-kit.tar"])
        require(contents["mapsim-peer"] == image_peer(contents["control"])
                and info["peer"] == sha(contents["mapsim-peer"]) == c["Labels"]["io.mapsim.peer.sha256"]
                and c["Labels"]["io.mapsim.peer.contract"] == "mapsim.peer.v1", "image controller")
        require(contents["peer-kit.tar"] == peer_kit(raw) == (directory / "peer-kit.tar").read_bytes()
                and info["peerKit"] == sha(contents["peer-kit.tar"]), "controller kit")
        core = unpack_cpio(contents["core.cpio"])
        require(set(core) == {"dev", "proc", "sys", "tmp", "bin", "dev/console", "manifest", "mapsim-guest",
                              "init", "pair.json", "sigtran-hlr.json", "sigtran-gmsc.json", "hlr-rules.json",
                              "sri-sm.json"} and core["mapsim-guest"] == raw["bin/mapsim-guest"], "guest core")
        with tarfile.open(fileobj=io.BytesIO(contents["runtime-kit.tar"])) as kit:
            require(set(kit.getnames()) == {"LICENSE", "ubuntu.json", "USAGE.txt", "fetch.py",
                                            "runtime.py", "guest.py"}, "tool archive")
            for item in kit.getmembers():
                expected = raw["LICENSE"] if item.name == "LICENSE" else (HERE / item.name).read_bytes()
                require(item.isreg() and kit.extractfile(item).read() == expected, item.name)
    require(set(contents) == allowed and contents["assets.json"] == meta
            and sha(contents["control"]) == info["controller"], "image file set")
    for name, digest in json.loads(meta)["files"].items():
        require(sha(contents[name]) == digest, name)
    with tempfile.TemporaryDirectory() as tmp:
        executable = Path(tmp) / "program"
        binaries = [contents["control"], contents["mapsim"]] if mode == "memory" else [
            contents["control"], contents["mapsim-peer"], core["init"], core["mapsim-guest"]]
        inventory = json.loads(contents["sbom.cdx.json"])
        versions = {x["name"]: x["version"] for x in inventory["components"]}
        if mode == "sigtran":
            require(versions.get("mapsim-sigtran-peer") == V["imageVersion"], "peer SBOM")
        else:
            require("mapsim-sigtran-peer" not in versions, "unexpected peer")
        for binary in binaries:
            executable.write_bytes(binary)
            lines = sp.check_output(["go", "version", "-m", executable], text=True).splitlines()
            for line in lines:
                parts = line.strip().split()
                if parts and parts[0] == "dep":
                    require(versions[parts[1]] == parts[2], "binary dependency " + parts[1])
                require(not line.strip().startswith("=>"), "unapproved replace")
    layer_check(path, contents)
    require(sp.check_output(["docker", "image", "inspect", tag, "--format", "{{.Id}}"],
                            text=True).strip() == info["imageId"], "local ID")
    print("PASS public layer", tag, len(contents), "files", info["imageId"])


if __name__ == "__main__":
    release, dist = map(Path, sys.argv[1:])
    manifest, raw = approved(release)
    check_notices(manifest, raw)
    check_image(dist / "memory", "memory", raw)
    check_image(dist / "guest", "sigtran", raw)

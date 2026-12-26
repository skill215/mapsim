# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Build offline scratch images from a pinned archive and an explicit in-memory file set.
# SPDX-AI-Date: 2026-12-26

"""Linux amd64. No daemon network, workspace context, implicit glob or base pull."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess as sp
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
V = json.loads((HERE / "versions.json").read_bytes())
PREFIX = "mapsim-" + V["version"] + "-" + V["platform"]
ENV = dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH="amd64", GOAMD64="v1",
           GOWORK="off", GOTOOLCHAIN="local", GOPROXY="off", GOFLAGS="", GOENV="off", GOEXPERIMENT="")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def encode(o):
    return (json.dumps(o, sort_keys=True, indent=2) + "\n").encode()


def approved(root):
    files = {}
    for suffix, key in ((".manifest.json", "releaseManifest"), (".tar.gz", "archive"), ("", "checksums")):
        path = root / (PREFIX + suffix if suffix else "SHA256SUMS")
        require(not path.is_symlink() and path.is_file(), "expected regular file")
        data = path.read_bytes()
        require(sha(data) == V[key], "unapproved " + key)
        files[key] = data
    m = json.loads(files["releaseManifest"])
    require(all(m[k] == V[k] for k in ("version", "revision", "platform", "contract"))
            and m["dependencies"]["github.com/skill215/mapkit"]["version"] == V["mapkit"]
            and m["go"] == "go1.27.5" and m["cgo"] is False
            and m["buildTags"] == {"mapsim": ["mapkit_sctp"], "mapsim-guest": ["mapkit_sctp", "mapsim_guest_lab"]},
            "wrong release")
    raw = {}
    with tarfile.open(fileobj=io.BytesIO(files["archive"]), mode="r:gz") as tar:
        for member in tar:
            if member.isdir():
                continue
            name = member.name.removeprefix(PREFIX + "/")
            require(member.isreg() and name != member.name and name not in raw, "invalid archive")
            raw[name] = tar.extractfile(member).read()
    require(raw.pop("manifest.json") == files["releaseManifest"]
            and {p: sha(b) for p, b in raw.items()} == m["files"], "payload mismatch")
    return m, raw


def compile_go(tag, pin, names):
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "control"
        require(sp.check_output(["go", "env", "GOVERSION"], env=ENV).strip() == b"go1.27.5", "use go1.27.5")
        sp.run(["go", "build", "-buildvcs=false", "-trimpath", "-tags", tag,
                "-ldflags", "-s -w -buildid= -X main.pin=" + pin, "-o", target,
                *[HERE / (name + ".go") for name in names]], check=True, env=ENV, cwd=HERE)
        return target.read_bytes()


def archive(files, executable):
    buf = io.BytesIO()
    with tarfile.open(mode="w", fileobj=buf, format=tarfile.GNU_FORMAT) as tar:
        dirs = set()
        for path, data in sorted(files.items()):
            require(re.fullmatch(r"[A-Za-z0-9_+./@:-]+", path) and not path.startswith("/")
                    and all(c and not c.startswith(".") for c in path.split("/")), "unsafe archive path " + path)
            for parent in reversed(Path(path).parents):
                if str(parent) == "." or parent in dirs:
                    continue
                dirs.add(parent)
                info = tarfile.TarInfo(str(parent))
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(info)
            info = tarfile.TarInfo(path)
            info.mode = 0o755 if path in executable else 0o644
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def sbom(m, extra):
    components = [dict(type="library", name=k, version=v["version"],
                       properties=[{"name": "go:sum", "value": v["checksum"]}])
                  for k, v in m["dependencies"].items()]
    components.extend([dict(type="application", name="mapsim-container", version=V["imageVersion"]),
                       dict(type="application", name="mapsim", version=V["version"]),
                       dict(type="library", name="Go", version=m["go"]), *extra])
    return encode(dict(bomFormat="CycloneDX", specVersion="1.5", version=1, components=components))


def peer_kit(raw):
    # Only these reviewed host helpers and generated synthetic inputs enter the kit.
    sources = HERE.parent / "d2"
    pins = {
        "cases.py": "b7f5878ee6e8952ecc2ea39351dd420f0da6c3bd34642d9934b131ce95af103d",
        "deploy.py": "7acb9de3cbc2a87e1f7a83363b8dafc65313fa9c3f1542d9d80dc12947e2cdff",
        "external.py": "15d347c150b8b7c3348f16b74b8e8fee546b31cc1f8fe351fbf41aa724dd20f1",
    }
    kit = {n: raw[n] for n in ("LICENSE", "AI_DISCLOSURE.md")}
    for name, digest in pins.items():
        path = sources / name
        require(path.resolve() == path and path.is_file(), "unexpected helper location")
        data = path.read_bytes()
        require(sha(data) == digest, "unapproved peer helper")
        if name != "cases.py":
            kit[name] = data
    import runpy
    cases = runpy.run_path(str(sources / "cases.py"))
    example = runpy.run_path(str(sources / "test_external.py"))["example"]
    for direction in ("outbound", "inbound"):
        for key, data in example(cases, direction).items():
            kit["examples/" + direction + "/" + key] = data
    require(sha(archive(kit, set())) == "d47db1881edec59943ead4958cb3de7326978ccc5fbc50d7aae03b00330d6a07", "unapproved kit contents")
    kit["SHA256SUMS"] = "".join(f"{sha(v)}  {k}\n" for k, v in sorted(kit.items())).encode()
    return archive(kit, set())


def image_peer(supervisor):
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "mapsim-peer"
        flags = "-s -w -buildid= -X main.imageSupervisor=" + sha(supervisor)
        sp.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags", flags,
                "-o", target, "./packaging/d2"], cwd=HERE.parents[1], env=ENV, check=True)
        return target.read_bytes()


def layer_check(path, files):
    with tarfile.open(path) as t:
        manifest, = json.load(t.extractfile("manifest.json"))
        layer, = manifest["Layers"]
        found = {}
        with tarfile.open(fileobj=t.extractfile(layer), mode="r|*") as payload:
            for obj in payload:
                if obj.isdir():
                    continue
                name = obj.name.removeprefix("opt/mapsim/")
                require(obj.isreg() and name != obj.name and name not in found, "unexpected layer member")
                found[name] = sha(payload.extractfile(obj).read())
        require(found == {k: sha(v) for k, v in files.items()}, "layer mismatch")
        require(not any(k.startswith("runtime/") or k.endswith((".deb", ".ko", ".so")) for k in found),
                "local runtime entered a public layer")


def locked_export(data, expected, repository):
    """Reproduce a locked Docker save after pulling the same image from Docker Hub."""
    if sha(data) == expected["archiveSha256"]:
        return data
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        member, = [m for m in tar if m.name == "index.json"]
        require(member.isreg() and member.offset_data == member.offset + 512, "unexpected index header")
        raw = tar.extractfile(member).read()
    index = json.loads(raw)
    descriptor, = index["manifests"]
    require(descriptor["digest"] == expected["dockerId"], "unexpected manifest")
    require(json.dumps(index, separators=(",", ":")).encode() == raw, "unexpected index encoding")
    # containerd remembers the distribution source in this outer index only.
    source = descriptor["annotations"].pop("containerd.io/distribution.source.docker.io", None)
    require(source == repository, "unexpected export source")
    body = json.dumps(index, separators=(",", ":")).encode()

    # Preserve Docker's exact tar dialect, including the device fields. Only
    # the index size, header checksum and block padding follow the new body.
    header = bytearray(data[member.offset:member.offset_data])
    header[124:136] = b"%011o\0" % len(body)
    header[148:156] = b" " * 8
    header[148:156] = b"%06o\0 " % sum(header)
    end = member.offset_data + member.size + (-member.size % 512)
    result = data[:member.offset] + header + body + bytes(-len(body) % 512) + data[end:]
    require(sha(result) == expected["archiveSha256"], "unapproved Docker export")
    return result


def image(out, mode, files, executable, identity):
    # Only this dictionary is streamed. No staging directory is sent to Docker.
    ctx = {"payload/" + k: v for k, v in files.items()}
    ctx["Dockerfile"] = (HERE / "Dockerfile").read_bytes()
    payload = archive(ctx, {"payload/" + k for k in executable})
    version = V["imageVersion"] + "-" + mode
    tag = "mapsim:" + version
    args = {"VERSION": version, "MODE": mode, "REVISION": V["revision"],
            "MANIFEST": V["releaseManifest"], "ASSETS": sha(files["assets.json"]), "SOURCE_DATE_EPOCH": "0"}
    if mode == "sigtran":
        args["PEER_SHA"] = sha(files["mapsim-peer"])
    cmd = ["docker", "build", "--target", mode, "--network=none", "--pull=false", "--platform=linux/amd64",
           "--provenance=false", "--load", "--iidfile", str(out / "id.tmp")]
    for k, v in args.items():
        cmd.extend(["--build-arg", k + "=" + v])
    sp.run(cmd + ["-"], input=payload, check=True)
    iid = (out / "id.tmp").read_text().strip()
    (out / "id.tmp").unlink()
    inspect = json.loads(sp.check_output(["docker", "image", "inspect", iid]))[0]
    existing = sp.run(["docker", "image", "inspect", tag, "--format", "{{.Id}}"],
                      stdout=sp.PIPE, stderr=sp.DEVNULL, text=True)
    require(existing.returncode or existing.stdout.strip() == inspect["Id"], "version already exists with different content")
    sp.run(["docker", "tag", iid, tag], check=True)
    path = out / ("mapsim-" + version + ".tar")
    sp.run(["docker", "save", "-o", path, tag], check=True)
    layer_check(path, files)
    lock = json.loads((HERE / "images.lock.json").read_bytes())
    for expected in lock["images"]:
        if (tag, inspect["Id"]) == (expected["tag"], expected["dockerId"]):
            data = path.read_bytes()
            verified = locked_export(data, expected, lock["registry"].removeprefix("docker.io/"))
            if verified != data:
                path.write_bytes(verified)
            break
    record = dict(identity, imageId=inspect["Id"], imageBytes=inspect["Size"], image=tag,
                  archiveSha256=sha(path.read_bytes()), assets=sha(files["assets.json"]),
                  context=sha(payload), controller=sha(files["control"]))
    if mode == "sigtran":
        record.update(peer=sha(files["mapsim-peer"]), peerKit=sha(files["peer-kit.tar"]))
    (out / "image.json").write_bytes(encode(record))
    print(tag, record["imageId"], record["imageBytes"])


def build(root, out, mode):
    m, raw = approved(root)
    out.mkdir(parents=True)
    files = {k: v for k, v in raw.items() if k.startswith("licenses/") or k in ("LICENSE", "AI_DISCLOSURE.md")}
    binary = "mapsim" if mode == "memory" else "mapsim-guest"
    identity = dict(V, lifecycle="mapsim.runtime.v1", mode=mode, buildId=m["files"]["bin/" + binary],
                    guestManifest=None)
    execs = {"control"}
    extra = []
    if mode == "memory":
        files["mapsim"] = raw["bin/mapsim"]
        execs.add("mapsim")
        for name in ("sri-sm.json", "hlr-rules.json"):
            files[name] = raw["examples/" + name]
        names = ["common", "memory"]
        identity["guestVersion"] = None
    else:
        import guest
        extra = guest.prepare(raw, files, execs, identity, compile_go)
        kit = {"ubuntu.json": files["ubuntu.json"], "LICENSE": raw["LICENSE"]}
        for name in ("runtime.py", "guest.py", "fetch.py", "USAGE.txt"):
            p = HERE / name
            require(p.is_file() and not p.is_symlink(), "invalid runtime tool")
            kit[name] = p.read_bytes()
        files["runtime-kit.tar"] = archive(kit, set())
        files["peer-kit.tar"] = peer_kit(raw)
        identity.update(peerContract="mapsim.peer.v1", channelContract="mapsim.channel.v1",
                        externalContract="mapsim.external.v1", peerKit=sha(files["peer-kit.tar"]))
        extra.append(dict(type="application", name="mapsim-sigtran-peer", version=V["imageVersion"]))
        names = ["common", "manager"]
        identity["variant"] = "pinned-runtime"
    files["sbom.cdx.json"] = sbom(m, extra)
    files["NOTICE.txt"] = (b"mapsim distribution wrapper. See LICENSE, AI_DISCLOSURE.md and licenses/.\n"
                           b"Program, Go and module identities are in assets.json and sbom.cdx.json.\n")
    doc = dict(identity=identity, files={p: sha(b) for p, b in files.items()},
               versionString=f'mapsim {V["version"]} {V["revision"]} {V["contract"]}')
    files["assets.json"] = encode(doc)
    files["control"] = compile_go("d1" + mode, sha(files["assets.json"]), names)
    for name in ("assets.json", "sbom.cdx.json"):
        (out / name).write_bytes(files[name])
    if mode == "sigtran":
        path = out / ("mapsim-guest-" + V["guestVersion"] + "-linux-amd64.tar.gz")
        path.write_bytes(gzip.compress(archive(files, execs), compresslevel=6, mtime=0))
        # The entrypoint pins the sealed supervisor. The supervisor independently
        # verifies the Guest and runtime. Keep the entrypoint outside the Guest tar.
        files["mapsim-peer"] = image_peer(files["control"])
        execs.add("mapsim-peer")
        (out / "peer-kit.tar").write_bytes(files["peer-kit.tar"])
    image(out, mode, files, execs, identity)
    (out / "SHA256SUMS").write_text("".join(sha(p.read_bytes()) + "  " + p.name + "\n"
                                            for p in sorted(out.iterdir())))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("memory", "sigtran"))
    parser.add_argument("release", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    build(args.release.resolve(), args.output.resolve(), args.mode)

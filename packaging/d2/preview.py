# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Create a deterministic local preview from explicitly listed public files only.
# SPDX-AI-Date: 2026-12-26

"""Build an internal Linux amd64 test fixture. No runtime, private inputs or site adapter."""
import argparse
import gzip
import hashlib
import io
import json
import os
import runpy
from pathlib import Path
import subprocess as sp
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
GO = "go1.27.5"
STAGE = "D2.9"
IMAGE_VERSION = "0.1.0-r2"
APPROVAL = "77d21699bdd71445664bd4e5a8c0a7467b7116e48dfeef0d405602c0c8e40a1d"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(data):
    return (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()


def asset(path):
    if path.resolve() != path or not path.is_file() or not path.resolve().is_relative_to(ROOT):
        raise ValueError("unexpected file")
    return path.read_bytes()


def qualification(files, tmp, guest, env, compat):
    # Only pinned upstream license records may enter from the D1 tree.
    def read_checked(path, expected):
        if path.resolve() != path or not path.is_file() or not path.resolve().is_relative_to(guest):
            raise ValueError("unexpected D1 asset")
        raw = path.read_bytes()
        if sha(raw) != expected:
            raise ValueError("D1 digest mismatch")
        return raw

    assets = read_checked(guest / "assets.json",
                          "58bf0d69c8e4462e9c032208121de3bb48d2d105beee7355263ddee8d228f82a")
    for path, expected in json.loads(assets)["files"].items():
        if path.startswith("licenses/github.com/"):
            files[path] = read_checked(guest / path, expected)
    build_fixture = runpy.run_path(str(HERE / "fixture.py"))["build"]
    modules = {}
    for label in ("duplex", "multi"):
        script = "test_" + label + ".py"
        data = build_fixture(tmp, multi=label == "multi")
        if sha(data) != runpy.run_path(str(HERE / script))["FIXTURE"]:
            raise ValueError("unexpected fixture build")
        files[label + ".cpio"] = data
        files[script] = asset(HERE / script)
        for name, dep in fixture_modules(files, tmp, env).items():
            if modules.setdefault(name, dep) != dep:
                raise ValueError("fixture dependency mismatch")
    files["cases.py"] = asset(HERE / "cases.py")
    cases = runpy.run_path(str(HERE / "cases.py"))
    plans = {}
    for direction, digest in cases["PINS"].items():
        profile, endpoint = cases["inputs"](direction)
        (tmp / "profile.json").write_bytes(profile)
        (tmp / "endpoint.json").write_bytes(endpoint)
        plan = json.loads(sp.check_output([tmp / "mapsim-peer", "plan", "--profile", tmp / "profile.json",
                                         "--endpoint", tmp / "endpoint.json"], timeout=5))
        if plan["approval"] != digest:
            raise ValueError("unexpected test plan")
        plans[direction] = plan
    files["test_channel.py"] = asset(HERE / "test_channel.py")
    tests = runpy.run_path(str(HERE / "test_channel.py"))
    channel_plans = {}
    for direction, digest in {"duplex": tests["PIN"], **tests["MULTI_PINS"]}.items():
        if direction == "duplex":
            profile, endpoint = files["examples/profile.json"], files["examples/endpoint.json"]
        else:
            profile, endpoint = cases["inputs"](direction)
        (tmp / "profile.json").write_bytes(profile)
        (tmp / "endpoint.json").write_bytes(endpoint)
        plan = json.loads(sp.check_output([tmp / "mapsim-peer", "plan", "--profile", tmp / "profile.json",
                                         "--endpoint", tmp / "endpoint.json", "--peer-mac", tests["MAC"]], timeout=5))
        if plan["approval"] != digest:
            raise ValueError("unexpected channel test identity")
        channel_plans[direction] = plan
    for name in ("pair.py", "guest_pair.py", "test_pair.py"):
        files[name] = asset(HERE / name)
    pair = runpy.run_path(str(HERE / "pair.py"))
    files["transport.cpio"] = build_fixture(tmp, transport=True)
    if sha(files["transport.cpio"]) != pair["TRANSPORT"]:
        raise ValueError("unexpected transport overlay")
    for label, source in (("duplex", "peer.go"), ("multi", "multi.go")):
        name = "pair-" + label
        flags = ["-mod=readonly", "-tags=d1init"]
        sources = ["endpoint.go", source]
        cwd = HERE / "testdata"
        sp.run(["go", "vet", *flags, *sources], cwd=cwd, env=env, check=True)
        sp.run(["go", "build", *flags, "-trimpath", "-buildvcs=false", "-ldflags",
                "-s -w -buildid= -X main.kind=" + label, "-o", tmp / name, *sources],
               cwd=cwd, env=env, check=True)
        files[name] = (tmp / name).read_bytes()
        if sha(files[name]) != pair["PEERS"][label]:
            raise ValueError("unexpected peer executable")
        deps = fixture_modules(files, tmp, env, name)
        if any(modules.get(k) != v for k, v in deps.items()):
            raise ValueError("unlisted peer dependency")
    worker = tmp / "guest-worker"
    sp.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w",
            "-o", worker, "./packaging/d2/worker"], env=env, cwd=ROOT, check=True)
    files["guest-worker"] = worker.read_bytes()
    engines = ["python", "native"]
    limits = None
    if compat:
        # This library only implements the resource query. Pin the produced
        # bytes independently in the controller and the static peer worker.
        src = HERE / "compat/limits.c"
        files["compat/limits.c"] = asset(src)
        lib = tmp / "limits.so"
        cmd = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
               "-nostartfiles", "-fno-ident", "-Wl,--build-id=none,-z,relro,-z,now,-z,noexecstack,-z,defs",
               "-o", lib, src]
        sp.run(cmd, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, cwd=tmp, check=True)
        files["limits.so"] = lib.read_bytes()
        limits = sha(files["limits.so"])
        if limits != runpy.run_path(str(HERE / "guest_pair.py"))["LIMITS"]:
            raise ValueError("unexpected compatibility build, use the reviewed toolchain")
        engines.append("compat")
    provider = dict(engines=engines, worker=sha(files["guest-worker"]), compatibility=limits,
                    schema=pair["SCHEMA"], peers=pair["PEERS"], transport=pair["TRANSPORT"],
                    modes=["split", "guest"], placement=["local", "ssh"])
    return dict(provider=provider, channelPlans=channel_plans, fixtureDigest=sha(files["duplex.cpio"]),
                multiFixtureDigest=sha(files["multi.cpio"]), multiPlans=plans, modules=modules)


def fixture_modules(files, tmp, env, binary="test-init"):
    build = sp.check_output(["go", "version", "-m", tmp / binary], text=True, env=env, cwd=ROOT)
    modules = {}
    for line in build.splitlines():
        parts = line.split()
        if parts and parts[0] == "dep":
            _, name, version, checksum = parts
            if "licenses/" + name + "/LICENSE" not in files:
                raise ValueError("missing license for " + name)
            modules[name] = dict(version=version, checksum=checksum)
    if modules.get("github.com/skill215/mapkit", {}).get("version") != "v0.4.0":
        raise ValueError("wrong fixture dependency")
    return modules


def bundle(tmp, guest, compat=False, peer_only=False):
    env = dict(os.environ, GOFLAGS="", GOEXPERIMENT="", GOENV="off", GOWORK="off", GOTOOLCHAIN="local",
               GOOS="linux", GOARCH="amd64", GOAMD64="v1", CGO_ENABLED="0", GOPROXY="off", GONOPROXY="none")
    info = json.loads(sp.check_output(["go", "env", "-json", "GOVERSION", "GOROOT"], cwd=ROOT, env=env))
    if info["GOVERSION"] != GO:
        raise ValueError("expected " + GO)
    exe = tmp / "mapsim-peer"
    sp.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w",
            "-o", exe, "./packaging/d2"], env=env, cwd=ROOT, check=True)
    files = {name: asset(ROOT / name) for name in (
        "LICENSE", "AI_DISCLOSURE.md", "examples/hlr-rules.json",
        "examples/gmsc-sri.json", "examples/ipsp-hlr-cs.json")}
    files["licenses/go/LICENSE"] = (Path(info["GOROOT"]) / "LICENSE").read_bytes()
    for name in ("README.md", "test_peer.py", "deploy.py", "channel.md", "external.py",
                 "external.md", "test_external.py", "pair.md", "full-guest.md"):
        files[name] = asset(HERE / name)
    files["release.md"] = asset(HERE.parent / "d1" / "integrated.md").replace(b"](../d2/", b"](")
    endpoint = json.loads(files["examples/ipsp-hlr-cs.json"])
    endpoint.update(local="10.97.0.1:2905", remote="10.97.0.2:2905")
    ep, profile = tmp / "endpoint.json", tmp / "profile.json"
    ep.write_bytes(encode(endpoint))
    profile.write_bytes(asset(ROOT / "internal/sim/default.json"))
    plan = json.loads(sp.check_output([exe, "plan", "--endpoint", ep, "--profile", profile], timeout=5))
    if plan["approval"] != APPROVAL:
        raise ValueError("unexpected synthetic plan")
    files["examples/endpoint.json"] = ep.read_bytes()
    files["examples/profile.json"] = profile.read_bytes()
    files["mapsim-peer"] = exe.read_bytes()
    extra = qualification(files, tmp, guest.resolve(), env, compat) if guest else {}
    if not peer_only:
        example = runpy.run_path(str(HERE / "test_external.py"))["example"]
        cases = runpy.run_path(str(HERE / "cases.py"))
        adapter = runpy.run_path(str(HERE / "external.py"))
        if sha(files["mapsim-peer"]) != adapter["TOOL_SHA"]:
            raise ValueError("unexpected external controller")
        for direction in ("outbound", "inbound"):
            for name, content in example(cases, direction).items():
                files["examples/external/" + direction + "/" + name] = content
        extra["external"] = dict(schema=adapter["SCHEMA"], digest=sha(files["external.py"]),
                                 procedures=sorted(adapter["PROCEDURES"]))
    files["manifest.json"] = encode(dict(
        stage=STAGE, imageVersion=IMAGE_VERSION, role="qualification" if guest else "controller",
        contract=plan["plan"]["contract"], status="qualification-only", platform="linux-amd64", go=GO, guest="1.0.0", mapsim="v0.1.0",
        mapkit="v0.4.0", example=plan, toolDigest=sha(files["mapsim-peer"]), **extra))
    if peer_only:
        keep = {"guest-worker", "limits.so", "compat/limits.c", "duplex.cpio", "multi.cpio",
                "LICENSE", "AI_DISCLOSURE.md", "full-guest.md", "manifest.json"}
        files = {n: data for n, data in files.items() if n in keep or n.startswith("licenses/")}
        manifest = json.loads(files["manifest.json"])
        for key in ("example", "channelPlans", "multiPlans", "toolDigest"):
            del manifest[key]
        manifest["role"] = "fixed-guest-peer"
        manifest["provider"] = {k: extra["provider"][k] for k in
                                ("schema", "worker", "compatibility")}
        manifest["provider"]["engines"] = ["native", "compat"] if compat else ["native"]
        files["manifest.json"] = encode(manifest)
    files["SHA256SUMS"] = "".join(f"{sha(data)}  {name}\n" for name, data in sorted(files.items())).encode()
    with (tmp / "preview").open("wb") as f, gzip.GzipFile(filename="", fileobj=f, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w|", format=tarfile.USTAR_FORMAT) as tar:
            for name, data in sorted(files.items()):
                entry = tarfile.TarInfo(name)
                entry.mode = 0o755 if name in ("mapsim-peer", "pair-duplex", "pair-multi", "guest-worker") else 0o644
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(data))
    return (tmp / "preview").read_bytes()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    cli.add_argument("--qualification-guest", type=Path, help="include isolated channel and protocol tests plus pinned licenses")
    cli.add_argument("--with-compat", action="store_true",
                     help="add pinned Linux amd64 limits reader and source to the qualification bundle")
    cli.add_argument("--peer-only", action="store_true",
                     help="only the second host static worker, synthetic overlays, manifests and notices")
    args = cli.parse_args()
    if (args.with_compat or args.peer_only) and not args.qualification_guest:
        cli.error("--with-compat and --peer-only require --qualification-guest")
    with tempfile.TemporaryDirectory() as work:
        result = bundle(Path(work), args.qualification_guest, args.with_compat, args.peer_only)
    with args.output.open("xb") as out:
        out.write(result)
    print(sha(result), args.output.name, sep="  ")

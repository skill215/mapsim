# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Build a versioned, source-independent Linux archive with third-party notices.
# SPDX-AI-Date: 2026-12-25

"""Run from a clean checkout. The output directory must be new."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT / "VERSION").read_text().strip()
NAME = f"mapsim-{VERSION}-linux-amd64"
BINS = {
    "mapsim": ("./cmd/mapsim", "mapkit_sctp"),
    "mapsim-guest": ("./cmd/mapsim", "mapkit_sctp,mapsim_guest_lab"),
}
SCRIPTS = (
    "memory_lab.py", "ta_memory.py", "test-lookup-memory.py", "test-delivery-memory.py",
    "test-waiting-memory.py", "verify-install.py",
)


def run(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def put(path, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, target)


def build(home, revision):
    go = run("go", "env", "GOVERSION")
    if go != "go" + (ROOT / ".go-version").read_text().strip():
        raise SystemExit("use the exact Go version in .go-version")
    run("go", "mod", "verify")
    deps = {}
    for name, (pkg, tags) in BINS.items():
        flags = ["-mod=readonly", "-trimpath", "-buildvcs=false", "-tags=" + tags]
        ld = "-s -w"
        if pkg == "./cmd/mapsim":
            ld += f" -X main.version={VERSION} -X main.revision={revision}"
        exe = home / "bin" / name
        run("go", "build", *flags, "-ldflags", ld, "-o", exe, pkg)
        for line in run("go", "version", "-m", exe).splitlines():
            fields = line.split()
            if fields[:1] == ["=>"]:
                raise SystemExit("local dependency replacement")
            if fields[:1] == ["dep"]:
                _, module, version, checksum = fields
                deps[module] = dict(version=version, checksum=checksum)
    if deps["github.com/skill215/mapkit"]["version"] != "v0.4.0":
        raise SystemExit("unexpected mapkit version")
    notices = home / "licenses"
    put(Path(run("go", "env", "GOROOT")) / "LICENSE", notices / "go/LICENSE")
    for module in sorted(deps):
        dep = json.loads(run("go", "list", "-mod=readonly", "-m", "-json", module))
        if "Replace" in dep or dep["Version"] != deps[module]["version"] or dep["Sum"] != deps[module]["checksum"]:
            raise SystemExit(f"dependency mismatch for {module}")
        folder = Path(dep["Dir"])
        for name in ("LICENSE", "NOTICE", "GO_LICENSE"):
            if name == "LICENSE" or (folder / name).is_file():
                put(folder / name, notices / module / name)
    for name in ("LICENSE", "AI_DISCLOSURE.md", "VERSION"):
        put(ROOT / name, home / name)
    put(ROOT / "docs/distribution.md", home / "README.md")
    for rel in run("git", "ls-files", "--", "examples/*.json").splitlines():
        src = ROOT / rel
        if src.parent != ROOT / "examples" or src.is_symlink():
            raise SystemExit("unexpected example path")
        json.loads(src.read_bytes())
        put(src, home / "examples" / src.name)
    for name in SCRIPTS:
        src = ROOT / "scripts" / name
        compile(src.read_bytes(), name, "exec")
        put(src, home / "scripts" / name)
    manifest = dict(schema="mapsim.release.v1", version=VERSION, revision=revision,
                    platform="linux-amd64", go=go, cgo=False, dependencies=deps,
                    contract="mapsim.ta.v1", api="/sim/v1", profile="JSON matching examples/",
                    features=["memory", "isolated-sigtran", "guest-only-listener"],
                    buildTags={k: v.split(",") if v else [] for k, (_, v) in BINS.items()},
                    files={str(p.relative_to(home)): sha(p) for p in sorted(home.rglob("*")) if p.is_file()})
    (home / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", VERSION):
        raise SystemExit("expected a stable version")
    if run("git", "status", "--porcelain", "--untracked-files=all"):
        raise SystemExit("use a clean checkout")
    revision = run("git", "rev-parse", "HEAD")
    os.environ.update(GOWORK="off", GOTOOLCHAIN="local", GOENV="off", GOFLAGS="",
                      GOOS="linux", GOARCH="amd64", GOAMD64="v1", CGO_ENABLED="0", GOEXPERIMENT="")
    args.output.mkdir(parents=True)
    archive = args.output / (NAME + ".tar.gz")
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / NAME
        home.mkdir()
        build(home, revision)
        # Canonical names, order, ownership, permissions and timestamps.
        with tempfile.TemporaryFile() as stream:
            with tarfile.open(fileobj=stream, mode="w", format=tarfile.GNU_FORMAT) as tar:
                for p in [home, *sorted(home.rglob("*"))]:
                    info = tar.gettarinfo(str(p), str(p.relative_to(home.parent)))
                    info.uid = info.gid = info.mtime = 0
                    info.uname = info.gname = ""
                    info.mode = 0o755 if p.is_dir() or p.parent == home / "bin" else 0o644
                    if p.is_dir():
                        tar.addfile(info)
                    else:
                        with p.open("rb") as data:
                            tar.addfile(info, data)
            stream.seek(0)
            with archive.open("xb") as out:
                subprocess.run(["gzip", "-n", "-9"], stdin=stream, stdout=out, check=True)
        public = args.output / (NAME + ".manifest.json")
        put(home / "manifest.json", public)
        (args.output / "SHA256SUMS").write_text("".join(
            f"{sha(p)}  {p.name}\n" for p in (archive, public)))
    print(NAME, revision, sha(archive))


if __name__ == "__main__":
    main()

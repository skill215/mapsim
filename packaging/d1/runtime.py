# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Offline Ubuntu runtime assembly. Extract pinned data only, never install packages or invoke maintainer scripts.
# SPDX-AI-Date: 2026-12-25

"""Run beside guest.py and ubuntu.json using Python 3.14, dpkg-deb, readelf."""
import argparse
from pathlib import Path
import json
import re
import subprocess
import tarfile
import tempfile

from guest import cpio, encode, sha, HERE


def require(ok, message):
    if not ok:
        raise ValueError(message)


def extract(path, package, version):
    require(path.is_file() and not path.is_symlink() and sha(path.read_bytes()) == version["sha256"],
            "missing or unapproved dependency " + path.name)
    with subprocess.Popen(["dpkg-deb", "--fsys-tarfile", path], stdout=subprocess.PIPE) as process:
        with tarfile.open(fileobj=process.stdout, mode="r|") as tar:
            for member in tar:
                if not member.isreg():
                    continue
                name = member.name.removeprefix("./")
                base = Path(name).name
                if (base in ("qemu-system-x86_64", "qemu-system-x86_64-microvm", "busybox", "bios-256k.bin",
                             "linuxboot_dma.bin", "linuxboot.bin", "kvmvapic.bin", "multiboot.bin", "copyright")
                    or name.startswith("boot/vmlinuz-")
                    or base.endswith((".ko.zst", ".ko.xz", ".ko"))
                    or (name.startswith(("usr/lib/x86_64-linux-gnu/", "lib/x86_64-linux-gnu/"))
                        and ".so" in base)):
                    yield name, tar.extractfile(member).read()
        require(process.wait() == 0, "package extraction failed " + package)


def module(data, path, kernel):
    if path.endswith(".zst"):
        from compression import zstd
        data = zstd.decompress(data)
    elif path.endswith(".xz"):
        import lzma
        data = lzma.decompress(data)
    vermagic = re.search(rb"\x00vermagic=([^ \0]+)", data)
    require(vermagic and vermagic[1].decode() == kernel, "module ABI mismatch " + path)
    dep = re.search(rb"\x00depends=([^\0]+)", data)
    return data, dep[1].decode().split(",") if dep else []


def stage(directory, lock):
    kernel = lock["kernel"]
    providers, modules, libs, notices = {}, {}, {}, {}
    files, drivers, used, loaded = {}, {}, set(), []
    for package, meta in lock["packages"].items():
        archive = directory / Path(meta["url"]).name
        for name, data in extract(archive, package, meta):
            base = Path(name).name
            if base == "copyright" and name.startswith("usr/share/doc/"):
                notices[package] = data
            elif base == "busybox" and package == "busybox-static":
                drivers["busybox"] = data
                used.add(package)
            elif name == "boot/vmlinuz-" + kernel:
                files["kernel"] = data
                used.add(package)
            elif base == "qemu-system-x86_64" and package == "qemu-system-x86":
                files["qemu"] = data
                used.add(package)
            elif base == "bios-256k.bin" and package == "seabios":
                files["bios"] = data
                used.add(package)
            elif base in ("linuxboot_dma.bin", "linuxboot.bin", "kvmvapic.bin", "multiboot.bin"):
                files["firmware/" + base] = data
                used.add(package)
            elif ".ko" in base and "/modules/" + kernel + "/kernel/" in name:
                modules[base.split(".ko")[0].replace("-", "_")] = (name, data, package)
            elif ".so" in base and data.startswith(b"\x7fELF"):
                libs[base] = data, package
    for key in ("kernel", "bios", "qemu", "firmware/linuxboot_dma.bin"):
        require(key in files, "missing " + key)
    require("busybox" in drivers and files["kernel"][514:518] == b"HdrS", "kernel or busybox missing")

    def include(name):
        name = name.replace("-", "_")
        if name in loaded:
            return
        require(name in modules, "required kernel module missing " + name)
        path, data, owner = modules[name]
        data, deps = module(data, path, kernel)
        for dep in deps:
            include(dep)
        used.add(owner)
        drivers[name + ".ko"] = data
        loaded.append(name)

    include("sctp")
    if "e1000" in modules:
        include("e1000")
    drivers["modules"] = (" ".join(n + ".ko" for n in loaded) + "\n").encode()
    files["drivers.cpio"] = cpio(drivers, executables=["busybox"])
    files["drivers.json"] = encode({n: sha(data) for n, data in drivers.items()})
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "object"

        def elf(data):
            path.write_bytes(data)
            info = subprocess.check_output(["readelf", "-dW", path], env={"PATH": "/usr/bin", "LC_ALL": "C"}, text=True)
            return re.findall(r"\(NEEDED\).+?\[(.*?)\]", info), re.findall(r"\(SONAME\).+?\[(.*?)\]", info)

        for base, (data, owner) in libs.items():
            needed, aliases = elf(data)
            for alias in aliases or [base]:
                require(re.fullmatch(r"[A-Za-z0-9_+.-]+", alias), "bad SONAME")
                if alias not in providers or alias == base:
                    providers[alias] = data, owner, needed
        require(not elf(drivers["busybox"])[0], "busybox must be static")
        todo = elf(files["qemu"])[0] + ["ld-linux-x86-64.so.2"]
        while todo:
            alias = todo.pop()
            if "lib/" + alias in files:
                continue
            require(alias in providers, "missing library " + alias)
            data, owner, needed = providers[alias]
            used.add(owner)
            files["lib/" + alias] = data
            todo.extend(needed)
    components = []
    for name in sorted(used):
        p = lock["packages"][name]
        components.append({"type": "library" if name.startswith(("lib", "zlib")) else "application",
                           "name": name, "version": p["version"],
                           "externalReferences": [{"type": "distribution", "url": p["url"],
                                                   "hashes": [{"alg": "SHA-256", "content": p["sha256"]}]}]})
        if name in notices:
            files["notices/" + name + ".txt"] = notices[name]
    files["review.json"] = encode({"missingCopyright": sorted(used - notices.keys()),
                                   "sourceReview": "required before redistribution"})
    return files, components


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("debs", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    raw = (HERE / "ubuntu.json").read_bytes()
    lock = json.loads(raw)
    files, components = stage(args.debs, lock)
    meta = encode(dict(schema="mapsim.tcg.v1", kernel=lock["kernel"], sources=sha(raw),
                       files={k: sha(b) for k, b in files.items()}, packages=components))
    if sha(meta) != "39b9bb58cc6a1a54340fe1c668ace9341c2e0a74d1f13df0f3b79a2c476373f4":
        raise ValueError("runtime does not match the qualified manifest")
    args.output.mkdir(parents=True)
    args.output.chmod(0o755)
    for name, data in files.items():
        p = args.output / name
        p.parent.mkdir(exist_ok=True)
        p.parent.chmod(0o755)
        p.write_bytes(data)
        p.chmod(0o755 if name in ("qemu", "lib/ld-linux-x86-64.so.2") else 0o644)
    (args.output / "runtime.json").write_bytes(meta)
    (args.output / "runtime.json").chmod(0o644)
    print(sha(meta), "runtime.json")


if __name__ == "__main__":
    main()

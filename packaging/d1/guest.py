# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Deterministic core initramfs and optional verified, separately licensed QEMU runtime.
# SPDX-AI-Date: 2026-12-25

import hashlib
import json
from pathlib import Path
import stat

HERE = Path(__file__).resolve().parent


def sha(b):
    return hashlib.sha256(b).hexdigest()


def encode(o):
    return (json.dumps(o, sort_keys=True, indent=2) + "\n").encode()


def cpio(entries, directories=(), executables=()):
    """SVR4 newc with deterministic ownership, order and padding."""
    result = bytearray()

    def pad(alignment):
        result.extend(bytes(-len(result) % alignment))

    def record(index, name, mode, data, dev=(0, 0)):
        bits = [index, mode, 0, 0, 1, 0, len(data), 0, 0, *dev, len(name) + 1, 0]
        result.extend(("070701" + "".join("%08x" % x for x in bits) + name + "\0").encode("ascii"))
        pad(4)
        result.extend(data)
        pad(4)

    for index, name in enumerate(directories, 1):
        record(index, name, stat.S_IFDIR | 0o755, b"")
    if "dev" in directories:
        record(90, "dev/console", stat.S_IFCHR | 0o600, b"", (5, 1))
    for index, (name, data) in enumerate(sorted(entries.items()), 100):
        record(index, name, stat.S_IFREG | (0o755 if name in executables else 0o644), data)
    record(0, "TRAILER!!!", 0, b"")
    pad(512)
    return bytes(result)


def prepare(raw, files, execs, identity, compile_go):
    deps_lock = (HERE / "ubuntu.json").read_bytes()
    lock = json.loads(deps_lock)
    identity.update(kernel=lock["kernel"], sources=sha(deps_lock), runtimeManifest="39b9bb58cc6a1a54340fe1c668ace9341c2e0a74d1f13df0f3b79a2c476373f4")
    files["ubuntu.json"] = deps_lock
    core = {"mapsim-guest": raw["bin/mapsim-guest"]}
    for p in ("sigtran-gmsc.json", "sigtran-hlr.json", "sri-sm.json", "hlr-rules.json"):
        core[p] = raw["examples/" + p]
    pair = json.loads(raw["examples/ipsp-hlr-cs.json"])
    pair.update(local="10.97.0.1:2905", remote="10.97.0.2:2905")
    core["pair.json"] = encode(pair)
    identity["endpointDigest"] = sha(core["pair.json"])
    identity["endpoints"] = {k: sha(v) for k, v in core.items() if k.startswith("sigtran-")}
    core["manifest"] = encode(dict(files={k: sha(v) for k, v in core.items()},
                                  version="mapsim {version} {revision} {contract}".format(**identity)))
    core["init"] = compile_go("d1init", sha(core["manifest"]), ["common", "guestinit", "peer"])
    files["core.cpio"] = cpio(core, ["dev", "proc", "sys", "tmp", "bin"], ["init", "mapsim-guest"])
    files["core.json"] = encode({k: sha(v) for k, v in core.items()})
    return []

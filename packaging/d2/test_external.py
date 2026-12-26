# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Generic single-peer declaration, admission and isolated association qualification.
# SPDX-AI-Date: 2026-12-26

"""Run against the installed preview only. No network or site input."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import runpy
import select
import socket
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
MAC = "52:54:00:00:01:02"
KIT = HERE
IMAGE = None


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def example(cases, direction):
    """Only fixed synthetic examples. Keep the counterparty's own service and SCCP perspective."""
    outgoing = direction == "outbound"
    profile, endpoint = cases["inputs"](direction)
    other = json.loads(cases["inputs"]("inbound" if outgoing else "outbound")[1])
    peer = dict(schema="mapsim.external.v1", local="10.97.0.2:2905", remote="10.97.0.1:2905",
                localMAC=MAC, remoteMAC="52:54:00:00:01:01", role="ipsp", mode="dial",
                aspUp="remote", aspActive="remote", activationRC=0,
                outboundData=dict(na=8), inboundData=dict(na=8, rc=0), bindings=[])
    for row in other["bindings"]:
        # The second station uses PC 11. The local examples use PC 22.
        row["inbound"].update(opc=22, dpc=11)
        row["outbound"].update(opc=11, dpc=22)
        grant = {k: row[k] for k in ("id", "localService", "remotePeer", "inbound", "outbound")}
        grant.update(originate=[], receive=[])
        grant["receive" if outgoing else "originate"].append(cases["CASES"][row["id"]][0])
        peer["bindings"].append(grant)
    return {"profile.json": profile, "endpoint.json": endpoint, "peer.json": cases["encode"](peer)}


def command(work, action="plan", approval=None, guest=None):
    cmd = [sys.executable, "-IB", KIT / "external.py", action, "--profile", work / "profile.json",
           "--endpoint", work / "endpoint.json", "--peer", work / "peer.json", "--peer-mac", MAC,
           "--channel-dir", work / "line"]
    if approval is not None:
        cmd.extend(["--approved", approval])
    if IMAGE:
        cmd.extend(["--image", IMAGE])
    if guest:
        cmd.extend(["--runtime", guest / "runtime"] if IMAGE else ["--guest", guest])
    return cmd


def run(cmd, reason=None):
    result = sp.run(cmd, capture_output=True, timeout=100)
    return output(result.returncode, result.stdout, result.stderr, reason)


def output(code, raw, err, reason=None):
    private = (b"10.97.", b"99900003", b"52:54:", b"station-a", b"gmsc-a")
    require(not err and all(s not in raw for s in private), "unexpected diagnostics")
    obj = json.loads(raw)
    if reason:
        require(code == 1 and obj == dict(schema="mapsim.external.v1", state="rejected", reason=reason), (reason, obj))
    else:
        require(code == 0, obj)
    return obj


def prepare(work, direction):
    folder = (KIT / "examples" if IMAGE else HERE / "examples/external") / direction
    for name in ("profile.json", "endpoint.json", "peer.json"):
        (work / name).write_bytes((folder / name).read_bytes())
    record = run(command(work))
    require(record["state"] == "planned" and "controllerDigest" not in record and record["checks"] == 7, record)
    digest = record["digest"]
    verified = run(command(work, "verify", digest))
    require(verified["state"] == "verified" and verified["digest"] == digest, "approval")
    return digest


def runtime(work, guest, direction, case):
    tests = runpy.run_path(str(HERE / "test_channel.py"))
    pin = prepare(work, direction)
    if case == "timeout":
        ep = work / "endpoint.json"
        ep.write_text(json.dumps(dict(json.loads(ep.read_bytes()), setupTimeoutMs=750)))
        pin = run(command(work))["digest"]
    channel = work / "line"
    channel.mkdir(mode=0o700)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(channel / "peer.sock"))
        os.chmod(channel / "peer.sock", 0o600)
        listener.listen(1)
        if case == "grant":
            peer = work / "peer.json"
            obj = json.loads(peer.read_bytes())
            row = obj["bindings"][0]
            row["originate"], row["receive"] = row["receive"], []
            peer.write_text(json.dumps(obj))
            pin = run(command(work))["digest"]
            run(command(work, "probe", pin, guest), "grant[0]")
            require(not select.select([listener], [], [], 0)[0], "opened before capability check")
            return dict(rejected=case, opened=False)
        with sp.Popen(command(work, "probe", pin, guest), stdout=sp.PIPE, stderr=sp.PIPE) as proc:
            if proc.stdout in select.select([proc.stdout, listener], [], [], 90)[0]:
                raise ValueError(proc.communicate())
            listener.settimeout(2)
            wire, _ = listener.accept()
            if case == "timeout":
                with wire:
                    out, err = proc.communicate(timeout=45)
                    return output(proc.returncode, out, err, "activation_timeout")
            if case == "eof":
                wire.close()
                out, err = proc.communicate(timeout=50)
                return output(proc.returncode, out, err, "channel_lost")
            fixture = (HERE / "multi.cpio").read_bytes()
            multi = tests["multi"]
            require(hashlib.sha256(fixture).hexdigest() == multi["FIXTURE"], "fixture")
            with tests["standard"](guest, work, wire, direction, fixture) as other:
                require(other.read("booted")["role"] == "peer", "peer identity")
                other.write("connect")
                require(other.read("connected")["round"] == 1, "activation")
                out, err = proc.communicate(timeout=70)
                obj = output(proc.returncode, out, err)
                require(obj["state"] == "association_checked" and obj["preflights"] == 7
                        and obj["generation"] > 0 and obj["cleanup"] == "reaped"
                        and obj["controllerDigest"] == tests["MULTI_PINS"][direction], obj)
                other.write("stop")
                other.read("stopped")
                require(other.proc.wait(timeout=15) == 0, "peer cleanup")
                return dict(direction=direction, preflights=7, cleanup="reaped", received=obj["received"],
                            transmitted=obj["transmitted"])


def offline(work):
    pin = prepare(work, "outbound")
    path = work / "peer.json"
    original = path.read_bytes()
    obj = json.loads(original)
    checks = [
        ("local", "10.97.0.1:2905", "peer.local"),
        ("remote", "10.97.0.1:8411", "peer.remote"),
        ("localMAC", "52:54:00:00:01:01", "peer.localMAC"),
        ("mode", "listen", "peer.mode"),
        ("role", "asp", "peer.role"),
        ("aspUp", "local", "peer.aspUp"),
        ("aspActive", "local", "peer.aspActive"),
        ("outboundData", {"na": 8, "rc": 0}, "peer.outboundData"),
        ("inboundData", {"na": 8}, "peer.inboundData"),
        ("inboundData", {"na": 8, "rc": False}, "peer.inboundData"),
        ("outboundData", {"na": 9}, "peer.outboundData"),
        ("activationRC", False, "peer.activationRC"),
        ("bindings", [], "binding_count"),
        ("unknown", "value", "peer_fields"),
        ("bindings.6.id", "query", "binding[6].id"),
        ("bindings.0.localService", "other", "binding[0].localService"),
        ("bindings.0.inbound.opc", 11, "binding[0].inbound"),
        ("bindings.0.outbound.dpc", 11, "binding[0].outbound"),
        ("bindings.0.inbound.ni", 0, "binding[0].inbound"),
        ("bindings.0.inbound.called.ssn", 8, "binding[0].inbound"),
        ("bindings.0.inbound.called.globalTitle.Digits", "99900003", "binding[0].inbound"),
        ("bindings.0.inbound.calling.routeOnGT", 1, "binding[0].inbound"),
        ("bindings.0.receive", ["sri-sm", "sri-sm"], "binding[0].receive"),
        ("bindings.0.receive", ["other"], "binding[0].receive"),
        ("bindings.0.receive", [], "binding[0].procedures"),
    ]
    for field, value, reason in checks:
        changed = copy.deepcopy(obj)
        row = changed
        *keys, last = field.split(".")
        for key in keys:
            row = row[int(key) if key.isdecimal() else key]
        row[last] = value
        path.write_text(json.dumps(changed))
        run(command(work), reason)
    for raw, reason in ((b'{"schema":"a","schema":"b"}', "duplicate_field"),
                        (b'{"x":null}', "null_field"), (b'{"x":1.0}', "number_type"),
                        (b'{"x":', "input_or_runtime"), (b" " * 262145, "input_size")):
        path.write_bytes(raw)
        run(command(work), reason)
    path.write_bytes(original)
    for name in ("profile.json", "endpoint.json", "peer.json"):
        p = work / name
        data = p.read_bytes()
        p.write_bytes(data + b"\n")
        run(command(work, "verify", pin), "approval_mismatch")
        p.write_bytes(data)
    cmd = command(work, "verify", pin)
    cmd[cmd.index("--channel-dir") + 1] = work / "second"
    run(cmd, "approval_mismatch")
    run(command(work, "probe", "0" * 64, work / "unused"), "approval_mismatch")
    for option in ("--peer-mac", "--extra"):
        invalid = sp.run([*command(work), option, "station-a"], capture_output=True, timeout=5)
        require(invalid.returncode == 2 and not invalid.stderr and b"station-a" not in invalid.stdout
                and json.loads(invalid.stdout)["reason"] == "arguments", "argument rejection")
    require(not (work / "line").exists(), "offline side effect")
    return dict(offlineRejected=len(checks) + 12, state="passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("guest", type=Path, nargs="?")
    parser.add_argument("--offline", action="store_true", help="only declaration and approval tests")
    parser.add_argument("--kit", type=Path, help="verified, extracted SIGTRAN peer-kit")
    parser.add_argument("--image", help="full SIGTRAN image ID")
    args = parser.parse_args()
    if bool(args.image) != bool(args.kit) or (args.image and args.offline):
        parser.error("use --image and --kit together for Guest checks")
    if args.offline == bool(args.guest):
        parser.error("select --offline or supply the Guest directory")
    if args.guest and not (HERE / "test_channel.py").is_file():
        parser.error("Guest tests require the qualification bundle")
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(offline(Path(tmp))), flush=True)
    if args.offline:
        raise SystemExit(0)
    if args.image:
        KIT, IMAGE = args.kit.resolve(), args.image
        for name in ("deploy.py", "external.py"):
            require((KIT / name).read_bytes() == (HERE / name).read_bytes(), "kit helper mismatch")
        require(not (KIT / "mapsim-peer").exists(), "native tool in image kit")
    for direction, case in (("outbound", "grant"), ("outbound", "eof"), ("outbound", "timeout"),
                            ("outbound", "ready"), ("inbound", "ready")):
        with tempfile.TemporaryDirectory() as tmp:
            print(json.dumps(runtime(Path(tmp), args.guest.resolve(), direction, case)), flush=True)

# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Generic single-peer declaration, admission and isolated association qualification.
# SPDX-AI-Date: 2026-12-26

"""Compare two independent declarations. Optionally check one approved, quiet IPSP circuit."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import stat
import subprocess
import time

HERE = Path(__file__).resolve().parent
TOOL = HERE / "mapsim-peer"
TOOL_SHA = "e9f51c9a9f5ef22e31ea50f392897b2be6d6cd8d8b5941bec75e31867f9196c5"
SCHEMA = "mapsim.external.v1"
PROCEDURES = {"sri-sm", "mt-forward-sm", "mo-forward-sm", "send-imsi-v2",
              "report-sm-delivery-status", "ready-for-sm", "alert-sc"}


class Rejected(Exception):
    """Only fixed field names, indices and reason codes may cross the CLI boundary."""


def check(condition, code):
    if not condition:
        raise Rejected(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        check(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "input_type")
        raw = stream.read(limit + 1)
        check(0 < len(raw) <= limit, "input_size")
        return raw


def decode(raw):
    def unique(items):
        obj = dict(items)
        check(len(obj) == len(items), "duplicate_field")
        return obj

    def invalid(_):
        raise Rejected("number_type")

    def validate(value):
        check(value is not None, "null_field")
        if isinstance(value, dict):
            for item in value.values():
                validate(item)
        elif isinstance(value, list):
            for item in value:
                validate(item)

    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_float=invalid, parse_constant=invalid)
    check(isinstance(obj, dict), "object_required")
    validate(obj)
    return obj


def same(actual, expected, field):
    # Python's native equality treats False as the integer 0.
    check(type(actual) is type(expected), field)
    if isinstance(expected, dict):
        check(actual.keys() == expected.keys(), field)
        for key in expected:
            same(actual[key], expected[key], field)
    elif isinstance(expected, list):
        check(len(actual) == len(expected), field)
        for left, right in zip(actual, expected):
            same(left, right, field)
    else:
        check(actual == expected, field)


def compare(peer, endpoint, channel):
    expected = dict(schema=SCHEMA, local=endpoint["remote"], remote=endpoint["local"],
                    localMAC=channel["peerMAC"], remoteMAC=channel["guestMAC"],
                    role="ipsp", mode="dial", aspUp="remote", aspActive="remote",
                    activationRC=0, outboundData={"na": 8}, inboundData={"na": 8, "rc": 0})
    check(peer.keys() == expected.keys() | {"bindings"}, "peer_fields")
    for name, value in expected.items():
        same(peer[name], value, "peer." + name)
    local = {b["id"]: b for b in endpoint["bindings"]}
    rows = peer["bindings"]
    check(type(rows) is list and len(rows) == len(local) == len(endpoint["bindings"]), "binding_count")
    demands = []
    for i, row in enumerate(rows):
        prefix = f"binding[{i}]."
        check(isinstance(row, dict) and row.keys() == {
            "id", "localService", "remotePeer", "outbound", "inbound", "originate", "receive"}, prefix + "fields")
        key = row["id"]
        check(isinstance(key, str) and key and key in local, prefix + "id")
        binding = local.pop(key)
        for their, our in (("localService", "remotePeer"), ("remotePeer", "localService"),
                           ("inbound", "outbound"), ("outbound", "inbound")):
            same(row[their], binding[our], prefix + their)
        check(row["originate"] or row["receive"], prefix + "procedures")
        for field, direction in (("originate", "inbound"), ("receive", "outbound")):
            ops = row[field]
            check(type(ops) is list and all(isinstance(p, str) and p in PROCEDURES for p in ops)
                  and len(set(ops)) == len(ops), prefix + field)
            for proc in ops:
                demands.append(dict(bindingId=key, role=binding["role"], direction=direction, procedure=proc))
    return demands


def review(args):
    if args.image:
        adapter = HERE / "deploy.py"
        identity = [args.image, sha(read(adapter, 128 << 10))]
    else:
        check(sha(read(TOOL, 16 << 20)) == TOOL_SHA, "controller_digest")
        identity = TOOL_SHA
    channel = Path(args.channel_dir)
    check(channel != Path("/") and channel.is_absolute() and str(channel) == args.channel_dir and ".." not in channel.parts
          and not args.channel_dir.startswith("//"), "channel_path")
    raw = read(args.endpoint, 64 << 10)
    profile = read(args.profile, 1 << 20)
    declaration = read(args.peer, 256 << 10)
    endpoint, peer = decode(raw), decode(declaration)
    decode(profile)
    flags = ["--profile", args.profile, "--endpoint", args.endpoint, "--peer-mac", args.peer_mac]
    cmd = ([TOOL, "plan", *flags] if not args.image else
           runpy.run_path(str(adapter))["plan"](args.image, args.profile, args.endpoint, args.peer_mac))
    run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         stdin=subprocess.DEVNULL, timeout=25 if args.image else 5)
    check(run.returncode == 0, "transport_plan")
    record = json.loads(run.stdout)
    plan = record["plan"]
    check(record["state"] == "planned" and plan["schema"] == "mapsim.peer.v1"
          and plan["contract"] == "mapsim.ta.v1" and plan["channel"]["schema"] == "mapsim.channel.v1"
          and plan["profileDigest"] == sha(profile) and plan["endpointDigest"] == sha(raw), "plan_identity")
    demands = compare(peer, endpoint, plan["channel"])
    scope = [SCHEMA, sha(read(Path(__file__), 128 << 10)), identity, record["approval"], sha(declaration),
             args.channel_dir, os.geteuid()]
    pin = sha(json.dumps(scope, separators=(",", ":")).encode())
    summary = dict(schema=SCHEMA, state="planned", digest=pin, bindings=len(peer["bindings"]), checks=len(demands))
    if args.action != "plan":
        check(args.approved == pin, "approval_mismatch")
        summary.update(state="verified", controllerDigest=record["approval"])
    return summary, plan, endpoint, demands, flags


class Probe:
    """A single synchronous session. No submit, rule update, replay or automatic reopen."""

    def __init__(self, proc, plan, approval):
        self.proc = proc
        self.plan = plan
        self.sequence = 0
        first = self.read("bound")
        check(first["approval"] == approval and first["ready"] is False and first["kernelBootId"]
              and all(first[k] == plan[k] for k in ("contract", "buildId"))
              and first["channel"]["phase"] == "closed", "bound_identity")
        self.ids = {k: first[k] for k in ("session", "bootId")}
        check(all(self.ids.values()), "missing_identity")

    def read(self, state):
        # The pinned controller also enforces boot, per-request and overall deadlines.
        line = self.proc.stdout.readline((5 << 20) + 1)
        check(line.endswith(b"\n"), "controller_eof")
        msg = json.loads(line)
        check(msg["state"] == state and msg["schema"] == self.plan["schema"], "controller_" + state)
        return msg

    def request(self, path, body=None):
        self.sequence += 1
        method = "STOP" if not path else "GET" if body is None else "POST"
        msg = dict(self.ids, id=str(self.sequence), path=path, method=method)
        if body is not None:
            msg["body"] = body
        self.proc.stdin.write(json.dumps(msg, separators=(",", ":")).encode() + b"\n")
        self.proc.stdin.flush()
        reply = self.read("response" if path else "stopped")
        check(all(reply[k] == v for k, v in self.ids.items()), "stale_identity")
        if path:
            check(reply["id"] == msg["id"], "stale_response")
            check(reply["http"] == 200, "api_" + path.replace("/", "_"))
        else:
            check(reply["cleanup"] == "reaped" and self.proc.wait(timeout=15) == 0, "cleanup")
        return reply

    def capabilities(self, alias):
        cap = self.request("capabilities")["body"]
        check(cap["transport"] == "sigtran" and cap["link"] == alias and cap["bootId"] == self.ids["bootId"]
              and all(cap[k] == self.plan[k] for k in ("contract", "buildId", "profileDigest", "endpointDigest")),
              "capability_identity")
        return cap

    def channel(self):
        channel = self.request("channel")["body"]
        check(channel["phase"] == "open", "channel_lost")
        return channel

    def qualify(self, endpoint, demands):
        alias = endpoint["alias"]
        before = self.capabilities(alias)
        check(before["ready"] is False and self.request("channel")["body"]["phase"] == "closed", "early_open")
        grants(before, endpoint, demands, False)
        check(self.request("channel/open", {})["body"]["phase"] == "open", "channel_open")
        deadline = time.monotonic() + endpoint["setupTimeoutMs"] / 1000
        while True:
            self.channel()
            cap = self.capabilities(alias)
            check(cap["cursor"] == before["cursor"], "unexpected_activity")
            check(time.monotonic() < deadline, "activation_timeout")
            if cap["ready"]:
                break
            time.sleep(0.15)
        grants(cap, endpoint, demands, True)
        expected = {k: v for k, v in cap.items() if k != "bindings"}
        for i, demand in enumerate(demands):
            reply = self.request("preflight", dict(expected=expected, require=demand))
            check(reply["etag"] and reply["body"]["cursor"] == cap["cursor"], f"preflight[{i}]")
        links = self.request("links")["body"]["links"]
        check(len(links) == 1 and links[0]["alias"] == alias and links[0]["ready"]
              and links[0]["sigtran"]["generation"] == cap["generation"], "link_generation")
        check(self.capabilities(alias) == cap, "baseline_changed")
        channel = self.channel()
        check(channel["received"] > 0 and channel["transmitted"] > 0, "no_exchange")
        return dict(state="association_checked", generation=cap["generation"], preflights=len(demands),
                    received=channel["received"], transmitted=channel["transmitted"], cleanup="reaped")


def grants(cap, endpoint, demands, active):
    table = {g["bindingId"]: g for g in cap["bindings"]}
    check(len(table) == len(cap["bindings"]) == len(endpoint["bindings"]), "binding_set")
    seen = set()
    for i, row in enumerate(endpoint["bindings"]):
        g = table.get(row["id"])
        check(g and all(g[k] == row[k] for k in ("role", "localService", "remotePeer")), f"ownership[{i}]")
        if active:
            check(g["instance"] == cap["generation"] > 0 and g["bindingGeneration"] > 0
                  and g["bindingGeneration"] not in seen, f"generation[{i}]")
            seen.add(g["bindingGeneration"])
    for i, demand in enumerate(demands):
        field = "originate" if demand["direction"] == "outbound" else "receive"
        check(demand["procedure"] in table[demand["bindingId"]].get(field, []), f"grant[{i}]")


def execute(args):
    summary, plan, endpoint, demands, flags = review(args)
    if args.action == "probe":
        if args.image:
            cmd = runpy.run_path(str(HERE / "deploy.py"))["command"](
                args.image, args.runtime, args.profile, args.endpoint, args.channel_dir, args.peer_mac,
                summary["controllerDigest"], "3m", "mapsim-peer-" + secrets.token_hex(8))
        else:
            cmd = [TOOL, "attach", *flags, "--channel-dir", args.channel_dir, "--guest", args.guest,
                   "--approved", summary["controllerDigest"], "--timeout", "3m"]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
            try:
                session = Probe(proc, plan, summary["controllerDigest"])
                try:
                    summary.update(session.qualify(endpoint, demands))
                finally:
                    session.request("")
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
    return summary


class Arguments(argparse.ArgumentParser):
    def error(self, message):
        # argparse may echo untrusted command line values.
        print(json.dumps(dict(schema=SCHEMA, state="rejected", reason="arguments")))
        raise SystemExit(2)


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("duplicate option")
        setattr(namespace, self.dest, values)


def main():
    cli = Arguments(description=__doc__, allow_abbrev=False)
    actions = cli.add_subparsers(dest="action", required=True)
    for action in ("plan", "verify", "probe"):
        sub = actions.add_parser(action, allow_abbrev=False)
        for option in ("profile", "endpoint", "peer", "peer-mac", "channel-dir"):
            sub.add_argument("--" + option, required=True, action=Once)
        if action != "plan":
            sub.add_argument("--approved", required=True, action=Once)
        sub.add_argument("--image", action=Once)
        if action == "probe":
            source = sub.add_mutually_exclusive_group(required=True)
            source.add_argument("--guest", action=Once)
            source.add_argument("--runtime", action=Once)
    args = cli.parse_args()
    if args.action == "probe" and bool(args.image) != bool(args.runtime):
        cli.error("use --runtime with --image")
    try:
        result = execute(args)
    except (Rejected, OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError) as exc:
        code = str(exc) if isinstance(exc, Rejected) else "input_or_runtime"
        print(json.dumps(dict(schema=SCHEMA, state="rejected", reason=code)))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

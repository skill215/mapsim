# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Two isolated kernels, two association generations and caller-side receipt loss.
# SPDX-AI-Date: 2026-12-25

"""Run only on an unnamed socketpair with the pinned test-only responder."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import secrets
import socket
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
support = runpy.run_path(str(HERE / "test_peer.py"))
require, process = support["require"], support["process"]
EXAMPLES, APPROVAL = support["EXAMPLES"], support["APPROVAL"]
FIXTURE = "9489ca363f1ef173ecdff5de94a4394fd2c3136e15e663b4cf5d19611078ca13"
REOPEN = "links/lab-a/reopen"
QUERY = json.loads((EXAMPLES / "gmsc-sri.json").read_bytes())


def until(read, check, description):
    limit = time.monotonic() + 15
    while time.monotonic() < limit:
        value = read()
        if check(value):
            return value
        time.sleep(0.05)
    raise ValueError("deadline for " + description)


class Session:
    def __init__(self, app, plan, approval=APPROVAL):
        self.app, self.plan = app, plan
        self.counter = 0
        first = self.boot = app.read("bound")
        require(first["approval"] == approval and first["schema"] == plan["schema"]
                and first["contract"] == plan["contract"] and first["buildId"] == plan["buildId"]
                and not first["ready"], "bound identity")

    def api(self, path, status=200, method="GET", discard=False, expected_code=None, **params):
        self.counter += 1
        envelope = dict(session=self.boot["session"], bootId=self.boot["bootId"], id=str(self.counter),
                        method=method, path=path, **params)
        self.app.write(json.dumps(envelope, separators=(",", ":")))
        if method == "STOP":
            reply = self.app.read("stopped")
            require(reply["cleanup"] == "reaped" and reply["session"] == self.boot["session"]
                    and self.app.proc.wait(timeout=15) == 0, "cleanup")
            return
        if discard:
            # Consume one output frame without exposing an operation ID,
            # status or location to the caller. Never repeat the POST.
            self.app.read("response")
            return
        reply = self.app.read("response")
        require(reply["id"] == envelope["id"] and reply["schema"] == self.plan["schema"]
                and reply["bootId"] == self.boot["bootId"] and reply["session"] == self.boot["session"],
                "stale frame")
        require(reply["http"] == status, (method, path, status, reply["http"], reply["body"].get("code")))
        if status >= 400:
            codes = {("commands/resolve", 409): "idempotency_conflict",
                     ("commands/resolve", 410): "command_uncertain",
                     ("commands/submit", 412): "preflight_failed",
                     ("commands/submit", 422): "invalid_route",
                     ("preflight", 412): "preflight_failed",
                     ("commands/submit", 503): "link_inactive",
                     ("events", 410): "event_gap"}
            expected = expected_code or codes.get((path.split("?")[0], status), "reopen_precondition")
            require(reply["body"]["code"] == expected, (path, status, expected))
        return reply

    def link(self):
        links = self.api("links")["body"]["links"]
        require(len(links) == 1 and links[0]["alias"] == "lab-a", "link identity")
        return links[0]["sigtran"]

    def caps(self):
        cap = self.api("capabilities")["body"]
        require(cap["bootId"] == self.boot["bootId"] and cap["transport"] == "sigtran"
                and cap["link"] == "lab-a" and all(cap[k] == self.plan[k]
                for k in ("contract", "buildId", "profileDigest", "endpointDigest")), "capabilities")
        return cap

    def active(self, previous=None):
        cap = until(self.caps, lambda c: c["ready"] and c.get("generation", 0) > 0, "IPSP activation")
        ids = {b["bindingId"]: b["bindingGeneration"] for b in cap["bindings"]}
        generation = cap["generation"]
        require(generation != previous and all(b["instance"] == generation for b in cap["bindings"])
                and all(ids[k] > 0 for k in ("home", "query")), "association identity")
        return generation, ids

    def grant(self, gen):
        cap = self.caps()
        require(cap["generation"] == gen and cap["ready"], "inactive generation")
        want = dict(bindingId="query", role="smsc", direction="outbound", procedure="sri-sm")
        baseline = {k: v for k, v in cap.items() if k != "bindings"}
        grant = self.api("preflight", method="POST", body=dict(expected=baseline, require=want))
        require(grant["etag"] and grant["body"]["cursor"] == cap["cursor"], "missing grant")
        return grant["etag"]

    def stop(self):
        self.api("", method="STOP")


class Call:
    def __init__(self, session, gen, label, subscriber, timeout=16000, lose=False):
        body = dict(QUERY, correlationId=label, subscriber=subscriber, timeoutMs=timeout)
        self.admit(session, gen, session.grant(gen), body, lose)

    def admit(self, session, gen, tag, body, lose):
        self.label, self.gen = body["correlationId"], gen
        self.discarded = lose
        self.key = secrets.token_hex(16)
        self.body = body
        raw = json.dumps(self.body, sort_keys=True, separators=(",", ":")).encode()
        self.lookup = dict(contract=session.plan["contract"], bootId=session.boot["bootId"],
                           requestDigest=hashlib.sha256(raw).hexdigest())
        self.tag = tag
        self.receipt = session.api("commands/submit", 202, "POST", discard=lose, key=self.key,
                                   ifMatch=self.tag, body=self.body)
        self.terminal = None

    def resolve(self, session):
        reply = session.api("commands/resolve", method="POST", key=self.key, body=self.lookup)
        op = reply["body"]
        require(op["state"] == "queued" and op["correlationId"] == self.label
                and op["bindingId"] == self.body["bindingId"] and op["instance"] == self.gen
                and reply["location"] == "/sim/v1/operations/" + op["id"], "wrong acceptance")
        if self.receipt is not None:
            require(self.receipt["body"] == op and self.receipt["location"] == reply["location"],
                    "receipt changed")
        self.receipt = reply
        self.path = "operations/" + op["id"]

    def read(self, session):
        op = session.api(self.path)["body"]
        for field in ("id", "correlationId", "bindingId", "bindingGeneration", "instance"):
            require(op[field] == self.receipt["body"][field], "misassociated operation")
        return op

    def finish(self, session, expected):
        self.resolve(session)
        op = until(lambda: self.read(session), lambda v: v["state"] == "completed", self.label)
        require(op["outcome"] == expected, (self.label, op["outcome"], op.get("reason")))
        if expected == "result":
            require(op["result"]["servingNode"] == "msc-a" and op["result"]["routeRef"], "missing route")
        else:
            require("result" not in op, "route on failure")
            if expected == "map_error":
                require(op["layer"] == "map" and op["mapError"] == "unknownSubscriber", "wrong MAP error")
            elif expected == "timeout":
                require((op["layer"], op["reason"]) == ("dialogue", "deadline_expired"), "wrong timeout")
            else:
                require((op["layer"], op["reason"]) == ("link", "link_failed"), "wrong disconnect")
        self.terminal = op


def read_events(session, cursor, calls, identities):
    events = []
    for _ in range(8):
        page = session.api("events?after=" + cursor + "&limit=3")["body"]
        if not page["events"]:
            break
        require(page["next"] != cursor, "cursor stalled")
        cursor = page["next"]
        events.extend(page["events"])
    else:
        raise ValueError("unexpected event volume")
    require(len(events) == 2 * len(calls) + 2, "extra or missing events")
    incoming = [ev for ev in events if ev.get("bindingId") == "home"]
    require([(ev["instance"], ev["generation"]) for ev in incoming]
            == [(gen, ids["home"]) for gen, ids in identities.items()] and len({ev["inboundId"] for ev in incoming}) == 2
            and all(ev["kind"] == "result" and ev["ruleId"] == "known" and ev["ruleRevision"] == 2
                    and ev["direction"] == "inbound" for ev in incoming), "inbound evidence")
    require(len({call.terminal["id"] for call in calls}) == len(calls), "reused operation")
    for call in calls:
        rows = [ev for ev in events if ev.get("operationId") == call.terminal["id"]]
        require([r["kind"] for r in rows] == ["invoke", "completed"] and
                all(r["instance"] == call.gen and r["generation"] == r["bindingGeneration"]
                    == identities[call.gen]["query"] == call.terminal["bindingGeneration"] and r["bindingId"] == "query"
                    and r["direction"] == "outbound" and r["correlationId"] == call.label for r in rows)
                and rows[-1]["outcome"] == call.terminal["outcome"], "duplicate or missing terminal")
    return len(events), len(incoming)


def exercise(session, peer):
    api = session.api
    remote = peer.read("booted")
    require(remote["kernelBootId"] != session.boot["kernelBootId"] and remote["role"] == "peer"
            and remote["buildId"] == session.plan["buildId"], "expected independent kernels")
    cursor = session.caps()["cursor"]
    rules = "nodes/home/rules"
    api(rules, method="PUT", ifMatch=api(rules)["etag"],
        body=json.loads((EXAMPLES / "hlr-rules.json").read_bytes()))
    peer.write("begin")
    require(peer.read("linked")["generation"] == 1, "first inbound result")
    g1, owners1 = session.active()
    api(REOPEN, 409, "POST", generation=g1, body={})
    first = Call(session, g1, "first", "sub-a", lose=True)
    peer.read("first")
    first.resolve(session)
    require(first.read(session)["state"] != "completed", "expected pending call")
    api("commands/resolve", 409, "POST", key=first.key, body=dict(first.lookup, requestDigest="0" * 64))
    api("commands/resolve", 410, "POST", key=secrets.token_hex(16), body=first.lookup)
    second = Call(session, g1, "second", "sub-b")
    peer.read("second")
    second.resolve(session)
    peer.write("respond")
    require(peer.read("answered")["count"] == 2, "reply pair")
    second.finish(session, "map_error")
    first.finish(session, "result")
    silent = Call(session, g1, "silent", "sub-a", timeout=1200)
    peer.read("silent")
    silent.finish(session, "timeout")
    lost = Call(session, g1, "lost", "sub-b", lose=True)
    peer.read("inflight")
    peer.write("disconnect")
    require(peer.read("disconnected")["queries"] == 4, "first generation count")
    retired = until(session.link, lambda s: s["reopenable"], "retire")
    require(retired["generation"] == g1 and retired["retired"] and not session.caps()["ready"]
            and all(retired[k] == 0 for k in ("pending", "dialogues", "inbound")), "retirement")
    api("commands/submit", 503, "POST", key=secrets.token_hex(16), ifMatch=first.tag,
        body=dict(first.body, correlationId="inactive"))
    lost.finish(session, "transport_error")
    previous = [first, second, silent, lost]
    for call in previous:
        call.resolve(session)
    api("links/missing/reopen", 404, "POST", generation=g1, body={})
    api(REOPEN, 412, "POST", generation=g1 + 1, body={})
    require(api(REOPEN, 202, "POST", generation=g1, body={})["body"]["state"] == "starting", "reopen")
    until(session.link, lambda s: s["bound"] and not s["retired"], "second bind")
    peer.write("reconnect")
    require(peer.read("linked")["generation"] == 2, "second inbound result")
    g2, owners2 = session.active(g1)
    require(all(owners1[name] != owners2[name] for name in owners1), "binding generation reused")
    api(REOPEN, 412, "POST", generation=g1, body={})
    api("commands/submit", 412, "POST", key=secrets.token_hex(16), ifMatch=first.tag,
        body=dict(first.body, correlationId="stale"))
    for call in previous:
        call.resolve(session)
        require(call.read(session) == call.terminal, "terminal changed across reopen")
    fresh = Call(session, g2, "fresh", "sub-a")
    peer.read("fresh")
    require(peer.read("answered")["count"] == 1, "fresh reply")
    fresh.finish(session, "result")
    require(first.terminal["result"]["routeRef"] != fresh.terminal["result"]["routeRef"], "route reused")
    calls = previous + [fresh]
    count, incoming = read_events(session, cursor, calls, {g1: owners1, g2: owners2})
    peer.write("stop")
    require(peer.read("complete")["queries"] == 1, "second generation count")
    peer.read("stopped")
    require(peer.proc.wait(timeout=15) == 0, "peer exit")
    session.stop()
    discarded = [call for call in calls if call.discarded]
    print(json.dumps(dict(state="passed", inbound=incoming, outbound=len(calls),
                          instances=[g1, g2], events=count, controlRequests=session.counter,
                          outcomes=[c.terminal["outcome"] for c in calls], discardedReceipts=len(discarded),
                          recoveredReceipts=sum(c.receipt is not None for c in discarded), cleanup="reaped")))
    return first, cursor


def run(tool, guest, overlay, tmp):
    require(hashlib.sha256((guest / "control").read_bytes()).hexdigest() == support["D1_CONTROL"], "Guest")
    subprocess.run([guest / "control", "preflight"], stdout=subprocess.DEVNULL, check=True, timeout=10)
    data = overlay.read_bytes()
    require(hashlib.sha256(data).hexdigest() == FIXTURE, "unapproved fixture")
    ep = json.loads((EXAMPLES / "ipsp-hlr-cs.json").read_bytes())
    ep.update(local="10.97.0.1:2905", remote="10.97.0.2:2905")
    path = tmp / "endpoint.json"
    path.write_text(json.dumps(ep, sort_keys=True, indent=2) + "\n")
    flags = ["--profile", support["PROFILE"], "--endpoint", path]
    record = json.loads(subprocess.check_output([tool, "plan", *flags], timeout=5))
    require(record["approval"] == APPROVAL, "unexpected plan")
    plan = record["plan"]

    def start(link):
        args = [tool, "attach", "--guest", guest, *flags, "--peer-fd", str(link.fileno()), "--approved", APPROVAL]
        return process(args, link)

    a, b = socket.socketpair()
    with a, b:
        initrd = tmp / "synthetic.cpio"
        cmd = support["fixture_command"](guest, initrd, b, plan)
        with initrd.open("ab") as f:
            f.write(data)
        with start(a) as app, process(cmd, b, "D1 ") as peer:
            first, cursor = exercise(Session(app, plan), peer)

    a, b = socket.socketpair()
    with a, b, start(a) as app:
        new = Session(app, plan)
        require(new.boot["bootId"] != first.lookup["bootId"], "boot identity reused")
        new.api("commands/resolve", 410, "POST", key=first.key, body=first.lookup)
        new.api("commands/resolve", 410, "POST", key=first.key,
                body=dict(first.lookup, bootId=new.boot["bootId"]))
        new.api("events?after=" + cursor, 410)
        require(not new.api("events")["body"]["events"], "unexpected replay")
        new.stop()
    print(json.dumps(dict(state="passed", restart="new_boot", previousReceipt=410, previousCursor=410,
                          cleanup="reaped")))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("tool", type=Path)
    cli.add_argument("guest", type=Path)
    cli.add_argument("fixture", type=Path)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        run(args.tool.resolve(), args.guest.resolve(), args.fixture.resolve(), Path(directory))

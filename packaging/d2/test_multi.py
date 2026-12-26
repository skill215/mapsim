# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Synthetic multi-operation qualification using pinned two-Guest plans and guarded control.
# SPDX-AI-Date: 2026-12-25

"""Use only two isolated kernels on one unnamed Unix socketpair per test."""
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
from collections import Counter

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE / "test_duplex.py"))
cases = runpy.run_path(str(HERE / "cases.py"))
support = base["support"]
require, until, process = base["require"], base["until"], base["process"]
CASES, PINS = cases["CASES"], cases["PINS"]
SIX = tuple(name for name in CASES if name != "query")
FIXTURE = "d96b33adde761c6ad502f37b1f10b0f8cb5ae1c4f90fa778bcc2c53ee9443c0d"
PAIR = "dc3610ca17c09f9b82924f1e7a596cd8ee402a664c2da40876878c8b66816a94"


def failure(name):
    if name in ("deliver", "submit", "alert"):
        return "systemFailure", 34
    return "unknownSubscriber", 1


class Lab:
    def __init__(self, session, peer, direction):
        self.s, self.peer, self.direction = session, peer, direction
        remote = peer.read("booted")
        require(remote["role"] == "peer" and remote["buildId"] == session.plan["buildId"]
                and remote["kernelBootId"] != session.boot["kernelBootId"], "expected independent kernels")
        self.cursor = session.caps()["cursor"]
        self.identities = {}
        self.calls = []
        self.held = set()

    def connect(self):
        self.peer.write("connect")
        require(self.peer.read("connected")["round"] == len(self.identities) + 1, "wrong round")
        cap = until(self.s.caps, lambda v: v["ready"] and v.get("generation"), "activation")
        self.gen = cap["generation"]
        grants = {g["bindingId"]: g for g in cap["bindings"]}
        require(self.gen not in self.identities and set(grants) == set(CASES)
                and len(grants) == len(cap["bindings"]), "wrong grants")
        ids = {}
        for name, (proc, sender, receiver, _) in CASES.items():
            grant = grants[name]
            outgoing = self.direction == "outbound"
            local, remote = (sender, receiver) if outgoing else (receiver, sender)
            require(grant["instance"] == self.gen and grant["role"] == local[0]
                    and grant["localService"] == local[1] and grant["remotePeer"] == remote[1]
                    and proc in grant["originate" if outgoing else "receive"], ("wrong grant", name))
            ids[name] = grant["bindingGeneration"]
        require(min(ids.values()) > 0 and len(set(ids.values())) == len(CASES)
                and all(ids[k] != prev[k] for prev in self.identities.values() for k in ids),
                "binding identities")
        self.identities[self.gen] = ids

    def preflight(self, name, reverse=False):
        cap = self.s.caps()
        require(cap["ready"] and cap.get("generation") == self.gen, "stale capabilities")
        proc, sender, receiver, _ = CASES[name]
        role = sender[0] if self.direction == "outbound" else receiver[0]
        direction = self.direction
        if reverse:
            direction = "inbound" if direction == "outbound" else "outbound"
        want = dict(bindingId=name, role=role, direction=direction, procedure=proc)
        expected = {k: v for k, v in cap.items() if k != "bindings"}
        reply = self.s.api("preflight", 412 if reverse else 200, "POST", body=dict(expected=expected, require=want))
        if not reverse:
            require(reply["etag"] and reply["body"]["cursor"] == cap["cursor"], "missing grant")
            return reply["etag"]

    def step(self, verb, name):
        if verb == "take":
            require(name not in self.held, "duplicate hold")
            self.held.add(name)
        elif verb in ("result", "error", "silence"):
            self.held.remove(name)
        step = verb + " " + name
        self.peer.write(step)
        reply = self.peer.read("checked")
        require(reply["step"] == step and reply["inflight"] == len(self.held), ("wrong peer step", step))

    def events(self):
        events = []
        for _ in range(30):
            page = self.s.api("events?after=" + self.cursor + "&limit=5")["body"]
            if not page["events"]:
                return events
            require(page["next"] != self.cursor, "cursor stalled")
            self.cursor = page["next"]
            for row in page["events"]:
                name = row["bindingId"]
                gen = self.identities[row["instance"]][name]
                require(row["generation"] == row["bindingGeneration"] == gen and
                        row["procedure"] == CASES[name][0], "event identity")
                events.append(row)
        raise ValueError("unexpected event volume")

    def stop(self):
        require(not self.held, "leaked peer calls")
        self.peer.write("stop")
        self.peer.read("stopped")
        require(self.peer.proc.wait(timeout=15) == 0, "peer exit")
        self.s.stop()


def rules(lab, name, negative):
    match = dict(procedure=CASES[name][0], subscriber="sub-a")
    if name == "submit":
        match.update(message="submit-a", imsi="present")
    if name == "ready":
        match["alertReason"] = "ms-Present"
    if name == "report":
        match["deliveryOutcome"] = "absentSubscriber"
    action = dict(kind="result")
    if negative:
        action = dict(kind="map_error", error=failure(name)[0])
    elif name in ("lookup", "query"):
        action["fixture"] = "route-a"
    path = f"nodes/{name}/rules"
    tag = lab.s.api(path)["etag"]
    body = dict(rules=[dict(id="case-" + name, match=match, action=action)])
    lab.s.api(path, method="PUT", body=body, ifMatch=tag)


def inbound(lab):
    for name in CASES:
        rules(lab, name, False)
    lab.connect()
    seen = set()
    total = 0
    for negative, names in ((False, tuple(CASES)), (True, SIX)):
        for name in names:
            if negative:
                rules(lab, name, True)
            else:
                lab.preflight(name, reverse=True)
            lab.preflight(name)
            lab.step("expect-error" if negative else "expect-result", name)
            # An SRI decision has no separate local reply event in v0.1.0.
            size = 1 if name == "query" else 2
            rows = []

            def read():
                rows.extend(lab.events())
                return rows

            until(read, lambda items: len(items) >= size, "inbound evidence " + name)
            row = rows[0]
            require(len(rows) == size and row["direction"] == "inbound" and row["inboundId"] not in seen
                    and row["kind"] == ("map_error" if negative else "result"), ("decision", name))
            seen.add(row["inboundId"])
            for item in rows:
                require(item["inboundId"] == row["inboundId"] and item["ruleId"] == "case-" + name
                        and item["ruleRevision"] == (3 if negative else 2), ("rule identity", name))
            if negative:
                require(row["mapError"] == failure(name)[0], ("error name", name))
            if size == 2:
                require(rows[1]["kind"] == "reply" and rows[1]["outcome"] == "accepted"
                        and rows[1]["direction"] == "outbound", ("reply", name))
            total += len(rows)
    require(not lab.events(), "unaccounted inbound event")
    lab.stop()
    return dict(direction=lab.direction, verifiedResponses=len(seen), events=total,
                successful=list(CASES), mapErrors=list(SIX))


def request(name, label, timeout, parent=None):
    procedure, caller, receiver, _ = CASES[name]
    body = dict(bindingId=name, source=caller[1], target=receiver[1], subscriber="sub-a",
                procedure=procedure, correlationId=label, timeoutMs=timeout)
    if name == "deliver":
        body.update(routeRef=parent.terminal["result"]["routeRef"], message="delivery-a")
    if name == "submit":
        body["message"] = "submit-a"
    if name == "ready":
        body["alertReason"] = "ms-Present"
    if name == "report":
        body.update(serviceCentre="sc-a", deliveryOutcome="absentSubscriber")
    return body


class Operation(base["Call"]):
    def __init__(self, lab, name, label, parent=None, discard=False, timeout=25000):
        self.name, self.parent = name, parent
        body = request(name, label, timeout, parent)
        self.admit(lab.s, lab.gen, lab.preflight(name), body, discard)
        lab.step("take", name)
        lab.calls.append(self)

    def check(self, lab, expected):
        self.resolve(lab.s)
        op = until(lambda: self.read(lab.s), lambda v: v["state"] == "completed", self.label)
        require(op["outcome"] == expected and op["bindingGeneration"] == lab.identities[self.gen][self.name],
                (self.label, op["outcome"], op.get("reason")))
        if self.name == "query":
            result = op["result"]
            require(result["routeRef"] and result["mtBindingId"] == "deliver" and result["expiresAt"]
                    and result["servingNode"] == "msc-a", "missing MT grant")
        else:
            require("result" not in op, "unexpected routing result")
        if self.name == "deliver":
            require(op["lookupId"] == self.parent.terminal["id"], "wrong parent SRI")
        else:
            require("lookupId" not in op, "unexpected SRI parent")
        if expected == "map_error":
            require(op["layer"] == "map" and (op["mapError"], op["localError"]) == failure(self.name),
                    ("wrong MAP error", self.label))
        if expected == "timeout":
            require((op["layer"], op["reason"]) == ("dialogue", "deadline_expired"), "wrong timeout")
        if expected == "transport_error":
            require((op["layer"], op["reason"]) == ("link", "link_failed"), "wrong link failure")
        if self.name == "lookup" and expected == "result":
            require(op["lookupFixture"] == "route-a" and op["imsiPresent"], "wrong IMSI alias")
        else:
            require("lookupFixture" not in op, "unexpected lookup alias")
        if self.name == "ready" and expected == "result":
            require(op["resultParameter"] == "absent", "wrong ready parameter")
        self.terminal = op


def lookup(lab, stage):
    parent = Operation(lab, "query", stage + "-query")
    lab.step("result", "query")
    parent.check(lab, "result")
    return parent


def reject_route(lab, parent, label):
    lab.s.api("commands/submit", 422, "POST", key=secrets.token_hex(16),
              ifMatch=lab.preflight("deliver"), body=request("deliver", label, 3000, parent))


def batch(lab, stage, expected):
    parent = lookup(lab, stage)
    calls = [Operation(lab, name, stage + "-" + name, parent if name == "deliver" else None,
                       discard=expected in ("map_error", "transport_error"),
                       timeout=5000 if expected == "timeout" else 25000) for name in SIX]
    require(lab.held == set(SIX), "not all requests reached the peer")
    require(lab.s.link()["pending"] == len(SIX), "expected six pending operations")
    if expected == "transport_error":
        # At the point of transport loss all six original acceptances have
        # been discarded. Recover only after the association has retired.
        lab.peer.write("disconnect")
        require(lab.peer.read("disconnected")["inflight"] == len(SIX), "wrong abort count")
        lab.held.clear()
        retired = until(lab.s.link, lambda s: s["reopenable"], "retirement")
        require(retired["retired"] and not lab.s.caps()["ready"] and retired["generation"] == lab.gen
                and not any(retired[k] for k in ("pending", "dialogues", "inbound")), "outstanding work")
    else:
        verb = {"result": "result", "map_error": "error", "timeout": "silence"}[expected]
        for name in reversed(SIX):
            lab.step(verb, name)
    for call in calls:
        call.check(lab, expected)
    if expected != "transport_error":
        reject_route(lab, parent, stage + "-consumed")
    return calls


def outbound(lab):
    lab.connect()
    for name in CASES:
        lab.preflight(name, reverse=True)
    batch(lab, "good", "result")
    batch(lab, "denied", "map_error")
    batch(lab, "unanswered", "timeout")
    issued = time.monotonic()
    unused = lookup(lab, "spare")
    failed = batch(lab, "interrupted", "transport_error")
    old = lab.gen
    require(lab.s.api(base["REOPEN"], 202, "POST", generation=old, body={})["body"]["state"] == "starting",
            "reopen")
    until(lab.s.link, lambda s: s["bound"] and not s["retired"], "second listener")
    lab.connect()
    reject_route(lab, unused, "previous-link")
    require(time.monotonic() - issued < 60, "old route could have expired")
    for call in failed:
        lab.s.api("commands/submit", 412, "POST", key=secrets.token_hex(16), ifMatch=call.tag,
                  body=dict(call.body, correlationId="stale-" + call.name))
        call.resolve(lab.s)
        require(call.read(lab.s) == call.terminal, "changed terminal after reopen")
    batch(lab, "fresh", "result")
    events = lab.events()
    require(len(events) == 2 * len(lab.calls) and len({c.terminal["id"] for c in lab.calls}) == len(lab.calls),
            "operation or event count")
    expected = Counter(result=2, timeout=1, transport_error=1, map_error=1)
    for name in SIX:
        require(Counter(c.terminal["outcome"] for c in lab.calls if c.name == name) == expected, name)
    for call in lab.calls:
        terminal = call.terminal
        rows = [ev for ev in events if ev.get("operationId") == terminal["id"]]
        require([ev["kind"] for ev in rows] == ["invoke", "completed"] and
                all(ev["direction"] == "outbound" and ev["bindingId"] == call.name
                    and ev["correlationId"] == call.label and ev["instance"] == call.gen for ev in rows)
                and rows[-1]["outcome"] == terminal["outcome"], ("wrong terminal", call.label))
        if terminal["outcome"] == "map_error":
            require((rows[-1]["mapError"], rows[-1]["localError"]) == failure(call.name), "event error code")
    require(not lab.events(), "event tail")
    discarded = [c for c in lab.calls if c.discarded]
    per_operation = {CASES[name][0]: dict(Counter(c.terminal["outcome"] for c in lab.calls if c.name == name))
                     for name in CASES}
    lab.stop()
    return dict(direction=lab.direction, byProcedure=per_operation, instances=list(lab.identities), calls=len(lab.calls), events=len(events),
                outcomes=dict(Counter(c.terminal["outcome"] for c in lab.calls)),
                discarded=len(discarded), recovered=sum(c.receipt is not None for c in discarded),
                sixInFlight=len(failed), staleRouteRejected=True)


def run(tool, guest, fixture, direction, work):
    require(hashlib.sha256((guest / "control").read_bytes()).hexdigest() == support["D1_CONTROL"], "Guest")
    subprocess.run([guest / "control", "preflight"], stdout=subprocess.DEVNULL, check=True, timeout=10)
    overlay = fixture.read_bytes()
    require(hashlib.sha256(overlay).hexdigest() == FIXTURE, "unexpected fixture")
    profile, endpoint = work / "profile.json", work / "endpoint.json"
    profile_bytes, endpoint_bytes = cases["inputs"](direction)
    profile.write_bytes(profile_bytes)
    endpoint.write_bytes(endpoint_bytes)
    flags = ["--profile", profile, "--endpoint", endpoint]
    record = json.loads(subprocess.check_output([tool, "plan", *flags], timeout=5))
    pin = PINS[direction]
    require(record["approval"] == pin, "unexpected multi-procedure plan")
    a, b = socket.socketpair()
    with a, b:
        args = [tool, "attach", "--guest", guest, *flags, "--peer-fd", str(a.fileno()), "--approved", pin]
        initrd = work / "peer.cpio"
        # The second kernel verifies its own D1 pair.json. Its test-only
        # routine also checks the independent plan of the first kernel.
        cmd = support["fixture_command"](guest, initrd, b, {"endpointDigest": PAIR})
        cmd[-1] += " mapsim.multi=" + pin
        with initrd.open("ab") as f:
            f.write(overlay)
        with process(args, a) as app, process(cmd, b, "D1 ") as peer:
            session = base["Session"](app, record["plan"], pin)
            lab = Lab(session, peer, direction)
            result = inbound(lab) if direction == "inbound" else outbound(lab)
    print(json.dumps(dict(state="passed", cleanup="reaped", **result)), flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("tool", type=Path)
    cli.add_argument("guest", type=Path)
    cli.add_argument("fixture", type=Path)
    cli.add_argument("--only", choices=("inbound", "outbound"), help="single direction for diagnostics")
    args = cli.parse_args()
    for direction in ([args.only] if args.only else ("inbound", "outbound")):
        with tempfile.TemporaryDirectory() as directory:
            run(args.tool.resolve(), args.guest.resolve(), args.fixture.resolve(), direction, Path(directory))

# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Local lookup application rehearsal and overlapping lookup checks.
# SPDX-AI-Date: 2026-12-21

"""Drive only private Memory processes. No product configuration or network peer."""

import argparse
from collections import Counter
import contextlib
import http.client
import json
from pathlib import Path
import time

from memory_lab import fixture, launch, require

Y, S = "send-imsi-v2", "phase1-sri-sm"
# Case, lookup procedure, synthetic identity alias, lookup outcome.
CASES = [
    ("Npresent", None, "original", None),
    ("Nomit", None, "empty", None),
    ("Nytimeout", Y, "empty", "timeout"),
    ("Nstimeout", S, "empty", "timeout"),
    ("Nyok", Y, "route-y", "result"),
    ("Nsok", S, "route-s", "result"),
    ("Ypresent", None, "original", None),
    ("Yok", Y, "route-y", "result"),
    ("Yerr", Y, "empty", "map_error"),
    ("Yn", None, "empty", None),
    ("Slowerpresent", None, "original", None),
    ("Sok", S, "route-s", "result"),
    ("Serr", S, "empty", "map_error"),
    ("Smismatch", S, "route-s", "result"),
    ("Sy", Y, "route-y", "result"),
]


def call(port, verb, path, body=None, key=None):
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Idempotency-Key"] = key
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as client:
        client.request(verb, "/sim/v1/" + path,
                       json.dumps(body) if body is not None else None, headers)
        response = client.getresponse()
        raw = response.read()
        require(response.status == (202 if verb == "POST" else 200), "HTTP failure")
        require(not any(s in raw for s in (b"001010", b"999000", b"private-")), "unredacted response")
        return json.loads(raw)


def wait_for(probe):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        result = probe()
        if result:
            return result
        time.sleep(.01)
    raise RuntimeError("missing application evidence")


def exercise(port, name, proc, identity, outcome):
    def install(node, match, action):
        rule = dict(id="decision", match=match, action=action)
        return call(port, "PUT", "nodes/" + node + "/rules", {"rules": [rule]})

    def start(request, key):
        receipt = call(port, "POST", "operations", request, key)
        require(receipt == call(port, "POST", "operations", request, key)
                and receipt["beginEnqueued"], "unstable receipt")
        return "operations/" + receipt["id"]

    def completed(path):
        op = call(port, "GET", path)
        return op if op["state"] == "completed" else None

    def inbound():
        return [v for v in call(port, "GET", "events")["events"]
                if v.get("direction") == "inbound" and v.get("inboundId")]

    mo = fixture("mo")
    mo.update(correlationId="case-" + name.lower(), timeoutMs=5000)
    state = "present" if identity == "original" else "omitted"
    if state == "omitted":
        del mo["subscriber"]
        mo["labOrigin"] = "lab-a"
    install("smsc-a", dict(procedure=mo["procedure"], imsi=state),
            dict(kind="result", delayMs=700 if proc else 0))
    result = "route-other" if name == "Smismatch" else identity
    if proc:
        action = {"result": dict(kind="result", fixture=result, delayMs=20),
                  "timeout": dict(kind="silence"),
                  "map_error": dict(kind="map_error", error="unknownSubscriber")}[outcome]
        install("hlr-a", dict(procedure=proc, subscriber="sub-a"), action)
    path = start(mo, "private-mo")
    first = wait_for(inbound)
    require(len(first) == 1 and first[0]["imsiState"] == state, "MO presence")
    if proc:
        require(not completed(path), "MO did not overlap lookup")
        lookup = dict(correlationId=mo["correlationId"], source="smsc-a", target="hlr-a",
                      bindingId="queries", procedure=proc, subscriber="sub-a", timeoutMs=250)
        query = start(lookup, "private-lookup")
        reply = wait_for(lambda: completed(query))
        require(path != query and not completed(path) and reply["outcome"] == outcome,
                "lookup lifecycle")
        if outcome == "result":
            require(reply["lookupFixture"] == result and reply["imsiPresent"], "wrong identity")
        elif outcome == "map_error":
            require(reply["localError"] == 1 and reply["mapError"] == "unknownSubscriber", "wrong error")
    final = wait_for(lambda: completed(path))
    require(final["outcome"] == "result" and final["localService"] == "msc-a", "MO result")
    rows = inbound()
    require([v["procedure"] for v in rows] == [mo["procedure"]] + ([proc] if proc else [])
            and all(v["ruleId"] == "decision" and v["ruleRevision"] == 2 for v in rows)
            and len({v["inboundId"] for v in rows}) == len(rows), "duplicate or wrong owner")
    if outcome == "timeout":
        require(rows[-1]["kind"] == "silence", "unmatched is not silence")
    print("PASS Memory", name, path.split("/")[-1], query.split("/")[-1] if proc else "-")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    args = parser.parse_args()
    require(Counter(r[1] for r in CASES) == {None: 5, Y: 5, S: 5}
            and Counter(r[3] for r in CASES) == {None: 5, "result": 6, "map_error": 2, "timeout": 2}
            and sum(r[2] == "original" for r in CASES) == 3, "matrix changed")
    for case in CASES:
        with launch(args.binary.resolve(), "m6") as port:
            exercise(port, *case)
    print("PASS 15 Memory MO, 3 supplied, 12 omitted, 5/5/5 queries, 6 results, 2 errors, 2 silent")

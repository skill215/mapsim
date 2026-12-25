# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Shared Memory-only TA session with identity, grants and cursor checks.
# SPDX-AI-Date: 2026-12-24

"""Check the offline mapsim TA contract. No remote target or external stimulus."""

import contextlib
import hashlib
import http.client
import json
import time

from memory_lab import EXAMPLES, require


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def record(action, **facts):
    # Only redacted facts go to the test log. Recovery handles live in this
    # process and are never a durable TA journal for a shared environment.
    print(encode(dict(action=action, **facts)).decode(), flush=True)


class Conflict(Exception):
    pass


class MemoryLab:
    def __init__(self, port, binary, log=record):
        self.port = port
        self.expected = c = self.call("GET", "capabilities")[0]
        require(c["contract"] == "mapsim.ta.v1" and c["ready"] and c["transport"] == "memory"
                and c["link"] == "memory-a" and c["bootId"] and c["cursor"] == c["bootId"] + ".0"
                and c["profileDigest"] == sha((EXAMPLES / "gmsc-profile.json").read_bytes())
                and c["buildId"] == sha(binary.read_bytes()), "unapproved process")
        self.grants = {g["bindingId"]: g for g in c["bindings"]}
        for node, local, peer in (("query", "gmsc-a", "hlr-a"), ("deliver", "gmsc-a", "msc-a"),
                                  ("hlr-a", "hlr-a", "gmsc-a"), ("msc-a", "msc-a", "gmsc-a")):
            grant = self.grants[node]
            require(grant["localService"] == local and grant["remotePeer"] == peer,
                    "unexpected binding owner")
        for node in ("query", "hlr-a"):
            require(self.grants[node]["sriPolicy"] == "legacy", "unexpected SRI policy")
        self.check_roles()
        log("prepare", boot=c["bootId"], build=c["buildId"], profile=c["profileDigest"])

    def call(self, method, path, body=None, tag=None, key=None, deadline=None):
        timeout = 5 if deadline is None else min(5, deadline - time.monotonic())
        require(timeout > 0, "observation deadline expired")
        headers = {"Content-Type": "application/json"}
        if tag is not None:
            require(tag and tag != "*", "missing exact precondition")
            headers["If-Match"] = tag
        if key:
            headers["Idempotency-Key"] = key
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)) as conn:
            conn.request(method, "/sim/v1/" + path, None if body is None else encode(body), headers)
            res = conn.getresponse()
            raw = res.read()
            require(not any(s in raw for s in (b"0010100000000", b"9990000", b"private-")),
                    "private data returned")
            if method == "PUT" and res.status == 412:
                raise Conflict(path)
            require(res.status == (202 if path == "commands/submit" else 200),
                    "unexpected HTTP status " + str(res.status))
            return json.loads(raw), res.getheader("ETag"), res.getheader("Location")

    def guard(self, binding, role, direction, procedure):
        need = dict(bindingId=binding, role=role, direction=direction, procedure=procedure)
        c = self.expected
        baseline = {k: v for k, v in c.items() if k != "bindings"}
        facts, tag, _ = self.call("POST", "preflight", dict(expected=baseline, require=need))
        require(tag and facts == {k: c[k] for k in ("contract", "bootId", "cursor")}, "bad guard")
        return tag

    def check_roles(self):
        # Adopt the opaque digest only after comparing all other fields,
        # including every revision and the locally drained event cursor.
        current = self.call("GET", "capabilities")[0]
        digest = current["bindingsDigest"]
        require(len(digest) == 64 and current == dict(self.expected, bindingsDigest=digest),
                "unowned change to capabilities")
        self.expected["bindingsDigest"] = digest
        self.guard("hlr-a", "hlr", "inbound", "sri-sm")
        self.guard("msc-a", "msc", "inbound", "mt-forward-sm")
        self.guard("query", "smsc", "outbound", "sri-sm")
        self.guard("deliver", "smsc", "outbound", "mt-forward-sm")

    def drain(self, deadline):
        rows = []
        while True:
            cursor = self.expected["cursor"]
            page = self.call("GET", "events?limit=2&after=" + cursor, deadline=deadline)[0]
            if not page["events"]:
                require(cursor == page["next"], "empty page advanced")
                return rows
            rows.extend(page["events"])
            require(page["next"] != cursor and len(rows) <= 4, "stalled or extra events")
            self.expected["cursor"] = page["next"]

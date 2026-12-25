# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Loopback-only Memory CLI acceptance of three independently requested dialogues.
# SPDX-AI-Date: 2026-12-20

"""Run against a local mapsim binary. Never attach to an existing service."""

import argparse
import contextlib
import http.client
import json
from pathlib import Path
import time

from memory_lab import fixture, launch, require


def call(port, method, path, body=None, key=None):
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Idempotency-Key"] = key
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as client:
        client.request(method, "/sim/v1/" + path,
                       json.dumps(body) if body is not None else None, headers)
        response = client.getresponse()
        raw = response.read()
        require(response.status == (202 if method == "POST" else 200), "HTTP request failed")
        require(not any(s in raw for s in (b"001010", b"999000", b"private-")), "private value returned")
        return json.loads(raw)


def scenario(binary):
    steps = (("report", "hlr-a"), ("ready", "hlr-a"), ("alert", "smsc-a"))
    with contextlib.ExitStack() as stack:
        ports = [stack.enter_context(launch(binary, name)) for name, _ in steps]
        for port, (name, service) in zip(ports, steps):
            call(port, "PUT", "nodes/" + service + "/rules", fixture(name + "-rules"))
        ids = set()
        for index, (name, _) in enumerate(steps):
            port = ports[index]
            request = fixture(name)
            request.update(correlationId="waiting-01", timeoutMs=4000 + index * 1000)
            key = "private-" + name
            receipt = call(port, "POST", "operations", request, key)
            require(receipt["id"] not in ids, "reused operation")
            ids.add(receipt["id"])
            deadline = time.monotonic() + 8
            while True:
                op = call(port, "GET", "operations/" + receipt["id"])
                if op["state"] == "completed":
                    break
                require(time.monotonic() < deadline, "operation did not complete")
                time.sleep(0.02)
            require(op["outcome"] == "result" and op["correlationId"] == "waiting-01"
                    and op["bindingId"] == request["bindingId"] and "result" not in op
                    and "lookupId" not in op, "unexpected outcome or route")
            if name == "report":
                require(op["deliveryOutcome"] == "absentSubscriber"
                        and op["storedMSISDN"] == "stored-a", "wrong report")
            if name == "ready":
                require(op["alertReason"] == "ms-Present" and op["resultParameter"] == "absent",
                        "wrong readiness confirmation")
            require(call(port, "POST", "operations", request, key) == receipt, "key replay changed")
            for i, other in enumerate(ports):
                rows = call(other, "GET", "events")["events"]
                # Reply evidence can be appended after the caller completes.
                while i == index and len(rows) < 4 and time.monotonic() < deadline:
                    time.sleep(0.02)
                    rows = call(other, "GET", "events")["events"]
                require(len(rows) == (4 if i <= index else 0), "extra or missing events")
                if i == index:
                    require(all(row["procedure"] == request["procedure"] for row in rows)
                            and sorted(row["kind"] for row in rows) ==
                            ["completed", "invoke", "reply", "result"], "wrong event history")
            print(request["procedure"], op["id"], op["bindingId"], op["outcome"])
    print("Memory waiting scenario PASS, 3 operations, 12 events")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    scenario(parser.parse_args().binary.resolve(strict=True))

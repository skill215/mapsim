# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Local Docker exec latency and Memory protocol checks, excluding external networks.
# SPDX-AI-Date: 2026-12-25

import json
import sys
import statistics
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from time import monotonic

from build import approved, require
from test_memory import FLAGS, docker, check_host, CTL


def run(root, folder):
    before = check_host()
    image = json.loads((folder / "image.json").read_bytes())["imageId"]
    _, files = approved(root)
    started = monotonic()
    cid = docker("run", "-d", *FLAGS, image)
    try:
        def api(method, path, **params):
            q = dict(method=method, path=path, **params)
            return json.loads(docker("exec", "-i", cid, CTL, "api", data=json.dumps(q).encode()))

        first = api("GET", "capabilities")
        require(first["body"]["ready"] and first["body"]["transport"] == "memory", "not ready")
        elapsed = monotonic() - started
        rules = api("GET", "nodes/hlr-a/rules")
        result = api("PUT", "nodes/hlr-a/rules", ifMatch=rules["etag"], body=json.loads(files["examples/hlr-rules.json"]))
        require(result["body"]["revision"] == 2 and rules["etag"] != result["etag"], "rule revision")
        times = []
        pool = ThreadPoolExecutor(max_workers=1)
        sample = pool.submit(docker, "stats", "--no-stream", "--format", "{{.CPUPerc}} {{.MemUsage}}", cid)
        for n in range(20):
            op = json.loads(files["examples/sri-sm.json"])
            op["correlationId"] = f"case-{n}"
            if n % 2:
                op["subscriber"] = "sub-b"
            start = monotonic()
            answer = api("POST", "operations", body=op, key=f"op-{n}")
            require(answer["http"] == 202, "admission")
            for _ in range(30):
                status = api("GET", "operations/" + answer["body"]["id"])["body"]
                if status["state"] == "completed":
                    break
            times.append(round((monotonic() - start) * 1000, 2))
            require(status["outcome"] == ("map_error" if n % 2 else "result"), "terminal outcome")
            if n == 0:
                again = api("POST", "operations", body=op, key="op-0")
                require(again["body"]["id"] == answer["body"]["id"], "duplicate admission")
        events = api("GET", "events?limit=100")
        require(events["http"] == 200 and events["body"]["events"], "events")
        active = sample.result()
        pool.shutdown()
        state = docker("inspect", "-f", "{{.State.Health.Status}}", cid)
        metrics = docker("stats", "--no-stream", "--format", "{{.CPUPerc}} {{.MemUsage}}", cid)
        print(json.dumps(dict(startupMs=round(elapsed * 1000, 2), stats=metrics, active=active, health=state, count=len(times),
                              medianMs=round(statistics.median(times), 2), p95Ms=sorted(times)[18], samplesMs=times)))
        docker("stop", "-t", "10", cid)
    finally:
        docker("rm", "-f", cid)
    require(before == check_host(), "host changed")


if __name__ == "__main__":
    run(*(Path(p) for p in sys.argv[1:]))

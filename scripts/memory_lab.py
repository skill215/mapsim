# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Private loopback Memory processes and synthetic fixtures.
# SPDX-AI-Date: 2026-12-20

import contextlib
import json
from pathlib import Path
import re
import signal
import subprocess

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def fixture(name):
    return json.loads((EXAMPLES / (name + ".json")).read_bytes())


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


@contextlib.contextmanager
def launch(binary, name):
    profile = EXAMPLES / (name + "-profile.json")
    with subprocess.Popen([binary, "-listen", "127.0.0.1:0", "-profile", profile],
                          stderr=subprocess.PIPE, text=True) as proc:
        try:
            endpoint = re.search(r"http://127[.]0[.]0[.]1:([0-9]+)/sim/v1", proc.stderr.readline())
            require(endpoint, "Memory listener did not start")
            yield int(endpoint[1])
        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                require(proc.wait(timeout=10) == 0, "Memory shutdown failed")
            except subprocess.TimeoutExpired:
                proc.kill()
                raise

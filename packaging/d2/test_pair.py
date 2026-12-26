# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Explicit single-peer deployment and isolated cross-host qualification.
# SPDX-AI-Date: 2026-12-25

"""Offline deployment checks. No connection to SSH or a real signalling peer."""
import json
import os
from pathlib import Path
import runpy
import subprocess as sp
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
pair = runpy.run_path(str(HERE / "pair.py"))
guest = runpy.run_path(str(HERE / "guest_pair.py"))
nonce = "0" * 64


class Contract(unittest.TestCase):
    def test_alias(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "config"
            f.touch(mode=0o600)
            cmd = pair["target"](f, "lab")
            for field in ("-oStrictHostKeyChecking=yes", "-oForwardAgent=no", "-oClearAllForwardings=yes",
                          "-T", "-oBatchMode=yes"):
                self.assertIn(field, cmd)
            for host in ("", "-a", "x y", "user@host", "a;b", "x/y", "a\nb"):
                with self.assertRaises(ValueError):
                    pair["target"](f, host)
            f.chmod(0o644)
            with self.assertRaises(ValueError):
                pair["target"](f, "lab")

    def test_proof(self):
        hello = dict(schema=pair["SCHEMA"], state="identified", nonce=nonce, sequence=0,
                     host=pair["host_proof"](nonce), direction="duplex", executable="a"*64)
        def validate(r, remote=False):
            pair["validate_hello"](r, nonce, "duplex", "a"*64, remote)
        validate(hello)
        with self.assertRaises(ValueError):
            validate(hello, True)
        for k in hello:
            with self.subTest(k=k), self.assertRaises(ValueError):
                validate(dict(hello, **{k: "bad"}))

    def test_grammar(self):
        for key in ("read", "open", "write 1 AA==", "abort", "close"):
            self.assertTrue(pair["valid_request"](key))
        for key in ("read 1", "connect", "open 1", "write 2 AA==", "write 0 " + "A"*1604, "write 1 AAA!"):
            self.assertFalse(pair["valid_request"](key))
        for step in ("begin", "take alert", "expect-error ready", "stop"):
            self.assertTrue(guest["command"](step))
        for step in ("stop\nbegin", "take unknown", "bad", "open", "write 1 AA=="):
            self.assertFalse(guest["command"](step))

    def test_location(self):
        for root in ("/", "/lab/../example", "/bin;a", "relative", "/var/t\n"):
            with self.assertRaises(ValueError):
                guest["worker_command"](Path(root), ["ssh"], "duplex", nonce)

    def test_executable(self):
        for label, digest in pair["PEERS"].items():
            self.assertEqual(pair["sha"](pair["approved"]("pair-" + label)), digest)
        self.assertEqual(pair["sha"](pair["approved"]("transport.cpio")), pair["TRANSPORT"])

    def test_worker_arguments(self):
        for direction, challenge, engine in [("bad", nonce, "native"), ("check", nonce, "auto"),
                                             ("inbound", "bad", "compat")]:
            with self.assertRaises(ValueError):
                guest["worker_command"](Path("/test"), ["ssh"], direction, challenge, engine)
        for bad in (["auto", "check", nonce], ["native", "other", nonce], ["native", "check", ""]):
            proc = sp.run([HERE / "guest-worker", *bad], capture_output=True, timeout=5)
            self.assertEqual((proc.returncode, proc.stdout), (2, b""))

    def test_static_bundle(self):
        data = json.loads(pair["approved"]("manifest.json"))["provider"]
        self.assertEqual(pair["sha"](pair["approved"]("guest-worker")), data["worker"])
        native = guest["worker_command"](Path("/example"), ["ssh"], "check", nonce, "native")
        self.assertIn("exec ./guest-worker native check", native[-1])
        self.assertNotIn("limits.so", native[-1])
        self.assertNotIn("python", native[-1])
        if "compat" in data["engines"]:
            self.assertEqual(pair["sha"](pair["approved"]("limits.so")), guest["LIMITS"])
            self.assertEqual(data["compatibility"], guest["LIMITS"])
            cmd = guest["worker_command"](Path("/example"), ["ssh"], "check", nonce, "compat")
            self.assertIn(guest["LIMITS"], cmd[-1])
        else:
            self.assertIsNone(data["compatibility"])
            with self.assertRaises(ValueError):
                guest["worker_command"](Path("/example"), ["ssh"], "duplex", nonce, "compat")

    def test_wrong_worker_asset(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root) / "controller"
            base.mkdir()
            (base / "guest-worker").write_bytes(b"wrong")
            with self.assertRaises(ValueError):
                guest["worker_command"](Path(root), [], "check", nonce, "native")

    def test_early_close_and_sequence(self):
        for expected in ("duplex", "inbound", "outbound"):
            with pair["endpoint"](expected, []) as (s, challenge):
                s.write("start " + challenge)
                s.write("begin" if expected == "duplex" else "connect")
                self.assertEqual(json.loads(s.take())["request"], "open")
                s.write("0 ok")
                self.assertNotEqual(s.proc.wait(timeout=5), 0)
            with pair["endpoint"](expected, []) as (s, challenge):
                s.proc.stdin.close()
                self.assertNotEqual(s.proc.wait(timeout=5), 0)

    def test_wrong_role(self):
        proc = sp.run([HERE / "pair-duplex"], input=f'mapsim.pair.v1 inbound {nonce}\n',
                      capture_output=True, text=True, timeout=5)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "")


if __name__ == "__main__":
    unittest.main(verbosity=2)

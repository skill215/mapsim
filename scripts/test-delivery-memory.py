# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Reversible private delivery rehearsal with a lost receipt and conditional recovery.
# SPDX-AI-Date: 2026-12-20

"""Check the offline mapsim TA contract. No remote target or external stimulus."""

import argparse
from pathlib import Path
import secrets
import time

from memory_lab import fixture, launch, require
from ta_memory import Conflict, MemoryLab, encode, record, sha


class RecoveryFailed(Exception):
    pass


class Lab(MemoryLab):
    def command(self, q, rule, outcome, lookup=None):
        deadline = time.monotonic() + 6
        require(not self.drain(deadline), "unexpected traffic before stimulus")
        self.check_roles()
        c = self.expected
        procedure, binding = q["procedure"], q["bindingId"]
        tag = self.guard(binding, "smsc", "outbound", procedure)
        key = "private-" + secrets.token_hex(16)
        intent = dict(contract=c["contract"], bootId=c["bootId"], requestDigest=sha(encode(q)))
        record("intent", case=q["correlationId"], procedure=procedure, cursor=c["cursor"],
               keyRef=sha(key.encode()), **intent)
        # Discard the acceptance deliberately. Never issue a second submit.
        self.call("POST", "commands/submit", q, tag=tag, key=key, deadline=deadline)
        receipt, _, location = self.call("POST", "commands/resolve", intent, key=key, deadline=deadline)
        require(receipt["state"] == "queued" and location == "/sim/v1/operations/" + receipt["id"],
                "missing original receipt")
        record("resolved", operation=receipt["id"], keyRef=sha(key.encode()))
        while True:
            op = self.call("GET", "operations/" + receipt["id"], deadline=deadline)[0]
            if op["state"] == "completed":
                break
            time.sleep(.01)
        for item in (receipt, op):
            require(item["id"] == receipt["id"] and item["correlationId"] == q["correlationId"]
                    and item["bindingId"] == binding and item["localService"] == q["source"]
                    and item["remotePeer"] == q["target"] and item.get("lookupId") == lookup
                    and item["bindingGeneration"] == receipt["bindingGeneration"], "wrong command")
        require(op["outcome"] == outcome, "unexpected terminal outcome")
        rows = []
        while len(rows) < (4 if lookup else 3):
            rows.extend(self.drain(deadline))
            time.sleep(.01)
        require(sorted(r["kind"] for r in rows) ==
                sorted(["invoke", outcome, "completed"] + (["reply"] if lookup else [])),
                "incomplete or duplicate traffic")
        facts = {r["kind"]: r for r in rows}
        for row in rows:
            require(row["procedure"] == procedure and row["link"] == c["link"], "wrong leg")
            if row["kind"] in ("invoke", "completed"):
                require(row["operationId"] == op["id"] and row.get("lookupId") == lookup
                        and row["bindingId"] == binding and row["direction"] == "outbound"
                        and row["bindingGeneration"] == op["bindingGeneration"]
                        and row["correlationId"] == op["correlationId"], "wrong origin")
            else:
                require(row["bindingId"] == q["target"] and row["ruleId"] == rule
                        and row["ruleRevision"] == self.grants[q["target"]]["ruleRevision"]
                        and row["inboundId"] == facts[outcome]["inboundId"]
                        and row["bindingGeneration"] == facts[outcome]["bindingGeneration"],
                        "wrong responder")
        require(rows[0]["kind"] == "invoke" and facts[outcome]["direction"] == "inbound"
                and facts["completed"]["outcome"] == outcome, "wrong decision")
        if lookup:
            require(facts["reply"]["outcome"] == "accepted" and facts[outcome]["addressForm"] == "imsi"
                    and facts[outcome]["tpdu"] == "sms-deliver", "missing MT confirmation")
        record("observed", operation=op["id"], events=len(rows), cursor=c["cursor"], outcome=outcome)
        return op

    def delivery(self):
        q = fixture("gmsc-sri")
        q.update(correlationId="regular-ok")
        lookup = self.command(q, "known", "result")
        route = lookup["result"]
        require(route["routeRef"] and route["mtBindingId"] == "deliver" and route["servingNode"] == "msc-a",
                "wrong authorization")
        mt = fixture("gmsc-mt")
        mt.update(correlationId=q["correlationId"], routeRef=route["routeRef"])
        delivery = self.command(mt, "deliver", "result", lookup["id"])
        q.update(correlationId="regular-denied", subscriber="sub-b")
        failed = self.command(q, "other", "map_error")
        require(failed["mapError"] == "unknownSubscriber" and "result" not in failed
                and len({lookup["id"], delivery["id"], failed["id"]}) == 3, "ambiguous delivery outcomes")
        end = time.monotonic() + .25
        while time.monotonic() < end:
            require(not self.drain(end + 1), "unexpected MT or duplicate")
            time.sleep(.02)
        self.check_roles()

    def policies(self, fault):
        paths = {node: "nodes/" + node + "/rules" for node in ("hlr-a", "msc-a")}
        baseline = {n: self.call("GET", p) for n, p in paths.items()}
        owned = {}
        try:
            for node, path in paths.items():
                old, tag, _ = baseline[node]
                require(old["revision"] == self.grants[node]["ruleRevision"] and tag, "bad baseline")
                if fault == "partial" and node == "msc-a":
                    self.call("PUT", path, {"rules": []}, tag=tag)  # simulated other owner
                body = fixture(node[:-2] + "-rules")
                record("configure", owner=node, before=old["revision"], digest=sha(encode(body)))
                # Missing confirmation of a write makes recovery uncertain.
                owned[node] = None
                try:
                    view, current, _ = self.call("PUT", path, body, tag=tag)
                except Conflict:
                    del owned[node]  # proven refusal
                    raise
                owned[node] = current
                require(current and current != tag and view["revision"] == old["revision"] + 1,
                        "missing owned policy")
                self.grants[node]["ruleRevision"] = view["revision"]
                record("owned", owner=node, revision=view["revision"])
            self.check_roles()
            if fault == "changed":
                self.call("PUT", paths["msc-a"], {"rules": []}, tag=owned["msc-a"])
            else:
                self.delivery()
        finally:
            unresolved = []
            for node, tag in reversed(owned.items()):
                try:
                    old = baseline[node][0]
                    require(tag, "unconfirmed policy write")
                    record("restore", owner=node, revision=self.grants[node]["ruleRevision"])
                    _, new, _ = self.call("PUT", paths[node], {"rules": old["rules"]}, tag=tag)
                    restored, actual, _ = self.call("GET", paths[node])
                    require(new and new != tag and new == actual and restored["rules"] == old["rules"]
                            and restored["revision"] == self.grants[node]["ruleRevision"] + 1,
                            "baseline not restored")
                    self.grants[node]["ruleRevision"] = restored["revision"]
                    record("clean", owner=node, revision=restored["revision"])
                except Exception as exc:
                    unresolved.append(node)
                    record("unresolved", owner=node, reason=type(exc).__name__)
            if unresolved:
                raise RecoveryFailed(unresolved)


def run(binary):
    boots = set()
    for fault in ("none", "partial", "changed"):
        with launch(binary, "gmsc") as port:
            lab = Lab(port, binary)
            require(lab.expected["bootId"] not in boots, "boot identity reused")
            boots.add(lab.expected["bootId"])
            try:
                lab.policies(fault)
            except Conflict:
                if fault != "partial":
                    raise
            except RecoveryFailed as err:
                if fault != "changed" or err.args[0] != ["msc-a"]:
                    raise
            else:
                require(fault == "none", "expected refusal was lost")
                lab.check_roles()
            if fault != "none":
                require(not lab.drain(time.monotonic() + 2), "stimulus during fault injection")
                for node, revision in (("hlr-a", 3), ("msc-a", 2 if fault == "partial" else 3)):
                    state = lab.call("GET", "nodes/" + node + "/rules")[0]
                    require(state == {"rules": [], "revision": revision}, "other writer overwritten")
            record("verified", scenario=fault)
    print("PASS delivery linked MT, denied SRI without MT, lost receipts, rollback and expected recovery refusal")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    run(parser.parse_args().binary.resolve(strict=True))

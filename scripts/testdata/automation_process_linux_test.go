// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Guest discovery, guarded delivery commands and retained receipts across an IPSP reopen.
// SPDX-AI-Date: 2026-12-20

//go:build linux && mapkit_sctp

package sim

import (
	"os"
	"testing"
)

const (
	discoveryPath = "/sim/v1/capabilities"
	checkPath     = "/sim/v1/preflight"
	guardedPath   = "/sim/v1/commands/submit"
	resolvePath   = "/sim/v1/commands/resolve"
)

func discoverLab(t *testing.T, a *labProcess) Capabilities {
	t.Helper()
	var c Capabilities
	a.request("GET", discoveryPath, "", nil, "").check(t, 200, &c)
	n := a.link(t).SIGTRAN
	if !c.Ready || c.Contract != AutomationVersion || c.BootID == "" || len(c.BuildID) != 64 || len(c.EndpointDigest) != 64 ||
		c.Transport != "sigtran" || c.Generation != n.Generation || len(c.Bindings) != len(n.IPSP.Bindings) {
		t.Fatal("incomplete discovery")
	}
	for _, b := range n.IPSP.Bindings {
		found := false
		for _, g := range c.Bindings {
			if g.Ownership == b.Ownership && g.Role == b.Role {
				found = true
				break
			}
		}
		if !found {
			t.Fatal("discovery differs from active ownership")
		}
	}
	return c
}

func labGuard(t *testing.T, a *labProcess, c Capabilities, r Requirement) string {
	t.Helper()
	result := a.request("POST", checkPath, "", Preflight{c.Baseline, r}, "")
	var baseline struct{ BootID, Cursor string }
	result.check(t, 200, &baseline)
	if result.etag == "" || baseline.BootID != c.BootID || baseline.Cursor != c.Cursor {
		t.Fatal("missing baseline")
	}
	return result.etag
}

func labResolve(t *testing.T, a *labProcess, key string, c Capabilities, q Request, want httpResult) {
	t.Helper()
	got := a.request("POST", resolvePath, key, Resolution{c.Contract, c.BootID, q.Digest()}, "")
	got.check(t, 200, nil)
	if got.body != want.body || got.location != want.location {
		t.Fatal("lost original command receipt")
	}
}

func TestSIGTRANGuestAutomation(t *testing.T) {
	guestOnly(t)
	w := labWire{t: t, p: gmscProfile(t), f: labIPSP(t, "hlr-cs", "ipsp-gmsc.json"), profilePath: "/examples/gmsc-profile.json"}
	w.connect(1)
	first := discoverLab(t, w.app)
	raw, err := os.ReadFile(w.profilePath)
	if err != nil || first.ProfileDigest != digest(raw) || first.EndpointDigest != digest(asJSON(t, w.f)) {
		t.Fatal("startup bytes changed")
	}
	q := sriRequest(w.p)
	q.BindingID = "query"
	required := Requirement{"query", "smsc", "outbound", procedure}
	submit := func(key string, c Capabilities) httpResult {
		tag := labGuard(t, w.app, c, required)
		result := w.app.request("POST", guardedPath, key, q, tag)
		var op Operation
		result.check(t, 202, &op)
		msg, err := w.data(0).SRISMBegin()
		if err != nil || msg.Request != w.p.request(q.Subscriber) || op.Ownership != w.status().Bindings[0].Ownership {
			t.Fatal("wire or owner mismatch")
		}
		labResolve(t, w.app, key, c, q, result)
		w.respond(0, msg, w.p.Routes["route-a"].result())
		w.app.outcome(t, result.location, "result")
		return result
	}
	receipt := submit("private-key", first)
	old := discoverLab(t, w.app)
	stale := labGuard(t, w.app, old, required)
	w.ledger(2)
	w.retire()
	w.app.request("POST", guardedPath, "down", q, stale).check(t, 503, nil)
	w.connect(2)
	next := discoverLab(t, w.app)
	if old.Generation == next.Generation || old.BootID != next.BootID || old.BuildID != next.BuildID ||
		old.ProfileDigest != next.ProfileDigest || old.EndpointDigest != next.EndpointDigest || old.Cursor != next.Cursor {
		t.Fatal("reopen changed process identity or reused association")
	}
	w.app.request("POST", checkPath, "", Preflight{old.Baseline, required}, "").check(t, 412, nil)
	w.app.request("POST", guardedPath, "stale", q, stale).check(t, 412, nil)
	labResolve(t, w.app, "private-key", old, q, receipt)
	w.ledger(2)
	submit("fresh", next)
	rows := w.ledger(4)
	if rows[0].Instance != old.Generation || rows[2].Instance != next.Generation || rows[0].OperationID == rows[2].OperationID {
		t.Fatal("ambiguous history")
	}
	w.retire()
	t.Log("HLR/CS guarded SRI, read-only pending and retired receipts, stale guard refused, fresh association accepted")
}

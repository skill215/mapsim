// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Guest-only raw peer checks and CLI pairs for opt-in serving-node lists.
// SPDX-AI-Date: 2026-12-19

//go:build linux && mapkit_sctp

package sim

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

func TestSIGTRANGuestReportNodes(t *testing.T) {
	guestOnly(t)
	for _, profile := range []string{"strict", "hlr-cs", "smsc"} {
		for _, role := range []string{"gmsc", "hlr"} {
			t.Run(profile+"/"+role, func(t *testing.T) {
				p := nodeProfile(t)
				p.Report.ServingNodes["oversize"] = ServingNode{DiameterName: strings.Repeat("long.", 42) + "lab.invalid", DiameterRealm: "lab.invalid"}
				raw, err := json.Marshal(p)
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(t.TempDir(), "profile")
				if err = os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
				w := labWire{t: t, p: p, f: labIPSP(t, profile, "ipsp-report-nodes-"+role+".json"), profilePath: path}
				w.connect(1)
				check := func() {
					st := w.status()
					if !st.Bindings[0].SMServingNodeLists || st.Bindings[1].SMServingNodeLists {
						t.Fatal("capability escaped query")
					}
				}
				check()
				if role == "gmsc" {
					w.nodeCaller()
				} else {
					w.nodeReceiver()
				}
				check()
				w.retire()
				w.app.stop(t)
			})
		}
	}
}

func (w *labWire) nodeCaller() {
	t, app := w.t, w.app
	q := reportSubmission()
	q.TimeoutMS = 15000
	q.FailedSMServingNodes = NodeList{"oversize"}
	size := app.request("POST", queries, "normal", q, "")
	size.check(t, 422, nil)
	if !strings.Contains(size.body, "report_too_large") {
		t.Fatal(size)
	}
	w.ledger(0)
	start := func(key string, failed NodeList) (httpResult, codec.ReportSMDeliveryStatusBegin) {
		t.Helper()
		q.FailedSMServingNodes = failed
		a := app.request("POST", queries, key, q, "")
		var r Operation
		a.check(t, 202, &r)
		if r.Ownership != w.status().Bindings[0].Ownership || r.FailedSMServingNodes != failed || app.request("POST", queries, key, q, "") != a {
			t.Fatal("receipt", r)
		}
		b, err := w.data(0).ReportSMDeliveryStatusBegin()
		expected := w.p.reportRequest("sub-a", mapkit.DeliveryAbsentSubscriber)
		expected.FailedSMServingNodes, _ = w.p.Report.resolve(failed)
		if err != nil || b.Request != expected {
			t.Fatal("failed list wire", err)
		}
		return a, b
	}
	respond := func(index int, b codec.ReportSMDeliveryStatusBegin, res mapkit.ReportSMDeliveryStatusResult) {
		w.write(w.path(index), codec.ReportSMDeliveryStatusResponse{Kind: codec.End, Accept: true, DTID: b.OTID, InvokeID: b.InvokeID, Reply: res})
	}
	rule := nodeReportRule()
	rule.Action.StoredMSISDN = "stored-a"
	valid, err := w.p.reportResult(rule)
	if err != nil {
		t.Fatal(err)
	}
	normal, b := start("normal", NodeList{})
	respond(0, b, valid)
	listed, c := start("listed", rule.Match.FailedSMServingNodes)
	respond(1, c, valid)
	eventually(t, "wrong list owner", func() bool { return w.status().Bindings[1].Rejections["owner"] == 1 })
	w.pending(normal)
	w.pending(listed)
	respond(0, b, mapkit.ReportSMDeliveryStatusResult{})
	respond(0, c, valid)
	if op := app.outcome(t, normal.location, "result"); op.RegisteredSMServingNodes != (NodeList{}) || op.StoredMSISDN != "" {
		t.Fatal(op)
	}
	if op := app.outcome(t, listed.location, "result"); op.RegisteredSMServingNodes != rule.Action.RegisteredSMServingNodes || op.StoredMSISDN != "stored-a" {
		t.Fatal(op)
	}
	for key, n := range map[string]ServingNode{"overlap": w.p.Report.ServingNodes["node-0"], "foreign": {Number: "99900099"}} {
		a, v := start(key, rule.Match.FailedSMServingNodes)
		param, _ := valid.Parameter.Get()
		param.RegisteredSMServingNodes, err = mapkit.NewSMServingNodeList(n.address())
		if err != nil {
			t.Fatal(err)
		}
		respond(0, v, mapkit.ReportSMDeliveryStatusResult{Parameter: mapkit.Some(param)})
		if op := app.outcome(t, a.location, "local_error"); op.Reason != "invalid_reply" || op.RegisteredSMServingNodes != (NodeList{}) || op.StoredMSISDN != "" {
			t.Fatal(op)
		}
	}
	old := w.status().Bindings[0].Ownership
	w.retire()
	w.connect(2)
	fresh, v := start("fresh", rule.Match.FailedSMServingNodes)
	respond(0, v, valid)
	respond(0, v, valid)
	if op := app.outcome(t, fresh.location, "result"); op.Instance == old.Instance || op.BindingGeneration == old.BindingGeneration || op.RegisteredSMServingNodes != rule.Action.RegisteredSMServingNodes {
		t.Fatal(op)
	}
	if rows := w.ledger(10); rows[3].Ownership != old || rows[9].Ownership == old || rows[9].RegisteredSMServingNodes != rule.Action.RegisteredSMServingNodes {
		t.Fatal("history")
	}
	t.Log("listed GMSC, 5 reports, budget, unauthorized results, ownership and reopen")
}

func (w *labWire) nodeReceiver() {
	t, app := w.t, w.app
	rule := nodeReportRule()
	app.request("PUT", reportRules, "", policyBody(rule, goodRule(0)), "").check(t, 200, nil)
	bad := rule
	bad.Action.RegisteredSMServingNodes = NodeList{"oversize"}
	app.request("PUT", reportRules, "", policyBody(bad), "").check(t, 422, nil)
	app.request("PUT", "/sim/v1/nodes/alternate/rules", "", policyBody(rule), "").check(t, 422, nil)
	v := codec.ReportSMDeliveryStatusBegin{OTID: "node", InvokeID: -4, Request: w.p.reportRequest("sub-a", mapkit.DeliveryMemoryCapacityExceeded)}
	v.Request.FailedSMServingNodes, _ = w.p.Report.resolve(rule.Match.FailedSMServingNodes)
	w.write(w.path(1), v)
	// The capability check runs before procedure admission. Contrast
	// a listed Begin with an ordinary report on the same SRI-only peer.
	eventually(t, "capability denied", func() bool {
		b := w.status().Bindings[1]
		return b.Discards != nil && b.Discards.Other == 1 && b.Rejections["procedure"] == 0
	})
	plain := v
	plain.Request.FailedSMServingNodes = mapkit.SMServingNodeList{}
	w.write(w.path(1), plain)
	eventually(t, "other path denied", func() bool { return w.status().Bindings[1].Rejections["procedure"] == 1 })
	w.ledger(0)
	other := v
	other.OTID = "bad"
	other.Request.FailedSMServingNodes, _ = mapkit.NewSMServingNodeList(ServingNode{Number: "99900099"}.address())
	w.write(w.path(0), other)
	if ev := w.ledger(1)[0]; ev.Outcome != "invalid_profile" || ev.FailedSMServingNodes != (NodeList{}) || ev.RuleID != "" {
		t.Fatal(ev)
	}
	want, err := w.p.reportResult(rule)
	if err != nil {
		t.Fatal(err)
	}
	for round := 1; round <= 2; round++ {
		if round == 2 {
			w.retire()
			w.connect(2)
		}
		w.write(w.path(0), v)
		res, err := w.data(0).ReportSMDeliveryStatusResponse()
		if err != nil || res.Kind != codec.End || !res.Accept || res.DTID != v.OTID || res.InvokeID != v.InvokeID || res.Reply != want {
			t.Fatal("registered wire", err)
		}
		rows := w.ledger(1 + round*2)
		for _, ev := range rows[len(rows)-2:] {
			if ev.RuleID != rule.ID || ev.RuleRevision != 2 || ev.Ownership != w.status().Bindings[0].Ownership || ev.FailedSMServingNodes != rule.Match.FailedSMServingNodes || ev.RegisteredSMServingNodes != rule.Action.RegisteredSMServingNodes {
				t.Fatal(ev)
			}
		}
	}
	t.Log("listed HLR, 2 replies, budget rollback, foreign node and reopen")
}

func TestSIGTRANGuestReportNodeProcesses(t *testing.T) {
	guestOnly(t)
	for _, mode := range []string{"strict", "smsc", "mismatch"} {
		t.Run(mode, func(t *testing.T) {
			launch := func(role, addr string) *labProcess {
				profile, name := mode, "report-nodes"
				if mode == "mismatch" {
					profile = "strict"
					if role == "hlr" {
						name = "report"
					}
				}
				f := labIPSP(t, profile, "ipsp-"+name+"-"+role+".json")
				path := filepath.Join(t.TempDir(), "endpoint")
				if err := os.WriteFile(path, asJSON(t, f), 0600); err != nil {
					t.Fatal(err)
				}
				return launchLab(t, addr, "/examples/"+name+"-profile.json", path)
			}
			g := launch("gmsc", "127.0.0.1:18083")
			eventually(t, "listening", func() bool { return g.link(t).SIGTRAN.Bound })
			h := launch("hlr", "127.0.0.1:18084")
			eventually(t, "active", func() bool { return g.link(t).Ready && h.link(t).Ready })
			c, d := g.link(t).SIGTRAN.IPSP.Bindings[0], h.link(t).SIGTRAN.IPSP.Bindings[0]
			policy, want := "report-nodes-rules", "result"
			var q Request
			if err := json.Unmarshal(moExample(t, "report-nodes"), &q); err != nil {
				t.Fatal(err)
			}
			q.TimeoutMS = 15000
			if mode == "mismatch" {
				policy, want, q.TimeoutMS = "report-rules", "timeout", 1200
			}
			if !c.SMServingNodeLists || d.SMServingNodeLists != (mode != "mismatch") {
				t.Fatal("static permissions")
			}
			h.request("PUT", reportRules, "", moExample(t, policy), "").check(t, 200, nil)
			a := g.request("POST", queries, "listed", q, "")
			a.check(t, 202, nil)
			op := g.outcome(t, a.location, want)
			if op.Ownership != c.Ownership || op.FailedSMServingNodes != q.FailedSMServingNodes || op.Result != nil || op.LookupID != "" || g.request("POST", queries, "listed", q, "") != a {
				t.Fatal(op)
			}
			if mode == "mismatch" {
				discards := h.link(t).SIGTRAN.IPSP.Bindings[0].Discards
				if discards == nil || discards.Other != 1 || len(h.events(t)) != 0 || op.RegisteredSMServingNodes != (NodeList{}) {
					t.Fatal("mismatched capability", discards)
				}
			} else {
				rows := h.events(t)
				if op.RegisteredSMServingNodes != (NodeList{"node-5", "node-6", "node-7", "node-8", "node-9"}) || op.StoredMSISDN != "stored-a" ||
					len(rows) != 2 || rows[1].Ownership != d.Ownership || rows[1].RegisteredSMServingNodes != op.RegisteredSMServingNodes || rows[0].FailedSMServingNodes != q.FailedSMServingNodes {
					t.Fatal(op, rows)
				}
			}
			for _, name := range []string{"report", "gmsc-sri"} {
				req := g.request("POST", queries, name, moExample(t, name), "")
				req.check(t, 202, nil)
				got := g.outcome(t, req.location, "result")
				if got.Ownership != c.Ownership || (got.Result != nil) != (name == "gmsc-sri") || got.FailedSMServingNodes != (NodeList{}) || got.RegisteredSMServingNodes != (NodeList{}) {
					t.Fatal(got)
				}
			}
			// HLR records decision + reply per report and one SRI decision.
			count := 5
			if mode == "mismatch" {
				count = 3
			}
			in, out := h.events(t), g.events(t)
			if len(out) != 6 || len(in) != count || in[count-1].Procedure != procedure {
				t.Fatal("retry or missing history", in, out)
			}
			t.Logf("listed pair, mixed 5+5 %s, ordinary report and SRI intact", want)
		})
	}
}

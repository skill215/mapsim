// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Guest-only report and SRI interleaving, permissions, wire and process acceptance.
// SPDX-AI-Date: 2026-12-19

//go:build linux && mapkit_sctp

package sim

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

const reportRules = "/sim/v1/nodes/query/rules"

func (w *labWire) reportCaller() {
	t := w.t
	w.connect(1)
	app := w.app
	shared := w.p.Report.ShareSRI
	path := w.status().Bindings[0]
	if !path.OriginateReport || path.ReceiveReport || path.ReportOnly == shared || w.status().Bindings[1].OriginateReport {
		t.Fatal("wrong GMSC permission")
	}
	q := reportSubmission()
	q.TimeoutMS = 20000
	bad := q
	bad.BindingID = "alternate"
	app.request("POST", queries, "denied", bad, "").check(t, 422, nil)
	if !shared {
		sri := sriRequest(w.p)
		sri.BindingID = q.BindingID
		app.request("POST", queries, "denied", sri, "").check(t, 422, nil)
	}
	w.ledger(0)
	start := func(key, value string) (httpResult, codec.ReportSMDeliveryStatusBegin) {
		t.Helper()
		req := q
		req.DeliveryOutcome = value
		a := app.request("POST", queries, key, req, "")
		var r Operation
		a.check(t, 202, &r)
		if r.Ownership != w.status().Bindings[0].Ownership || r.DeliveryOutcome != value || app.request("POST", queries, key, req, "") != a {
			t.Fatal("report receipt", r)
		}
		begin, err := w.data(0).ReportSMDeliveryStatusBegin()
		if err != nil || len(begin.OTID) != 4 || begin.InvokeID != 1 || begin.Request != w.p.reportRequest("sub-a", deliveryOutcomes[value]) || begin.Request.FailedSMServingNodes.Present() {
			t.Fatal("report Begin", err)
		}
		return a, begin
	}
	end := func(i int, v codec.ReportSMDeliveryStatusBegin, reply mapkit.ReportSMDeliveryStatusReply) {
		w.write(w.path(i), codec.ReportSMDeliveryStatusResponse{Kind: codec.End, Accept: true, DTID: v.OTID, InvokeID: v.InvokeID, Reply: reply})
	}
	a, first := start("absent", "absentSubscriber")
	if shared {
		lookup, sri := w.submit(0, "lookup", 20000)
		if first.OTID == sri.OTID {
			t.Fatal("overlapping OTID")
		}
		w.respond(0, sri, w.p.Routes["route-a"].result())
		if op := app.outcome(t, lookup.location, "result"); op.Result == nil || op.DeliveryOutcome != "" {
			t.Fatal(op)
		}
	}
	b, second := start("memory", "memoryCapacityExceeded")
	if second.OTID == first.OTID {
		t.Fatal("report OTID reused")
	}
	ack := mapkit.ReportSMDeliveryStatusResult{}
	end(1, first, ack)
	eventually(t, "wrong report owner", func() bool { return w.status().Bindings[1].Rejections["owner"] == 1 })
	// Same accepting context, DTID and Invoke ID but a result for operation 45.
	w.respond(0, codec.SRISMBegin{OTID: first.OTID, InvokeID: first.InvokeID}, w.p.Routes["route-a"].result())
	end(0, second, mapkit.ReportSMDeliveryStatusError{Code: mapkit.MessageWaitingListFull})
	if op := app.outcome(t, b.location, "map_error"); op.LocalError != 33 || op.MapError != "messageWaitingListFull" || op.DeliveryOutcome != "memoryCapacityExceeded" {
		t.Fatal(op)
	}
	w.pending(a)
	stored := storedReport(w.p.Subscribers["sub-a"])
	end(0, first, stored)
	end(0, first, stored)
	if op := app.outcome(t, a.location, "result"); op.StoredMSISDN != "stored-a" || op.DeliveryOutcome != "absentSubscriber" || op.Result != nil || op.LookupID != "" {
		t.Fatal(op)
	}
	success, v := start("ok", "successfulTransfer")
	end(0, v, ack)
	if op := app.outcome(t, success.location, "result"); op.StoredMSISDN != "" || op.Result != nil {
		t.Fatal(op)
	}
	mismatch, m := start("mismatch", "absentSubscriber")
	end(0, m, storedReport(w.p.Subscribers["sub-b"]))
	if op := app.outcome(t, mismatch.location, "local_error"); op.Reason != "invalid_reply" || op.StoredMSISDN != "" || op.Result != nil {
		t.Fatal(op)
	}
	continued, c := start("continue", "absentSubscriber")
	w.write(w.path(0), codec.ReportSMDeliveryStatusResponse{Kind: codec.Continue, Accept: true, DTID: c.OTID, OTID: "ct", InvokeID: c.InvokeID, Reply: ack})
	app.outcome(t, continued.location, "result")
	w.write(w.path(0), codec.ReportSMDeliveryStatusResponse{Kind: codec.End, DTID: c.OTID})
	eventually(t, "report End", func() bool { return w.status().Bindings[0].Dialogues == 0 })
	rejected, r := start("reject", "absentSubscriber")
	w.write(w.path(0), codec.ReportSMDeliveryStatusResponse{Kind: codec.End, Accept: true, DTID: r.OTID,
		Reject: &mapkit.ComponentReject{HasInvokeID: true, InvokeID: r.InvokeID, Problem: mapkit.Problem{Class: mapkit.InvokeProblem, Code: 1}}})
	if op := app.outcome(t, rejected.location, "reject"); op.Reason != "component_reject" {
		t.Fatal(op)
	}
	aborted, u := start("abort", "absentSubscriber")
	w.write(w.path(0), codec.AbortMessage{DTID: u.OTID, Cause: mapkit.ProviderAbort{Source: mapkit.TransactionProvider, Cause: 1}})
	if op := app.outcome(t, aborted.location, "abort"); op.Reason != "provider_abort" {
		t.Fatal(op)
	}
	canceled, late := start("cancel", "absentSubscriber")
	app.request("POST", canceled.location+"/cancel", "", struct{}{}, "").check(t, 202, nil)
	app.outcome(t, canceled.location, "canceled")
	end(0, late, ack)
	lost, _ := start("lost", "absentSubscriber")
	w.retire()
	old := app.outcome(t, lost.location, "transport_error")
	app.request("POST", queries, "down", q, "").check(t, 503, nil)
	w.connect(2)
	if app.request("POST", queries, "lost", q, "") != lost {
		t.Fatal("lost operation replayed")
	}
	fresh, newBegin := start("fresh", "successfulTransfer")
	end(0, newBegin, ack)
	done := app.outcome(t, fresh.location, "result")
	if old.Ownership != path.Ownership || old.Instance == done.Instance || old.BindingGeneration == done.BindingGeneration ||
		app.outcome(t, lost.location, "transport_error").Ownership != old.Ownership {
		t.Fatal("wrong owner after reopen")
	}
	w.retire()
	count := 20
	if shared {
		count += 2
	}
	pending := map[string]Event{}
	completed := map[string]bool{}
	for _, ev := range w.ledger(count) {
		if shared && ev.Procedure == procedure && ev.Ownership == path.Ownership {
			continue
		}
		if ev.Procedure != reportProcedure || ev.OperationID == "" || ev.DeliveryOutcome == "" || ev.TPDU != "" || ev.LookupID != "" ||
			ev.BindingID != "query" || ev.Generation != ev.BindingGeneration || completed[ev.OperationID] {
			t.Fatal(ev)
		}
		if prev, ok := pending[ev.OperationID]; !ok && ev.Kind == "invoke" {
			pending[ev.OperationID] = ev
		} else if ok && ev.Kind == "completed" && prev.Ownership == ev.Ownership && prev.DeliveryOutcome == ev.DeliveryOutcome {
			delete(pending, ev.OperationID)
			completed[ev.OperationID] = true
		} else {
			t.Fatal(ev)
		}
	}
	if len(pending) != 0 || len(completed) != 10 {
		t.Fatal("report completion count")
	}
	t.Logf("GMSC 10 reports, all outcomes, wrong result and binding, TCAP, loss, shared SRI=%t", shared)
	app.stop(t)
}

func (w *labWire) reportReceiver() {
	t := w.t
	w.connect(1)
	app := w.app
	path := w.status().Bindings[0]
	shared := w.p.Report.ShareSRI
	if !path.ReceiveReport || path.OriginateReport || path.ReportOnly == shared || w.status().Bindings[1].ReceiveReport {
		t.Fatal("wrong HLR permission")
	}
	app.request("POST", queries, "denied", reportSubmission(), "").check(t, 422, nil)
	app.request("PUT", "/sim/v1/nodes/alternate/rules", "", policyBody(reportRule(Action{Kind: "result"})), "").check(t, 422, nil)
	policy := func(a Action) {
		rules := []Rule{reportRule(a)}
		if shared {
			rules = append(rules, goodRule(0))
		}
		app.request("PUT", reportRules, "", policyBody(rules...), "").check(t, 200, nil)
	}
	if !shared {
		w.rules(0, Action{Kind: "result", Fixture: "route-a"}, 422)
	}
	policy(Action{Kind: "result", StoredMSISDN: "stored-a", DelayMS: 2000})
	send := func(tid string, outcome mapkit.SMDeliveryOutcome) codec.ReportSMDeliveryStatusBegin {
		q := codec.ReportSMDeliveryStatusBegin{OTID: codec.TransactionID(tid), InvokeID: -4, Request: w.p.reportRequest("sub-a", outcome)}
		w.write(w.path(0), q)
		return q
	}
	answer := func(q codec.ReportSMDeliveryStatusBegin, want mapkit.ReportSMDeliveryStatusReply) {
		t.Helper()
		r, err := w.data(0).ReportSMDeliveryStatusResponse()
		if err != nil || r.Kind != codec.End || !r.Accept || r.DTID != q.OTID || r.InvokeID != q.InvokeID || r.Reply != want || r.Reject != nil {
			t.Fatal("report reply", err, r)
		}
		if v, ok := r.Reply.(mapkit.ReportSMDeliveryStatusResult); ok {
			if param, present := v.Parameter.Get(); present && param.RegisteredSMServingNodes.Present() {
				t.Fatal("unexpected registered list")
			}
		}
	}
	// Code 47 in MwdMngt v3 is not a report. A valid report on the
	// alternate SRI-only path also must not reach rule selection.
	w.write(w.path(0), moInput(wrongReportContext(t)))
	w.write(w.path(1), codec.ReportSMDeliveryStatusBegin{OTID: "no", InvokeID: 1, Request: w.p.reportRequest("sub-a", mapkit.DeliverySuccessfulTransfer)})
	if !shared {
		w.lookup(0, "no")
	}
	eventually(t, "report context and procedure", func() bool {
		st := w.status()
		d := st.Bindings[0].Discards
		return d != nil && d.Operation == 1 && st.Bindings[1].Rejections["procedure"] == 1 && (shared || st.Bindings[0].Rejections["procedure"] == 1)
	})
	w.ledger(0)
	first := send("r1", mapkit.DeliveryAbsentSubscriber)
	w.write(w.path(0), first)
	w.ledger(1)
	eventually(t, "duplicate report", func() bool { return w.status().Bindings[0].Rejections["duplicate"] == 1 })
	policy(Action{Kind: "map_error", Error: "messageWaitingListFull"})
	n := 2
	if shared {
		sri := w.lookup(0, "s1")
		w.answer(0, sri, w.p.Routes["route-a"].result())
		n++
	}
	answer(first, storedReport(w.p.Subscribers["sub-a"]))
	rows := w.ledger(n)
	if rows[0].RuleRevision != 2 || rows[n-1].RuleRevision != 2 || rows[n-1].InboundID != rows[0].InboundID || rows[n-1].StoredMSISDN != "stored-a" {
		t.Fatal(rows)
	}
	answer(send("r2", mapkit.DeliveryMemoryCapacityExceeded), mapkit.ReportSMDeliveryStatusError{Code: mapkit.MessageWaitingListFull})
	policy(Action{Kind: "result"})
	answer(send("r3", mapkit.DeliverySuccessfulTransfer), mapkit.ReportSMDeliveryStatusResult{})
	rows = w.ledger(n + 4)
	if rows[n].LocalError != 33 || rows[n+1].LocalError != 33 || rows[n].DeliveryOutcome != "memoryCapacityExceeded" || rows[n+2].DeliveryOutcome != "successfulTransfer" {
		t.Fatal(rows)
	}
	bad := first
	bad.OTID, bad.Request.MSISDN = "r4", "99900007777"
	w.write(w.path(0), bad)
	bad = first
	bad.OTID, bad.Request.ServiceCentreAddress = "r5", "99900007"
	w.write(w.path(0), bad)
	rows = w.ledger(n + 6)
	for _, row := range rows[n+4:] {
		if row.Kind != "unmatched" || row.Outcome != "invalid_profile" || row.RuleID != "" {
			t.Fatal(row)
		}
	}
	policy(Action{Kind: "silence"})
	send("r6", mapkit.DeliveryAbsentSubscriber)
	w.ledger(n + 7)
	policy(Action{Kind: "result", DelayMS: 30000})
	send("r7", mapkit.DeliverySuccessfulTransfer)
	w.ledger(n + 8)
	w.retire()
	rows = w.ledger(n + 9)
	if rows[n+6].Kind != "silence" || rows[n+8].Outcome != "canceled" || rows[n+8].InboundID != rows[n+7].InboundID {
		t.Fatal(rows)
	}
	for _, ev := range rows {
		if shared && ev.Procedure == procedure && ev.Kind == "result" {
			continue
		}
		if ev.Procedure != reportProcedure || ev.Ownership != path.Ownership || ev.InboundID == "" || ev.OperationID != "" || ev.DeliveryOutcome == "" {
			t.Fatal(ev)
		}
	}
	t.Logf("HLR 3 report replies, invalid MwdMngt operation, addresses, duplication and loss, shared SRI=%t", shared)
	app.stop(t)
}

func TestSIGTRANGuestReport(t *testing.T) {
	guestOnly(t)
	for _, mode := range []string{"strict", "hlr-cs", "smsc", "dedicated"} {
		for _, role := range []string{"gmsc", "hlr"} {
			t.Run(mode+"/"+role, func(t *testing.T) {
				profile := mode
				p := reportProfile(t)
				path := "/examples/report-profile.json"
				if profile == "dedicated" {
					profile = "strict"
					p.Report.ShareSRI = false
					path = filepath.Join(t.TempDir(), "profile")
					raw, err := json.Marshal(p)
					if err != nil {
						t.Fatal(err)
					}
					if err = os.WriteFile(path, raw, 0600); err != nil {
						t.Fatal(err)
					}
				}
				w := labWire{t: t, p: p, f: labIPSP(t, profile, "ipsp-report-"+role+".json"), profilePath: path}
				if role == "gmsc" {
					w.reportCaller()
				} else {
					w.reportReceiver()
				}
			})
		}
	}
}

func TestSIGTRANGuestReportProcesses(t *testing.T) {
	guestOnly(t)
	for _, profile := range []string{"strict", "smsc"} {
		t.Run(profile, func(t *testing.T) {
			launch := func(role, addr string) *labProcess {
				f := labIPSP(t, profile, "ipsp-report-"+role+".json")
				path := filepath.Join(t.TempDir(), "endpoint")
				if err := os.WriteFile(path, asJSON(t, f), 0600); err != nil {
					t.Fatal(err)
				}
				return launchLab(t, addr, "/examples/report-profile.json", path)
			}
			g := launch("gmsc", "127.0.0.1:18083")
			eventually(t, "GMSC listening", func() bool { return g.link(t).SIGTRAN.Bound })
			h := launch("hlr", "127.0.0.1:18084")
			eventually(t, "both ready", func() bool { return g.link(t).Ready && h.link(t).Ready })
			caller, receiver := g.link(t).SIGTRAN.IPSP.Bindings[0].Ownership, h.link(t).SIGTRAN.IPSP.Bindings[0].Ownership
			h.request("PUT", reportRules, "", moExample(t, "report-rules"), "").check(t, 200, nil)
			var q Request
			if err := json.Unmarshal(moExample(t, "report"), &q); err != nil || q != reportSubmission() {
				t.Fatal("report example", err)
			}
			q.TimeoutMS = 15000
			submit := func(key, outcome, want string) Operation {
				q.DeliveryOutcome = outcome
				r := g.request("POST", queries, key, q, "")
				r.check(t, 202, nil)
				if g.request("POST", queries, key, q, "") != r {
					t.Fatal("receipt changed")
				}
				op := g.outcome(t, r.location, want)
				if op.Ownership != caller || op.DeliveryOutcome != outcome || op.Result != nil || op.LookupID != "" {
					t.Fatal(op)
				}
				return op
			}
			if op := submit("absent", "absentSubscriber", "result"); op.StoredMSISDN != "stored-a" {
				t.Fatal(op)
			}
			if op := submit("ok", "successfulTransfer", "result"); op.StoredMSISDN != "" {
				t.Fatal(op)
			}
			ls := g.request("POST", queries, "sri", moExample(t, "gmsc-sri"), "")
			ls.check(t, 202, nil)
			if op := g.outcome(t, ls.location, "result"); op.Ownership != caller || op.Result == nil || op.DeliveryOutcome != "" {
				t.Fatal(op)
			}
			h.request("PUT", reportRules, "", policyBody(reportRule(Action{Kind: "map_error", Error: "messageWaitingListFull", DelayMS: 150})), "").check(t, 200, nil)
			if op := submit("memory", "memoryCapacityExceeded", "map_error"); op.LocalError != 33 || op.MapError != "messageWaitingListFull" {
				t.Fatal(op)
			}
			h.request("PUT", reportRules, "", policyBody(reportRule(Action{Kind: "silence"})), "").check(t, 200, nil)
			q.TimeoutMS = 1000
			submit("silent", "absentSubscriber", "timeout")
			in, out := h.events(t), g.events(t)
			if len(in) != 8 || len(out) != 10 || in[0].StoredMSISDN != "stored-a" || in[2].RuleID != "accept-report" || in[4].Procedure != procedure ||
				in[5].LocalError != 33 || in[7].Kind != "silence" {
				t.Fatal("unexpected history", in, out)
			}
			for _, ev := range in {
				if ev.Ownership != receiver || ev.InboundID == "" || ev.OperationID != "" || ev.Kind == "reply" && ev.Outcome != "accepted" {
					t.Fatal(ev)
				}
			}
			for i, ev := range out {
				if ev.Ownership != caller || ev.OperationID == "" || ev.Procedure != procedure && ev.Procedure != reportProcedure ||
					i%2 == 0 && ev.Kind != "invoke" || i%2 == 1 && (ev.Kind != "completed" || ev.OperationID != out[i-1].OperationID) {
					t.Fatal(ev)
				}
			}
			t.Log("two mapsim processes, 4 reports and 1 SRI, stored and bare ACK, error 33, timeout")
		})
	}
}

// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Guest-only Alert v2 wire contracts, concurrent SRI and two-process REST flows.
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

func (w *labWire) alertCaller() {
	t := w.t
	w.connect(1)
	app := w.app
	path := w.status().Bindings[0]
	if !path.OriginateAlert || path.ReceiveAlert || path.OriginateMO || path.ReceiveMO {
		t.Fatal("wrong HLR permissions")
	}
	q := alertSubmission()
	q.TimeoutMS = 20000
	bad := q
	bad.BindingID = "serving"
	app.request("POST", queries, "denied", bad, "").check(t, 422, nil)
	start := func(key string) (httpResult, codec.AlertServiceCentreBegin) {
		a := app.request("POST", queries, key, q, "")
		var op Operation
		a.check(t, 202, &op)
		if op.Ownership != w.status().Bindings[0].Ownership || app.request("POST", queries, key, q, "") != a {
			t.Fatal("alert receipt")
		}
		v, err := w.data(0).AlertServiceCentreBegin()
		if err != nil || len(v.OTID) != 4 || v.InvokeID != 1 || v.Request != (mapkit.AlertServiceCentreRequest{MSISDN: "99900001234", ServiceCentreAddress: "99900002"}) {
			t.Fatal("alert v2 wire contract", err)
		}
		return a, v
	}
	end := func(i int, v codec.AlertServiceCentreBegin, reply mapkit.AlertServiceCentreReply) {
		w.write(w.path(i), codec.AlertServiceCentreResponse{Kind: codec.End, Accept: true, DTID: v.OTID, InvokeID: v.InvokeID, Reply: reply})
	}
	a, first := start("first")
	b, second := start("second")
	if first.OTID == second.OTID {
		t.Fatal("reused live OTID")
	}
	end(0, second, mapkit.AlertServiceCentreError{Code: mapkit.SystemFailure, NetworkResource: mapkit.Some(uint8(2))})
	if op := app.outcome(t, b.location, "map_error"); op.MapError != "systemFailure" || op.LocalError != 34 || op.Ownership != path.Ownership {
		t.Fatal(op)
	}
	ack := mapkit.AlertServiceCentreResult{}
	// Same DTID and Invoke ID, but the accepting context is MT v3.
	w.write(w.path(0), codec.ForwardSMResponse{Procedure: mapkit.MTRelayV3, Kind: codec.End, Accept: true,
		DTID: first.OTID, InvokeID: first.InvokeID, Reply: mapkit.ForwardSMResult{}})
	end(1, first, ack)
	eventually(t, "wrong binding", func() bool { return w.status().Bindings[1].Rejections["owner"] == 1 })
	// Serve SRI on this same HLR while the confirmed alert is still pending.
	w.rules(0, Action{Kind: "result", Fixture: "route-a"}, 200)
	sri := w.lookup(0, "s1")
	w.answer(0, sri, w.p.Routes["route-a"].result())
	w.pending(a)
	end(0, first, ack)
	end(0, first, ack)
	if op := app.outcome(t, a.location, "result"); op.Result != nil || op.LookupID != "" || op.Ownership != path.Ownership {
		t.Fatal(op)
	}
	continued, c := start("continue")
	w.write(w.path(0), codec.AlertServiceCentreResponse{Kind: codec.Continue, Accept: true,
		DTID: c.OTID, OTID: "ct", InvokeID: c.InvokeID, Reply: ack})
	app.outcome(t, continued.location, "result")
	eventually(t, "continued dialogue", func() bool {
		b := w.status().Bindings[0]
		return b.Pending == 0 && b.Dialogues == 1
	})
	w.write(w.path(0), codec.AlertServiceCentreResponse{Kind: codec.End, DTID: c.OTID})
	eventually(t, "continued End", func() bool { return w.status().Bindings[0].Dialogues == 0 })
	rejected, r := start("reject")
	w.write(w.path(0), codec.AlertServiceCentreResponse{Kind: codec.End, Accept: true, DTID: r.OTID,
		Reject: &mapkit.ComponentReject{HasInvokeID: true, InvokeID: r.InvokeID, Problem: mapkit.Problem{Class: mapkit.InvokeProblem, Code: 1}}})
	if op := app.outcome(t, rejected.location, "reject"); op.Reason != "component_reject" || op.Layer != "tcap" {
		t.Fatal(op)
	}
	aborted, u := start("abort")
	w.write(w.path(0), codec.AbortMessage{DTID: u.OTID, Cause: mapkit.ProviderAbort{Source: mapkit.TransactionProvider, Cause: 1}})
	if op := app.outcome(t, aborted.location, "abort"); op.Reason != "provider_abort" || op.Layer != "tcap" {
		t.Fatal(op)
	}
	canceled, late := start("cancel")
	app.request("POST", canceled.location+"/cancel", "", struct{}{}, "").check(t, 202, nil)
	app.outcome(t, canceled.location, "canceled")
	end(0, late, ack)
	lost, _ := start("lost")
	w.retire()
	old := app.outcome(t, lost.location, "transport_error")
	app.request("POST", queries, "down", q, "").check(t, 503, nil)
	w.connect(2)
	if app.request("POST", queries, "lost", q, "") != lost {
		t.Fatal("replayed after loss")
	}
	fresh, v := start("fresh")
	end(0, v, ack)
	done := app.outcome(t, fresh.location, "result")
	if old.Ownership != path.Ownership || old.Instance == done.Instance || old.BindingGeneration == done.BindingGeneration ||
		app.outcome(t, lost.location, "transport_error").Ownership != old.Ownership {
		t.Fatal("stale owner")
	}
	w.retire()
	pending := map[string]Ownership{}
	completed := map[string]bool{}
	for _, ev := range w.ledger(17) {
		if ev.Procedure == procedure && ev.Kind == "result" && ev.Ownership == path.Ownership {
			continue
		}
		if ev.Procedure != alertProcedure || ev.TPDU != "" || ev.OperationID == "" || ev.AddressForm != "msisdn" || ev.LookupID != "" || completed[ev.OperationID] {
			t.Fatal(ev)
		}
		if prev, ok := pending[ev.OperationID]; !ok && ev.Kind == "invoke" {
			pending[ev.OperationID] = ev.Ownership
		} else if ok && ev.Kind == "completed" && ev.Ownership == prev {
			completed[ev.OperationID] = true
			delete(pending, ev.OperationID)
		} else {
			t.Fatal(ev)
		}
	}
	if len(completed) != 8 || len(pending) != 0 {
		t.Fatal("terminal history")
	}
	t.Log("HLR 8 alerts, concurrent SRI, wrong binding and context, error 34, Continue, Reject, Abort, cancellation, loss and replacement")
	app.stop(t)
}

func (w *labWire) alertReceiver() {
	t := w.t
	w.connect(1)
	app := w.app
	path := w.status().Bindings[0]
	if !path.ReceiveAlert || path.OriginateAlert || path.ReceiveMO || path.MOIMSI != "" {
		t.Fatal("wrong alert receiver permissions")
	}
	app.request("POST", queries, "denied", alertSubmission(), "").check(t, 422, nil)
	app.request("PUT", homeRules, "", moExample(t, "iwmsc-rules"), "").check(t, 422, nil)
	policy := func(a Action) {
		app.request("PUT", homeRules, "", policyBody(alertRule(a)), "").check(t, 200, nil)
	}
	policy(Action{Kind: "result", DelayMS: 1500})
	q := codec.AlertServiceCentreBegin{OTID: "a1", InvokeID: -6, Request: w.p.alertRequest("sub-a")}
	w.write(w.path(0), moInput(unsupportedAlert(t, q)))
	// An omitted IMSI is valid on ingress only. Keep the verified wire
	// input intact instead of asking the originating encoder to emit it.
	raw, _ := omittedMO(t)
	w.write(w.path(0), moInput(raw))
	eventually(t, "wrong context and unauthorized MO", func() bool {
		b := w.status().Bindings[0]
		return b.Discards != nil && b.Discards.Context == 1 && b.Rejections["procedure"] == 1
	})
	w.ledger(0)
	w.write(w.path(0), q)
	w.write(w.path(0), q)
	w.ledger(1)
	eventually(t, "duplicate Alert Begin", func() bool { return w.status().Bindings[0].Rejections["duplicate"] == 1 })
	policy(Action{Kind: "map_error", Error: "unexpectedDataValue"})
	answer := func(want mapkit.AlertServiceCentreReply) {
		// mapkit rejects a result with a nested operation or parameter.
		r, err := w.data(0).AlertServiceCentreResponse()
		if err != nil || r.Kind != codec.End || !r.Accept || r.InvokeID != q.InvokeID || r.DTID != q.OTID || r.Reply != want || r.Reject != nil {
			t.Fatal("alert reply", r, err)
		}
	}
	answer(mapkit.AlertServiceCentreResult{})
	w.ledger(2)
	q.OTID = "a2"
	q.Request.ServiceCentreAddress = "99900009"
	w.write(w.path(0), q)
	w.ledger(3)
	q.OTID = "a3"
	q.Request = w.p.alertRequest("sub-a")
	w.write(w.path(0), q)
	answer(mapkit.AlertServiceCentreError{Code: mapkit.UnexpectedDataValue})
	w.ledger(5)
	policy(Action{Kind: "result", DelayMS: 30000})
	q.OTID = "a4"
	w.write(w.path(0), q)
	w.ledger(6)
	w.retire()
	rows := w.ledger(7)
	if rows[0].RuleRevision != 2 || rows[1].RuleRevision != 2 || rows[1].InboundID != rows[0].InboundID || rows[1].Outcome != "accepted" ||
		rows[2].Outcome != "invalid_profile" || rows[3].LocalError != 36 || rows[4].LocalError != 36 || rows[4].Outcome != "accepted" ||
		rows[6].Outcome != "canceled" || rows[5].InboundID != rows[6].InboundID {
		t.Fatal(rows)
	}
	for _, row := range rows {
		if row.Procedure != alertProcedure || row.Ownership != path.Ownership || row.OperationID != "" || row.InboundID == "" {
			t.Fatal(row)
		}
	}
	t.Log("IWMSC v2 ACK without result field, error 36, v3 and MO rejected, duplicate and loss")
	app.stop(t)
}

func TestSIGTRANGuestAlert(t *testing.T) {
	guestOnly(t)
	for _, profile := range []string{"strict", "hlr-cs", "smsc"} {
		for _, role := range []string{"hlr", "iwmsc"} {
			t.Run(profile+"/"+role, func(t *testing.T) {
				f := labIPSP(t, profile, "ipsp-alert-"+role+".json")
				w := labWire{t: t, p: alertProfile(t), f: f, profilePath: "/examples/alert-profile.json"}
				if role == "hlr" {
					w.alertCaller()
				} else {
					w.alertReceiver()
				}
			})
		}
	}
}

func TestSIGTRANGuestAlertProcesses(t *testing.T) {
	guestOnly(t)
	for _, profile := range []string{"strict", "smsc"} {
		t.Run(profile, func(t *testing.T) {
			launch := func(role, addr string) *labProcess {
				f := labIPSP(t, profile, "ipsp-alert-"+role+".json")
				path := filepath.Join(t.TempDir(), "endpoint")
				if err := os.WriteFile(path, asJSON(t, f), 0600); err != nil {
					t.Fatal(err)
				}
				return launchLab(t, addr, "/examples/alert-profile.json", path)
			}
			h := launch("hlr", "127.0.0.1:18083")
			eventually(t, "HLR listening", func() bool { return h.link(t).SIGTRAN.Bound })
			sc := launch("iwmsc", "127.0.0.1:18084")
			eventually(t, "ready", func() bool { return h.link(t).Ready && sc.link(t).Ready })
			caller, receiver := h.link(t).SIGTRAN.IPSP.Bindings[0].Ownership, sc.link(t).SIGTRAN.IPSP.Bindings[0].Ownership
			var q Request
			if err := json.Unmarshal(moExample(t, "alert"), &q); err != nil || q != alertSubmission() {
				t.Fatal("alert example", err)
			}
			submit := func(key, want string) Operation {
				a := h.request("POST", queries, key, q, "")
				a.check(t, 202, nil)
				if h.request("POST", queries, key, q, "") != a {
					t.Fatal("changed acceptance")
				}
				op := h.outcome(t, a.location, want)
				if op.Ownership != caller || op.Result != nil || op.LookupID != "" {
					t.Fatal("unexpected alert result", op)
				}
				return op
			}
			sc.request("PUT", homeRules, "", moExample(t, "alert-rules"), "").check(t, 200, nil)
			q.TimeoutMS = 15000
			submit("ack", "result")
			fail := alertRule(Action{Kind: "map_error", Error: "dataMissing", DelayMS: 150})
			sc.request("PUT", homeRules, "", policyBody(fail), "").check(t, 200, nil)
			if op := submit("error", "map_error"); op.LocalError != 35 || op.MapError != "dataMissing" {
				t.Fatal(op)
			}
			sc.request("PUT", homeRules, "", policyBody(alertRule(Action{Kind: "silence"})), "").check(t, 200, nil)
			q.TimeoutMS = 1000
			submit("timeout", "timeout")
			in, out := sc.events(t), h.events(t)
			if len(in) != 5 || len(out) != 6 || in[0].Kind != "result" || in[2].Kind != "map_error" || in[2].LocalError != 35 || in[4].Kind != "silence" {
				t.Fatal("unexpected events", in, out)
			}
			for _, ev := range in {
				if ev.Ownership != receiver || ev.Procedure != alertProcedure || ev.OperationID != "" || ev.InboundID == "" || ev.Kind == "reply" && ev.Outcome != "accepted" {
					t.Fatal(ev)
				}
			}
			for i, ev := range out {
				if ev.Ownership != caller || ev.Procedure != alertProcedure || ev.OperationID == "" ||
					i%2 == 0 && ev.Kind != "invoke" || i%2 == 1 && (ev.Kind != "completed" || ev.OperationID != out[i-1].OperationID) {
					t.Fatal(ev)
				}
			}
			t.Log("two mapsim processes, 3 alerts, ACK, error 35, silence, no redelivery")
		})
	}
}

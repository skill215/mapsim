// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Isolated VLR, IMS and HLR wire peers, binding lifecycle and explicit waiting scenario.
// SPDX-AI-Date: 2026-12-22

//go:build linux && mapkit_sctp

package sim

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

const readyRules = "/sim/v1/nodes/availability/rules"

func TestSIGTRANGuestReadyIMS(t *testing.T) {
	guestOnly(t)
	for _, mode := range []string{"strict", "hlr-cs", "smsc"} {
		t.Run(mode, func(t *testing.T) {
			w := labWire{t: t, p: readinessProfile(t, "ready-ims"), f: labIPSP(t, mode, "ipsp-ready-ims-hlr.json"), profilePath: "/examples/ready-ims-profile.json"}
			w.connect(1)
			app := w.app
			app.request("PUT", readyRules, "", moExample(t, "ready-rules"), "").check(t, 200, nil)
			q := readinessRequest()
			q.Source = "ims-a"
			app.request("POST", queries, "no-ims-origination", q, "").check(t, 422, nil)
			start := codec.ReadyForSMBegin{OTID: "a", InvokeID: 37,
				Request: mapkit.ReadyForSMRequest{IMSI: w.p.Ready.IMSIs["sub-a"], AlertReason: mapkit.MSPresent}}
			for i, ind := range []mapkit.NodeIndicator{mapkit.NoNodeIndicator, mapkit.GPRSNode} {
				bad := start
				bad.OTID = codec.TransactionID(string(rune('x' + i)))
				bad.Request.Indicator = ind
				w.write(w.path(0), bad)
				if ev := w.ledger(i + 1)[i]; ev.Outcome != "invalid_profile" || ev.Kind != "unmatched" || ev.RuleID != "" {
					t.Fatal("cross-profile match", ev)
				}
			}
			start.Request.Indicator = mapkit.IMSNode
			for i, want := range []mapkit.ReadyForSMReply{
				mapkit.ReadyForSMResult{},
				mapkit.ReadyForSMResult{Parameter: mapkit.Some(mapkit.ReadyForSMResultParam{})},
				mapkit.ReadyForSMError{Code: mapkit.UnknownSubscriberCode},
			} {
				b := start
				b.OTID = codec.TransactionID(string(rune('a' + i)))
				if i == 1 {
					b.Request.AlertReason = mapkit.MemoryAvailable
				}
				if i == 2 {
					b.Request.IMSI = w.p.Ready.IMSIs["sub-b"]
				}
				w.write(w.path(0), b)
				end, err := w.data(0).ReadyForSMResponse()
				if err != nil || !end.Accept || end.Kind != codec.End || end.DTID != b.OTID || end.InvokeID != b.InvokeID || end.Reply != want {
					t.Fatal("IMS reply", err, end)
				}
			}
			rows := w.ledger(8)
			for i, ev := range rows[2:] {
				if ev.NodeIndicator != "ims" || ev.RuleRevision != 2 || ev.RemotePeer != "ims-a" ||
					i%2 == 1 && (ev.Kind != "reply" || ev.Outcome != "accepted" || ev.InboundID != rows[i+1].InboundID) {
					t.Fatal("IMS evidence", ev)
				}
			}
			w.retire()
			app.stop(t)
		})
	}
}

func TestSIGTRANGuestReady(t *testing.T) {
	guestOnly(t)
	for _, mode := range []string{"strict", "hlr-cs", "smsc"} {
		for _, side := range []string{"services", "hlr"} {
			t.Run(mode+"/"+side, func(t *testing.T) {
				w := labWire{t: t, p: readinessProfile(t, "waiting"), f: labIPSP(t, mode, "ipsp-waiting-"+side+".json"), profilePath: "/examples/waiting-profile.json"}
				w.connect(1)
				st := w.status().Bindings
				if len(st) != 3 || st[0].OriginateReady != (side == "services") || st[0].ReceiveReady != (side == "hlr") ||
					st[1].OriginateReady || st[1].ReceiveReady || st[2].OriginateReady || st[2].ReceiveReady {
					t.Fatal("readiness permission")
				}
				if side == "services" {
					w.vlrFlow()
				} else {
					w.readyHLR()
				}
				w.retire()
				w.app.stop(t)
			})
		}
	}
}

func (w *labWire) vlrFlow() {
	t, app := w.t, w.app
	q := readinessRequest()
	q.TimeoutMS = 15000
	old := w.status().Bindings[0]
	bad := q
	bad.BindingID = "query"
	app.request("POST", queries, "wrong", bad, "").check(t, 422, nil)
	app.request("PUT", readyRules, "", policyBody(readinessRule(Action{Kind: "result"})), "").check(t, 404, nil)
	w.ledger(0)
	start := func(key, reason string) (httpResult, codec.ReadyForSMBegin) {
		t.Helper()
		q.AlertReason = reason
		receipt := app.request("POST", queries, key, q, "")
		var op Operation
		receipt.check(t, 202, &op)
		if op.AlertReason != reason || op.ResultParameter != "" || op.Ownership != w.status().Bindings[0].Ownership || app.request("POST", queries, key, q, "") != receipt {
			t.Fatal(op)
		}
		v, err := w.data(0).ReadyForSMBegin()
		if err != nil || len(v.OTID) != 4 || v.InvokeID != 1 || v.Request != w.p.Ready.request(q.Subscriber, alertReasons[reason]) {
			t.Fatal("wire request", err)
		}
		return receipt, v
	}
	respond := func(i int, v codec.ReadyForSMBegin, res mapkit.ReadyForSMReply) {
		w.write(w.path(i), codec.ReadyForSMResponse{Kind: codec.End, Accept: true, DTID: v.OTID, InvokeID: v.InvokeID, Reply: res})
	}
	bare := mapkit.ReadyForSMResult{}
	empty := mapkit.ReadyForSMResult{Parameter: mapkit.Some(mapkit.ReadyForSMResultParam{})}
	first, a := start("present", "ms-Present")
	second, b := start("available", "memoryAvailable")
	if a.OTID == b.OTID {
		t.Fatal("shared live transaction")
	}
	respond(1, a, bare)
	eventually(t, "ready wrong binding", func() bool { return w.status().Bindings[1].Rejections["owner"] == 1 })
	w.write(w.path(0), codec.ReportSMDeliveryStatusResponse{Kind: codec.End, Accept: true, DTID: a.OTID, InvokeID: a.InvokeID, Reply: storedReport(w.p.Subscribers["sub-a"])})
	respond(0, b, empty)
	if op := app.outcome(t, second.location, "result"); op.ResultParameter != "empty" || op.AlertReason != "memoryAvailable" || op.Result != nil {
		t.Fatal(op)
	}
	w.pending(first)
	respond(0, a, bare)
	respond(0, a, bare)
	if op := app.outcome(t, first.location, "result"); op.ResultParameter != "absent" || op.AlertReason != "ms-Present" {
		t.Fatal(op)
	}
	failure, c := start("failure", "ms-Present")
	respond(0, c, mapkit.ReadyForSMError{Code: mapkit.UnknownSubscriberCode, Parameter: mapkit.Some(mapkit.ReadyForSMErrorParam{Diagnostic: mapkit.Some(mapkit.IMSIUnknown)})})
	if op := app.outcome(t, failure.location, "map_error"); op.LocalError != 1 || op.MapError != unknownSubscriber || op.ResultParameter != "" {
		t.Fatal(op)
	}
	missing, d := start("missing", "ms-Present")
	// The first backward frame must accept the dialogue. An End
	// without AARE cannot settle it, even with the correct DTID.
	before := w.status().Bindings[0].Discards.Other
	w.write(w.path(0), codec.ReadyForSMResponse{Kind: codec.End, DTID: d.OTID})
	eventually(t, "missing AARE discarded", func() bool { return w.status().Bindings[0].Discards.Other > before })
	w.pending(missing)
	w.write(w.path(0), codec.ReadyForSMResponse{Kind: codec.End, Accept: true, DTID: d.OTID})
	if op := app.outcome(t, missing.location, "local_error"); op.ResultParameter != "" || op.Reason != "invalid_exchange" {
		t.Fatal(op)
	}
	continued, v := start("continued", "memoryAvailable")
	w.write(w.path(0), codec.ReadyForSMResponse{Kind: codec.Continue, Accept: true, OTID: "ct", DTID: v.OTID, InvokeID: v.InvokeID, Reply: empty})
	if op := app.outcome(t, continued.location, "result"); op.ResultParameter != "empty" {
		t.Fatal(op)
	}
	eventually(t, "retained TCAP dialogue", func() bool {
		b := w.status().Bindings[0]
		return b.Pending == 0 && b.Dialogues == 1
	})
	w.write(w.path(0), codec.ReadyForSMResponse{Kind: codec.End, DTID: v.OTID})
	eventually(t, "continued End", func() bool { return w.status().Bindings[0].Dialogues == 0 })
	rejected, r := start("reject", "ms-Present")
	w.write(w.path(0), codec.ReadyForSMResponse{Kind: codec.End, Accept: true, DTID: r.OTID,
		Reject: &mapkit.ComponentReject{HasInvokeID: true, InvokeID: r.InvokeID, Problem: mapkit.Problem{Class: mapkit.InvokeProblem, Code: 1}}})
	if op := app.outcome(t, rejected.location, "reject"); op.Layer != "tcap" || op.Reason != "component_reject" {
		t.Fatal(op)
	}
	aborted, u := start("abort", "ms-Present")
	w.write(w.path(0), codec.AbortMessage{DTID: u.OTID, Cause: mapkit.ProviderAbort{Source: mapkit.TransactionProvider, Cause: 1}})
	if op := app.outcome(t, aborted.location, "abort"); op.Layer != "tcap" || op.Reason != "provider_abort" {
		t.Fatal(op)
	}
	canceled, late := start("cancel", "memoryAvailable")
	app.request("POST", canceled.location+"/cancel", "", struct{}{}, "").check(t, 202, nil)
	app.outcome(t, canceled.location, "canceled")
	respond(0, late, bare)
	lost, _ := start("lost", "ms-Present")
	w.retire()
	app.outcome(t, lost.location, "transport_error")
	app.request("POST", queries, "down", q, "").check(t, 503, nil)
	w.connect(2)
	if app.request("POST", queries, "lost", q, "") != lost {
		t.Fatal("retained key changed")
	}
	fresh, f := start("fresh", "ms-Present")
	respond(0, f, empty)
	op := app.outcome(t, fresh.location, "result")
	if op.ResultParameter != "empty" || op.Instance == old.Instance || op.BindingGeneration == old.BindingGeneration || app.outcome(t, lost.location, "transport_error").Ownership != old.Ownership {
		t.Fatal("reopen", op)
	}
	seen := map[string]string{}
	for _, ev := range w.ledger(20) {
		if ev.Procedure != readyProcedure || ev.BindingID != "availability" || ev.AddressForm != "imsi" || ev.AlertReason == "" || ev.OperationID == "" || ev.LookupID != "" {
			t.Fatal(ev)
		}
		if ev.Kind == "invoke" && seen[ev.OperationID] == "" {
			seen[ev.OperationID] = ev.AlertReason
		} else if ev.Kind == "completed" && seen[ev.OperationID] == ev.AlertReason {
			seen[ev.OperationID] = "done"
		} else {
			t.Fatal("extra event", ev)
		}
	}
	if len(seen) != 10 {
		t.Fatal("count")
	}
	t.Log("VLR 10 readiness calls, ACK forms, error 1, ownership, missing reply, Continue, Reject, Abort, cancel and reopen")
}

func (w *labWire) readyHLR() {
	t, app := w.t, w.app
	rules := moExample(t, "ready-rules")
	app.request("PUT", readyRules, "", rules, "").check(t, 200, nil)
	app.request("PUT", reportRules, "", rules, "").check(t, 422, nil)
	app.request("PUT", readyRules, "", policyBody(goodRule(0)), "").check(t, 422, nil)
	app.request("POST", queries, "denied", readinessRequest(), "").check(t, 422, nil)
	begin := func(tid, sub string, reason mapkit.AlertReason) codec.ReadyForSMBegin {
		return codec.ReadyForSMBegin{OTID: codec.TransactionID(tid), InvokeID: -4, Request: w.p.Ready.request(sub, reason)}
	}
	w.write(w.path(0), moInput(wrongReadyContext(t)))
	raw, err := hex.DecodeString(readyBeginHex)
	if err != nil {
		t.Fatal(err)
	}
	legacy := bytes.Replace(raw, []byte{6, 7, 4, 0, 0, 1, 0, 24, 3}, []byte{6, 7, 4, 0, 0, 1, 0, 24, 2}, 1)
	w.write(w.path(0), moInput(legacy))
	w.write(w.path(0), moInput(raw[:len(raw)-1]))
	w.write(w.path(1), begin("bad", "sub-a", mapkit.MSPresent))
	w.lookup(0, "sri")
	eventually(t, "wrong readiness context and binding", func() bool {
		b := w.status().Bindings
		d := b[0].Discards
		return d != nil && d.Operation == 1 && d.Context == 1 && d.Malformed == 1 &&
			b[0].Rejections["procedure"] == 1 && b[1].Rejections["procedure"] == 1
	})
	w.ledger(0)
	for i, edit := range []func(*mapkit.ReadyForSMRequest){
		func(q *mapkit.ReadyForSMRequest) { q.IMSI = "001010000000099" },
		func(q *mapkit.ReadyForSMRequest) { q.Indicator = mapkit.GPRSNode },
		func(q *mapkit.ReadyForSMRequest) { q.Indicator = mapkit.IMSNode },
		func(q *mapkit.ReadyForSMRequest) { q.MaximumUEAvailabilityTime = mapkit.Some(uint32(0)) },
	} {
		v := begin(string(rune('a'+i)), "sub-a", mapkit.MSPresent)
		edit(&v.Request)
		w.write(w.path(0), v)
		if ev := w.ledger(i + 1)[i]; ev.Kind != "unmatched" || ev.Outcome != "invalid_profile" || ev.RuleID != "" {
			t.Fatal(ev)
		}
	}
	answer := func(q codec.ReadyForSMBegin, res mapkit.ReadyForSMReply) {
		t.Helper()
		w.write(w.path(0), q)
		v, err := w.data(0).ReadyForSMResponse()
		if err != nil || !v.Accept || v.Kind != codec.End || v.InvokeID != q.InvokeID || v.DTID != q.OTID || v.Reply != res || v.Reject != nil {
			t.Fatal("ready answer", err, v)
		}
	}
	answer(begin("r1", "sub-a", mapkit.MSPresent), mapkit.ReadyForSMResult{})
	answer(begin("r2", "sub-a", mapkit.MemoryAvailable), mapkit.ReadyForSMResult{Parameter: mapkit.Some(mapkit.ReadyForSMResultParam{})})
	answer(begin("r3", "sub-b", mapkit.MSPresent), mapkit.ReadyForSMError{Code: mapkit.UnknownSubscriberCode})
	w.ledger(10)
	prev := w.status().Bindings[0].Ownership
	w.retire()
	w.connect(2)
	answer(begin("r1", "sub-a", mapkit.MSPresent), mapkit.ReadyForSMResult{})
	rows := w.ledger(12)
	for i, ev := range rows[4:] {
		if (i < 6) != (ev.Ownership == prev) || ev.AddressForm != "imsi" || ev.RuleRevision != 2 || ev.AlertReason == "" || ev.InboundID == "" ||
			i%2 == 1 && (ev.Kind != "reply" || ev.Outcome != "accepted" || ev.InboundID != rows[3+i].InboundID) {
			t.Fatal(ev)
		}
	}
	if rows[4].ResultParameter != "absent" || rows[6].ResultParameter != "empty" || rows[8].LocalError != 1 {
		t.Fatal("reply record")
	}
	t.Log("HLR 4 readiness replies, invalid forms, wrong context and binding, fresh generation")
}

func TestSIGTRANGuestReadyProcesses(t *testing.T) {
	guestOnly(t)
	for _, mode := range []string{"strict", "smsc"} {
		t.Run(mode, func(t *testing.T) {
			launch := func(side, addr string) *labProcess {
				f := labIPSP(t, mode, "ipsp-waiting-"+side+".json")
				path := filepath.Join(t.TempDir(), "endpoint")
				if err := os.WriteFile(path, asJSON(t, f), 0600); err != nil {
					t.Fatal(err)
				}
				return launchLab(t, addr, "/examples/waiting-profile.json", path)
			}
			s := launch("services", "127.0.0.1:18083")
			eventually(t, "services listening", func() bool { return s.link(t).SIGTRAN.Bound })
			h := launch("hlr", "127.0.0.1:18084")
			eventually(t, "both ready", func() bool { return s.link(t).Ready && h.link(t).Ready })
			h.request("PUT", reportRules, "", moExample(t, "report-rules"), "").check(t, 200, nil)
			h.request("PUT", readyRules, "", moExample(t, "ready-rules"), "").check(t, 200, nil)
			s.request("PUT", "/sim/v1/nodes/home/rules", "", moExample(t, "alert-rules"), "").check(t, 200, nil)
			ids := map[string]bool{}
			send := func(from *labProcess, key, example, reason, sub, want string, index, timeout int) Operation {
				t.Helper()
				var q Request
				if err := json.Unmarshal(moExample(t, example), &q); err != nil {
					t.Fatal(err)
				}
				if q.CorrelationID != "case-01" || example == "ready" && q != readinessRequest() {
					t.Fatal("example")
				}
				q.AlertReason, q.Subscriber, q.TimeoutMS = reason, sub, timeout
				a := from.request("POST", queries, key, q, "")
				a.check(t, 202, nil)
				op := from.outcome(t, a.location, want)
				if ids[op.ID] || op.ID == "" || op.CorrelationID != q.CorrelationID || op.AlertReason != reason || op.Ownership != from.link(t).SIGTRAN.IPSP.Bindings[index].Ownership ||
					op.Result != nil || op.LookupID != "" || from.request("POST", queries, key, q, "") != a {
					t.Fatal(op)
				}
				ids[op.ID] = true
				return op
			}
			check := func(n int) {
				t.Helper()
				eventually(t, "separate histories", func() bool {
					for _, p := range []*labProcess{s, h} {
						rows := p.events(t)
						if len(rows) > n {
							t.Fatal("implicit work", rows)
						}
						if len(rows) < n {
							return false
						}
						st := p.link(t).SIGTRAN
						if st.Pending+st.Inbound+st.Dialogues != 0 {
							return false
						}
						for _, ev := range rows {
							if ev.Instance != st.Generation || ev.OperationID != "" && ev.CorrelationID != "case-01" || ev.InboundID != "" && ev.CorrelationID != "" {
								t.Fatal(ev)
							}
						}
					}
					return true
				})
			}
			if op := send(s, "report", "report", "", "sub-a", "result", 1, 15000); op.StoredMSISDN != "stored-a" || op.DeliveryOutcome != "absentSubscriber" {
				t.Fatal(op)
			}
			check(2)
			if op := send(s, "ready", "ready", "ms-Present", "sub-a", "result", 0, 14000); op.ResultParameter != "absent" {
				t.Fatal(op)
			}
			check(4)
			send(h, "alert", "alert", "", "sub-a", "result", 2, 13000)
			check(6)
			for _, p := range []*labProcess{s, h} {
				rows := p.events(t)
				for i, proc := range []string{reportProcedure, readyProcedure, alertProcedure} {
					if rows[2*i].Procedure != proc || rows[2*i+1].Procedure != proc || rows[2*i].BindingID != []string{"query", "availability", "home"}[i] {
						t.Fatal(rows)
					}
				}
			}
			if op := send(s, "memory", "ready", "memoryAvailable", "sub-a", "result", 0, 15000); op.ResultParameter != "empty" {
				t.Fatal(op)
			}
			if op := send(s, "unknown", "ready", "ms-Present", "sub-b", "map_error", 0, 15000); op.LocalError != 1 {
				t.Fatal(op)
			}
			check(10)
			h.request("PUT", readyRules, "", policyBody(readinessRule(Action{Kind: "silence"})), "").check(t, 200, nil)
			send(s, "timeout", "ready", "memoryAvailable", "sub-a", "timeout", 0, 1200)
			if len(s.events(t)) != 12 || len(h.events(t)) != 11 {
				t.Fatal("extra history")
			}
			t.Log("waiting scenario, report then ready then alert, one association, 3 bindings, 4 readiness calls")
		})
	}
}

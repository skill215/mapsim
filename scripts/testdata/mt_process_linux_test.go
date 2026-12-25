// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Independent GMSC driving two dialogues on one actual mapsim IPSP association.
// SPDX-AI-Date: 2026-12-19

//go:build linux && mapkit_sctp

package sim

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

const (
	homeRules    = "/sim/v1/nodes/home/rules"
	servingRules = "/sim/v1/nodes/serving/rules"
)

func (w *labWire) mtPolicy(a Action) {
	w.t.Helper()
	w.app.request("PUT", servingRules, "", policyBody(mtRule(a)), "").check(w.t, 200, nil)
}

func (w *labWire) routedMT(sriID, mtID string, route string) codec.ForwardSMBegin {
	w.t.Helper()
	query := w.lookup(0, sriID)
	end, err := w.data(0).SRISMResponseWithProfile(mapkit.SRISMWithAbsentSubscriberSM)
	if err != nil || end.Kind != codec.End || !end.Accept || end.DTID != query.OTID || end.InvokeID != query.InvokeID ||
		end.Reply != w.p.Routes[route].result() || sriID == mtID {
		w.t.Fatal("SRI must settle before starting a distinct MT", err)
	}
	r := end.Reply.(mapkit.SRISMResult)
	gt, ok := w.path(1).Called.GlobalTitle.Get()
	if !ok || gt.Digits != r.NetworkNodeNumber {
		w.t.Fatal("no serving route for returned MSC number")
	}
	return codec.ForwardSMBegin{OTID: codec.TransactionID(mtID), InvokeID: -8, Request: delivery(w.t, w.p, r)}
}

func (w *labWire) mtAnswer(q codec.ForwardSMBegin, want mapkit.ForwardSMReply) {
	w.t.Helper()
	end, err := w.data(1).ForwardSMResponse(mapkit.MTRelayV3)
	if err != nil || end.Kind != codec.End || !end.Accept || end.DTID != q.OTID || end.InvokeID != q.InvokeID || end.Reply != want {
		w.t.Fatal("wrong MT result, error or transaction", err, end)
	}
}

func (w *labWire) ledger(n int) []Event {
	w.t.Helper()
	var rows []Event
	eventually(w.t, "event ledger", func() bool {
		rows = w.app.events(w.t)
		if len(rows) > n {
			w.t.Fatalf("extra events, want %d, got %+v", n, rows)
		}
		return len(rows) == n
	})
	return rows
}

func (w *labWire) mtFlow() {
	t := w.t
	w.connect(1)
	state := w.status()
	home, msc := state.Bindings[0], state.Bindings[1]
	if home.ReceiveMT || !msc.ReceiveMT || home.Instance != msc.Instance || home.BindingGeneration == msc.BindingGeneration ||
		home.LocalService != w.p.HLR || msc.LocalService != "msc-a" || home.RemotePeer != msc.RemotePeer {
		t.Fatal("unqualified shared association", state)
	}
	for path, name := range map[string]string{homeRules: "hlr-rules", servingRules: "msc-rules"} {
		raw, err := os.ReadFile("/examples/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		w.app.request("PUT", path, "", json.RawMessage(raw), "").check(t, 200, nil)
	}
	w.rules(1, Action{Kind: "result", Fixture: "route-a"}, 422)
	w.app.request("PUT", homeRules, "", policyBody(mtRule(Action{Kind: "result"})), "").check(t, 422, nil)

	// One SCTP connection and activation for both exact routes, including
	// different translated calling GTs for the two response paths.
	direct := w.routedMT("s1", "m1", "route-a")
	w.write(w.path(1), direct)
	w.mtAnswer(direct, mapkit.ForwardSMResult{})
	first := w.ledger(3)
	if first[0].RuleID != "known" || first[1].AddressForm != "imsi" || first[1].TPDU != "sms-deliver" {
		t.Fatal("direct MT", first)
	}

	w.rules(0, Action{Kind: "result", Fixture: "route-lmsi"}, 200)
	w.mtPolicy(Action{Kind: "result", DelayMS: 1600})
	local := w.routedMT("s2", "m2", "route-lmsi")
	start := time.Now()
	w.write(w.path(1), local)
	w.write(w.path(1), local)
	// A later SRI on the HLR reuses the live MSC's OTID and finishes first.
	w.ledger(5)
	w.mtPolicy(Action{Kind: "map_error", Error: "smDeliveryFailure", Cause: "memoryCapacityExceeded"})
	w.answer(0, w.lookup(0, "m2"), w.p.Routes["route-lmsi"].result())
	w.mtAnswer(local, mapkit.ForwardSMResult{})
	if time.Since(start) < 1600*time.Millisecond {
		t.Fatal("early delayed MT")
	}
	events := w.ledger(7)
	if events[4].AddressForm != "lmsi" || events[5].Procedure != procedure || events[6].RuleRevision != events[4].RuleRevision {
		t.Fatal("lost interleaving or snapshot", events)
	}

	w.write(w.path(0), direct)
	w.lookup(1, "x1")
	bad := w.path(1)
	bad.Called.SSN = 9
	w.write(bad, local)
	eventually(t, "wrong paths rejected", func() bool {
		s := w.status()
		return s.Rejections["party"] == 1 && s.Bindings[0].Rejections["procedure"] == 1 &&
			s.Bindings[1].Rejections["procedure"] == 1 && s.Bindings[1].Rejections["duplicate"] == 1
	})
	w.ledger(7)
	q := local.Request.(mapkit.MTForwardSMRequest)
	q.DestinationIMSI = "001010000000043"
	w.write(w.path(1), codec.ForwardSMBegin{OTID: "x2", InvokeID: 4, Request: q})
	q = direct.Request.(mapkit.MTForwardSMRequest)
	q.SMRPOA.ServiceCentre = mapkit.Some(mapkit.Address{Digits: "99900007"})
	w.write(w.path(1), codec.ForwardSMBegin{OTID: "x3", InvokeID: 5, Request: q})
	events = w.ledger(9)
	if events[7].Outcome != "invalid_destination" || events[8].Outcome != "invalid_profile" {
		t.Fatal("invalid requests", events)
	}
	failure := direct
	failure.OTID = "m3"
	w.write(w.path(1), failure)
	w.mtAnswer(failure, mapkit.ForwardSMError{Code: mapkit.SMDeliveryFailure, Parameter: mapkit.SMDeliveryFailureParam{Cause: mapkit.MemoryCapacityExceeded}})
	events = w.ledger(11)
	if ev := events[9]; ev.LocalError != 32 || ev.MapError != "smDeliveryFailure" || ev.MapCause != "memoryCapacityExceeded" {
		t.Fatal("lost error or cause", ev)
	}

	w.mtPolicy(Action{Kind: "silence"})
	silent := direct
	silent.OTID = "m4"
	w.write(w.path(1), silent)
	if w.ledger(12)[11].Kind != "silence" {
		t.Fatal("missing silence")
	}
	// An ordered sentinel exposes an unintended answer or duplicate.
	w.answer(0, w.lookup(0, "s3"), w.p.Routes["route-lmsi"].result())
	w.mtPolicy(Action{Kind: "result", DelayMS: 30000})
	lost := direct
	lost.OTID = "m5"
	w.write(w.path(1), lost)
	w.ledger(14)
	w.retire()
	before := w.ledger(15)
	if before[14].Outcome != "canceled" {
		t.Fatal("late reply after loss", before[14])
	}
	pending := map[string]Event{}
	for i, ev := range before {
		owner := msc.Ownership
		if ev.Procedure == procedure {
			owner = home.Ownership
		}
		if ev.Ownership != owner || ev.Generation != owner.BindingGeneration || ev.InboundID == "" || ev.OperationID != "" {
			t.Fatal("wrong event ownership", i, ev)
		}
		if ev.Procedure != mtProcedure {
			continue
		}
		if ev.Kind == "result" || ev.Kind == "map_error" {
			pending[ev.InboundID] = ev
		}
		if ev.Kind != "reply" {
			continue
		}
		decision, ok := pending[ev.InboundID]
		if !ok || decision.RuleRevision != ev.RuleRevision || decision.RuleID != ev.RuleID ||
			ev.Direction != "outbound" || i != 14 && ev.Outcome != "accepted" {
			t.Fatal("unpaired reply", i, ev)
		}
		delete(pending, ev.InboundID)
	}
	if len(pending) != 0 {
		t.Fatal("missing local send outcome")
	}
	w.connect(2)
	w.mtPolicy(Action{Kind: "result"})
	fresh := w.status().Bindings[1]
	if fresh.Instance == msc.Instance || fresh.BindingGeneration == msc.BindingGeneration {
		t.Fatal("stale handle")
	}
	// Reusing a retired OTID must yield precisely the new answer.
	w.write(w.path(1), lost)
	w.mtAnswer(lost, mapkit.ForwardSMResult{})
	w.answer(0, w.lookup(0, "s4"), w.p.Routes["route-lmsi"].result())
	w.retire()
	after := w.ledger(18)
	for i, ev := range before {
		if ev != after[i] {
			t.Fatal("changed history", i)
		}
	}
	if after[15].Ownership != fresh.Ownership || after[16].Ownership != fresh.Ownership || after[16].Outcome != "accepted" ||
		after[15].InboundID != after[16].InboundID || after[17].Instance != fresh.Instance {
		t.Fatal("reopen attribution")
	}
	t.Logf("HLR + MSC instance %d generations %d/%d, SRI to IMSI and LMSI MT, fresh instance %d, 18 events", home.Instance, home.BindingGeneration, msc.BindingGeneration, fresh.Instance)
	w.app.stop(t)
}

func TestSIGTRANGuestMT(t *testing.T) {
	guestOnly(t)
	for _, profile := range []string{"strict", "hlr-cs", "smsc"} {
		for _, mode := range []string{"listen", "dial"} {
			t.Run(profile+"/"+mode, func(t *testing.T) {
				f := labIPSP(t, profile, "ipsp-mt.json")
				if mode == "dial" {
					f.Local, f.Remote = f.Remote, f.Local
					f.Mode, f.Up, f.Active = mode, "remote", "remote"
				}
				w := labWire{t: t, p: mtProfile(t), f: f, profilePath: "/examples/mt-profile.json"}
				w.mtFlow()
			})
		}
	}
}

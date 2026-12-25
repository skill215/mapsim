// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Guest-only MO CLI, SMS-SUBMIT wire assertions, mixed roles and recovery.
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
	"github.com/skill215/mapkit/sms"
)

func (w *labWire) sendMO(i int, key string, q Request) (httpResult, codec.ForwardSMBegin) {
	t := w.t
	t.Helper()
	a := w.app.request("POST", queries, key, q, "")
	var op Operation
	a.check(t, 202, &op)
	if op.Ownership != w.status().Bindings[i].Ownership || op.LookupID != "" || op.Result != nil {
		t.Fatal("MO receipt owner")
	}
	if w.app.request("POST", queries, key, q, "") != a {
		t.Fatal("retry changed the receipt")
	}
	begin, err := w.data(i).ForwardSMBegin()
	r, ok := begin.Request.(mapkit.MOForwardSMRequest)
	if err != nil || !ok || len(begin.OTID) != 4 || begin.InvokeID != 1 ||
		r.IMSI != "001010000000042" || r.SMRPDA != (mapkit.SMRPDA{ServiceCentre: mapkit.Some(mapkit.Address{Digits: "99900002"})}) ||
		r.SMRPOA != (mapkit.SMRPOA{MSISDN: mapkit.Some(mapkit.Address{Digits: "99900001234"})}) ||
		r.CorrelationID.Present() || r.DeliveryOutcome.Present() {
		t.Fatal("MO addressing or dialogue", err)
	}
	seg, err := r.TPDU.Decode()
	if err != nil || seg.Direction != sms.MO || seg.Address != (sms.Address{TOA: 0x91, Value: "99900001235"}) || seg.Total != 0 ||
		q.Message == "submit-a" && (seg.DCS != sms.GSM7 || seg.Reference != 7 || seg.Text != "private-submit") ||
		q.Message == "binary-a" && (seg.DCS != sms.Binary || seg.Reference != 255 || string(seg.Binary) != "\x00\x01\x02\xfe\xff") {
		t.Fatal("wrong SMS-SUBMIT", err)
	}
	return a, begin
}

func (w *labWire) endMO(i int, q codec.ForwardSMBegin, reply mapkit.ForwardSMReply) {
	w.write(w.path(i), codec.ForwardSMResponse{Procedure: mapkit.MORelayV3, Kind: codec.End, Accept: true, DTID: q.OTID, InvokeID: q.InvokeID, Reply: reply})
}

func (w *labWire) moFlow(q Request, mixed bool) {
	t := w.t
	w.connect(1)
	i := len(w.f.Bindings) - 1
	path := w.status().Bindings[i]
	if !path.OriginateMO || path.ReceiveMT != mixed || path.OriginateMT || path.BindingID != q.BindingID || path.OutboundLimit != 241 {
		t.Fatal("MO permission")
	}
	bad := q
	bad.RouteRef = "forbidden"
	w.app.request("POST", queries, "invalid", bad, "").check(t, 422, nil)
	bad = q
	bad.Subscriber = "sub-b"
	w.app.request("POST", queries, "invalid", bad, "").check(t, 422, nil)
	bad.Subscriber, bad.Message = "long-origin", "large"
	var failure struct{ Code string }
	w.app.request("POST", queries, "large", bad, "").check(t, 422, &failure)
	if failure.Code != "mo_too_large" || w.status().Bindings[i].Rejections["oversized"] != 0 || len(w.app.events(t)) != 0 {
		t.Fatal("failed MO preflight reached transport")
	}

	// The first two frames must be MO Begins, with no intervening query.
	q.TimeoutMS = 30000
	a, first := w.sendMO(i, "first", q)
	second := q
	second.Message = "binary-a"
	w.app.request("POST", queries, "first", second, "").check(t, 409, nil)
	b, other := w.sendMO(i, "second", second)
	if first.OTID == other.OTID {
		t.Fatal("reused live OTID")
	}
	ack := mapkit.ForwardSMResult{}
	w.endMO(i, other, mapkit.ForwardSMError{Code: mapkit.SMDeliveryFailure, Parameter: mapkit.SMDeliveryFailureParam{Cause: mapkit.ServiceCentreCongestion}})
	failed := w.app.outcome(t, b.location, "map_error")
	if failed.MapError != "smDeliveryFailure" || failed.LocalError != 32 || failed.MapCause != "serviceCentreCongestion" {
		t.Fatal("lost MO cause")
	}
	w.pending(a)
	count := 12
	if mixed {
		// Only the independent peer starts SRI and MT, while MO is pending.
		w.endMO(0, first, ack)
		eventually(t, "wrong MO owner", func() bool { return w.status().Bindings[0].Rejections["owner"] == 1 })
		w.rules(0, Action{Kind: "result", Fixture: "route-a"}, 200)
		w.mtPolicy(Action{Kind: "result"})
		mt := w.routedMT("s1", "m1", "route-a")
		w.write(w.path(1), mt)
		w.mtAnswer(mt, ack)
		w.pending(a)
		count += 3
	}
	w.endMO(i, first, ack)
	w.endMO(i, first, ack)
	if v := w.app.outcome(t, a.location, "result"); v.Ownership != path.Ownership || v.Result != nil || v.LookupID != "" {
		t.Fatal("incorrect MO success")
	}

	timeout := q
	timeout.TimeoutMS = 800
	silent, _ := w.sendMO(i, "silent", timeout)
	w.app.outcome(t, silent.location, "timeout")
	cancel, late := w.sendMO(i, "cancel", q)
	w.app.request("POST", cancel.location+"/cancel", "", struct{}{}, "").check(t, 202, nil)
	w.app.outcome(t, cancel.location, "canceled")
	w.endMO(i, late, ack)
	lost, _ := w.sendMO(i, "loss", q)
	w.retire()
	old := w.app.outcome(t, lost.location, "transport_error")
	w.app.request("POST", queries, "offline", q, "").check(t, 503, nil)
	w.connect(2)
	if w.app.request("POST", queries, "loss", q, "") != lost {
		t.Fatal("lost receipt after reopen")
	}
	fresh, newBegin := w.sendMO(i, "fresh", second)
	w.endMO(i, newBegin, ack)
	done := w.app.outcome(t, fresh.location, "result")
	if old.Ownership != path.Ownership || old.Instance == done.Instance || old.BindingGeneration == done.BindingGeneration ||
		w.app.outcome(t, lost.location, "transport_error").Ownership != old.Ownership {
		t.Fatal("lost ownership")
	}
	w.retire()
	pending := map[string]Ownership{}
	completed := map[string]bool{}
	for _, ev := range w.ledger(count) {
		if ev.Procedure != moProcedure {
			if !mixed || ev.Instance != path.Instance || !(ev.Procedure == mtProcedure && ev.Ownership == path.Ownership ||
				ev.Procedure == procedure && ev.BindingID == "home") {
				t.Fatal("unrelated event")
			}
			continue
		}
		if ev.OperationID == "" || ev.LookupID != "" || ev.BindingID != q.BindingID || ev.Generation != ev.BindingGeneration ||
			ev.TPDU != "sms-submit" || ev.AddressForm != "msisdn" || completed[ev.OperationID] {
			t.Fatal("bad MO evidence")
		}
		if prev, ok := pending[ev.OperationID]; ev.Kind == "invoke" && !ok {
			pending[ev.OperationID] = ev.Ownership
		} else if ev.Kind == "completed" && ok && prev == ev.Ownership {
			completed[ev.OperationID] = true
			delete(pending, ev.OperationID)
		} else {
			t.Fatal("duplicate or mismatched event")
		}
	}
	if len(completed) != 6 || len(pending) != 0 {
		t.Fatal("missing MO completion")
	}
	t.Logf("6 MO Begins and terminal calls, ACK, congestion, timeout, cancellation, loss and fresh ACK, shared HLR/MT=%t", mixed)
	w.app.stop(t)
}

// Independent observer and negative peer for the asymmetric DATA scope.
// Positive two-engine sends live in TestSIGTRANGuestLookup.
func TestSIGTRANGuestLookupObserver(t *testing.T) {
	guestOnly(t)
	for _, mode := range []string{"listen", "dial"} {
		t.Run(mode, func(t *testing.T) {
			f := labIPSP(t, "hlr-cs", "ipsp-m6.json")
			if mode == "dial" {
				f.Local, f.Remote = f.Remote, f.Local
				f.Mode, f.Up, f.Active = mode, "remote", "remote"
			}
			w := labWire{t: t, p: m6Profile(t), f: f, profilePath: "/examples/m6-profile.json"}
			w.connect(1)
			q := moSubmission()
			q.Subscriber = ""
			q.LabOrigin = "lab-a"
			q.TimeoutMS = 30000
			a := w.app.request("POST", queries, "lab", q, "")
			var old Operation
			a.check(t, 202, &old)
			begin, err := w.data(1).ForwardSMBegin()
			if err != nil || len(begin.OTID) != 4 || begin.InvokeID != 1 {
				t.Fatal("omitted Begin", err)
			}
			tpdu, err := w.p.submitTPDU(w.p.MO.Messages[q.Message])
			want := w.p.moRequest("sub-a", tpdu)
			want.IMSI = ""
			if err != nil || begin.Request != want {
				t.Fatal("unexpected RP or TPDU")
			}
			w.endMO(0, begin, mapkit.ForwardSMResult{})
			eventually(t, "wrong owner", func() bool { return w.status().Bindings[0].Rejections["owner"] == 1 })
			w.pending(a)
			w.write(w.path(2), codec.Phase1SRISMBegin{OTID: "bad", InvokeID: 1, Request: w.p.phase1Request("sub-a")})
			eventually(t, "wrong version", func() bool { return w.status().Bindings[2].Rejections["procedure"] > 0 })
			w.pending(a)
			w.retire()
			w.app.outcome(t, a.location, "transport_error")
			w.connect(2)
			if w.status().Bindings[1].Instance == old.Instance || w.status().Bindings[1].BindingGeneration == old.BindingGeneration || w.app.outcome(t, a.location, "transport_error").Ownership != old.Ownership {
				t.Fatal("stale owner")
			}
			w.retire()
			w.app.stop(t)
		})
	}
}

func TestSIGTRANGuestMO(t *testing.T) {
	guestOnly(t)
	raw, err := os.ReadFile("/examples/mo.json")
	var q Request
	if err != nil || json.Unmarshal(raw, &q) != nil {
		t.Fatal("MO example")
	}
	for _, profile := range []string{"strict", "hlr-cs", "smsc"} {
		for _, mode := range []string{"listen", "dial"} {
			t.Run(profile+"/"+mode, func(t *testing.T) {
				f := labIPSP(t, profile, "ipsp-mo.json")
				p := moProfile(t)
				longMO(&p)
				if mode == "dial" {
					f.Local, f.Remote = f.Remote, f.Local
					f.Mode, f.Up, f.Active = mode, "remote", "remote"
					f.Bindings = f.Bindings[1:]
					f.Bindings[0].ReceiveMT = false
					p.Routes = map[string]Route{}
				}
				data, err := json.Marshal(p)
				path := filepath.Join(t.TempDir(), "profile")
				if err != nil || os.WriteFile(path, data, 0600) != nil {
					t.Fatal("profile", err)
				}
				w := labWire{t: t, p: p, f: f, profilePath: path}
				w.moFlow(q, mode == "listen")
			})
		}
	}
}

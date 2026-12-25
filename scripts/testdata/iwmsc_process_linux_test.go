// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Controlled IWMSC ingress, omitted IMSI and two-process MO in a loopback-only guest.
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

const (
	csRules = "/sim/v1/nodes/cs-in/rules"
	gwRules = "/sim/v1/nodes/gw-in/rules"
)

type moInput []byte

func (b moInput) Marshal() ([]byte, error) { return b, nil }

func moExample(t *testing.T, name string) json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile("/examples/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (w *labWire) moAnswer(i int, q codec.ForwardSMBegin, want mapkit.ForwardSMReply) {
	w.t.Helper()
	end, err := w.data(i).ForwardSMResponse(mapkit.MORelayV3)
	if err != nil || end.Kind != codec.End || !end.Accept || end.DTID != q.OTID || end.InvokeID != q.InvokeID || end.Reply != want {
		w.t.Fatal("wrong MO response path, ID or reply", i, err)
	}
}

func (w *labWire) iwmscFlow() {
	t := w.t
	w.connect(1)
	st := w.status()
	cs, gw := st.Bindings[0], st.Bindings[1]
	if !cs.ReceiveMO || !gw.ReceiveMO || cs.MOIMSI != "required" || gw.MOIMSI != "optional" ||
		cs.Instance != gw.Instance || cs.BindingGeneration == gw.BindingGeneration || cs.RemotePeer == gw.RemotePeer {
		t.Fatal("incorrect receive paths")
	}
	app := w.app
	// An explicitly MO-only binding must reject both the Alert rule
	// and the Alert invoke before application admission.
	app.request("PUT", csRules, "", moExample(t, "alert-rules"), "").check(t, 422, nil)
	w.write(w.path(0), codec.AlertServiceCentreBegin{OTID: "ac", InvokeID: 1, Request: w.p.alertRequest("sub-a")})
	eventually(t, "Alert on MO-only binding", func() bool { return w.status().Bindings[0].Rejections["procedure"] == 1 })
	w.ledger(0)
	csTag := app.request("GET", csRules, "", nil, "")
	gwTag := app.request("GET", gwRules, "", nil, "")
	csTag.check(t, 200, nil)
	gwTag.check(t, 200, nil)
	if csTag.etag == "" || gwTag.etag == csTag.etag {
		t.Fatal("shared ETag")
	}
	gateway := moExample(t, "iwmsc-gateway-rules")
	app.request("PUT", gwRules, "", gateway, csTag.etag).check(t, 412, nil)
	app.request("PUT", csRules, "", gateway, csTag.etag).check(t, 422, nil)
	app.request("PUT", gwRules, "", gateway, gwTag.etag).check(t, 200, nil)
	initial := app.request("PUT", csRules, "", policyBody(moRule(Action{Kind: "result", DelayMS: 1800})), csTag.etag)
	initial.check(t, 200, nil)
	bad := moSubmission()
	bad.BindingID, bad.Source, bad.Target = "cs-in", "smsc-a", "msc-a"
	app.request("POST", queries, "wrong", bad, "").check(t, 422, nil)
	raw, omitted := omittedMO(t)
	req := omitted.Request.(mapkit.MOForwardSMRequest)
	req.IMSI = w.p.MO.Origins["sub-a"]
	first := codec.ForwardSMBegin{OTID: omitted.OTID, InvokeID: omitted.InvokeID, Request: req}
	ack := mapkit.ForwardSMResult{}
	// Overlap the very same TID and invoke on independent bindings.
	w.write(w.path(0), first)
	w.write(w.path(0), first)
	w.ledger(1)
	app.request("PUT", csRules, "", policyBody(moRule(Action{Kind: "silence"})), initial.etag).check(t, 200, nil)
	w.write(w.path(1), moInput(raw))
	w.moAnswer(1, omitted, ack)
	w.moAnswer(0, first, ack)
	rows := w.ledger(4)
	if rows[0].RuleRevision != 2 || rows[0].IMSIState != "present" || rows[1].IMSIState != "omitted" ||
		rows[1].RuleID != "gateway-omitted" || rows[3].RuleRevision != 2 || rows[3].InboundID != rows[0].InboundID {
		t.Fatal("incorrect rule or presence evidence")
	}
	send := func(i int, tid string, r mapkit.MOForwardSMRequest) codec.ForwardSMBegin {
		q := codec.ForwardSMBegin{OTID: codec.TransactionID(tid), InvokeID: -4, Request: r}
		w.write(w.path(i), q)
		return q
	}
	binary := req
	var err error
	binary.TPDU, err = w.p.submitTPDU(w.p.MO.Messages["binary-a"])
	if err != nil {
		t.Fatal(err)
	}
	failure := send(1, "b1", binary)
	w.moAnswer(1, failure, mapkit.ForwardSMError{Code: mapkit.SMDeliveryFailure, Parameter: mapkit.SMDeliveryFailureParam{Cause: mapkit.ServiceCentreCongestion}})
	if ev := w.ledger(6)[4]; ev.LocalError != 32 || ev.MapCause != "serviceCentreCongestion" || ev.RuleID != "gateway-congestion" {
		t.Fatal("lost MAP cause")
	}
	// The following requests must not elicit a response. A subsequent
	// ordered read checks for an extra frame before the expected End.
	w.write(w.path(0), moInput(raw))
	w.ledger(7)
	wrong := req
	wrong.IMSI = "001010000000043"
	send(1, "x1", wrong)
	wrong = req
	wrong.SMRPOA.MSISDN = mapkit.Some(mapkit.Address{Digits: w.p.Subscribers["sub-b"]})
	send(1, "x2", wrong)
	wrong = req
	wrong.SMRPDA.ServiceCentre = mapkit.Some(mapkit.Address{Digits: "99900007"})
	send(1, "x3", wrong)
	wrong = req
	wrong.TPDU, err = w.p.submitTPDU(Submission{Recipient: "sub-a", Text: "private-submit", Reference: 7})
	if err != nil {
		t.Fatal(err)
	}
	send(1, "x4", wrong)
	wrong.TPDU, err = w.p.submitTPDU(Submission{Recipient: "sub-b", Text: "changed", Reference: 7})
	if err != nil {
		t.Fatal(err)
	}
	send(1, "x5", wrong)
	w.ledger(12)
	send(0, "s1", req)
	rows = w.ledger(13)
	for i, reason := range []string{"imsi_required", "imsi_mismatch", "invalid_origin", "invalid_profile", "invalid_destination", "invalid_message"} {
		if rows[6+i].Outcome != reason || rows[6+i].Kind != "unmatched" || rows[6+i].RuleID != "" {
			t.Fatal("unexpected validation", i, rows[6+i])
		}
	}
	if rows[12].Kind != "silence" || rows[12].RuleRevision != 3 {
		t.Fatal("new policy missed")
	}
	w.lookup(1, "r1")
	path := w.path(0)
	path.Called.SSN = 9
	w.write(path, first)
	eventually(t, "wrong path and duplicate", func() bool {
		v := w.status()
		return v.Rejections["party"] == 1 && v.Bindings[1].Rejections["procedure"] == 1 && v.Bindings[0].Rejections["duplicate"] == 1
	})
	app.request("PUT", csRules, "", moExample(t, "iwmsc-rules"), "").check(t, 200, nil)
	w.moAnswer(0, send(0, "ok", req), ack)
	w.ledger(15)
	app.request("PUT", csRules, "", policyBody(moRule(Action{Kind: "result", DelayMS: 30000})), "").check(t, 200, nil)
	lost := send(0, "l1", req)
	w.ledger(16)
	w.retire()
	before := w.ledger(17)
	if before[16].Outcome != "canceled" {
		t.Fatal("late MO reply")
	}
	pending := map[string]Event{}
	for _, ev := range before {
		if ev.InboundID == "" || ev.OperationID != "" || ev.Generation != ev.BindingGeneration || ev.Procedure != moProcedure ||
			(ev.Ownership != cs.Ownership && ev.Ownership != gw.Ownership) {
			t.Fatal("MO attribution")
		}
		switch ev.Kind {
		case "result", "map_error":
			pending[ev.InboundID] = ev
		case "reply":
			decision, ok := pending[ev.InboundID]
			if !ok || ev.Ownership != decision.Ownership || ev.IMSIState != decision.IMSIState ||
				ev.RuleID != decision.RuleID || ev.RuleRevision != decision.RuleRevision || ev.Direction != "outbound" ||
				(ev.InboundID != before[16].InboundID && ev.Outcome != "accepted") {
				t.Fatal("MO reply mismatch")
			}
			delete(pending, ev.InboundID)
		}
	}
	if len(pending) != 0 {
		t.Fatal("missing reply")
	}
	w.connect(2)
	fresh := w.status().Bindings[0]
	if fresh.Instance == cs.Instance || fresh.BindingGeneration == cs.BindingGeneration {
		t.Fatal("stale binding")
	}
	app.request("PUT", csRules, "", moExample(t, "iwmsc-rules"), "").check(t, 200, nil)
	w.write(w.path(0), lost)
	w.moAnswer(0, lost, ack)
	w.ledger(19)
	w.retire()
	after := w.ledger(19)
	for i, ev := range before {
		if ev != after[i] {
			t.Fatal("rewritten history")
		}
	}
	if after[17].Ownership != fresh.Ownership || after[18].Ownership != fresh.Ownership || after[18].Outcome != "accepted" ||
		after[17].InboundID == before[15].InboundID || after[17].InboundID != after[18].InboundID {
		t.Fatal("reopen evidence")
	}
	t.Log("IWMSC two bindings, omitted and supplied IMSI, 5 decoded replies, 19 events, fresh generation")
	app.stop(t)
}

func TestSIGTRANGuestIWMSC(t *testing.T) {
	guestOnly(t)
	for _, profile := range []string{"strict", "hlr-cs", "smsc"} {
		for _, mode := range []string{"listen", "dial"} {
			t.Run(profile+"/"+mode, func(t *testing.T) {
				f := labIPSP(t, profile, "ipsp-iwmsc.json")
				if mode == "dial" {
					f.Local, f.Remote = f.Remote, f.Local
					f.Mode, f.Up, f.Active = mode, "remote", "remote"
				}
				w := labWire{t: t, p: iwmscProfile(t), f: f, profilePath: "/examples/iwmsc-profile.json"}
				w.iwmscFlow()
			})
		}
	}
}

func TestSIGTRANGuestMOProcesses(t *testing.T) {
	guestOnly(t)
	for _, profile := range []string{"strict", "smsc"} {
		t.Run(profile, func(t *testing.T) {
			launch := func(file, app, addr string, dial bool) *labProcess {
				f := labIPSP(t, profile, file)
				if dial {
					f.Local, f.Remote = f.Remote, f.Local
					f.Mode, f.Up, f.Active = "dial", "remote", "remote"
				}
				path := filepath.Join(t.TempDir(), "endpoint")
				if err := os.WriteFile(path, asJSON(t, f), 0600); err != nil {
					t.Fatal(err)
				}
				return launchLab(t, addr, "/examples/"+app, path)
			}
			sc := launch("ipsp-iwmsc.json", "iwmsc-profile.json", "127.0.0.1:18083", false)
			eventually(t, "IWMSC listen", func() bool { return sc.link(t).SIGTRAN.Bound })
			msc := launch("ipsp-mo.json", "mo-profile.json", "127.0.0.1:18084", true)
			eventually(t, "both ready", func() bool { return sc.link(t).Ready && msc.link(t).Ready })
			caller, receiver := msc.link(t).SIGTRAN.IPSP.Bindings[1].Ownership, sc.link(t).SIGTRAN.IPSP.Bindings[0].Ownership
			var q Request
			if err := json.Unmarshal(moExample(t, "mo"), &q); err != nil {
				t.Fatal(err)
			}
			submit := func(key, want string) Operation {
				r := msc.request("POST", queries, key, q, "")
				r.check(t, 202, nil)
				if retry := msc.request("POST", queries, key, q, ""); r != retry {
					t.Fatal("duplicate receipt")
				}
				op := msc.outcome(t, r.location, want)
				if op.Ownership != caller || op.Result != nil || op.LookupID != "" {
					t.Fatal("sender ownership")
				}
				return op
			}
			sc.request("PUT", csRules, "", moExample(t, "iwmsc-rules"), "").check(t, 200, nil)
			q.TimeoutMS = 12000
			submit("ack", "result")
			q.Message = "binary-a"
			fail := moRule(Action{Kind: "map_error", Error: "smDeliveryFailure", Cause: "serviceCentreCongestion"})
			fail.Match.Message = "binary-a"
			sc.request("PUT", csRules, "", policyBody(fail), "").check(t, 200, nil)
			if op := submit("err", "map_error"); op.LocalError != 32 || op.MapCause != fail.Action.Cause {
				t.Fatal("missing failure")
			}
			sc.request("PUT", csRules, "", policyBody(moRule(Action{Kind: "silence"})), "").check(t, 200, nil)
			q.TimeoutMS = 800
			submit("silent", "timeout")
			in, out := sc.events(t), msc.events(t)
			if len(in) != 5 || len(out) != 6 || in[0].Kind != "result" || in[2].Kind != "map_error" || in[4].Kind != "silence" ||
				in[2].MapCause != fail.Action.Cause {
				t.Fatal("incorrect decisions")
			}
			for _, ev := range in {
				if ev.Ownership != receiver || ev.Procedure != moProcedure || ev.TPDU != "sms-submit" || ev.IMSIState != "present" ||
					ev.OperationID != "" || ev.Kind == "reply" && ev.Outcome != "accepted" {
					t.Fatal("unexpected receiver history")
				}
			}
			for _, ev := range out {
				if ev.Ownership != caller || ev.Procedure != moProcedure {
					t.Fatal("unexpected sender history")
				}
			}
			t.Log("two mapsim processes, 3 MO calls, ACK, error 32 and timeout, no SRI")
		})
	}
}

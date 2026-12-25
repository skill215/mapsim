// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Receive-only SMS-IWMSC vector, identity checks, fixture filtering and redacted Memory evidence.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"context"
	"encoding/hex"
	"os"
	"testing"
	"testing/synctest"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
	"github.com/skill215/mapkit/sms"
)

// Synthetic input only. OTID "om", Invoke 7, service centre and sender
// RP addresses, SMS-SUBMIT TP-MR 7. The MO argument ends after SM-RP-UI.
// No outbound mapsim or mapkit API takes an omitted IMSI.
const omittedMOHex = "625c48026f6d6b1e281c060700118605010101a011600f80020780a109060704000001001503" +
	"6c36a13402010702012e302c840591990900208207919909001032f4041a01070b919909001032f500000e7079da1ea6975bf3bab89da603"

func omittedMO(t *testing.T) ([]byte, codec.ForwardSMBegin) {
	t.Helper()
	raw, err := hex.DecodeString(omittedMOHex)
	if err != nil {
		t.Fatal(err)
	}
	b, err := codec.ParseForwardSMBegin(raw)
	req, ok := b.Request.(mapkit.MOForwardSMRequest)
	if err != nil || !ok || req.IMSI != "" || b.OTID != "om" || b.InvokeID != 7 {
		t.Fatal("invalid omitted IMSI fixture", err)
	}
	return raw, b
}

func iwmscProfile(t *testing.T) Profile {
	t.Helper()
	f, err := os.Open("../../examples/iwmsc-profile.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := ReadProfile(f)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestIWMSCPolicies(t *testing.T) {
	p := iwmscProfile(t)
	if _, err := NewEngine(p); err != ErrProfile {
		t.Fatal("receiver profile cannot silently launch a Memory caller")
	}
	for _, mutate := range []func(*MOProfile){
		func(m *MOProfile) { m.Receivers = nil },
		func(m *MOProfile) { m.Receivers["other"] = MOReceiver{RemotePeer: "ims-a"} },
		func(m *MOProfile) { m.Receivers["other"] = MOReceiver{RemotePeer: m.SMSC, IMSI: "required"} },
		func(m *MOProfile) { m.Receivers["other"] = MOReceiver{RemotePeer: "ims-a", IMSI: "ignore"} },
		func(m *MOProfile) { m.MSC = "msc-a" },
	} {
		x := p.clone()
		mutate(x.MO)
		if x.valid() {
			t.Fatal("invalid receive profile")
		}
	}
	_, b := omittedMO(t)
	omitted := b.Request.(mapkit.MOForwardSMRequest)
	known := omitted
	known.IMSI = p.MO.Origins["sub-a"]
	if _, err := b.Marshal(); err == nil {
		t.Fatal("unexpected outbound support")
	}
	side := &networkSide{bindings: map[string]serviceBinding{}}
	for id, r := range p.MO.Receivers {
		side.bindings[id] = serviceBinding{role: "iwmsc", moIMSI: r.IMSI, service: p.MO.SMSC, peer: r.RemotePeer, rules: &RuleSet{Revision: 1}}
	}
	e := &Engine{profile: p, network: side, mo: indexMO(p)}
	r := moRule(Action{Kind: "result"})
	r.Match.IMSI = "omitted"
	r.Match.Message = "submit-a"
	fallback := moRule(Action{Kind: "silence"})
	fallback.ID = "wild"
	fallback.Match.Subscriber = ""
	for _, tc := range []struct {
		node string
		rule Rule
		want error
	}{
		{"gw-in", r, nil}, {"cs-in", r, ErrInvalid}, {"cs-in", fallback, nil}, {"gw-in", fallback, nil},
	} {
		if _, _, err := e.ReplaceRules(tc.node, "", []Rule{tc.rule}); err != tc.want {
			t.Fatal("rule gate", err)
		}
	}
	for _, m := range []Match{
		{Procedure: mtProcedure}, {Procedure: moProcedure, Message: "other"}, {Procedure: moProcedure, IMSI: "guess"}, {Procedure: moProcedure, Subscriber: "sub-b"},
	} {
		bad := r
		bad.Match = m
		if _, _, err := e.ReplaceRules("gw-in", "", []Rule{bad}); err != ErrInvalid {
			t.Fatal("unauthorized selector", err)
		}
	}
	if _, _, err := e.ReplaceRules("gw-in", "", []Rule{r, fallback}); err != nil {
		t.Fatal(err)
	}
	check := func(id string, req mapkit.MOForwardSMRequest, rule, outcome string) {
		t.Helper()
		ev := Event{Ownership: Ownership{BindingID: id}, Procedure: moProcedure}
		got, ok := e.matchMO(*e.policy(id), req, &ev)
		if ok != (rule != "") || got.ID != rule || ev.Outcome != outcome || (ev.IMSIState == "omitted") != (req.IMSI == "") {
			t.Fatalf("%s wanted %q %q, got %q %q", id, rule, outcome, got.ID, ev.Outcome)
		}
	}
	check("gw-in", omitted, r.ID, "")
	check("gw-in", known, "wild", "")
	check("cs-in", known, "wild", "")
	check("cs-in", omitted, "", "imsi_required")
	bad := known
	bad.IMSI = "001010000000043"
	check("gw-in", bad, "", "imsi_mismatch")
	bad = omitted
	bad.SMRPOA.MSISDN = mapkit.Some(mapkit.Address{Digits: p.Subscribers["sub-b"]})
	check("gw-in", bad, "", "invalid_origin")
	bad = known
	bad.SMRPDA.ServiceCentre = mapkit.Some(mapkit.Address{Digits: "99900007"})
	check("gw-in", bad, "", "invalid_profile")
	bad = known
	bad.TPDU = sms.TPDU{}
	check("gw-in", bad, "", "invalid_tpdu")
	for _, tc := range []struct{ dest, body, want string }{{"sub-a", "private-submit", "invalid_destination"}, {"sub-b", "other", "invalid_message"}} {
		tpdu, err := p.submitTPDU(Submission{Recipient: tc.dest, Text: tc.body, Reference: 7})
		if err != nil {
			t.Fatal(err)
		}
		bad = known
		bad.TPDU = tpdu
		check("gw-in", bad, "", tc.want)
	}
}

func TestIWMSCMemory(t *testing.T) {
	p := moProfile(t)
	synctest.Test(t, func(t *testing.T) {
		e, err := NewEngine(p)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Shutdown(context.Background())
		result := moRule(Action{Kind: "result"})
		result.Match.IMSI = "present"
		result.Match.Message = "submit-a"
		failure := moRule(Action{Kind: "map_error", Error: "smDeliveryFailure", Cause: "serviceCentreCongestion"})
		failure.ID = "congested"
		failure.Match.Message = "binary-a"
		if _, _, err := e.ReplaceRules("smsc-a", "", []Rule{result, failure}); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ message, want string }{{"submit-a", "result"}, {"binary-a", "map_error"}} {
			q := moSubmission()
			q.Message = tc.message
			r, err := e.Submit(tc.message, q)
			if err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			op, err := e.Operation(r.ID)
			if err != nil || op.Outcome != tc.want {
				t.Fatal("wrong completion", err, op)
			}
		}
		page, _ := e.Events("", 100)
		if len(page.Events) != 8 {
			t.Fatal("unexpected count", len(page.Events))
		}
		for _, ev := range page.Events {
			if ev.InboundID != "" && (ev.IMSIState != "present" || ev.RuleID == "" || ev.RuleRevision != 2) {
				t.Fatal("evidence incomplete", ev)
			}
		}
	})
}

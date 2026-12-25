// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Confirmed alert admission, Memory policy, failure and retention contracts.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"bytes"
	"context"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

// Change only the last arc of shortMsgAlertContext-v2. This is a
// negative test input, never an alternative encoding for the sender.
func unsupportedAlert(t *testing.T, q codec.AlertServiceCentreBegin) []byte {
	t.Helper()
	raw, err := q.Marshal()
	oid := []byte{6, 7, 4, 0, 0, 1, 0, 23, 2}
	if err != nil || bytes.Count(raw, oid) != 1 {
		t.Fatal("expected Alert v2", err)
	}
	raw[bytes.Index(raw, oid)+len(oid)-1] = 3
	if _, err = codec.ParseAlertServiceCentreBegin(raw); err != codec.ErrDialogue {
		t.Fatal("wrong version", err)
	}
	return raw
}

func alertProfile(t *testing.T) Profile {
	t.Helper()
	f, err := os.Open("../../examples/alert-profile.json")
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

func alertSubmission() Request {
	return Request{Source: "hlr-a", Target: "smsc-a", Subscriber: "sub-a", BindingID: "home", Procedure: alertProcedure, CorrelationID: "case-01", TimeoutMS: 3000}
}

func alertRule(a Action) Rule {
	return Rule{ID: "accept-alert", Match: Match{Procedure: alertProcedure, Subscriber: "sub-a"}, Action: a}
}

func TestAlertConfig(t *testing.T) {
	p := alertProfile(t)
	for _, edit := range []func(*Profile){
		func(p *Profile) { p.Alert.BindingID = "" },
		func(p *Profile) { p.Alert.IWMSC = p.HLR },
		func(p *Profile) { p.Alert.IWMSC = p.Alert.BindingID },
		func(p *Profile) { p.Alert.IWMSC = "x-" + p.ServiceCentreAddress },
		func(p *Profile) { p.Subscribers["sub-b"] = mapkit.DummyMSISDN },
	} {
		q := p.clone()
		edit(&q)
		if q.valid() {
			t.Fatal("unsafe or unsupported profile")
		}
	}
	mixed := p.clone()
	mixed.MO = moProfile(t).MO
	if _, err := NewEngine(mixed); err != ErrProfile {
		t.Fatal("ambiguous memory pair", err)
	}
	p.Routes = nil
	if !p.valid() {
		t.Fatal("alert required an SRI result")
	}
	wildcard := alertRule(Action{Kind: "result"})
	wildcard.Match.Subscriber = ""
	policy := RuleSet{Rules: []Rule{wildcard}}
	req := p.alertRequest("sub-b")
	size, err := alertSize(req)
	if err != nil || checkAlertBudget(req, size) != nil || checkAlertBudget(req, size-1) != ErrAlertSize ||
		checkAlertBudget(mapkit.AlertServiceCentreRequest{}, size) != ErrInvalid {
		t.Fatal("alert UDT budget", size, err)
	}
	unsupportedAlert(t, codec.AlertServiceCentreBegin{OTID: "v3", InvokeID: 7, Request: req})
	if _, ok := p.matchAlert(policy, req, &Event{}); !ok {
		t.Fatal("known subscriber")
	}
	for _, edit := range []func(*mapkit.AlertServiceCentreRequest){
		func(q *mapkit.AlertServiceCentreRequest) { q.MSISDN = "99900001236" },
		func(q *mapkit.AlertServiceCentreRequest) { q.ServiceCentreAddress = "99900004" },
		func(q *mapkit.AlertServiceCentreRequest) { q.Ignored = true },
		func(q *mapkit.AlertServiceCentreRequest) { q.MaximumUEAvailabilityTime = mapkit.Some(uint32(1)) },
		func(q *mapkit.AlertServiceCentreRequest) { q.IMSI = "001010000000042" },
		func(q *mapkit.AlertServiceCentreRequest) {
			q.SMSGMSCAlertEvent = mapkit.Some(mapkit.MSAvailableForMTSMS)
		},
	} {
		bad := req
		edit(&bad)
		ev := Event{}
		if _, ok := p.matchAlert(policy, bad, &ev); ok || ev.Outcome != "invalid_profile" {
			t.Fatal("wildcard admitted wrong request")
		}
	}
}

func TestAlertTerminals(t *testing.T) {
	p := alertProfile(t)
	p.Limits.Pending = 1
	synctest.Test(t, func(t *testing.T) {
		e, err := NewEngine(p)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Shutdown(context.Background())
		p.Alert.BindingID = "changed"
		q := alertSubmission()
		for _, r := range []Rule{
			moRule(Action{Kind: "result"}),
			{ID: "test", Match: Match{Procedure: alertProcedure, IMSI: "present"}, Action: Action{Kind: "result"}},
			{ID: "test", Match: Match{Procedure: alertProcedure, Message: "test"}, Action: Action{Kind: "result"}},
			alertRule(Action{Kind: "result", Fixture: "route-a"}),
			alertRule(Action{Kind: "map_error", Error: absentSubscriber}),
			alertRule(Action{Kind: "map_error", Error: "systemFailure", Cause: "serviceCentreCongestion"}),
			alertRule(Action{Kind: "silence", DelayMS: 1}),
		} {
			if _, _, err := e.ReplaceRules("smsc-a", "", []Rule{r}); err != ErrInvalid {
				t.Fatal("invalid rule", r, err)
			}
		}
		for _, tc := range []struct {
			key, want string
			action    Action
			code      int
		}{
			{"unmatched", "timeout", Action{}, 0},
			{"delay", "result", Action{Kind: "result", DelayMS: 500}, 0},
			{"failure", "map_error", Action{Kind: "map_error", Error: "systemFailure"}, 34},
			{"missing", "map_error", Action{Kind: "map_error", Error: "dataMissing"}, 35},
			{"unexpected", "map_error", Action{Kind: "map_error", Error: "unexpectedDataValue"}, 36},
			{"timeout", "timeout", Action{Kind: "silence"}, 0},
			{"cancel", "canceled", Action{Kind: "silence"}, 0},
			{"loss", "transport_error", Action{Kind: "silence"}, 0},
		} {
			if tc.action.Kind != "" {
				setPolicy(t, e, "smsc-a", alertRule(tc.action))
			}
			receipt, err := e.Submit(tc.key, q)
			if err != nil {
				t.Fatal(tc.key, err)
			}
			synctest.Wait()
			switch tc.key {
			case "unmatched", "timeout":
				time.Sleep(3 * time.Second)
			case "delay":
				if _, err = e.Submit("busy", q); err != ErrLimit {
					t.Fatal("pending limit", err)
				}
				setPolicy(t, e, "smsc-a", alertRule(Action{Kind: "silence"}))
				time.Sleep(500 * time.Millisecond)
			case "cancel":
				if err = e.Cancel(receipt.ID); err != nil {
					t.Fatal(err)
				}
			case "loss":
				e.binding.Close()
			}
			synctest.Wait()
			op, err := e.Operation(receipt.ID)
			if err != nil || op.Outcome != tc.want || op.MapError != tc.action.Error || op.LocalError != tc.code ||
				op.Result != nil || op.LookupID != "" || op.Ownership != receipt.Ownership || op.BindingGeneration == 0 || op.Instance != 0 {
				t.Fatal(tc.key, op, err)
			}
			if retry, err := e.Submit(tc.key, q); err != nil || retry != receipt {
				t.Fatal("replayed", err)
			}
		}
		rows, _ := e.Events("", 100)
		if len(rows.Events) != 28 || e.pending != 0 || e.localInbound != 0 || len(e.grants) != 0 {
			t.Fatal("unexpected work", len(rows.Events))
		}
		for _, ev := range rows.Events {
			if ev.Procedure != alertProcedure || ev.AddressForm != "msisdn" || ev.TPDU != "" || ev.LookupID != "" ||
				ev.Kind == "reply" && ev.Outcome != "accepted" || ev.MapError != "" && ev.LocalError == 0 {
				t.Fatal(ev)
			}
		}
	})
}

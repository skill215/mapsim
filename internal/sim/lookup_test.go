// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Typed direct lookups and explicit lab MO.
// SPDX-AI-Date: 2026-12-21

package sim

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

func TestLabBudget(t *testing.T) {
	p := moProfile(t)
	deltas := map[int]bool{}
	for n := 1; n <= 140; n++ {
		tpdu, err := p.submitTPDU(Submission{Recipient: "sub-b", BinaryHex: strings.Repeat("ab", n)})
		if err != nil {
			t.Fatal(n, err)
		}
		q := mapkit.LabMOWithoutIMSIRequest{ServiceCentre: mapkit.Address{Digits: p.ServiceCentreAddress}, Origin: p.sendIMSIRequest("sub-a").MSISDN, TPDU: tpdu}
		wire, err := (codec.LabMOWithoutIMSIBegin{OTID: "1234", InvokeID: 1, Request: q}).Marshal()
		if err != nil || labBudget(q, len(wire)) != nil || labBudget(q, len(wire)-1) != ErrMOSize {
			t.Fatal(n, len(wire), err)
		}
		normal := p.moRequest("sub-a", tpdu)
		size, err := forwardSize(normal)
		if err != nil {
			t.Fatal(err)
		}
		deltas[size-len(wire)] = true
		b, err := codec.ParseForwardSMBegin(wire)
		normal.IMSI = ""
		if err != nil || b.Request != normal {
			t.Fatal(n, err)
		}
	}
	if len(deltas) < 2 {
		t.Fatal("missing BER transition", deltas)
	}
}

func TestLookupAdmissionAndRevision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := moProfile(t)
		p.MO.MemoryLookups = true
		p.MO.LabOrigins = map[string]string{"omit": "sub-a"}
		e, err := NewEngine(p)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		defer e.Shutdown(ctx)
		cap := e.Capabilities()
		pre := Preflight{Expected: cap.Baseline, Require: Requirement{BindingID: "queries", Role: "smsc", Direction: "outbound", Procedure: procedure}}
		if _, err = e.Preflight(pre); err != ErrPreflight {
			t.Fatal("v3 on a lookup-only path", err)
		}
		pre.Require.Procedure = phase1
		first, err := e.Preflight(pre)
		if err != nil {
			t.Fatal(err)
		}
		r := Rule{ID: "initial", Match: Match{Procedure: phase1, Subscriber: "sub-a"}, Action: Action{Kind: "result", Fixture: "route-a", DelayMS: 100}}
		for _, bad := range []Rule{goodRule(0), {ID: "k12", Match: r.Match, Action: Action{Kind: "map_error", Error: absentSubscriber}}} {
			if _, _, err = e.ReplaceRules(p.HLR, "", []Rule{bad}); err != ErrInvalid {
				t.Fatal("unexpected policy grant", err)
			}
		}
		rev := setPolicy(t, e, p.HLR, r)
		q := Request{Source: p.MO.SMSC, Target: p.HLR, BindingID: "queries", Subscriber: "sub-a", CorrelationID: "guarded", TimeoutMS: 2000, Procedure: phase1}
		if _, err = e.SubmitGuarded("stale", q, first); err != ErrPreflight {
			t.Fatal("stale guard", err)
		}
		pre.Expected = e.Capabilities().Baseline
		guard, err := e.Preflight(pre)
		if err != nil {
			t.Fatal(err)
		}
		ack, err := e.SubmitGuarded("current", q, guard)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		r.ID = "replacement"
		r.Action = Action{Kind: "map_error", Error: unknownSubscriber}
		setPolicy(t, e, p.HLR, r)
		time.Sleep(150 * time.Millisecond)
		synctest.Wait()
		if got, err := e.Operation(ack.ID); err != nil || got.LookupFixture != "route-a" || got.Outcome != "result" || got.Result != nil {
			t.Fatal(got, err)
		}
		events, err := e.Events("", 20)
		if err != nil {
			t.Fatal(err)
		}
		var seen int
		for _, v := range events.Events {
			if v.InboundID != "" {
				seen++
				if v.RuleID != "initial" || v.RuleRevision != rev || v.BindingID != p.HLR {
					t.Fatal(v)
				}
			}
		}
		if seen != 2 {
			t.Fatal("expected one decision and one reply", events)
		}
		if old, err := e.Resolve("current", Resolution{Contract: AutomationVersion, BootID: cap.BootID, RequestDigest: q.Digest()}); err != nil || old != ack {
			t.Fatal("receipt", err)
		}
		q.Procedure = sendIMSI
		if _, err = e.Submit("current", q); err != ErrConflict {
			t.Fatal("key crossed versions", err)
		}
	})
}

func TestLookupFieldIsolation(t *testing.T) {
	p := moProfile(t)
	policy := RuleSet{Rules: []Rule{{ID: "phase", Match: Match{Procedure: phase1, Subscriber: "sub-a"}, Action: Action{Kind: "silence"}}}}
	ev := Event{Procedure: phase1}
	q := p.phase1Request("sub-a")
	if _, ok := p.matchLookup(policy, q.MSISDN, q, &ev); !ok {
		t.Fatal("authorized phase 1 request")
	}
	for _, mutate := range []func(*mapkit.Phase1SRISMRequest){
		func(v *mapkit.Phase1SRISMRequest) { v.Priority = !v.Priority },
		func(v *mapkit.Phase1SRISMRequest) { v.ServiceCentreAddress.Digits = "99900005" },
		func(v *mapkit.Phase1SRISMRequest) { v.MSISDN.Digits = p.Subscribers["sub-b"] },
	} {
		bad := q
		mutate(&bad)
		if _, ok := p.matchLookup(policy, bad.MSISDN, bad, &ev); ok {
			t.Fatal("matched wrong MAP fields")
		}
	}
	if _, ok := p.matchLookup(policy, q.MSISDN, p.sendIMSIRequest("sub-a"), &ev); ok {
		t.Fatal("matched wrong procedure")
	}
}

func TestLookupLifecycle(t *testing.T) {
	for _, proc := range []string{sendIMSI, phase1} {
		t.Run(proc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := moProfile(t)
				p.MO.MemoryLookups = true
				p.MO.LabOrigins = map[string]string{"lab": "sub-a"}
				p.MO.Origins = nil
				e, err := NewEngine(p)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				defer e.Shutdown(ctx)
				q := moSubmission()
				if _, err = e.Submit("ordinary", q); err != ErrInvalid {
					t.Fatal("ordinary", err)
				}
				q.Subscriber = ""
				q.LabOrigin = "unknown"
				if _, err = e.Submit("unknown", q); err != ErrInvalid {
					t.Fatal("unknown", err)
				}
				q.LabOrigin = "lab"
				setPolicy(t, e, p.MO.SMSC, moRule(Action{Kind: "result"}))
				m, err := e.Submit("lab", q)
				if err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if got, _ := e.Operation(m.ID); got.Outcome != "result" {
					t.Fatal(got)
				}
				setPolicy(t, e, p.HLR, Rule{ID: "late", Match: Match{Procedure: proc, Subscriber: "sub-a"}, Action: Action{Kind: "result", Fixture: "route-a", DelayMS: 2000}})
				q = Request{Source: p.MO.SMSC, Target: p.HLR, BindingID: "queries", Subscriber: "sub-a", CorrelationID: "call", TimeoutMS: 5000, Procedure: proc}
				a, err := e.Submit("cancel", q)
				if err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if e.Cancel(a.ID) != nil {
					t.Fatal("cancel")
				}
				synctest.Wait()
				if o, _ := e.Operation(a.ID); o.Outcome != "canceled" || o.RemotePeer != p.HLR {
					t.Fatal(o)
				}
				b, err := e.Submit("closing", q)
				if err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				e.Shutdown(ctx)
				if o, _ := e.Operation(b.ID); o.Outcome != "transport_error" || e.pending != 0 {
					t.Fatal(o, e.pending)
				}
			})
		})
	}
}

// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Controlled Memory SMS-GMSC, SRI to MT addressing, failure cases and admission lifetime.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/sms"
)

func mtProfile(t *testing.T) Profile {
	t.Helper()
	f, err := os.Open("../../examples/mt-profile.json")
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

// A synthetic client must derive addressing from the decoded result.
// Its preconfigured route selects the serving node before sending.
func delivery(t *testing.T, p Profile, r mapkit.SRISMResult) mapkit.MTForwardSMRequest {
	t.Helper()
	route, ok := p.resolveRemote("sub-a", r)
	if !ok || route.ServingNode != "msc-a" || r.RoutingForm() != mapkit.RoutingUnqualified {
		t.Fatal("not an authorized MSC route")
	}
	fields := sms.Fields{Direction: sms.MT, DCS: sms.GSM7, Address: sms.Address{TOA: 0xd0, Value: "Lab"},
		Timestamp: time.Date(2026, 12, 19, 11, 30, 0, 0, time.UTC)}
	parts, err := fields.EncodeText("private-delivery")
	if err != nil || len(parts) != 1 {
		t.Fatal("DELIVER", err)
	}
	v := mapkit.MTForwardSMRequest{TPDU: parts[0],
		SMRPOA: mapkit.SMRPOA{ServiceCentre: mapkit.Some(mapkit.Address{Digits: p.ServiceCentreAddress})}}
	if r.LMSI.Present() {
		v.SMRPDA.LMSI, v.DestinationIMSI = r.LMSI, r.IMSI
	} else {
		v.SMRPDA.IMSI = mapkit.Some(r.IMSI)
	}
	return v
}

func mtRule(a Action) Rule {
	return Rule{ID: "deliver", Match: Match{Procedure: mtProcedure, Subscriber: "sub-a"}, Action: a}
}

func setPolicy(t *testing.T, e *Engine, id string, r Rule) uint64 {
	t.Helper()
	n, _, err := e.ReplaceRules(id, "", []Rule{r})
	if err != nil {
		t.Fatal("policy", id, err)
	}
	return n
}

func memoryMSC(t *testing.T, p Profile) (*Engine, MemoryGMSC) {
	t.Helper()
	e, g, err := NewMemoryResponders(p, "msc-a")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		e.Shutdown(ctx)
	})
	setPolicy(t, e, p.HLR, goodRule(0))
	setPolicy(t, e, "msc-a", mtRule(Action{Kind: "result"}))
	return e, g
}

func TestMTMemory(t *testing.T) {
	p := mtProfile(t)
	synctest.Test(t, func(t *testing.T) {
		e, g := memoryMSC(t, p)
		if e.Link().Kind != "memory" || e.Link().SIGTRAN != nil || e.Reopen(p.Link) != ErrNotFound {
			t.Fatal("memory link reported as an association")
		}
		for _, fixture := range []string{"route-a", "route-lmsi"} {
			r := goodRule(0)
			r.Action.Fixture = fixture
			setPolicy(t, e, p.HLR, r)
			query, err := g.HLR.StartSRISM(t.Context(), p.request("sub-a"))
			if err != nil {
				t.Fatal(err)
			}
			out := <-query.Done()
			if out.Err != nil || out.Reply != p.Routes[fixture].result() {
				t.Fatal("lookup", out.Err)
			}
			mt := delivery(t, p, out.Reply.(mapkit.SRISMResult))
			call, err := g.MSC.StartMTForwardSM(t.Context(), mt)
			if err != nil {
				t.Fatal(err)
			}
			if call.Info().PeerID != "msc-a" || query.Info().PeerID != p.HLR ||
				call.Info().Procedure != mapkit.MTRelayV3 || !call.Info().BeginEnqueued ||
				call.Info().TransactionID == query.Info().TransactionID {
				t.Fatal("missing independent MT transaction")
			}
			done := <-call.Done()
			if done.Err != nil || done.Reply != (mapkit.ForwardSMResult{}) {
				t.Fatal("MT result", done.Err)
			}
			// The caller can finish before the responder records its reply.
			// Close this fixture's observation window before starting the next.
			synctest.Wait()
		}
		page, _ := e.Events("", 30)
		if len(page.Events) != 6 {
			t.Fatal("unexpected events", page)
		}
		for i, form := range []string{"imsi", "lmsi"} {
			a, b, c := page.Events[i*3], page.Events[i*3+1], page.Events[i*3+2]
			if a.BindingID != p.HLR || a.Kind != "result" || b.BindingID != "msc-a" || b.AddressForm != form ||
				b.TPDU != "sms-deliver" || b.Kind != "result" || c.Kind != "reply" || c.Outcome != "accepted" ||
				b.InboundID == a.InboundID || b.InboundID != c.InboundID || b.Ownership != c.Ownership || b.Instance != 0 {
				t.Fatal("lost decision or reply metadata", page)
			}
		}
		raw, _ := json.Marshal(page)
		for _, hidden := range []string{"private-delivery", "9990000", "001010000000042", "00a1b2c3", "sub-a"} {
			if strings.Contains(string(raw), hidden) {
				t.Fatal("event disclosure")
			}
		}
	})
}

func TestMTMemoryDecisions(t *testing.T) {
	p := mtProfile(t)
	synctest.Test(t, func(t *testing.T) {
		e, g := memoryMSC(t, p)
		q := delivery(t, p, p.Routes["route-a"].result())
		rev := setPolicy(t, e, "msc-a", mtRule(Action{Kind: "result", DelayMS: 3000}))
		call, err := g.MSC.StartMTForwardSM(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		for _, tc := range []struct {
			name, cause string
			want        mapkit.ForwardSMError
		}{
			{"systemFailure", "", mapkit.ForwardSMError{Code: mapkit.SystemFailure}},
			{absentSubscriber, "", mapkit.ForwardSMError{Code: mapkit.AbsentSubscriberSM}},
			{"smDeliveryFailure", "memoryCapacityExceeded", mapkit.ForwardSMError{Code: mapkit.SMDeliveryFailure, Parameter: mapkit.SMDeliveryFailureParam{Cause: mapkit.MemoryCapacityExceeded}}},
		} {
			setPolicy(t, e, "msc-a", mtRule(Action{Kind: "map_error", Error: tc.name, Cause: tc.cause}))
			reply, err := g.MSC.MTForwardSM(t.Context(), q)
			if err != nil || reply != tc.want {
				t.Fatalf("%s got %#v %v", tc.name, reply, err)
			}
		}
		sri, err := g.HLR.SendRoutingInfoForSM(t.Context(), p.request("sub-a"))
		if err != nil || sri != p.Routes["route-a"].result() {
			t.Fatal("interleaved SRI", err)
		}
		select {
		case <-call.Done():
			t.Fatal("early MT")
		default:
		}
		time.Sleep(3 * time.Second)
		if done := <-call.Done(); done.Err != nil || done.Reply != (mapkit.ForwardSMResult{}) {
			t.Fatal("replaced active decision", done.Err)
		}
		synctest.Wait()
		page, _ := e.Events("", 30)
		last := page.Events[len(page.Events)-1]
		if last.RuleRevision != rev || last.InboundID != page.Events[0].InboundID || e.pending != 0 {
			t.Fatal("snapshot", page)
		}
		setPolicy(t, e, "msc-a", mtRule(Action{Kind: "silence"}))
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if reply, err := g.MSC.MTForwardSM(ctx, q); reply != nil || err != context.DeadlineExceeded && err != mapkit.ErrTimeout {
			t.Fatal("silence", reply, err)
		}
	})
}

func TestMTMemoryCapacity(t *testing.T) {
	p := mtProfile(t)
	p.Limits.Pending = 1
	synctest.Test(t, func(t *testing.T) {
		e, g := memoryMSC(t, p)
		setPolicy(t, e, "msc-a", mtRule(Action{Kind: "result", DelayMS: 5000}))
		call, err := g.MSC.StartMTForwardSM(t.Context(), delivery(t, p, p.Routes["route-a"].result()))
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := g.HLR.SendRoutingInfoForSM(ctx, p.request("sub-a")); err != context.DeadlineExceeded && err != mapkit.ErrTimeout {
			t.Fatal("global capacity", err)
		}
		drain, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		e.Shutdown(drain)
		if out := <-call.Done(); out.Err == nil || out.Reply != nil {
			t.Fatal("post-drain reply", out)
		}
		page, _ := e.Events("", 10)
		if len(page.Events) != 2 || page.Events[1].Outcome != "canceled" || e.pending != 0 {
			t.Fatal("forced drain", page)
		}
	})
}

func TestMTAuthorization(t *testing.T) {
	p := mtProfile(t)
	q := delivery(t, p, p.Routes["route-a"].result())
	for _, bad := range []string{"1", "123456789", "00ddeeGG"} {
		test := p.clone()
		r := test.Routes["route-a"]
		r.LMSI = bad
		test.Routes["route-a"] = r
		if test.valid() {
			t.Fatal("malformed LMSI")
		}
	}
	if p.safeLabel("x00A1B2C3") {
		t.Fatal("LMSI exposed in label")
	}
	if s, _ := p.mtDestination("another", q); s != "" {
		t.Fatal("wrong service")
	}
	p.Routes["duplicate"] = p.Routes["route-a"]
	if s, _ := p.mtDestination("msc-a", q); s != "" {
		t.Fatal("ambiguous destination")
	}
	delete(p.Routes, "duplicate")
	wildcard := mtRule(Action{Kind: "result"})
	wildcard.Match.Subscriber = ""
	for _, mutate := range []func(*mapkit.MTForwardSMRequest){
		func(r *mapkit.MTForwardSMRequest) { r.TPDU = sms.TPDU{} },
		func(r *mapkit.MTForwardSMRequest) { r.Extensions.Ignored = true },
		func(r *mapkit.MTForwardSMRequest) { r.SMSOverIPOnly = true },
		func(r *mapkit.MTForwardSMRequest) { r.DestinationIMSI = p.Routes["route-a"].IMSI },
		func(r *mapkit.MTForwardSMRequest) {
			parts, err := (sms.Fields{Direction: sms.MO, Address: sms.Address{TOA: 0x91, Value: "99900003"}}).EncodeText("MO")
			if err != nil {
				t.Fatal(err)
			}
			r.TPDU = parts[0]
		},
	} {
		v := q
		mutate(&v)
		ev := Event{Ownership: Ownership{LocalService: "msc-a"}}
		if _, ok := p.matchMT(RuleSet{Rules: []Rule{wildcard}}, v, &ev); ok || ev.Outcome == "" {
			t.Fatal("wildcard bypass")
		}
	}
}

func TestMTMemoryReject(t *testing.T) {
	p := mtProfile(t)
	synctest.Test(t, func(t *testing.T) {
		e, g := memoryMSC(t, p)
		_, tag, _ := e.Rules("msc-a")
		if _, _, err := e.ReplaceRules(p.HLR, tag, []Rule{}); err != ErrStale {
			t.Fatal("cross-service ETag", err)
		}
		for _, r := range []Rule{
			goodRule(0),
			mtRule(Action{Kind: "result", Fixture: "route-a"}),
			mtRule(Action{Kind: "map_error", Error: unknownSubscriber}),
			mtRule(Action{Kind: "map_error", Error: "smDeliveryFailure"}),
			mtRule(Action{Kind: "map_error", Error: absentSubscriber, Cause: "memoryCapacityExceeded"}),
			mtRule(Action{Kind: "silence", DelayMS: 1}),
		} {
			if _, _, err := e.ReplaceRules("msc-a", "", []Rule{r}); err != ErrInvalid {
				t.Fatal("accepted invalid policy", r)
			}
		}
		if _, _, err := e.ReplaceRules(p.HLR, "", []Rule{mtRule(Action{Kind: "result"})}); err != ErrInvalid {
			t.Fatal("MT enabled on HLR")
		}
		invalid := goodRule(0)
		invalid.Action.Cause = "memoryCapacityExceeded"
		if _, _, err := e.ReplaceRules(p.HLR, "", []Rule{invalid}); err != ErrInvalid {
			t.Fatal("MT cause accepted by HLR")
		}
		q := delivery(t, p, p.Routes["route-a"].result())
		l := delivery(t, p, p.Routes["route-lmsi"].result())
		badSC, badIMSI, badRef, badL := q, q, l, l
		badSC.SMRPOA.ServiceCentre = mapkit.Some(mapkit.Address{Digits: "99900007"})
		badIMSI.SMRPDA.IMSI = mapkit.Some("001010000000043")
		badRef.DestinationIMSI = "001010000000043"
		badL.SMRPDA.LMSI = mapkit.Some([4]byte{1, 2, 3, 4})
		for _, v := range []mapkit.MTForwardSMRequest{badSC, badIMSI, badRef, badL} {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			r, err := g.MSC.MTForwardSM(ctx, v)
			cancel()
			if r != nil || err != context.DeadlineExceeded && err != mapkit.ErrTimeout {
				t.Fatal("unauthorized reply", r, err)
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		a, err := g.HLR.StartMTForwardSM(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		b, err := g.MSC.StartSRISM(ctx, p.request("sub-a"))
		if err != nil {
			t.Fatal(err)
		}
		if (<-a.Done()).Err == nil || (<-b.Done()).Err == nil {
			t.Fatal("cross-service reply")
		}
		synctest.Wait()
		page, _ := e.Events("", 30)
		if len(page.Events) != 4 {
			t.Fatal("wrong role reached policy", page)
		}
		for _, ev := range page.Events {
			if ev.Kind != "unmatched" || ev.RuleID != "" {
				t.Fatal("bypassed validation", ev)
			}
		}
	})
}

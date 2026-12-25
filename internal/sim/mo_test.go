// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: MSC admission, origin and TPDU contracts, Memory outcomes and zero replay.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/sms"
)

func moProfile(t *testing.T) Profile {
	t.Helper()
	f, err := os.Open("../../examples/mo-profile.json")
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

func moSubmission() Request {
	return Request{Source: "msc-a", Target: "smsc-a", Subscriber: "sub-a", BindingID: "serving",
		Procedure: moProcedure, Message: "submit-a", CorrelationID: "mo-case", TimeoutMS: 10000}
}

func moRule(a Action) Rule {
	return Rule{ID: "accept-mo", Match: Match{Procedure: moProcedure, Subscriber: "sub-a"}, Action: a}
}

func TestMOConfig(t *testing.T) {
	p := moProfile(t)
	for name, mutate := range map[string]func(*MOProfile){
		"absent":            func(m *MOProfile) { delete(m.Origins, "sub-a") },
		"empty":             func(m *MOProfile) { m.Origins["sub-a"] = "" },
		"malformed":         func(m *MOProfile) { m.Origins["sub-a"] = "abcdef" },
		"unprovisioned":     func(m *MOProfile) { m.Origins["other"] = "001010000000043" },
		"ambiguous":         func(m *MOProfile) { m.Origins["sub-b"] = m.Origins["sub-a"] },
		"binding":           func(m *MOProfile) { m.BindingID = m.SMSC },
		"label":             func(m *MOProfile) { m.Origins["sub-a"] = "001010000000777"; m.MSC = "msc-" + m.Origins["sub-a"] },
		"roles":             func(m *MOProfile) { m.SMSC = m.MSC },
		"raw":               func(m *MOProfile) { m.Messages["test"] = Submission{Recipient: "99900001235", Text: "hi"} },
		"binary":            func(m *MOProfile) { m.Messages["test"] = Submission{Recipient: "sub-b", BinaryHex: "abc"} },
		"ambiguous payload": func(m *MOProfile) { m.Messages["test"] = Submission{Recipient: "sub-b", Text: "a", BinaryHex: "ff"} },
		"multipart": func(m *MOProfile) {
			m.Messages["test"] = Submission{Recipient: "sub-b", Text: strings.Repeat("a", 161)}
		},
	} {
		q := p.clone()
		mutate(q.MO)
		if q.valid() {
			t.Error("accepted", name)
		}
	}
	// A valid MO has no dependency on a route, lookup or HLR rule.
	deliver := delivery(t, p, p.Routes["route-a"].result()).TPDU
	p.Routes = nil
	if !p.valid() {
		t.Fatal("MO required SRI routes")
	}
	tpdu, err := p.submitTPDU(p.MO.Messages["submit-a"])
	if err != nil {
		t.Fatal(err)
	}
	req := p.moRequest("sub-a", tpdu)
	n, err := forwardSize(req)
	if err != nil || checkForwardBudget(req, n) != nil || checkForwardBudget(req, n-1) != ErrMOSize {
		t.Fatal("Begin size", n, err)
	}
	req.IMSI = ""
	if checkForwardBudget(req, n) != ErrInvalid {
		t.Fatal("omitted IMSI")
	}
	req = p.moRequest("sub-a", deliver)
	if checkForwardBudget(req, n) != ErrInvalid {
		t.Fatal("SMS-DELIVER accepted as SUBMIT")
	}
}

func TestMOAdmission(t *testing.T) {
	p := moProfile(t)
	p.Limits.Pending = 1
	synctest.Test(t, func(t *testing.T) {
		e, err := NewEngine(p)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Shutdown(context.Background())
		delete(p.MO.Origins, "sub-a")
		delete(p.MO.Messages, "submit-a")
		q := moSubmission()
		var count int
		start := e.network.startMO
		e.network.startMO = func(ctx context.Context, id string, r mapkit.MOForwardSMRequest) (*mapkit.ForwardSMCall, Ownership, error) {
			count++
			if r.IMSI != "001010000000042" || r.SMRPDA.ServiceCentre != mapkit.Some(mapkit.Address{Digits: "99900002"}) ||
				r.SMRPOA.MSISDN != mapkit.Some(mapkit.Address{Digits: "99900001234"}) || r.TPDU.Direction() != sms.MO {
				t.Error("wrong origin or service centre")
			}
			return start(ctx, id, r)
		}
		for _, change := range []func(*Request){
			func(r *Request) { r.BindingID = "smsc-a" }, func(r *Request) { r.BindingID = "missing" },
			func(r *Request) { r.Source = "hlr-a" }, func(r *Request) { r.Target = "hlr-a" },
			func(r *Request) { r.Procedure = procedure; r.Message = "" }, func(r *Request) { r.Procedure = mtProcedure; r.RouteRef = "stale" },
			func(r *Request) { r.Subscriber = "sub-b" }, func(r *Request) { r.RouteRef = "one" },
			func(r *Request) { r.Message = "" }, func(r *Request) { r.Message = "missing" },
		} {
			bad := q
			change(&bad)
			if _, err := e.Submit("denied", bad); err == nil {
				t.Fatal("invalid MO")
			}
		}
		if count != 0 {
			t.Fatal("denied MO reached Start")
		}
		setPolicy(t, e, "smsc-a", moRule(Action{Kind: "result", DelayMS: 100}))
		var wg sync.WaitGroup
		receipts := make(chan Operation, 16)
		for range 16 {
			wg.Go(func() {
				op, err := e.Submit("once", q)
				if err != nil {
					t.Error(err)
				}
				receipts <- op
			})
		}
		wg.Wait()
		close(receipts)
		first := <-receipts
		for op := range receipts {
			if op != first {
				t.Fatal("different receipts")
			}
		}
		synctest.Wait()
		if _, err := e.Submit("other", q); err != ErrLimit {
			t.Fatal("capacity", err)
		}
		setPolicy(t, e, "smsc-a", moRule(Action{Kind: "silence"}))
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		op, err := e.Operation(first.ID)
		if err != nil || op.Outcome != "result" || op.Result != nil || op.LookupID != "" || op.BindingID != "serving" ||
			op.BindingGeneration == 0 || count != 1 || e.pending != 0 || e.localInbound != 0 {
			t.Fatal("admission or cleanup", op, err, count)
		}
		page, _ := e.Events("", 100)
		if len(page.Events) != 4 {
			t.Fatal("extra work", len(page.Events))
		}
		for _, ev := range page.Events {
			if ev.Procedure != moProcedure || ev.TPDU != "sms-submit" || ev.LookupID != "" {
				t.Fatal("incorrect event", ev)
			}
		}
	})
}

func TestMOTerminals(t *testing.T) {
	p := moProfile(t)
	synctest.Test(t, func(t *testing.T) {
		e, err := NewEngine(p)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Shutdown(context.Background())
		q := moSubmission()
		q.Message = "binary-a"
		for _, tc := range []struct {
			want string
			a    Action
		}{
			{"map_error", Action{Kind: "map_error", Error: "smDeliveryFailure", Cause: "serviceCentreCongestion"}},
			{"timeout", Action{Kind: "silence"}}, {"canceled", Action{Kind: "silence"}},
		} {
			setPolicy(t, e, "smsc-a", moRule(tc.a))
			r, err := e.Submit(tc.want, q)
			if err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			switch tc.want {
			case "timeout":
				time.Sleep(10 * time.Second)
			case "canceled":
				if err = e.Cancel(r.ID); err != nil {
					t.Fatal(err)
				}
			}
			synctest.Wait()
			op, err := e.Operation(r.ID)
			if err != nil || op.Outcome != tc.want || op.LookupID != "" || op.Result != nil {
				t.Fatal("wrong terminal", op, err)
			}
			if tc.want == "map_error" && (op.LocalError != 32 || op.MapCause != tc.a.Cause || op.MapError != tc.a.Error) {
				t.Fatal("cause", op)
			}
			if x, err := e.Submit(tc.want, q); x != r || err != nil {
				t.Fatal("lost original receipt")
			}
		}
		page, _ := e.Events("", 100)
		if len(page.Events) != 10 || e.pending != 0 || len(e.grants) != 0 {
			t.Fatal("unexpected work", len(page.Events))
		}
	})
}

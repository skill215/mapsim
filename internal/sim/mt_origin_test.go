// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Outbound role admission, one-use lookup lifetime, Memory relay and exact TCAP size.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapkit"
)

func gmscProfile(t *testing.T) Profile {
	t.Helper()
	f, err := os.Open("../../examples/gmsc-profile.json")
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

func gmscEngine(t *testing.T, p Profile) *Engine {
	t.Helper()
	e, err := NewEngine(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		e.Shutdown(ctx)
	})
	for _, id := range []string{"msc-a", "ims-a"} {
		setPolicy(t, e, id, mtRule(Action{Kind: "result"}))
	}
	return e
}

func resolveForMT(t *testing.T, e *Engine, key, fixture string) Operation {
	t.Helper()
	r := goodRule(0)
	r.Action.Fixture = fixture
	setPolicy(t, e, e.profile.HLR, r)
	q := sriRequest(e.profile)
	q.BindingID = "query"
	receipt, err := e.Submit(key, q)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	op, err := e.Operation(receipt.ID)
	if err != nil || op.Outcome != "result" || op.Result == nil || op.Result.RouteRef == "" {
		t.Fatal("no lookup", op, err)
	}
	return op
}

func mtSubmission(op Operation) Request {
	return Request{Source: "gmsc-a", Target: op.Result.ServingNode, Subscriber: "sub-a", BindingID: op.Result.MTBindingID,
		CorrelationID: "delivery-case", Procedure: mtProcedure, TimeoutMS: 3000, RouteRef: op.Result.RouteRef, Message: "delivery-a"}
}

func TestMTOriginator(t *testing.T) {
	p := gmscProfile(t)
	p.Limits.Pending = 1
	synctest.Test(t, func(t *testing.T) {
		e := gmscEngine(t, p)
		// Mutating the caller's input cannot retarget an issued grant.
		delete(p.MT.Messages, "delivery-a")
		delete(p.MT.Targets, "route-a")
		for i, fixture := range []string{"route-a", "route-lmsi", "route-gw"} {
			op := resolveForMT(t, e, "sri-"+fixture, fixture)
			if op.Result.ExpiresAt == "" || op.Result.MTBindingID == "" || len(e.grants) != 1 {
				t.Fatal("missing grant")
			}
			q := mtSubmission(op)
			if i == 2 {
				q.Message = "binary-a"
			}
			receipt, err := e.Submit(fixture, q)
			if err != nil || receipt.LookupID != op.ID || receipt.ID == op.ID || receipt.BindingID != q.BindingID {
				t.Fatal(receipt, err)
			}
			synctest.Wait()
			done, err := e.Operation(receipt.ID)
			if err != nil || done.Outcome != "result" || done.Result != nil || done.LookupID != op.ID || done.RemotePeer != q.Target || done.BindingGeneration == op.BindingGeneration {
				t.Fatal("independent MT", done, err)
			}
			if again, err := e.Submit(fixture, q); err != nil || again != receipt {
				t.Fatal("lost retry", err)
			}
			if _, err = e.Submit("again", q); err != ErrRoute {
				t.Fatal("duplicate MT", err)
			}
			q.Message = "changed"
			if _, err = e.Submit(fixture, q); err != ErrConflict {
				t.Fatal("idempotency", err)
			}
			if len(e.grants) != 0 || e.pending != 0 || e.localInbound != 0 {
				t.Fatal("leaked work")
			}
		}
		page, _ := e.Events("", 100)
		count := 0
		for _, ev := range page.Events {
			if ev.Procedure == mtProcedure && ev.OperationID != "" {
				count++
				if ev.LookupID == "" || ev.LookupID == ev.OperationID {
					t.Fatal("missing parent", ev)
				}
			}
		}
		if count != 6 {
			t.Fatal("MT events", count)
		}
	})
}

func TestMTReferenceRejections(t *testing.T) {
	p := gmscProfile(t)
	p.Limits.Results = 1
	p.MT.TTLMS = 1000
	synctest.Test(t, func(t *testing.T) {
		e := gmscEngine(t, p)
		var sends int
		start := e.network.startMT
		e.network.startMT = func(ctx context.Context, id string, q mapkit.MTForwardSMRequest) (*mapkit.ForwardSMCall, Ownership, error) {
			sends++
			return start(ctx, id, q)
		}
		lookup := resolveForMT(t, e, "first", "route-a")
		q := mtSubmission(lookup)
		for _, change := range []func(*Request){
			func(r *Request) { r.Source = "other" },
			func(r *Request) { r.Subscriber = "sub-b" },
			func(r *Request) { r.RouteRef = "forged" },
			func(r *Request) { r.BindingID = "gateway"; r.Target = "ims-a" },
			func(r *Request) { r.Message = "unknown" },
			func(r *Request) { r.Target = "ims-a" },
			func(r *Request) { r.BindingID = "query"; r.Target = "hlr-a" },
			func(r *Request) { r.Procedure = procedure },
		} {
			bad := q
			change(&bad)
			if _, err := e.Submit("rejected", bad); err == nil {
				t.Fatal("bad request accepted")
			}
		}
		if len(e.grants) != 1 {
			t.Fatal("rejected submission spent the reference")
		}
		time.Sleep(time.Second)
		if _, err := e.Submit("expired", q); err != ErrRoute {
			t.Fatal("deadline equality", err)
		}
		old := mtSubmission(resolveForMT(t, e, "second", "route-lmsi"))
		smsf := resolveForMT(t, e, "third", "route-smsf")
		if smsf.Result.MTBindingID != "" || len(e.grants) != 0 {
			t.Fatal("unapproved SMSF or stale grant")
		}
		if _, err := e.Submit("evicted", old); err != ErrRoute {
			t.Fatal(err)
		}
		q.RouteRef = smsf.Result.RouteRef
		if _, err := e.Submit("smsf", q); err != ErrRoute {
			t.Fatal("SMSF authorized", err)
		}
		reset := gmscEngine(t, p)
		if _, err := reset.Submit("restart", old); err != ErrRoute {
			t.Fatal("cross engine reference", err)
		}
		if sends != 0 {
			t.Fatal("unexpected MT starts", sends)
		}
	})
}

func TestMTConcurrentUse(t *testing.T) {
	p := gmscProfile(t)
	synctest.Test(t, func(t *testing.T) {
		e := gmscEngine(t, p)
		q := mtSubmission(resolveForMT(t, e, "sri", "route-a"))
		var wg sync.WaitGroup
		winners := make(chan Operation, 16)
		for i := range 16 {
			wg.Go(func() {
				key := string(rune('a' + i))
				r, err := e.Submit(key, q)
				if err == nil {
					winners <- r
				} else if err != ErrRoute {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		close(winners)
		synctest.Wait()
		if len(winners) != 1 {
			t.Fatal("multiple winners", len(winners))
		}
		op, _ := e.Operation((<-winners).ID)
		if op.Outcome != "result" {
			t.Fatal(op)
		}
	})
}

func TestMTTerminalOutcomes(t *testing.T) {
	p := gmscProfile(t)
	synctest.Test(t, func(t *testing.T) {
		e := gmscEngine(t, p)
		for _, tc := range []struct {
			name   string
			action Action
		}{
			{"map_error", Action{Kind: "map_error", Error: "smDeliveryFailure", Cause: "memoryCapacityExceeded"}},
			{"timeout", Action{Kind: "silence"}},
			{"canceled", Action{Kind: "silence"}},
		} {
			setPolicy(t, e, "msc-a", mtRule(tc.action))
			q := mtSubmission(resolveForMT(t, e, "lookup-"+tc.name, "route-a"))
			receipt, err := e.Submit(tc.name, q)
			if err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			switch tc.name {
			case "timeout":
				time.Sleep(3 * time.Second)
			case "canceled":
				if err := e.Cancel(receipt.ID); err != nil {
					t.Fatal(err)
				}
			}
			synctest.Wait()
			v, _ := e.Operation(receipt.ID)
			if v.Outcome != tc.name || v.Result != nil || v.LookupID != receipt.LookupID {
				t.Fatal("outcome", v)
			}
			if tc.name == "map_error" && (v.LocalError != 32 || v.MapCause != tc.action.Cause || v.MapError != tc.action.Error) {
				t.Fatal("lost error details", v)
			}
			if _, err = e.Submit("reuse", q); err != ErrRoute {
				t.Fatal("reused after terminal", err)
			}
		}
	})
}

func TestMTOriginConfig(t *testing.T) {
	p := gmscProfile(t)
	for _, mutate := range []func(*Profile){
		func(p *Profile) { p.MT.TTLMS = 0 },
		func(p *Profile) { p.MT.LookupBinding = "deliver" },
		func(p *Profile) { p.Routes["copy"] = p.Routes["route-a"] },
		func(p *Profile) { p.MT.Targets["route-lmsi"] = MTTarget{"gateway", "ims-gateway"} },
		func(p *Profile) { p.MT.Targets["route-gw"] = MTTarget{"deliver", "msc"} },
		func(p *Profile) { p.MT.Targets["route-smsf"] = MTTarget{"other", "smsf"} },
		func(p *Profile) {
			m := p.MT.Messages["delivery-a"]
			m.BinaryHex = "ff"
			p.MT.Messages["delivery-a"] = m
		},
		func(p *Profile) {
			m := p.MT.Messages["delivery-a"]
			m.Text = strings.Repeat("A", 161)
			p.MT.Messages["delivery-a"] = m
		},
	} {
		q := p.clone()
		mutate(&q)
		if q.valid() {
			t.Fatal("invalid MT profile accepted")
		}
	}
	q := delivery(t, p, p.Routes["route-a"].result())
	if err := checkForwardBudget(q, 1); !errors.Is(err, ErrMTSize) {
		t.Fatal("oversized Begin", err)
	}
}

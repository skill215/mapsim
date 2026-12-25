// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: C1-C7 HTTP consumer tests with a paused public mapkit receiver and controlled admission faults.
// SPDX-AI-Date: 2026-12-17

package control_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapsim/internal/control"
	"github.com/skill215/mapsim/internal/sim"
)

// Hold application Receive without stopping the protocol readers. This
// keeps the real mapkit ingress capacity and timers in the experiment.
type lab struct {
	g, h           *mapkit.Node
	peer, receiver *mapkit.Peer
	gate           chan struct{}
	calls          atomic.Int32
	last           *mapkit.SRISMCall
	engine         *sim.Engine
	http.Handler
}

func paused(t *testing.T, capacity int, adjust func(*sim.Binding)) *lab {
	t.Helper()
	p, err := sim.DefaultProfile()
	if err != nil {
		t.Fatal(err)
	}
	p.Limits.Pending = 2
	node := func(id string) *mapkit.Node {
		n, err := mapkit.NewNode(mapkit.Config{ID: id, MaxPending: 2, MaxInbound: capacity, RequestTimeout: time.Minute, InboundTimeout: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	l := &lab{g: node(p.GMSC), h: node(p.HLR), gate: make(chan struct{})}
	l.peer, l.receiver, err = mapkit.ConnectMemory(l.g, l.h, 4)
	if err != nil {
		t.Fatal(err)
	}
	link := sim.Binding{
		Start: func(ctx context.Context, q mapkit.SRISMRequest) (mapkit.CallInfo, <-chan mapkit.SRISMOutcome, error) {
			call, err := l.peer.StartSRISM(ctx, q)
			if err != nil {
				return mapkit.CallInfo{}, nil, err
			}
			l.calls.Add(1)
			l.last = call
			return call.Info(), call.Done(), nil
		},
		Receive: func(ctx context.Context) (mapkit.Inbound, error) {
			select {
			case <-l.gate:
				return l.h.Receive(ctx)
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
		Close: func() { l.g.Close(); l.h.Close() },
	}
	if adjust != nil {
		adjust(&link)
	}
	l.engine, err = sim.NewEngineWithMemory(p, link)
	if err != nil {
		t.Fatal(err)
	}
	l.Handler = control.New(l.engine)
	t.Cleanup(func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		l.engine.Shutdown(ctx)
		for _, node := range []*mapkit.Node{l.g, l.h} {
			s := node.Stats()
			if s.Pending != 0 || s.Dialogues != 0 || s.Inbound != 0 || s.Unmatched != 0 {
				t.Errorf("leaked or late work %+v", s)
			}
		}
	})
	return l
}

func kinds(t *testing.T, h http.Handler, path string, want string) {
	t.Helper()
	var got []string
	for _, v := range page(t, h, "").Events {
		if ops+"/"+v.OperationID == path {
			got = append(got, v.Kind)
		}
	}
	if strings.Join(got, ",") != want {
		t.Fatalf("events %v, want %s", got, want)
	}
}

func TestAdmissionFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Inject the two results at the Start boundary. Queue saturation is
		// nondeterministic with live readers. Keep the same key after rollback.
		l := paused(t, 2, func(m *sim.Binding) {
			start := m.Start
			attempt := 0
			m.Start = func(ctx context.Context, q mapkit.SRISMRequest) (mapkit.CallInfo, <-chan mapkit.SRISMOutcome, error) {
				attempt++
				switch attempt {
				case 1:
					return mapkit.CallInfo{}, nil, mapkit.ErrCapacity
				case 2:
					done := make(chan mapkit.SRISMOutcome, 1)
					done <- mapkit.SRISMOutcome{Err: mapkit.ErrTransport}
					close(done)
					return mapkit.CallInfo{BeginEnqueued: false}, done, nil
				}
				return start(ctx, q)
			}
		})
		check(t, send(l, "POST", ops, request, "k"), 429)
		if len(page(t, l, "").Events) != 0 {
			t.Fatal("pre-Call evidence")
		}
		path := submit(t, l, "k", request)
		synctest.Wait()
		if getOp(t, l, path).Outcome != "transport_error" || submit(t, l, "k", request) != path {
			t.Fatal("refused enqueue")
		}
		kinds(t, l, path, "completed")
		accepted := submit(t, l, "new", request)
		synctest.Wait()
		if getOp(t, l, accepted).State != "pending" || l.h.Stats().Inbound != 1 {
			t.Fatal("expected queued Begin")
		}
		l.peer.Close()
		synctest.Wait()
		if getOp(t, l, accepted).Outcome != "transport_error" {
			t.Fatal("lost link failure")
		}
		kinds(t, l, accepted, "invoke,completed")
	})
}

func TestAdmissionWhileReceivePaused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := paused(t, 2, nil)
		check(t, send(l, "PUT", rules, policy(success, unknown), ""), 200)
		at := time.Now()
		var responses [32]*httptest.ResponseRecorder
		var wg sync.WaitGroup
		for i := range responses {
			wg.Go(func() { responses[i] = send(l, "POST", ops, request, "same") })
		}
		wg.Wait()
		synctest.Wait()
		path := responses[0].Header().Get("Location")
		for _, res := range responses {
			check(t, res, 202)
			if res.Header().Get("Location") != path || res.Body.String() != responses[0].Body.String() {
				t.Fatal("different receipt")
			}
		}
		if time.Since(at) != 0 || l.calls.Load() != 1 || l.h.Stats().Inbound != 1 || getOp(t, l, path).State != "pending" {
			t.Fatal("admission waited or replayed")
		}
		kinds(t, l, path, "invoke")
		check(t, send(l, "PUT", rules, policy(unknown), ""), 200)
		close(l.gate)
		synctest.Wait()
		op := getOp(t, l, path)
		if op.Outcome != "result" || op.Result == nil || op.Result.RouteRef == "" {
			t.Fatal("wrong snapshot")
		}
		kinds(t, l, path, "invoke,result,completed")
		if page(t, l, "").Events[1].RuleRevision != 2 || submit(t, l, "same", request) != path || l.calls.Load() != 1 {
			t.Fatal("revision or idempotency")
		}
		check(t, send(l, "POST", ops, strings.Replace(request, "case-01", "case-02", 1), "same"), 409)
	})
}

func TestDroppedBegin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := paused(t, 1, nil)
		check(t, send(l, "PUT", rules, policy(silent), ""), 200)
		body := strings.Replace(request, "3000", "60000", 1)
		a := submit(t, l, "one", body)
		synctest.Wait()
		b := submit(t, l, "two", body)
		synctest.Wait()
		check(t, send(l, "POST", ops, body, "extra"), 429)
		if s := l.receiver.DiscardStats(); s.InboundCapacity != 1 || s.Generation != l.peer.TransportStats().Generation || l.h.Stats().Dropped != 1 {
			t.Fatal(s)
		}
		close(l.gate)
		synctest.Wait()
		if l.h.Stats().Inbound != 0 {
			t.Fatal("silence held inbound")
		}
		kinds(t, l, a, "invoke,silence")
		kinds(t, l, b, "invoke")
		for _, delta := range []time.Duration{5, 5, 49} {
			time.Sleep(delta * time.Second)
			synctest.Wait()
			if l.g.Stats().Pending != 2 || getOp(t, l, b).State != "pending" {
				t.Fatal("premature completion")
			}
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if getOp(t, l, a).Outcome != "timeout" || getOp(t, l, b).Outcome != "timeout" {
			t.Fatal("missing deadline")
		}
		kinds(t, l, a, "invoke,silence,completed")
		kinds(t, l, b, "invoke,completed")
	})
}

func TestAbsoluteOperationDeadline(t *testing.T) {
	for _, tc := range []struct {
		name, timeout, delay, outcome string
		until                         time.Duration
	}{
		{"minimum", "1", "1", "timeout", time.Millisecond},
		{"above-default", "10000", "6000", "result", 6 * time.Second},
		{"at-limit", "60000", "60000", "timeout", time.Minute},
		{"cancel-delayed", "10", "500", "timeout", 10 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := paused(t, 2, nil)
				slow := strings.Replace(success, `"fixture"`, `"delayMs":`+tc.delay+`,"fixture"`, 1)
				check(t, send(l, "PUT", rules, policy(slow), ""), 200)
				close(l.gate)
				path := submit(t, l, "k", strings.Replace(request, "3000", tc.timeout, 1))
				synctest.Wait()
				time.Sleep(tc.until - time.Nanosecond)
				if getOp(t, l, path).State != "pending" {
					t.Fatal("early")
				}
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				if got := getOp(t, l, path); got.Outcome != tc.outcome {
					t.Fatalf("terminal %+v", got)
				}
				time.Sleep(time.Minute)
				synctest.Wait()
				kinds(t, l, path, "invoke,result,completed")
				if l.h.Stats().Inbound != 0 || l.g.Stats().Unmatched != 0 {
					t.Fatal("late reply or retained inbound")
				}
			})
		})
	}
}

func TestExpiredBeforeDecision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := paused(t, 2, nil)
		path := submit(t, l, "k", strings.Replace(request, "3000", "1", 1))
		time.Sleep(time.Millisecond)
		synctest.Wait()
		close(l.gate)
		synctest.Wait()
		if getOp(t, l, path).Outcome != "timeout" || l.h.Stats().Inbound != 0 {
			t.Fatal("stale rule decision")
		}
		kinds(t, l, path, "invoke,completed")
	})
}

func TestReplyAtDrainDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := paused(t, 2, nil)
		slow := strings.Replace(success, `"fixture"`, `"delayMs":5000,"fixture"`, 1)
		check(t, send(l, "PUT", rules, policy(slow), ""), 200)
		close(l.gate)
		path := submit(t, l, "k", strings.Replace(request, "3000", "60000", 1))
		synctest.Wait()
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		l.engine.StopAdmission(ctx)
		// Hold off physical disconnect until the reply timer has fired.
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if getOp(t, l, path).State != "pending" || l.h.Stats().Inbound != 0 {
			t.Fatal("reply sent or handle retained at the drain deadline")
		}
		l.engine.Shutdown(ctx)
		if getOp(t, l, path).Outcome != "transport_error" {
			t.Fatal("disconnect did not settle the call")
		}
		kinds(t, l, path, "invoke,result,completed")
	})
}

func TestDrainWithPausedIngress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := paused(t, 2, nil)
		check(t, send(l, "PUT", rules, policy(success, silent), ""), 200)
		body := strings.Replace(request, "3000", "60000", 1)
		a := submit(t, l, "one", body)
		b := submit(t, l, "two", strings.Replace(body, "sub-a", "sub-b", 1))
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		joined := make(chan struct{})
		go func() { defer close(joined); l.engine.Shutdown(ctx) }()
		synctest.Wait()
		check(t, send(l, "POST", ops, body, "late"), 503)
		check(t, send(l, "PUT", rules, policy(), ""), 503)
		close(l.gate)
		synctest.Wait()
		if getOp(t, l, a).Outcome != "result" || getOp(t, l, b).State != "pending" {
			t.Fatal("ingress stopped during drain")
		}
		time.Sleep(5 * time.Second)
		synctest.Wait()
		select {
		case <-joined:
		default:
			t.Fatal("shutdown exceeded budget")
		}
		if getOp(t, l, b).Outcome != "transport_error" {
			t.Fatal("disconnect lost")
		}
		kinds(t, l, a, "invoke,result,completed")
		kinds(t, l, b, "invoke,silence,completed")
	})
}

// In this lab the test owns the HLR handle while the application receiver
// is paused. This exercises the terminal mapper without introducing wire I/O.
func TestPeerOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name, outcome, reason string
		send                  func(context.Context, *mapkit.SRISMInbound) error
	}{
		{"user", "abort", "user_abort", func(ctx context.Context, h *mapkit.SRISMInbound) error {
			return h.Abort(ctx, mapkit.UserAbort{Reason: mapkit.UserResourceLimitation})
		}},
		{"provider", "abort", "provider_abort", func(ctx context.Context, h *mapkit.SRISMInbound) error {
			return h.Abort(ctx, mapkit.ProviderAbort{Source: mapkit.DialogueProvider})
		}},
		{"refusal", "abort", "dialogue_refusal", func(ctx context.Context, h *mapkit.SRISMInbound) error {
			return h.Abort(ctx, mapkit.DialogueRefusal{Diagnostic: 2, AlternativeVersion: 2})
		}},
		{"reject", "reject", "component_reject", func(ctx context.Context, h *mapkit.SRISMInbound) error {
			return h.Reject(ctx, mapkit.Problem{Class: mapkit.InvokeProblem, Code: 1})
		}},
		{"terminal-continue", "map_error", "", func(ctx context.Context, h *mapkit.SRISMInbound) error {
			return h.RespondInContinue(ctx, mapkit.UnknownSubscriber{})
		}},
		{"unapproved-route", "local_error", "invalid_reply", func(ctx context.Context, h *mapkit.SRISMInbound) error {
			return h.Respond(ctx, mapkit.SRISMResult{IMSI: "001010000000042", NetworkNodeNumber: "99900003"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := paused(t, 2, nil)
				path := submit(t, l, "k", request)
				raw, err := l.h.Receive(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if err := tc.send(t.Context(), raw.(*mapkit.SRISMInbound)); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				got := getOp(t, l, path)
				if got.Outcome != tc.outcome || got.Reason != tc.reason || got.Result != nil {
					t.Fatalf("wrong terminal %+v", got)
				}
				kinds(t, l, path, "invoke,completed")
				if s := l.g.Stats(); s.Pending != 0 || s.Dialogues != 0 {
					t.Fatal("outstanding protocol work", s)
				}
			})
		})
	}
}

func TestContinueAcceptance(t *testing.T) {
	for _, accept := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			l := paused(t, 2, nil)
			path := submit(t, l, "k", request)
			raw, err := l.h.Receive(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			in := raw.(*mapkit.SRISMInbound)
			snapshot := l.last.Info()
			if accept {
				if err := in.Continue(t.Context()); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				select {
				case <-l.last.Accepted():
				default:
					t.Fatal("Continue was not observed")
				}
				if getOp(t, l, path).State != "pending" || l.g.Stats().Dialogues != 1 || l.g.Stats().Pending != 1 {
					t.Fatal("Continue finished the invoke")
				}
				kinds(t, l, path, "invoke")
			}
			if err := in.ReturnError(t.Context(), mapkit.UnknownSubscriber{}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if !accept {
				select {
				case <-l.last.Accepted():
					t.Fatal("direct End signaled Continue")
				default:
				}
			}
			if getOp(t, l, path).Outcome != "map_error" || l.last.Info() != snapshot {
				t.Fatal("unstable call identity or outcome")
			}
			kinds(t, l, path, "invoke,completed")
		})
	}
}

func TestReplyAndDisconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := paused(t, 2, nil)
		path := submit(t, l, "k", request)
		raw, err := l.h.Receive(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Go(func() { _ = raw.(*mapkit.SRISMInbound).ReturnError(t.Context(), mapkit.UnknownSubscriber{}) })
		wg.Go(l.peer.Close)
		wg.Wait()
		synctest.Wait()
		if op := getOp(t, l, path); op.Outcome != "transport_error" && op.Outcome != "map_error" {
			t.Fatalf("unexpected winner %+v", op)
		}
		kinds(t, l, path, "invoke,completed")
	})
}

func TestDelayedReplyDisconnected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := paused(t, 2, nil)
		slow := strings.Replace(success, `"fixture"`, `"delayMs":1000,"fixture"`, 1)
		check(t, send(l, "PUT", rules, policy(slow), ""), 200)
		close(l.gate)
		path := submit(t, l, "k", request)
		synctest.Wait()
		kinds(t, l, path, "invoke,result")
		l.peer.Close()
		synctest.Wait()
		if getOp(t, l, path).Outcome != "transport_error" {
			t.Fatal("did not stop delayed response")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		kinds(t, l, path, "invoke,result,completed")
	})
}

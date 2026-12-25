// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Opt-in Linux kernel tests for both associations, route isolation and recovery.
// SPDX-AI-Date: 2026-12-17

//go:build linux && mapkit_sctp

package sim

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/skill215/mapkit"
)

func TestSIGTRANBootGuard(t *testing.T) {
	cmd, err := os.ReadFile("/proc/cmdline")
	if err == nil && strings.Contains(string(cmd), "mapsim.sctp_lab=1") {
		return
	}
	if isolatedKernel() {
		t.Fatal("unmarked kernel accepted")
	}
}

func guestOnly(t *testing.T) {
	t.Helper()
	if os.Getenv("MAPSIM_SCTP_GUEST") != "1" {
		t.Skip("live SCTP disabled outside isolated guest")
	}
	if !isolatedKernel() {
		t.Fatal("missing dedicated guest, loopback isolation or SCTP")
	}
}

func eventually(t *testing.T, what string, check func() bool) {
	t.Helper()
	until := time.Now().Add(20 * time.Second)
	for !check() {
		if time.Now().After(until) {
			t.Fatal("timed out waiting for", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func guestEngine(t *testing.T, raw string) *Engine {
	t.Helper()
	e, err := NewSIGTRANEngine(requireProfile(t), strings.NewReader(raw), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shutdownNow(e) })
	return e
}

func shutdownNow(e *Engine) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.Shutdown(ctx)
}

func waitBound(t *testing.T, e *Engine) {
	t.Helper()
	eventually(t, "listener", func() bool {
		l := e.Link()
		if l.SIGTRAN.Retired {
			t.Fatal("listener retired", l.BlockingLayer)
		}
		return l.SIGTRAN.Bound
	})
}

func waitReady(t *testing.T, e *Engine) uint64 {
	t.Helper()
	eventually(t, "activation", func() bool {
		l := e.Link()
		if l.SIGTRAN.Retired {
			t.Fatal("setup failed", l.BlockingLayer)
		}
		return l.Ready
	})
	s := e.Link().SIGTRAN
	if !s.SCTP || !s.AS || !s.Route || !s.Destination || s.Generation == 0 || s.Discards == nil {
		t.Fatalf("incomplete readiness %+v", s)
	}
	return s.Generation
}

func guestCall(t *testing.T, g *Engine, key string, q Request, want string) Operation {
	t.Helper()
	receipt, err := g.Submit(key, q)
	if err != nil || receipt.State != "queued" {
		t.Fatal("admission", receipt, err)
	}
	var op Operation
	eventually(t, "terminal", func() bool { op, err = g.Operation(receipt.ID); return err == nil && op.State == "completed" })
	if op.Outcome != want {
		t.Fatalf("wanted %s, got %+v", want, op)
	}
	return op
}

func TestSIGTRANGuestPair(t *testing.T) {
	guestOnly(t)
	for _, reverse := range []bool{false, true} {
		name := "asp-dials"
		if reverse {
			name = "sgp-dials"
		}
		t.Run(name, func(t *testing.T) {
			graw, hraw := exampleEndpoint(t, "gmsc"), exampleEndpoint(t, "hlr")
			var g, h *Engine
			if reverse {
				// Reverse the M3UA roles, retaining the MAP and socket directions.
				graw = strings.Replace(graw, `"asp"`, `"sgp"`, 1)
				hraw = strings.Replace(hraw, `"sgp"`, `"asp"`, 1)
			}
			h = guestEngine(t, hraw)
			waitBound(t, h)
			if h.Link().Ready || h.Reopen("lab-a") != ErrLinkBusy {
				t.Fatal("setup admission")
			}
			p := requireProfile(t)
			rules := []Rule{goodRule(0), {ID: "other", Match: Match{Procedure: procedure}, Action: Action{Kind: "map_error", Error: unknownSubscriber}}}
			if _, _, err := h.ReplaceRules(p.HLR, "", rules); err != nil {
				t.Fatal(err)
			}
			g = guestEngine(t, graw)
			old := waitReady(t, g)
			waitReady(t, h)
			q := sriRequest(p)
			if op := guestCall(t, g, "ok", q, "result"); op.Result == nil || op.Result.ServingNode != "msc-a" {
				t.Fatal("route")
			}
			q.Subscriber = "sub-b"
			if op := guestCall(t, g, "error", q, "map_error"); op.MapError != unknownSubscriber {
				t.Fatal("MAP error")
			}
			q = sriRequest(p)
			q.TimeoutMS = 60000
			rules[0] = goodRule(50000)
			if _, _, err := h.ReplaceRules(p.HLR, "", rules); err != nil {
				t.Fatal(err)
			}
			receipt, err := g.Submit("lost", q)
			if err != nil {
				t.Fatal(err)
			}
			eventually(t, "inbound delay", func() bool { return h.Link().SIGTRAN.Inbound == 1 })
			shutdownNow(h)
			eventually(t, "retirement", func() bool { return g.Link().SIGTRAN.Reopenable })
			eventually(t, "failed pending call", func() bool { op, _ := g.Operation(receipt.ID); return op.Outcome == "transport_error" })
			if _, err := g.Submit("new", q); err != ErrInactive {
				t.Fatal("admitted while retired", err)
			}
			if r, err := g.Submit("lost", q); err != nil || r != receipt {
				t.Fatal("lost receipt")
			}
			next := guestEngine(t, hraw)
			waitBound(t, next)
			if err := g.Reopen("lab-a"); err != nil {
				t.Fatal(err)
			}
			if waitReady(t, g) == old {
				t.Fatal("generation reused")
			}
			waitReady(t, next)
			if _, _, err := next.ReplaceRules(p.HLR, "", []Rule{goodRule(0)}); err != nil {
				t.Fatal(err)
			}
			guestCall(t, g, "new", q, "result")
			pg, _ := next.Events("", 10)
			cg, _ := g.Events("", 20)
			if len(pg.Events) != 1 || len(cg.Events) != 8 || cg.Events[6].Generation == old || cg.Events[5].Generation != old {
				t.Fatal("replay or mixed generations", pg, cg)
			}
			shutdownNow(g)
			if s := g.Link().SIGTRAN; s.Pending != 0 || s.Dialogues != 0 || s.Inbound != 0 || !s.Retired {
				t.Fatal("not drained", s)
			}
		})
	}
}

func TestSIGTRANGuestNegative(t *testing.T) {
	guestOnly(t)
	graw, hraw := exampleEndpoint(t, "gmsc"), exampleEndpoint(t, "hlr")
	p := requireProfile(t)
	t.Run("blocked-accept", func(t *testing.T) {
		h := guestEngine(t, hraw)
		waitBound(t, h)
		shutdownNow(h)
		if h.Link().Ready || !h.Link().SIGTRAN.Retired {
			t.Fatal("setup not joined")
		}
	})
	t.Run("missing-dava", func(t *testing.T) {
		h := guestEngine(t, hraw)
		waitBound(t, h)
		raw := strings.Replace(graw, `"dpc": 22`, `"dpc": 23`, 1)
		g := guestEngine(t, raw)
		waitReady(t, h)
		eventually(t, "destination check", func() bool {
			l := g.Link()
			return l.BlockingLayer == "destination" && l.SIGTRAN.AS && l.SIGTRAN.SCTP && !l.SIGTRAN.Destination && !l.Ready
		})
		if _, err := g.Submit("blocked", sriRequest(p)); err != ErrInactive {
			t.Fatal("routed without DAVA")
		}
	})
	t.Run("wrong-sccp", func(t *testing.T) {
		h := guestEngine(t, strings.Replace(hraw, `"ssn": 8`, `"ssn": 9`, 1))
		waitBound(t, h)
		g := guestEngine(t, graw)
		waitReady(t, g)
		waitReady(t, h)
		q := sriRequest(p)
		// Only the outbound HLR address is wrong. The reverse frame is dropped at G.
		if _, _, err := h.ReplaceRules(p.HLR, "", []Rule{goodRule(0)}); err != nil {
			t.Fatal(err)
		}
		q.TimeoutMS = 2000
		guestCall(t, g, "reject", q, "timeout")
		if s := g.Link().SIGTRAN; s.RejectedRoutes != 1 || !s.Ready || s.Pending != 0 || s.Dialogues != 0 {
			t.Fatalf("wrong route handling %+v", s)
		}
	})
}

// A real listener with a deliberately paused Receive lets one Begin
// occupy the only inbound slot without blocking the transport reader.
func TestSIGTRANGuestPressure(t *testing.T) {
	guestOnly(t)
	p := requireProfile(t)
	p.Limits.Pending = 1
	h, err := openStation(p, strings.NewReader(exampleEndpoint(t, "hlr")), true)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	eventually(t, "listener", func() bool { return h.status().Bound })
	g := guestEngine(t, exampleEndpoint(t, "gmsc"))
	waitReady(t, g)
	eventually(t, "HLR peer", func() bool { return h.status().Ready })
	q := sriRequest(p)
	q.TimeoutMS = 60000
	first, err := g.Submit("held", q)
	if err != nil || first.State != "queued" {
		t.Fatal("admission waited for receive", err)
	}
	eventually(t, "occupied slot", func() bool { return h.status().Inbound == 1 })
	short := q
	short.TimeoutMS = 1000
	dropped := guestCall(t, g, "dropped", short, "timeout")
	if d := h.status().Discards; d == nil || d.Capacity != 1 {
		t.Fatal("missing verified drop", d)
	}
	if r, err := g.Submit("dropped", short); err != nil || r.ID != dropped.ID || r.State != "queued" {
		t.Fatal("retroactive refusal", r, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	receive := func() *mapkit.SRISMInbound {
		raw, err := h.node.Receive(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return raw.(*mapkit.SRISMInbound)
	}
	in := receive()
	if err := in.Continue(ctx); err != nil {
		t.Fatal(err)
	}
	if err := in.Respond(ctx, p.Routes["route-a"].result()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "continued result", func() bool { op, _ := g.Operation(first.ID); return op.Outcome == "result" })
	page, _ := g.Events("", 10)
	if len(page.Events) != 4 || page.Events[1].OperationID != dropped.ID || page.Events[1].Kind != "invoke" || page.Events[2].OperationID != dropped.ID || page.Events[2].Kind != "completed" {
		t.Fatal("invented decision", page)
	}
	for _, tc := range []struct {
		name, outcome, reason string
		send                  func(*mapkit.SRISMInbound) error
	}{
		{"terminal-continue", "map_error", "", func(in *mapkit.SRISMInbound) error { return in.RespondInContinue(ctx, mapkit.UnknownSubscriber{}) }},
		{"provider", "abort", "provider_abort", func(in *mapkit.SRISMInbound) error {
			return in.Abort(ctx, mapkit.ProviderAbort{Source: mapkit.DialogueProvider})
		}},
		{"user", "abort", "user_abort", func(in *mapkit.SRISMInbound) error {
			return in.Abort(ctx, mapkit.UserAbort{Reason: mapkit.UserResourceLimitation})
		}},
		{"reject", "reject", "component_reject", func(in *mapkit.SRISMInbound) error {
			return in.Reject(ctx, mapkit.Problem{Class: mapkit.InvokeProblem, Code: 1})
		}},
		{"refusal", "abort", "dialogue_refusal", func(in *mapkit.SRISMInbound) error {
			return in.Abort(ctx, mapkit.DialogueRefusal{Diagnostic: 2, AlternativeVersion: 2})
		}},
		{"wrong-node", "local_error", "invalid_reply", func(in *mapkit.SRISMInbound) error {
			r := p.Routes["route-a"].result()
			r.NetworkNodeNumber = "99900004"
			return in.Respond(ctx, r)
		}},
	} {
		r, err := g.Submit(tc.name, q)
		if err != nil {
			t.Fatal(err)
		}
		if err := tc.send(receive()); err != nil {
			t.Fatal(tc.name, err)
		}
		eventually(t, tc.name, func() bool {
			op, _ := g.Operation(r.ID)
			if op.State != "completed" {
				return false
			}
			if op.Outcome != tc.outcome || op.Reason != tc.reason || op.Result != nil {
				t.Fatal(tc.name, op)
			}
			s := g.Link().SIGTRAN
			return s.Pending == 0 && s.Dialogues == 0
		})
	}
}

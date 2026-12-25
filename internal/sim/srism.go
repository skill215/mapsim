// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Typed ingress dispatch, Memory correlation, pinned rule decisions and operation deadlines.
// SPDX-AI-Date: 2026-12-19

// Package sim owns the simulator's application roles and policy.
package sim

import (
	"context"
	"errors"
	"time"

	"github.com/skill215/mapkit"
)

var errUnmatched = errors.New("no matching memory rule")

// An exchange lasts only until the terminal outcome. Retained results
// hold no context, protocol handle, rule slice or timer.
type exchange struct {
	op     *operation
	policy RuleSet
	info   mapkit.CallInfo
	in     chan *mapkit.SRISMInbound
	done   <-chan mapkit.SRISMOutcome
}

// Receive can return before Start. The admission mutex publishes the
// entry first. Removing it transfers the decision right exactly once.
func (e *Engine) receive(ctx context.Context, receive receiveFunc) {
	for {
		raw, err := receive(ctx)
		if err != nil {
			return
		}
		if e.network != nil {
			e.acceptNetwork(ctx, raw)
			continue
		}
		h, ok := raw.(*mapkit.SRISMInbound)
		if !ok {
			_ = raw.Ignore()
			continue
		}
		key := inbound(h.Info())
		e.mu.Lock()
		x := e.live[key]
		if x != nil {
			delete(e.live, key)
			x.in <- h // One sender and one vacant buffered slot.
		}
		e.mu.Unlock()
		if x == nil {
			_ = h.Ignore()
		}
	}
}

// run is the sole reader of Done. A buffered failure can win before
// Receive, or a dropped Begin may never produce an inbound handle.
func (e *Engine) run(ctx context.Context, cancel context.CancelCauseFunc, x *exchange) {
	var out mapkit.SRISMOutcome
	// Only a queued Memory request has a local decision channel.
	select {
	case out = <-x.done:
	case h := <-x.in:
		e.decide(ctx, cancel, x, h)
		out = <-x.done
	}
	key := outbound(x.info)
	e.mu.Lock()
	if e.live[key] == x {
		delete(e.live, key)
	}
	e.complete(x.op, out, context.Cause(ctx))
	e.mu.Unlock()
	// A simultaneous delivery can lose the select above. The mutex
	// guarantees that no further handle can be handed to this worker.
	select {
	case h := <-x.in:
		_ = h.Ignore()
	default:
	}
}

// The caller holds mu. A delayed reply can wake up on the same tick as
// forced disconnect, before the shutdown goroutine has closed the pair.
func (e *Engine) expired(now, deadline time.Time) bool {
	return !now.Before(deadline) || (!e.drainUntil.IsZero() && !now.Before(e.drainUntil))
}

func (e *Engine) decide(ctx context.Context, cancel context.CancelCauseFunc, x *exchange, h *mapkit.SRISMInbound) {
	// A failed send or a canceled delay may leave the decision right
	// unused. A completed handle must not receive a second decision.
	defer releaseInbound(h)
	op := x.op
	req := h.Request()
	if x.info.Procedure != mapkit.GatewayV3SRISM || x.info.LocalID != op.request.Source ||
		x.info.PeerID != op.request.Target || req != e.profile.request(op.request.Subscriber) {
		cancel(ErrInvalid)
		return
	}
	deadline, _ := ctx.Deadline()
	if h.Info().Deadline.Before(deadline) {
		deadline = h.Info().Deadline
	}
	rule, matched := e.profile.match(x.policy, req)
	e.mu.Lock()
	select {
	case <-h.Done():
		e.mu.Unlock()
		return
	default:
	}
	now := time.Now()
	if e.expired(now, deadline) || ctx.Err() != nil {
		e.mu.Unlock()
		return
	}
	op.revision = x.policy.Revision
	if !matched {
		e.mu.Unlock()
		if h.Ignore() == nil {
			cancel(errUnmatched)
		}
		return
	}
	a := rule.Action
	op.ruleID, op.route = rule.ID, a.Fixture
	e.record(op, a.Kind)
	e.mu.Unlock()
	e.reply(ctx, h, a, now, deadline)
}

func (e *Engine) replyDue(ctx context.Context, h mapkit.Inbound, a Action, now, deadline time.Time) bool {
	if a.DelayMS > 0 {
		due := now.Add(time.Duration(a.DelayMS) * time.Millisecond)
		timer := time.NewTimer(time.Until(due))
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-h.Done():
			return false
		case <-timer.C:
		}
	}
	e.mu.Lock()
	expired := e.expired(time.Now(), deadline)
	e.mu.Unlock()
	return ctx.Err() == nil && !expired
}

func (e *Engine) reply(ctx context.Context, h *mapkit.SRISMInbound, a Action, now, deadline time.Time) {
	if a.Kind == "silence" || !e.replyDue(ctx, h, a, now, deadline) {
		return
	}
	// Send outcomes belong to the responder. Only the originating Call
	// determines whether the MAP result or a competing failure won.
	switch a.Kind {
	case "result":
		_ = h.Respond(ctx, e.profile.Routes[a.Fixture].result())
	case "map_error":
		if a.Error == absentSubscriber && e.shared() {
			e.network.absent(ctx, h, e.profile.Routes[a.Fixture])
			return
		}
		_ = h.ReturnError(ctx, mapkit.UnknownSubscriber{})
	}
}

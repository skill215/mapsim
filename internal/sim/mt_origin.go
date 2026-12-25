// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Explicit MT origination, provisioned messages and bounded single-use SRI authorizations.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"context"
	"errors"
	"time"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/sms"
)

var (
	ErrRoute  = errors.New("route reference unavailable for this delivery")
	ErrMTSize = errors.New("MT Begin exceeds the target UDT budget")
)

// MTProfile is immutable after startup. Targets are keyed by route
// fixture, never by a number or address supplied through HTTP.
type MTProfile struct {
	HomeRouting   *HomeRouting        `json:"homeRouting,omitempty"`
	LookupBinding string              `json:"lookupBinding"`
	TTLMS         int                 `json:"ttlMs"`
	Targets       map[string]MTTarget `json:"targets"`
	Messages      map[string]Delivery `json:"messages"`
}

type MTTarget struct {
	BindingID string `json:"bindingId"`
	Role      string `json:"role"`
}

type Delivery struct {
	Originator string    `json:"originator"`
	Timestamp  time.Time `json:"timestamp"`
	Text       string    `json:"text,omitempty"`
	BinaryHex  string    `json:"binaryHex,omitempty"`
}

func (d Delivery) encode() (sms.TPDU, error) {
	f := sms.Fields{Direction: sms.MT, Address: sms.Address{TOA: 0xd0, Value: d.Originator}, Timestamp: d.Timestamp}
	if d.Originator == "" || d.Timestamp.IsZero() {
		return sms.TPDU{}, ErrInvalid
	}
	return encodeSingle(f, d.Text, d.BinaryHex)
}

func (p Profile) validMT() bool {
	m := p.MT
	if m.TTLMS < 1 || m.TTLMS > maxDurationMS || !p.safeLabel(m.LookupBinding) ||
		len(m.Messages) < 1 || len(m.Messages) > 1024 || len(m.Targets) > len(p.Routes) {
		return false
	}
	for name, msg := range m.Messages {
		if _, err := msg.encode(); err != nil || !p.safeLabel(name) {
			return false
		}
	}
	if m.HomeRouting != nil {
		return len(m.Targets) == 0 && m.HomeRouting.valid(p)
	}
	if len(m.Targets) == 0 {
		return false
	}
	// Two fixtures producing the same decoded answer for a subscriber
	// cannot be differentiated at the SMS-GMSC, even if names differ.
	type identity struct {
		sub   string
		value mapkit.SRISMResult
	}
	counts := map[identity]int{}
	for _, r := range p.Routes {
		counts[identity{r.Subscriber, r.result()}]++
	}
	seen := map[string]string{}
	for name, t := range m.Targets {
		r, ok := p.Routes[name]
		if !ok || counts[identity{r.Subscriber, r.result()}] != 1 || !p.safeLabel(t.BindingID) ||
			t.BindingID == m.LookupBinding || t.Role != "msc" && t.Role != "ims-gateway" || t.Role == "ims-gateway" && r.LMSI != "" {
			return false
		}
		destination := r.ServingNode + "/" + t.Role
		if prev, used := seen[t.BindingID]; used && prev != destination {
			return false
		}
		seen[t.BindingID] = destination
	}
	return true
}

type mtGrant struct {
	epoch, lookupID, subscriber string
	source, target              Ownership
	answer                      mapkit.SRISMResult
	until                       time.Time
}

// The caller holds mu. Historical receipts survive consumption and
// expiry. Grants are removed on consumption or parent eviction.
func (e *Engine) authorizeMT(op *operation, r Route, answer mapkit.SRISMResult) {
	m := e.profile.MT
	if m == nil || !e.shared() || e.network.mtPath == nil || op.BindingID != m.LookupBinding ||
		op.request.Source != e.profile.GMSC || op.request.Target != e.profile.HLR {
		return
	}
	if h := m.HomeRouting; h != nil {
		if d, ok := h.resolve(e.profile, op.request.Subscriber, answer); ok && !e.network.memory && d.VirtualMSC == r.ServingNode {
			e.grantMT(op, r, answer, d.BindingID)
		}
		return
	}
	for name, t := range m.Targets {
		if e.profile.Routes[name] != r {
			continue
		}
		e.grantMT(op, r, answer, t.BindingID)
		return
	}
}

func (e *Engine) grantMT(op *operation, r Route, answer mapkit.SRISMResult, bindingID string) {
	target, _, ok := e.network.mtPath(bindingID)
	if !ok || target.RemotePeer != r.ServingNode || target.LocalService != op.LocalService || target.Instance != op.Instance {
		return
	}
	until := time.Now().Add(time.Duration(e.profile.MT.TTLMS) * time.Millisecond)
	op.Result.MTBindingID = bindingID
	op.Result.ExpiresAt = until.UTC().Format(time.RFC3339Nano)
	e.grants[op.Result.RouteRef] = mtGrant{epoch: e.epoch, lookupID: op.ID, subscriber: r.Subscriber, source: op.Ownership,
		target: target, answer: answer, until: until}
}

func (e *Engine) mtRequest(q Request) (mtGrant, mapkit.MTForwardSMRequest, error) {
	var req mapkit.MTForwardSMRequest
	g, ok := e.grants[q.RouteRef]
	if !ok || g.epoch != e.epoch || !time.Now().Before(g.until) || g.subscriber != q.Subscriber ||
		g.source.LocalService != q.Source || g.target.BindingID != q.BindingID || g.target.RemotePeer != q.Target {
		return g, req, ErrRoute
	}
	// Memory links are immutable for this engine's lifetime. IPSP can
	// reopen without restarting the engine, so recheck both generations.
	if !e.network.memory {
		source, _, live := e.network.mtPath(g.source.BindingID)
		if !live || source != g.source {
			return g, req, ErrRoute
		}
	}
	target, budget, live := e.network.mtPath(g.target.BindingID)
	if !live || target != g.target {
		return g, req, ErrRoute
	}
	msg, ok := e.profile.MT.Messages[q.Message]
	if !ok {
		return g, req, ErrInvalid
	}
	tpdu, err := msg.encode()
	if err != nil {
		return g, req, err
	}
	req.TPDU = tpdu
	req.SMRPOA.ServiceCentre = mapkit.Some(mapkit.Address{Digits: e.profile.ServiceCentreAddress})
	if g.answer.LMSI.Present() {
		req.SMRPDA.LMSI = g.answer.LMSI
		req.DestinationIMSI = g.answer.IMSI
	} else {
		req.SMRPDA.IMSI = mapkit.Some(g.answer.IMSI)
	}
	if !e.network.memory {
		if err := checkForwardBudget(req, budget); err != nil {
			return g, req, err
		}
	}
	return g, req, nil
}

func (e *Engine) beginMT(ctx context.Context, q Request) (*mapkit.ForwardSMCall, Ownership, string, error) {
	g, req, err := e.mtRequest(q)
	if err != nil {
		return nil, Ownership{}, "", err
	}
	if !time.Now().Before(g.until) {
		return nil, Ownership{}, "", ErrRoute
	}
	c, owner, err := e.network.startMT(ctx, q.BindingID, req)
	if c != nil {
		// A call may already have sent its Begin even if attribution fails.
		delete(e.grants, q.RouteRef)
	}
	if err != nil {
		return nil, Ownership{}, "", err
	}
	if !e.network.memory && owner != g.target {
		return nil, Ownership{}, "", ErrInactive
	}
	return c, owner, g.lookupID, nil
}

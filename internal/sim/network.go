// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Network role isolation, local admission, result authorization and link diagnostics.
// SPDX-AI-Date: 2026-12-20

package sim

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/skill215/mapkit"
)

var ErrLinkBusy = errors.New("link has not finished retiring")

const gatewayDeliver = "ims-gateway-deliver"

// A gateway may originate its own SRI with a different priority and
// optional parameters. Keep the outer request and other bindings intact.
func (p Profile) matchSRI(policy RuleSet, req mapkit.SRISMRequest, profile string) (Rule, bool) {
	rule, ok := p.match(policy, req)
	if !ok {
		return Rule{}, false
	}
	fixture := rule.Action.Kind == "result" || rule.Action.Fixture != ""
	if !fixture && profile == "" {
		return rule, true
	}
	want := p.request(rule.Match.Subscriber)
	if profile == gatewayDeliver {
		want.Priority = false
		want.GPRSSupport = true
		want.SMRPMTI = mapkit.Some(mapkit.SMSDeliver)
		if !fixture && rule.Match.Subscriber == "" {
			want.MSISDN = req.MSISDN
		}
	}
	return rule, want == req
}

// NetworkStatus is a local observation. Counts never settle an operation.
type NetworkStatus struct {
	IPSP           *IPSPStatus    `json:"ipsp,omitempty"`
	LocalNode      string         `json:"localNode"`
	Role           string         `json:"role"`
	Mode           string         `json:"mode"`
	Bound          bool           `json:"bound"`
	Generation     uint64         `json:"generation"`
	SCTP           bool           `json:"sctpEstablished"`
	AS             bool           `json:"asActive"`
	Destination    bool           `json:"destinationAvailable"`
	Route          bool           `json:"routeBound"`
	Retired        bool           `json:"retired"`
	Reopenable     bool           `json:"reopenable"`
	InboundLimit   int            `json:"inboundMaxPayload"`
	OutboundLimit  int            `json:"outboundMaxPayload"`
	Notices        uint64         `json:"notices"`
	RejectedRoutes uint64         `json:"rejectedRoutes"`
	Pending        int            `json:"pending"`
	Dialogues      int            `json:"dialogues"`
	Inbound        int            `json:"inbound"`
	Discards       *DiscardCounts `json:"discards,omitempty"`
	Ready          bool           `json:"-"`
	BlockedBy      string         `json:"-"`
}

type DiscardCounts struct {
	Malformed uint64 `json:"malformedFrame"`
	Context   uint64 `json:"unsupportedContext"`
	Operation uint64 `json:"unsupportedOperation"`
	Multiple  uint64 `json:"multipleComponents"`
	Partial   uint64 `json:"partialResult"`
	Duplicate uint64 `json:"duplicateBegin"`
	Capacity  uint64 `json:"inboundCapacity"`
	Other     uint64 `json:"other"`
}

type networkSide struct {
	separateInbound bool
	startSendIMSI   func(context.Context, string, mapkit.SendIMSIRequest) (*mapkit.SendIMSICall, Ownership, error)
	startPhase1     func(context.Context, string, mapkit.Phase1SRISMRequest) (*mapkit.Phase1SRISMCall, Ownership, error)
	startLab        func(context.Context, string, mapkit.LabMOWithoutIMSIRequest) (*mapkit.ForwardSMCall, Ownership, error)
	endpointDigest  string
	alias           string
	startReady      func(context.Context, string, mapkit.ReadyForSMRequest) (*mapkit.ReadyForSMCall, Ownership, error)
	startReport     func(context.Context, string, mapkit.ReportSMDeliveryStatusRequest) (*mapkit.ReportSMDeliveryStatusCall, Ownership, error)
	startAlert      func(context.Context, string, mapkit.AlertServiceCentreRequest) (*mapkit.AlertServiceCentreCall, Ownership, error)
	startMO         func(context.Context, string, mapkit.MOForwardSMRequest) (*mapkit.ForwardSMCall, Ownership, error)
	mtPath          func(string) (Ownership, int, bool)
	startMT         func(context.Context, string, mapkit.MTForwardSMRequest) (*mapkit.ForwardSMCall, Ownership, error)
	memory          bool
	bindings        map[string]serviceBinding
	start           func(context.Context, string, mapkit.SRISMRequest) (mapkit.CallInfo, <-chan mapkit.SRISMOutcome, Ownership, error)
	owner           func(mapkit.Inbound, mapkit.Procedure) (Ownership, bool)
	classify        func(*operation, mapkit.SRISMReply)
	absent          func(context.Context, *mapkit.SRISMInbound, Route)
	local           string
	status          func() NetworkStatus
	reopen          func() error
}

// Reopen reserves a new generation only after the previous link has
// joined. Its address, route and logical peer cannot be changed via HTTP.
func (e *Engine) Reopen(alias string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.network == nil || e.network.memory || alias != e.profile.Link {
		return ErrNotFound
	}
	if e.stopping || e.network.reopen == nil {
		return ErrInactive
	}
	return e.network.reopen()
}

// A remote rule ID or route name is never sent over MAP. Require an
// unambiguous match against locally configured fixtures.
func (p Profile) resolveRemote(sub string, v mapkit.SRISMResult) (Route, bool) {
	if p.MT != nil && p.MT.HomeRouting != nil {
		d, ok := p.MT.HomeRouting.resolve(p, sub, v)
		if !ok {
			return Route{}, false
		}
		return Route{Subscriber: sub, ServingNode: d.VirtualMSC, NetworkNodeNumber: d.VirtualNumber, IMSI: v.IMSI}, true
	}
	var found Route
	for _, r := range p.Routes {
		if r.Subscriber == sub && r.result() == v {
			if found.Subscriber != "" {
				return Route{}, false
			}
			found = r
		}
	}
	return found, found.Subscriber != ""
}

// Independent ingress has no local REST Call. Admission freezes a rule
// revision and checks this process's generation only. A miss stays silent.
func (e *Engine) acceptNetwork(ctx context.Context, h mapkit.Inbound) {
	info := h.Info()
	p := e.profile
	var role, name string
	var want mapkit.Procedure
	switch h.(type) {
	case *mapkit.SendIMSIInbound:
		role, name, want = "hlr", sendIMSI, mapkit.IMSIRetrievalV2SendIMSI
	case *mapkit.Phase1SRISMInbound:
		role, name, want = "hlr", phase1, mapkit.GatewayV1SRISM
	case *mapkit.ReadyForSMInbound:
		role, name, want = "hlr", readyProcedure, mapkit.MWDManagementV3
	case *mapkit.ReportSMDeliveryStatusInbound:
		role, name, want = "hlr", reportProcedure, mapkit.GatewayV3ReportSMDeliveryStatus
	case *mapkit.SRISMInbound:
		role, name, want = "hlr", procedure, mapkit.GatewayV3SRISM
	case *mapkit.MTForwardSMInbound:
		role, name, want = "msc", mtProcedure, mapkit.MTRelayV3
	case *mapkit.MOForwardSMInbound:
		role, name, want = "iwmsc", moProcedure, mapkit.MORelayV3
	case *mapkit.AlertServiceCentreInbound:
		role, name, want = "iwmsc", alertProcedure, mapkit.AlertV2
	default:
		_ = h.Ignore()
		return
	}
	if !e.shared() && (name != procedure || info.LocalID != p.HLR || info.PeerID != p.GMSC || e.network.local != p.HLR) {
		_ = h.Ignore()
		return
	}
	e.mu.Lock()
	var owner Ownership
	policy := e.rules
	var valid bool
	if e.shared() {
		owner, valid = e.network.owner(h, want)
		b := e.network.bindings[owner.BindingID]
		valid = valid && b.role == role && b.rules != nil && b.service == owner.LocalService && b.peer == owner.RemotePeer
		if role == "hlr" {
			valid = valid && (b.lookup.allows(name) || name == procedure && b.lookup.gateway() && !b.reportOnly && !b.receiveReady ||
				name == reportProcedure && b.receiveReport || name == readyProcedure && b.receiveReady)
		}
		if role == "iwmsc" {
			valid = valid && (name == alertProcedure && b.receiveAlert || name == moProcedure && b.moIMSI != "")
		}
		if valid {
			policy = *b.rules
		}
	} else {
		status := e.network.status()
		valid = status.Route && !status.Retired && info.Generation == status.Generation
	}
	now := time.Now()
	// Independent incoming work must still be admitted when every outbound slot is occupied.
	paired := e.network.separateInbound || e.network.memory && (e.network.startMT != nil || e.network.startMO != nil || e.network.startAlert != nil || e.network.startReport != nil || e.network.startReady != nil)
	load := e.pending
	if paired {
		load = e.localInbound
	}
	if e.stopping || load >= p.Limits.Pending || !valid || !now.Before(info.Deadline) {
		if valid && !e.stopping && load >= p.Limits.Pending && (name == sendIMSI || name == phase1) {
			e.appendEvent(Event{InboundID: "in-" + rand.Text(), Link: p.Link, Procedure: name, Generation: info.Generation, Ownership: owner, Direction: "inbound", RuleRevision: policy.Revision, Kind: "overload"})
		}
		e.mu.Unlock()
		_ = h.Ignore()
		return
	}
	ev := Event{InboundID: "in-" + rand.Text(), Link: p.Link, Procedure: name, Generation: info.Generation,
		Ownership: owner, Direction: "inbound", RuleRevision: policy.Revision, Kind: "unmatched"}
	var rule Rule
	var ok bool
	switch v := h.(type) {
	case *mapkit.SendIMSIInbound:
		rule, ok = p.matchLookup(policy, v.Request().MSISDN, v.Request(), &ev)
	case *mapkit.Phase1SRISMInbound:
		rule, ok = p.matchLookup(policy, v.Request().MSISDN, v.Request(), &ev)
	case *mapkit.ReadyForSMInbound:
		rule, ok = p.Ready.match(policy, v.Request(), &ev)
	case *mapkit.ReportSMDeliveryStatusInbound:
		rule, ok = p.matchReport(policy, v.Request(), &ev)
	case *mapkit.SRISMInbound:
		rule, ok = p.matchSRI(policy, v.Request(), e.network.bindings[owner.BindingID].sriRequestProfile)
	case *mapkit.MTForwardSMInbound:
		rule, ok = p.matchMT(policy, v.Request(), &ev)
	case *mapkit.MOForwardSMInbound:
		rule, ok = e.matchMO(policy, v.Request(), &ev)
	case *mapkit.AlertServiceCentreInbound:
		rule, ok = p.matchAlert(policy, v.Request(), &ev)
	}
	if ok {
		ev.RuleID, ev.Kind = rule.ID, rule.Action.Kind
		if e.shared() {
			ev.MapError = rule.Action.Error
		}
	}
	e.appendEvent(ev)
	if !ok || rule.Action.Kind == "silence" {
		e.mu.Unlock()
		_ = h.Ignore()
		return
	}
	e.pending++
	if paired {
		e.localInbound++
	}
	e.workers.Go(func() {
		a := rule.Action
		r := p.Routes[a.Fixture]
		switch v := h.(type) {
		case *mapkit.SendIMSIInbound:
			e.replyDecision(ctx, v, a, ev, now, func(c context.Context) error { return v.Respond(c, mapkit.SendIMSIResult{IMSI: r.IMSI}) }, func(c context.Context) error { return v.ReturnError(c, mapkit.SendIMSIUnknownSubscriber{}) })
		case *mapkit.Phase1SRISMInbound:
			e.replyDecision(ctx, v, a, ev, now, func(c context.Context) error { return v.Respond(c, r.phaseResult()) }, func(c context.Context) error { return v.ReturnError(c, mapkit.Phase1SRISMUnknownSubscriber{}) })
		case *mapkit.ReadyForSMInbound:
			e.replyDecision(ctx, v, rule.Action, ev, now, func(ctx context.Context) error {
				return v.Respond(ctx, readyResult(rule.Action))
			}, func(ctx context.Context) error {
				reason, ok := readyError(rule.Action)
				if !ok {
					return ErrInvalid
				}
				return v.ReturnError(ctx, reason)
			})
		case *mapkit.ReportSMDeliveryStatusInbound:
			e.replyDecision(ctx, v, rule.Action, ev, now, func(ctx context.Context) error {
				res, err := p.reportResult(rule)
				if err != nil {
					return err
				}
				return v.Respond(ctx, res)
			}, func(ctx context.Context) error {
				reason, ok := reportError(rule.Action)
				if !ok {
					return ErrInvalid
				}
				return v.ReturnError(ctx, reason)
			})
		case *mapkit.SRISMInbound:
			e.reply(ctx, v, rule.Action, now, info.Deadline)
		case *mapkit.MTForwardSMInbound:
			e.replyForward(ctx, v, rule.Action, ev, now, mtError)
		case *mapkit.MOForwardSMInbound:
			e.replyForward(ctx, v, rule.Action, ev, now, moError)
		case *mapkit.AlertServiceCentreInbound:
			e.replyDecision(ctx, v, rule.Action, ev, now, v.Respond, func(ctx context.Context) error {
				reason, ok := alertError(rule.Action)
				if !ok {
					return ErrInvalid
				}
				return v.ReturnError(ctx, reason)
			})
		}
		releaseInbound(h)
		e.mu.Lock()
		if paired {
			e.localInbound--
		}
		e.release()
		e.mu.Unlock()
	})
	e.mu.Unlock()
}

func releaseInbound(h mapkit.Inbound) {
	select {
	case <-h.Done():
	default:
		_ = h.Ignore()
	}
}

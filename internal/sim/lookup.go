// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Typed direct lookups and explicit lab MO.
// SPDX-AI-Date: 2026-12-21

package sim

import (
	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

const (
	sendIMSI = "send-imsi-v2"
	phase1   = "phase1-sri-sm"
)

type lookupPolicy struct {
	V3       bool `json:"gatewayV3SRISM,omitempty"`
	SendIMSI bool `json:"sendIMSIv2,omitempty"`
	Phase1   bool `json:"phase1SRISM,omitempty"`
	Shared   bool `json:"allowSharedSRISM,omitempty"`
}

func (l lookupPolicy) allows(n string) bool {
	return n == sendIMSI && l.SendIMSI || n == phase1 && l.Phase1
}

func (l lookupPolicy) gateway() bool { return !l.SendIMSI && !l.Phase1 || l.Shared && l.V3 }

func (p Profile) sendIMSIRequest(s string) mapkit.SendIMSIRequest {
	return mapkit.SendIMSIRequest{MSISDN: mapkit.Address{Digits: p.Subscribers[s]}}
}

func (p Profile) phase1Request(s string) mapkit.Phase1SRISMRequest {
	return mapkit.Phase1SRISMRequest{MSISDN: p.sendIMSIRequest(s).MSISDN, Priority: p.Priority, ServiceCentreAddress: mapkit.Address{Digits: p.ServiceCentreAddress}}
}

func (r Route) phaseResult() mapkit.Phase1SRISMResult {
	return mapkit.Phase1SRISMResult{IMSI: r.IMSI, Location: mapkit.Phase1LocationInfoWithLMSI{MSCNumber: mapkit.Address{Digits: r.NetworkNodeNumber}}}
}

func (p Profile) matchLookup(policy RuleSet, addr mapkit.Address, q any, ev *Event) (Rule, bool) {
	s := p.subscriberByNumber(addr.Digits)
	if s == "" || ev.Procedure == sendIMSI && q != p.sendIMSIRequest(s) ||
		ev.Procedure == phase1 && q != p.phase1Request(s) {
		return Rule{}, false
	}
	for _, r := range policy.Rules {
		if r.Match.Procedure == ev.Procedure && (r.Match.Subscriber == "" || r.Match.Subscriber == s) {
			if r.Action.Kind == "map_error" {
				ev.LocalError = 1
			}
			return r, true
		}
	}
	return Rule{}, false
}

// Only publish a provisioned alias. Equivalent fixtures use lexical order.
func (p Profile) lookupOutcome(o *operation, v any) {
	switch v.(type) {
	case mapkit.SendIMSIUnknownSubscriber, mapkit.Phase1SRISMUnknownSubscriber:
		if len(p.AllowedErrors) == 0 {
			return
		}
		o.Outcome, o.Layer, o.MapError, o.LocalError = "map_error", "map", unknownSubscriber, 1
		return
	}
	for name, r := range p.Routes {
		if r.Subscriber == o.request.Subscriber && (v == (mapkit.SendIMSIResult{IMSI: r.IMSI}) || v == r.phaseResult()) {
			o.Outcome, o.IMSIPresent = "result", true
			if o.LookupFixture == "" || name < o.LookupFixture {
				o.LookupFixture = name
			}
		}
	}
}

func sendIMSIBudget(q mapkit.SendIMSIRequest, limit int) error {
	wire, err := (codec.SendIMSIBegin{OTID: "abcd", InvokeID: 1, Request: q}).Marshal()
	if err != nil || len(wire) > limit {
		return ErrInvalid
	}
	return nil
}

func phase1Budget(q mapkit.Phase1SRISMRequest, limit int) error {
	wire, err := (codec.Phase1SRISMBegin{OTID: "abcd", InvokeID: 1, Request: q}).Marshal()
	if err != nil || len(wire) > limit {
		return ErrInvalid
	}
	return nil
}

func labBudget(q mapkit.LabMOWithoutIMSIRequest, n int) error {
	wire, err := (codec.LabMOWithoutIMSIBegin{OTID: "abcd", InvokeID: 1, Request: q}).Marshal()
	if err != nil {
		return ErrInvalid
	}
	if len(wire) > n {
		return ErrMOSize
	}
	return nil
}

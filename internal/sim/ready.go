// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: VLR and IMS readiness fixtures, HLR policy, complete frame budgets and typed confirmations.
// SPDX-AI-Date: 2026-12-22

package sim

import (
	"errors"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

var ErrReadySize = errors.New("ReadyForSM Begin exceeds the target UDT budget")

type ReadyProfile struct {
	BindingID string            `json:"bindingId"`
	VLR       string            `json:"vlr,omitempty"`
	IMSPeer   string            `json:"imsPeer,omitempty"`
	IMSIs     map[string]string `json:"imsis"`
}

// Exactly one originating peer is provisioned per readiness binding.
// A gateway is a remote peer only. Memory and VLR origination stay unmarked.
func (r ReadyProfile) peer() string {
	if r.IMSPeer != "" {
		return r.IMSPeer
	}
	return r.VLR
}

var alertReasons = map[string]mapkit.AlertReason{
	"ms-Present":      mapkit.MSPresent,
	"memoryAvailable": mapkit.MemoryAvailable,
}

func (p Profile) validReady() bool {
	r := p.Ready
	peer := r.peer()
	if (r.VLR == "") == (r.IMSPeer == "") || !p.safeLabel(r.BindingID) || !p.safeLabel(peer) ||
		peer == p.HLR || peer == p.GMSC || r.BindingID == peer || r.BindingID == p.HLR ||
		len(r.IMSIs) == 0 || len(r.IMSIs) > len(p.Subscribers) {
		return false
	}
	// The VLR does not require a route. When other services provision
	// the same subscriber, keep the IMSI mapping unambiguous.
	owners := make(map[string]string)
	for sub, imsi := range r.IMSIs {
		if p.Subscribers[sub] == "" || owners[imsi] != "" {
			return false
		}
		if _, err := readySize(r.request(sub, mapkit.MSPresent)); err != nil {
			return false
		}
		owners[imsi] = sub
	}
	agrees := func(sub, imsi string) bool {
		return (r.IMSIs[sub] == "" || r.IMSIs[sub] == imsi) && (owners[imsi] == "" || owners[imsi] == sub)
	}
	for _, route := range p.Routes {
		if !agrees(route.Subscriber, route.IMSI) {
			return false
		}
	}
	if p.MO != nil {
		for sub, imsi := range p.MO.Origins {
			if !agrees(sub, imsi) {
				return false
			}
		}
	}
	return true
}

func (r ReadyProfile) request(sub string, reason mapkit.AlertReason) mapkit.ReadyForSMRequest {
	req := mapkit.ReadyForSMRequest{IMSI: r.IMSIs[sub], AlertReason: reason}
	if r.IMSPeer != "" {
		req.Indicator = mapkit.IMSNode
	}
	return req
}

func readySize(q mapkit.ReadyForSMRequest) (int, error) {
	b, err := (codec.ReadyForSMBegin{OTID: "\x00\x00\x00\x01", InvokeID: 1, Request: q}).Marshal()
	return len(b), err
}

func checkReadyBudget(q mapkit.ReadyForSMRequest, budget int) error {
	n, err := readySize(q)
	if err != nil {
		return ErrInvalid
	}
	if n > budget {
		return ErrReadySize
	}
	return nil
}

var readyErrors = map[string]mapkit.MAPErrorCode{
	unknownSubscriber:      mapkit.UnknownSubscriberCode,
	"facilityNotSupported": mapkit.FacilityNotSupported,
	"dataMissing":          mapkit.DataMissing,
	"unexpectedDataValue":  mapkit.UnexpectedDataValue,
}

func readyError(a Action) (mapkit.ReadyForSMError, bool) {
	code, ok := readyErrors[a.Error]
	return mapkit.ReadyForSMError{Code: code}, ok && a.Cause == ""
}

func readyResult(a Action) mapkit.ReadyForSMResult {
	var v mapkit.ReadyForSMResult
	if a.ResultParameter == "empty" {
		v.Parameter = mapkit.Some(mapkit.ReadyForSMResultParam{})
	}
	return v
}

func (p ReadyProfile) validRule(r Rule, budget int) bool {
	m, a := r.Match, r.Action
	_, known := alertReasons[m.AlertReason]
	if m.Procedure != readyProcedure || m.Message != "" || m.IMSI != "" || m.DeliveryOutcome != "" || m.FailedSMServingNodes != (NodeList{}) ||
		m.Subscriber != "" && p.IMSIs[m.Subscriber] == "" || m.AlertReason != "" && !known ||
		a.StoredMSISDN != "" || a.RegisteredSMServingNodes != (NodeList{}) || !validReplyAction(a, readyError) ||
		a.ResultParameter != "" && (a.Kind != "result" || a.ResultParameter != "absent" && a.ResultParameter != "empty") {
		return false
	}
	if a.Kind == "silence" {
		return true
	}
	end := codec.ReadyForSMResponse{Kind: codec.End, DTID: "\x00\x00\x00\x01", Accept: true, InvokeID: 1}
	if a.Kind == "result" {
		end.Reply = readyResult(a)
	} else {
		end.Reply, _ = readyError(a)
	}
	b, err := end.Marshal()
	return err == nil && (budget == 0 || len(b) <= budget)
}

func (p ReadyProfile) match(policy RuleSet, req mapkit.ReadyForSMRequest, ev *Event) (Rule, bool) {
	var sub string
	for name, imsi := range p.IMSIs {
		if req.IMSI == imsi {
			sub = name
			break
		}
	}
	for name, reason := range alertReasons {
		if reason == req.AlertReason {
			ev.AlertReason = name
			break
		}
	}
	// Compare the entire request before considering even a wildcard rule.
	// The node indicator is fixed by the peer, never taken from the input.
	if sub == "" || ev.AlertReason == "" || req != p.request(sub, req.AlertReason) {
		ev.Outcome = "invalid_profile"
		return Rule{}, false
	}
	ev.AddressForm = "imsi"
	if req.Indicator == mapkit.IMSNode {
		ev.NodeIndicator = "ims"
	}
	for _, r := range policy.Rules {
		m, a := r.Match, r.Action
		if m.Procedure != readyProcedure || m.Subscriber != "" && m.Subscriber != sub || m.AlertReason != "" && m.AlertReason != ev.AlertReason {
			continue
		}
		switch a.Kind {
		case "map_error":
			ev.LocalError = int(readyErrors[a.Error])
		case "result":
			ev.ResultParameter = readyParameter(readyResult(a))
		}
		return r, true
	}
	return Rule{}, false
}

func readyParameter(v mapkit.ReadyForSMResult) string {
	param, present := v.Parameter.Get()
	if !present {
		return "absent"
	}
	if param == (mapkit.ReadyForSMResultParam{}) {
		return "empty"
	}
	return ""
}

func readyOutcome(op *operation, reply mapkit.ReadyForSMReply) {
	switch v := reply.(type) {
	case mapkit.ReadyForSMResult:
		if form := readyParameter(v); form != "" {
			op.Outcome, op.ResultParameter = "result", form
		}
	case mapkit.ReadyForSMError:
		if param, ok := v.Parameter.Get(); ok && param.Extensions.Ignored {
			return
		}
		for name, code := range readyErrors {
			if code == v.Code {
				op.Outcome, op.Layer, op.MapError, op.LocalError = "map_error", "map", name, int(code)
				return
			}
		}
	}
}

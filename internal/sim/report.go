// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: CS report admission, exact HLR matching and authorized stored-number results.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"errors"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

var ErrReportSize = errors.New("report Begin exceeds the target UDT budget")

// ReportProfile grants one path. StoredAliases maps subscriber names
// to safe result labels. A plain ACK needs no such mapping.
type ReportProfile struct {
	SMServingNodeLists bool                   `json:"smServingNodeLists,omitempty"`
	ServingNodes       map[string]ServingNode `json:"servingNodes,omitempty"`
	BindingID          string                 `json:"bindingId"`
	ServiceCentre      string                 `json:"serviceCentre"`
	ShareSRI           bool                   `json:"shareSRI,omitempty"`
	StoredAliases      map[string]string      `json:"storedAliases,omitempty"`
}

var deliveryOutcomes = map[string]mapkit.SMDeliveryOutcome{
	"memoryCapacityExceeded": mapkit.DeliveryMemoryCapacityExceeded,
	"absentSubscriber":       mapkit.DeliveryAbsentSubscriber,
	"successfulTransfer":     mapkit.DeliverySuccessfulTransfer,
}

func (p Profile) validReport() bool {
	r := p.Report
	if !p.validServingNodes() || !p.safeLabel(r.BindingID) || r.BindingID == p.HLR || !p.safeLabel(r.ServiceCentre) {
		return false
	}
	seen := make(map[string]bool)
	for sub, name := range r.StoredAliases {
		if p.Subscribers[sub] == "" || !p.safeLabel(name) || seen[name] {
			return false
		}
		seen[name] = true
	}
	for sub := range p.Subscribers {
		if _, err := reportSize(p.reportRequest(sub, mapkit.DeliverySuccessfulTransfer)); err != nil {
			return false
		}
	}
	return true
}

func (p Profile) reportRequest(sub string, delivery mapkit.SMDeliveryOutcome) mapkit.ReportSMDeliveryStatusRequest {
	return mapkit.ReportSMDeliveryStatusRequest{MSISDN: p.Subscribers[sub], ServiceCentreAddress: p.ServiceCentreAddress, DeliveryOutcome: delivery}
}

func reportSize(req mapkit.ReportSMDeliveryStatusRequest) (int, error) {
	b, err := (codec.ReportSMDeliveryStatusBegin{OTID: "\x00\x00\x00\x01", InvokeID: 1, Request: req}).Marshal()
	return len(b), err
}

func checkReportBudget(req mapkit.ReportSMDeliveryStatusRequest, budget int) error {
	n, err := reportSize(req)
	if err != nil {
		return ErrInvalid
	}
	if n > budget {
		return ErrReportSize
	}
	return nil
}

var reportErrors = map[string]mapkit.MAPErrorCode{
	unknownSubscriber:        mapkit.UnknownSubscriberCode,
	"messageWaitingListFull": mapkit.MessageWaitingListFull,
	"dataMissing":            mapkit.DataMissing,
	"unexpectedDataValue":    mapkit.UnexpectedDataValue,
}

func reportError(a Action) (mapkit.ReportSMDeliveryStatusError, bool) {
	code, ok := reportErrors[a.Error]
	return mapkit.ReportSMDeliveryStatusError{Code: code}, ok && a.Cause == ""
}

func (p Profile) validReportRule(r Rule, budget int) bool {
	m, a := r.Match, r.Action
	_, known := deliveryOutcomes[m.DeliveryOutcome]
	if m.Message != "" || m.IMSI != "" || m.DeliveryOutcome != "" && !known || !validReplyAction(a, reportError) {
		return false
	}
	failed, err := p.Report.resolve(m.FailedSMServingNodes)
	if err != nil || failed.Present() && m.DeliveryOutcome == "successfulTransfer" {
		return false
	}
	if a.Kind != "result" {
		return a.StoredMSISDN == "" && a.RegisteredSMServingNodes == (NodeList{})
	}
	if a.StoredMSISDN != "" && (m.Subscriber == "" || p.Report.StoredAliases[m.Subscriber] != a.StoredMSISDN) {
		return false
	}
	res, err := p.reportResult(r)
	return err == nil && fitsReportResult(res, failed.Present(), budget)
}

func (p Profile) matchReport(policy RuleSet, req mapkit.ReportSMDeliveryStatusRequest, ev *Event) (Rule, bool) {
	for name, delivery := range deliveryOutcomes {
		if req.DeliveryOutcome == delivery {
			ev.DeliveryOutcome = name
			break
		}
	}
	sub := p.subscriberByNumber(req.MSISDN)
	failed, ok := p.Report.aliases(req.FailedSMServingNodes)
	req.FailedSMServingNodes = mapkit.SMServingNodeList{}
	// Equality still rejects extra domains, diagnostics and extensions.
	if !ok || failed != (NodeList{}) && req.DeliveryOutcome == mapkit.DeliverySuccessfulTransfer ||
		sub == "" || ev.DeliveryOutcome == "" || req != p.reportRequest(sub, req.DeliveryOutcome) {
		ev.Outcome = "invalid_profile"
		return Rule{}, false
	}
	ev.AddressForm = "msisdn"
	ev.FailedSMServingNodes = failed
	for _, r := range policy.Rules {
		m := r.Match
		if m.Procedure != reportProcedure || m.FailedSMServingNodes != failed ||
			m.Subscriber != "" && m.Subscriber != sub || m.DeliveryOutcome != "" && m.DeliveryOutcome != ev.DeliveryOutcome {
			continue
		}
		if r.Action.Kind == "map_error" {
			ev.LocalError = int(reportErrors[r.Action.Error])
		}
		ev.StoredMSISDN = r.Action.StoredMSISDN
		ev.RegisteredSMServingNodes = r.Action.RegisteredSMServingNodes
		return r, true
	}
	return Rule{}, false
}

func storedReport(digits string) mapkit.ReportSMDeliveryStatusResult {
	return mapkit.ReportSMDeliveryStatusResult{Parameter: mapkit.Some(mapkit.ReportSMDeliveryStatusResultParam{
		StoredMSISDN: mapkit.Some(mapkit.Address{Digits: digits}),
	})}
}

func (p Profile) reportResult(r Rule) (mapkit.ReportSMDeliveryStatusResult, error) {
	var res mapkit.ReportSMDeliveryStatusResult
	names := r.Action.RegisteredSMServingNodes
	nodes, err := p.Report.resolve(names)
	if err != nil || !r.Match.FailedSMServingNodes.allows(names) {
		return res, ErrInvalid
	}
	param := mapkit.ReportSMDeliveryStatusResultParam{RegisteredSMServingNodes: nodes}
	if r.Action.StoredMSISDN != "" {
		param.StoredMSISDN = mapkit.Some(mapkit.Address{Digits: p.Subscribers[r.Match.Subscriber]})
	}
	if nodes.Present() || r.Action.StoredMSISDN != "" {
		res.Parameter = mapkit.Some(param)
	}
	return res, nil
}

// A positive report response says nothing about delivery of the SMS.
// A returned number must match the reported subscriber. Never issue a
// routing result or reflect an address supplied by a peer.
func (e *Engine) reportOutcome(op *operation, reply mapkit.ReportSMDeliveryStatusReply) {
	switch v := reply.(type) {
	case mapkit.ReportSMDeliveryStatusResult:
		if param, ok := v.Parameter.Get(); ok {
			p, sub := e.profile, op.request.Subscriber
			names, valid := p.Report.aliases(param.RegisteredSMServingNodes)
			if !valid || !op.request.FailedSMServingNodes.allows(names) {
				return
			}
			param.RegisteredSMServingNodes = mapkit.SMServingNodeList{}
			if param != (mapkit.ReportSMDeliveryStatusResultParam{}) {
				label := p.Report.StoredAliases[sub]
				expected, _ := storedReport(p.Subscribers[sub]).Parameter.Get()
				if label == "" || param != expected {
					return
				}
				op.StoredMSISDN = label
			}
			op.RegisteredSMServingNodes = names
		}
		op.Outcome = "result"
	case mapkit.ReportSMDeliveryStatusError:
		for name, code := range reportErrors {
			if code == v.Code {
				op.Outcome, op.Layer, op.MapError, op.LocalError = "map_error", "map", name, int(code)
				return
			}
		}
	}
}

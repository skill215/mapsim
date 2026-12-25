// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: MSC address authorization, SMS-DELIVER policy and single typed MT reply.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/sms"
)

func (p Profile) serves(service, subscriber string) bool {
	for _, r := range p.Routes {
		if r.ServingNode == service && (subscriber == "" || r.Subscriber == subscriber) {
			return true
		}
	}
	return false
}

// Only the reply types explicitly available in the MSC rule language
// can reach the wire. An SRI error with the same name uses a different type.
func mtError(a Action) (mapkit.ForwardSMError, bool) {
	switch {
	case a.Error == absentSubscriber && a.Cause == "":
		return mapkit.ForwardSMError{Code: mapkit.AbsentSubscriberSM}, true
	case a.Error == "systemFailure" && a.Cause == "":
		return mapkit.ForwardSMError{Code: mapkit.SystemFailure}, true
	case a.Error == "smDeliveryFailure" && a.Cause == "memoryCapacityExceeded":
		return mapkit.ForwardSMError{Code: mapkit.SMDeliveryFailure,
			Parameter: mapkit.SMDeliveryFailureParam{Cause: mapkit.MemoryCapacityExceeded}}, true
	default:
		return mapkit.ForwardSMError{}, false
	}
}

// The destination reference qualifies an LMSI. Never fall back to an
// IMSI-only match if a reference or the local identifier is wrong.
func (p Profile) mtDestination(service string, q mapkit.MTForwardSMRequest) (string, string) {
	imsi, direct := q.SMRPDA.IMSI.Get()
	lmsi, local := q.SMRPDA.LMSI.Get()
	if direct == local || local != (q.DestinationIMSI != "") {
		return "", ""
	}
	form := "imsi"
	if local {
		form, imsi = "lmsi", q.DestinationIMSI
	}
	var subscriber string
	for _, r := range p.Routes {
		if r.ServingNode != service || r.IMSI != imsi {
			continue
		}
		value, present := r.lmsi()
		if present != local || local && value != lmsi {
			continue
		}
		if subscriber != "" {
			return "", ""
		}
		subscriber = r.Subscriber
	}
	return subscriber, form
}

func (p Profile) matchMT(policy RuleSet, req mapkit.MTForwardSMRequest, ev *Event) (Rule, bool) {
	sc := p.ServiceCentreAddress
	if p.MT != nil && p.MT.HomeRouting != nil {
		h := p.MT.HomeRouting
		if h.OnwardServiceCentre != "" && ev.LocalService == p.Routes[h.RealRoute].ServingNode {
			sc = h.OnwardServiceCentre
		}
	}
	if req.SMRPOA != (mapkit.SMRPOA{ServiceCentre: mapkit.Some(mapkit.Address{Digits: sc})}) ||
		req.Extensions.Ignored || req.SMSOverIPOnly || req.CorrelationID.Present() {
		ev.Outcome = "invalid_profile"
		return Rule{}, false
	}
	sub, form := p.mtDestination(ev.LocalService, req)
	if sub == "" {
		ev.Outcome = "invalid_destination"
		return Rule{}, false
	}
	ev.AddressForm = form
	if _, err := req.TPDU.Decode(); err != nil || req.TPDU.Direction() != sms.MT {
		ev.Outcome = "invalid_tpdu"
		return Rule{}, false
	}
	ev.TPDU = "sms-deliver"
	return matchForward(policy, sub, nil, ev, mtError)
}

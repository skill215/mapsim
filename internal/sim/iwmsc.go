// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: SMS-IWMSC identity, exact SMS-SUBMIT validation and IMSI presence evidence.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/sms"
)

// Immutable for the lifetime of the engine. Several fixture names can
// represent the same bytes. Rules are evaluated in the configured order.
type moIndex struct {
	senders    map[string]string
	recipients map[string]bool
	messages   map[sms.TPDU]map[string]bool
}

func indexMO(p Profile) moIndex {
	if p.MO == nil {
		return moIndex{}
	}
	idx := moIndex{
		senders: make(map[string]string), recipients: make(map[string]bool),
		messages: make(map[sms.TPDU]map[string]bool),
	}
	for _, sub := range p.MO.LabOrigins {
		idx.senders[p.Subscribers[sub]] = sub
	}
	for sub := range p.MO.Origins {
		idx.senders[p.Subscribers[sub]] = sub
	}
	for name, msg := range p.MO.Messages {
		// Profile validation already encoded every fixture.
		tpdu, err := p.submitTPDU(msg)
		if err != nil {
			continue
		}
		idx.recipients[p.Subscribers[msg.Recipient]] = true
		if idx.messages[tpdu] == nil {
			idx.messages[tpdu] = make(map[string]bool)
		}
		idx.messages[tpdu][name] = true
	}
	return idx
}

func (e *Engine) matchMO(policy RuleSet, req mapkit.MOForwardSMRequest, ev *Event) (Rule, bool) {
	p := e.profile
	path := e.network.bindings[ev.BindingID]
	ev.IMSIState = "present"
	if req.IMSI == "" {
		ev.IMSIState = "omitted"
	}
	from, ok := req.SMRPOA.MSISDN.Get()
	sub := e.mo.senders[from.Digits]
	if !ok || sub == "" {
		ev.Outcome = "invalid_origin"
		return Rule{}, false
	}
	ev.AddressForm = "msisdn"
	want := p.moRequest(sub, req.TPDU)
	switch {
	case req.IMSI == "" && path.moIMSI == "optional":
		want.IMSI = ""
	case req.IMSI == "":
		ev.Outcome = "imsi_required"
		return Rule{}, false
	case req.IMSI != want.IMSI:
		ev.Outcome = "imsi_mismatch"
		return Rule{}, false
	}
	// Match the full RP choices, service centre, address types and
	// optional arguments independently of the TP destination below.
	if req != want {
		ev.Outcome = "invalid_profile"
		return Rule{}, false
	}
	segment, err := req.TPDU.Decode()
	if err != nil || segment.Direction != sms.MO || segment.Total != 0 {
		ev.Outcome = "invalid_tpdu"
		return Rule{}, false
	}
	ev.TPDU = "sms-submit"
	if segment.Address.TOA != 0x91 || !e.mo.recipients[segment.Address.Value] {
		ev.Outcome = "invalid_destination"
		return Rule{}, false
	}
	messages := e.mo.messages[req.TPDU]
	if len(messages) == 0 {
		ev.Outcome = "invalid_message"
		return Rule{}, false
	}
	return matchForward(policy, sub, messages, ev, moError)
}

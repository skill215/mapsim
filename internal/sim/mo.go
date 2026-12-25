// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: MSC origination, SMS-SUBMIT fixtures and authorized SMS-IWMSC peers.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"context"
	"errors"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/sms"
)

var ErrMOSize = errors.New("MO Begin exceeds the target UDT budget")

// MOProfile identifies the originating subscriber separately from the
// SMS-SUBMIT recipient. No destination is learned from an SRI result.
type MOProfile struct {
	LabOrigins    map[string]string     `json:"labOrigins,omitempty"`
	MemoryLookups bool                  `json:"memoryLookups,omitempty"`
	BindingID     string                `json:"bindingId,omitempty"`
	MSC           string                `json:"msc,omitempty"`
	SMSC          string                `json:"smsc"`
	Receivers     map[string]MOReceiver `json:"receivers,omitempty"`
	Origins       map[string]string     `json:"origins"`
	Messages      map[string]Submission `json:"messages"`
}

type MOReceiver struct {
	RemotePeer string `json:"remotePeer"`
	IMSI       string `json:"imsiPolicy"`
}

type Submission struct {
	Recipient string `json:"recipient"`
	Reference byte   `json:"reference"`
	Text      string `json:"text,omitempty"`
	BinaryHex string `json:"binaryHex,omitempty"`
}

func (p Profile) validMO() bool {
	m := p.MO
	if !p.safeLabel(m.SMSC) || m.SMSC == p.HLR || len(m.Receivers) > 256 ||
		len(m.Origins)+len(m.LabOrigins) < 1 || len(m.Origins) > len(p.Subscribers) ||
		len(m.Messages) < 1 || len(m.Messages) > 1024 {
		return false
	}
	if m.BindingID == "" {
		if m.MSC != "" || len(m.Receivers) == 0 {
			return false
		}
	} else if !p.safeLabel(m.BindingID) || !p.safeLabel(m.MSC) || m.MSC == m.SMSC ||
		m.MSC == p.HLR || m.MSC == p.GMSC || m.BindingID == m.SMSC {
		return false
	}
	for id, receiver := range m.Receivers {
		if !p.safeLabel(id) || id == m.BindingID || !p.safeLabel(receiver.RemotePeer) ||
			receiver.RemotePeer == m.SMSC || receiver.IMSI != "required" && receiver.IMSI != "optional" {
			return false
		}
	}
	// Validate each TPDU, then exercise each independent sender's MAP
	// encoding once. The exact combination is sized at IPSP admission.
	var sample sms.TPDU
	for name, msg := range m.Messages {
		tpdu, err := p.submitTPDU(msg)
		if !p.safeLabel(name) || err != nil {
			return false
		}
		sample = tpdu
	}
	seen := make(map[string]bool)
	if len(m.LabOrigins) > 256 || (m.MemoryLookups && p.Limits.Pending < 2) {
		return false
	}
	for label, sub := range m.LabOrigins {
		if !p.safeLabel(label) || p.Subscribers[label] != "" || p.Subscribers[sub] == "" || m.BindingID == "" {
			return false
		}
	}
	for sub, imsi := range m.Origins {
		if imsi == "" || seen[imsi] || p.Subscribers[sub] == "" {
			return false
		}
		if _, err := forwardSize(p.moRequest(sub, sample)); err != nil {
			return false
		}
		seen[imsi] = true
	}
	return true
}

func (m *MOProfile) knownOrigin(sub string) bool {
	if m.Origins[sub] != "" {
		return true
	}
	for _, alias := range m.LabOrigins {
		if alias == sub {
			return true
		}
	}
	return false
}
func (p Profile) submitTPDU(msg Submission) (sms.TPDU, error) {
	dest := p.Subscribers[msg.Recipient]
	if dest == "" {
		return sms.TPDU{}, ErrInvalid
	}
	return encodeSingle(sms.Fields{Direction: sms.MO, Reference: msg.Reference,
		Address: sms.Address{TOA: 0x91, Value: dest}}, msg.Text, msg.BinaryHex)
}

func (p Profile) moRequest(sub string, tpdu sms.TPDU) mapkit.MOForwardSMRequest {
	return mapkit.MOForwardSMRequest{
		IMSI: p.MO.Origins[sub], TPDU: tpdu,
		SMRPDA: mapkit.SMRPDA{ServiceCentre: mapkit.Some(mapkit.Address{Digits: p.ServiceCentreAddress})},
		SMRPOA: mapkit.SMRPOA{MSISDN: mapkit.Some(mapkit.Address{Digits: p.Subscribers[sub]})},
	}
}

func (e *Engine) beginMO(ctx context.Context, q Request) (*mapkit.ForwardSMCall, Ownership, error) {
	p := e.profile
	m := p.MO
	if q.LabOrigin != "" {
		q.Subscriber = m.LabOrigins[q.LabOrigin]
	}
	msg, ok := m.Messages[q.Message]
	if !ok || q.LabOrigin == "" && m.Origins[q.Subscriber] == "" || q.BindingID != m.BindingID || q.Source != m.MSC || q.Target != m.SMSC {
		return nil, Ownership{}, ErrInvalid
	}
	tpdu, err := p.submitTPDU(msg)
	if err != nil {
		return nil, Ownership{}, err
	}
	if q.LabOrigin != "" {
		if q.Subscriber == "" || e.network.startLab == nil || !e.network.bindings[q.BindingID].lab {
			return nil, Ownership{}, ErrInvalid
		}
		return e.network.startLab(ctx, q.BindingID, mapkit.LabMOWithoutIMSIRequest{ServiceCentre: mapkit.Address{Digits: p.ServiceCentreAddress}, Origin: mapkit.Address{Digits: p.Subscribers[q.Subscriber]}, TPDU: tpdu})
	}
	return e.network.startMO(ctx, q.BindingID, p.moRequest(q.Subscriber, tpdu))
}

// Memory and network receivers use the same MO-specific MAP error set.
func moError(a Action) (mapkit.ForwardSMError, bool) {
	switch {
	case a.Error == "systemFailure" && a.Cause == "":
		return mapkit.ForwardSMError{Code: mapkit.SystemFailure}, true
	case a.Error == "smDeliveryFailure" && a.Cause == "serviceCentreCongestion":
		return mapkit.ForwardSMError{Code: mapkit.SMDeliveryFailure,
			Parameter: mapkit.SMDeliveryFailureParam{Cause: mapkit.ServiceCentreCongestion}}, true
	}
	return mapkit.ForwardSMError{}, false
}

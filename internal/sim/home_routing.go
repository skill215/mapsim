// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Opt-in SMS Home Routing with pinned virtual destinations and one-use MT grants.
// SPDX-AI-Date: 2026-12-23

package sim

import (
	"strings"

	"github.com/skill215/mapkit"
)

// HomeRouting accepts either the original single destination or a list
// of virtual serving nodes. All instances serve the same real route.
type HomeRouting struct {
	RealRoute           string         `json:"realRoute"`
	OnwardServiceCentre string         `json:"onwardServiceCentre,omitempty"`
	Instances           []VirtualRoute `json:"instances,omitempty"`
	VirtualMSC          string         `json:"virtualMSC,omitempty"`
	VirtualNumber       string         `json:"virtualNumber,omitempty"`
	BindingID           string         `json:"bindingId,omitempty"`
	CorrelationPrefix   string         `json:"correlationPrefix,omitempty"`
}

// VirtualRoute binds one number and prefix to one preconfigured MT path.
type VirtualRoute struct {
	VirtualMSC        string `json:"virtualMSC"`
	VirtualNumber     string `json:"virtualNumber"`
	BindingID         string `json:"bindingId"`
	CorrelationPrefix string `json:"correlationPrefix"`
}

func (h HomeRouting) destinations() []VirtualRoute {
	if h.Instances != nil {
		return h.Instances
	}
	return []VirtualRoute{{VirtualMSC: h.VirtualMSC, VirtualNumber: h.VirtualNumber,
		BindingID: h.BindingID, CorrelationPrefix: h.CorrelationPrefix}}
}

func decimalDigits(s string) bool {
	for _, b := range s {
		if b < '0' || b > '9' {
			return false
		}
	}
	return len(s) > 0
}

func (h HomeRouting) valid(p Profile) bool {
	r, ok := p.Routes[h.RealRoute]
	if !ok || len(r.IMSI) != 15 || r.LMSI != "" ||
		h.OnwardServiceCentre != "" && (!decimalDigits(h.OnwardServiceCentre) || len(h.OnwardServiceCentre) > 15) {
		return false
	}
	if h.Instances != nil && (len(h.Instances) == 0 || len(h.Instances) > 100 ||
		h.VirtualMSC != "" || h.VirtualNumber != "" || h.BindingID != "" || h.CorrelationPrefix != "") {
		return false
	}
	paths := h.destinations()
	for i, d := range paths {
		if !p.safeLabel(d.BindingID) || d.BindingID == p.MT.LookupBinding ||
			!p.safeLabel(d.VirtualMSC) || d.VirtualMSC == p.GMSC || d.VirtualMSC == p.HLR ||
			!decimalDigits(d.VirtualNumber) || len(d.VirtualNumber) > 15 ||
			len(d.CorrelationPrefix) != 8 || !decimalDigits(d.CorrelationPrefix) ||
			d.CorrelationPrefix[:6] != r.IMSI[:6] {
			return false
		}
		for _, prev := range paths[:i] {
			if prev.VirtualMSC == d.VirtualMSC || prev.BindingID == d.BindingID ||
				prev.CorrelationPrefix == d.CorrelationPrefix || prev.VirtualNumber == d.VirtualNumber {
				return false
			}
		}
		for _, v := range p.Routes {
			if d.VirtualMSC == v.ServingNode || d.VirtualNumber == v.NetworkNodeNumber {
				return false
			}
		}
	}
	return true
}

func (h HomeRouting) resolve(p Profile, subscriber string, v mapkit.SRISMResult) (VirtualRoute, bool) {
	if subscriber != p.Routes[h.RealRoute].Subscriber || len(v.IMSI) != 15 || !decimalDigits(v.IMSI) ||
		v != (mapkit.SRISMResult{IMSI: v.IMSI, NetworkNodeNumber: v.NetworkNodeNumber}) {
		return VirtualRoute{}, false
	}
	for _, r := range p.Routes {
		if r.IMSI == v.IMSI {
			return VirtualRoute{}, false
		}
	}
	for _, d := range h.destinations() {
		if d.VirtualNumber == v.NetworkNodeNumber && strings.HasPrefix(v.IMSI, d.CorrelationPrefix) {
			return d, true
		}
	}
	return VirtualRoute{}, false
}

// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Exact matching of an independent IMS HLR query.
// SPDX-AI-Date: 2026-12-21

package sim

import (
	"testing"

	"github.com/skill215/mapkit"
)

func TestGatewaySRIProfile(t *testing.T) {
	p, err := DefaultProfile()
	if err != nil {
		t.Fatal(err)
	}
	policy := RuleSet{Rules: []Rule{
		{ID: "known", Match: Match{Procedure: procedure, Subscriber: "sub-a"}, Action: Action{Kind: "result", Fixture: "route-a"}},
		{ID: "other", Match: Match{Procedure: procedure}, Action: Action{Kind: "map_error", Error: unknownSubscriber}},
	}}
	original := p.request("sub-a")
	b := original
	b.Priority = false
	b.GPRSSupport = true
	b.SMRPMTI = mapkit.Some(mapkit.SMSDeliver)
	for _, tt := range []struct {
		req     mapkit.SRISMRequest
		profile string
		ok      bool
	}{
		{b, gatewayDeliver, true}, {original, gatewayDeliver, false}, {b, "", false}, {original, "", true},
	} {
		rule, ok := p.matchSRI(policy, tt.req, tt.profile)
		if ok != tt.ok || (ok && rule.ID != "known") {
			t.Fatal("independent query profile mismatch")
		}
	}
	for _, mutate := range []func(*mapkit.SRISMRequest){
		func(r *mapkit.SRISMRequest) { r.Priority = true },
		func(r *mapkit.SRISMRequest) { r.GPRSSupport = false },
		func(r *mapkit.SRISMRequest) { r.SMRPMTI = original.SMRPMTI },
		func(r *mapkit.SRISMRequest) { r.SMRPMTI = mapkit.Some(mapkit.SMSStatusReport) },
		func(r *mapkit.SRISMRequest) { r.ServiceCentreAddress = "99900007" },
		func(r *mapkit.SRISMRequest) { r.SMSFSupport = true },
	} {
		req := b
		mutate(&req)
		if _, ok := p.matchSRI(policy, req, gatewayDeliver); ok {
			t.Fatal("accepted a different query")
		}
		req.MSISDN = p.Subscribers["sub-b"]
		if _, ok := p.matchSRI(policy, req, gatewayDeliver); ok {
			t.Fatal("wildcard bypassed the profile")
		}
	}
	b.MSISDN = p.Subscribers["sub-b"]
	if rule, ok := p.matchSRI(policy, b, gatewayDeliver); !ok || rule.ID != "other" {
		t.Fatal("unknown subscriber rule")
	}
}

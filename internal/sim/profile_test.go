// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Startup profile checks and comparisons to the original SRI-SM wire vectors.
// SPDX-AI-Date: 2026-12-17

package sim

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/skill215/mapkit/codec"
)

func TestInvalidProfile(t *testing.T) {
	for name, change := range map[string]func(*Profile){
		"same endpoint":          func(p *Profile) { p.HLR = p.GMSC },
		"bad service centre":     func(p *Profile) { p.ServiceCentreAddress = "*" },
		"no subscribers":         func(p *Profile) { p.Subscribers = nil },
		"unmapped route":         func(p *Profile) { delete(p.Subscribers, "sub-a") },
		"ambiguous subscriber":   func(p *Profile) { p.Subscribers["sub-b"] = p.Subscribers["sub-a"] },
		"bad result":             func(p *Profile) { r := p.Routes["route-a"]; r.IMSI = "1234"; p.Routes["route-a"] = r },
		"raw node label":         func(p *Profile) { p.HLR = "hlr-99900001234" },
		"empty queue":            func(p *Profile) { p.Limits.Pending = 0 },
		"oversized history":      func(p *Profile) { p.Limits.Events = 65537 },
		"unsupported capability": func(p *Profile) { p.AllowedErrors = []string{"other"} },
	} {
		t.Run(name, func(t *testing.T) {
			p, err := DefaultProfile()
			if err != nil {
				t.Fatal(err)
			}
			change(&p)
			if _, err := NewEngine(p); err != ErrProfile {
				t.Fatalf("profile accepted: %v", err)
			}
		})
	}
	for _, raw := range []string{string(defaults) + "{}", strings.Replace(string(defaults), `"link"`, `"unknown"`, 1), strings.Repeat(" ", 1<<20) + string(defaults)} {
		if _, err := ReadProfile(strings.NewReader(raw)); err != ErrProfile {
			t.Fatal("invalid profile accepted")
		}
	}
}

func TestDefaultProfileMatchesM1(t *testing.T) {
	p, err := DefaultProfile()
	if err != nil {
		t.Fatal(err)
	}
	// Pin the transaction identifiers to the independent reference exchange.
	b := codec.SRISMBegin{OTID: "\x00\x12\xa0\x07", InvokeID: 7, Request: p.request("sub-a")}
	wire, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	compare := func(name string, got []byte) {
		t.Helper()
		data, err := os.ReadFile("../codec/testdata/" + name + ".hex")
		if err != nil {
			t.Fatal(err)
		}
		want, err := hex.DecodeString(strings.Join(strings.Fields(string(data)), ""))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s changed from M1", name)
		}
	}
	compare("begin", wire)
	for name, answer := range map[string]codec.SRISMReply{"result": p.Routes["route-a"].result(), "unknown": codec.UnknownSubscriber{}} {
		wire, err := (codec.SRISMEnd{DTID: b.OTID, InvokeID: b.InvokeID, Reply: answer}).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		compare(name, wire)
	}
}

func TestProfileAndRuleOwnership(t *testing.T) {
	p, err := DefaultProfile()
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(p)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Shutdown(t.Context())
	delete(p.Subscribers, "sub-a")
	delete(p.Routes, "route-a")
	p.AllowedErrors[0] = "disabled"
	rules := []Rule{
		{ID: "known", Match: Match{Procedure: procedure, Subscriber: "sub-a"}, Action: Action{Kind: "result", Fixture: "route-a"}},
		{ID: "other", Match: Match{Procedure: procedure}, Action: Action{Kind: "map_error", Error: unknownSubscriber}},
	}
	if _, _, err := e.ReplaceRules("hlr-a", "", rules); err != nil {
		t.Fatal(err)
	}
	rules[0].Action = Action{Kind: "silence"}
	view, _, err := e.Rules("hlr-a")
	if err != nil {
		t.Fatal(err)
	}
	view.Rules[0].ID = "edited"
	next, _, err := e.Rules("hlr-a")
	if err != nil || next.Rules[0].ID != "known" || next.Rules[0].Action.Kind != "result" {
		t.Fatal("mutable profile or rule snapshot")
	}
}

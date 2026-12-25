// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Discovery consistency across Memory profiles, permissions and large binding tables.
// SPDX-AI-Date: 2026-12-20

package sim

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestAutomationMemory(t *testing.T) {
	for _, tc := range []struct {
		name, source, target, origin, responder, action string
	}{
		{"mo", "serving", "smsc-a", "msc", "iwmsc", moProcedure},
		{"alert", "home", "smsc-a", "hlr", "iwmsc", alertProcedure},
		{"ready", "availability", "hlr-a", "vlr", "hlr", readyProcedure},
		{"report", "query", "hlr-a", "smsc", "hlr", reportProcedure},
		{"report-nodes", "query", "hlr-a", "smsc", "hlr", reportProcedure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := os.ReadFile("../../examples/" + tc.name + "-profile.json")
			if err != nil {
				t.Fatal(err)
			}
			p, err := ReadProfile(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			e, err := NewEngine(p)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Shutdown(context.Background())
			c := e.Capabilities()
			if !c.Ready || len(c.Bindings) != 2 || c.ProfileDigest != digest(data) || c.EndpointDigest != "" || c.Generation != 0 {
				t.Fatal("wrong profile")
			}
			for _, g := range c.Bindings {
				if g.Instance != 0 || g.BindingGeneration != 0 || g.SMServingNodeLists != (tc.name == "report-nodes") ||
					(g.MOIMSI == "required") != (tc.action == moProcedure) || (g.SRIPolicy == "legacy") != (tc.action == reportProcedure) {
					t.Fatal("unexpected policy", g)
				}
				want := []string{tc.action}
				if tc.action == reportProcedure {
					want = []string{procedure, reportProcedure}
				}
				if g.BindingID == tc.source {
					if g.Role != tc.origin || len(g.Receive) != 0 || !slices.Equal(g.Originate, want) || g.RuleRevision != 0 {
						t.Fatal("origin permission", g)
					}
				} else if g.BindingID != tc.target || g.Role != tc.responder || len(g.Originate) != 0 || !slices.Equal(g.Receive, want) || g.RuleRevision != 1 {
					t.Fatal("receive permission", g)
				}
			}
			if _, err = e.Preflight(Preflight{c.Baseline, Requirement{tc.source, tc.origin, "outbound", tc.action}}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAutomationLargeBaseline(t *testing.T) {
	p := requireProfile(t)
	services := make(map[string]serviceBinding)
	for i := range 512 {
		id := fmt.Sprintf("binding-%03d-%s", i, strings.Repeat("a", 32))
		services[id] = serviceBinding{role: "smsc", service: p.GMSC, peer: p.HLR}
	}
	e := &Engine{profile: p, epoch: "test", buildID: "binary", profileDigest: "profile", network: &networkSide{memory: true, bindings: services}, events: make([]Event, 1)}
	c := e.Capabilities()
	check := Preflight{c.Baseline, Requirement{c.Bindings[0].BindingID, "smsc", "outbound", procedure}}
	long, _ := json.Marshal(c)
	short, _ := json.Marshal(check)
	if len(long) < 64<<10 || len(short) > 1024 {
		t.Fatal("large preflight", len(long), len(short))
	}
	if _, err := e.Preflight(check); err != nil {
		t.Fatal(err)
	}
	last := c.Bindings[len(c.Bindings)-1].BindingID
	changed := services[last]
	changed.peer = "other"
	services[last] = changed
	if _, err := e.Preflight(check); err != ErrPreflight {
		t.Fatal("missed ownership change on a different binding", err)
	}
}

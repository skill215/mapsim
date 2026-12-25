// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Offline SIGTRAN scope, authorization and synthetic DATA regression.
// SPDX-AI-Date: 2026-12-17

package sim

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/skill215/mapkit/sigtran"
)

func exampleEndpoint(t *testing.T, node string) string {
	t.Helper()
	b, err := os.ReadFile("../../examples/sigtran-" + node + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestStaticEndpoint(t *testing.T) {
	p, err := DefaultProfile()
	if err != nil {
		t.Fatal(err)
	}
	raw := exampleEndpoint(t, "gmsc")
	g, err := readEndpoint(p, strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	h, err := readEndpoint(p, strings.NewReader(exampleEndpoint(t, "hlr")))
	if err != nil || g.in != h.out || g.out != h.in || g.in.DPC == g.out.OPC || g.peerID != h.localID || g.outboundLimit != h.inboundLimit {
		t.Fatal("route binding", err)
	}
	for _, tc := range []struct {
		name             string
		sender, receiver endpoint
	}{{"begin", g, h}, {"result", h, g}, {"unknown", h, g}} {
		raw, err := os.ReadFile("../codec/testdata/" + tc.name + ".hex")
		if err != nil {
			t.Fatal(err)
		}
		payload, err := hex.DecodeString(strings.Join(strings.Fields(string(raw)), ""))
		if err != nil || len(payload) > tc.sender.outboundLimit {
			t.Fatal(tc.name, err)
		}
		r := tc.sender.out
		wire, err := (sigtran.Data{Label: sigtran.Label{OPC: r.OPC, DPC: r.DPC, NI: r.NI}, Scope: r.Scope, Message: sigtran.UDT{Called: r.Called, Calling: r.Calling, Payload: payload, ReturnOnError: true}}).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		u, err := tc.receiver.in.ParseUDT(wire)
		if err != nil || !bytes.Equal(u.Payload, payload) {
			t.Fatal("fixture changed", err)
		}
		if _, err := tc.sender.in.ParseUDT(wire); err != sigtran.ErrRoute {
			t.Fatal("wrong direction accepted")
		}
	}
	zero := strings.Replace(raw, `"routingContext": 1`, `"routingContext": 0,"networkAppearance":0`, 1)
	z, err := readEndpoint(p, strings.NewReader(zero))
	if err != nil || !z.in.Scope.RoutingContext.Present() || !z.in.Scope.NetworkAppearance.Present() || z.in.Scope != z.out.Scope || g.in.Scope.NetworkAppearance.Present() {
		t.Fatal("explicit scope", err)
	}
	for _, change := range [][2]string{
		{`"routingContext": 1,`, ""}, {`"routingContext": 1`, `"routingContext": 0,"routingContext": 1`},
		{`"role": "asp"`, `"role":"ipsp"`}, {"gmsc-a", "unknown"}, {"127.0.0.1:2905", "192.0.2.1:2905"},
		{"127.0.0.1:2905", "127.0.0.1:0"}, {`"ni": 2`, `"ni": 4`}, {`"dpc": 22`, `"dpc": 11`},
		{`"opc": 33`, `"opc": 16384`}, {`"ssn": 6`, `"ssn": 0`}, {`"pointCode": 44`, `"routeOnGT": true`},
		{"30000", "0"}, {"lab-a", "lab-99900002"}, {"inbound", "unsupported"},
	} {
		if _, err := readEndpoint(p, strings.NewReader(strings.Replace(raw, change[0], change[1], 1))); err != errEndpoint {
			t.Fatalf("accepted %v", change)
		}
	}
}

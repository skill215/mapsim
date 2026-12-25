// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: REST control of two real Memory responders and a separate test-owned SMS-GMSC.
// SPDX-AI-Date: 2026-12-19

package control_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/sms"
	"github.com/skill215/mapsim/internal/control"
	"github.com/skill215/mapsim/internal/sim"
)

func TestMTResponderREST(t *testing.T) {
	profileFile, err := os.Open("../../examples/mt-profile.json")
	if err != nil {
		t.Fatal(err)
	}
	defer profileFile.Close()
	p, err := sim.ReadProfile(profileFile)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../examples/msc-rules.json")
	if err != nil {
		t.Fatal(err)
	}
	const msc = root + "/nodes/msc-a/rules"
	synctest.Test(t, func(t *testing.T) {
		e, caller, err := sim.NewMemoryResponders(p, "msc-a")
		if err != nil {
			t.Fatal(err)
		}
		defer e.Shutdown(context.Background())
		api := control.New(e)
		hlr := send(api, "PUT", rules, policy(strings.Replace(success, "route-a", "route-lmsi", 1)), "")
		check(t, hlr, 200)
		install := send(api, "PUT", msc, string(raw), "")
		check(t, install, 200)
		check(t, send(api, "PUT", msc, string(raw), hlr.Header().Get("ETag")), 412)
		check(t, send(api, "PUT", msc, strings.Replace(string(raw), "mt-forward-sm", "sri-sm", 1), ""), 422)
		check(t, send(api, "PUT", msc, strings.Replace(string(raw), "deliver", "rule-00A1B2C3", 1), ""), 422)
		// REST manages the receiver. Only the controlled peer originates MT.
		outbound := `{"bindingId":"msc-a","correlationId":"mt-denied","source":"msc-a","target":"gmsc-a","procedure":"mt-forward-sm","subscriber":"sub-a","timeoutMs":3000}`
		check(t, send(api, "POST", ops, outbound, "no-mt"), 422)

		route, err := caller.HLR.SendRoutingInfoForSM(t.Context(), mapkit.SRISMRequest{
			MSISDN: p.Subscribers["sub-a"], ServiceCentreAddress: p.ServiceCentreAddress, Priority: p.Priority,
		})
		r, ok := route.(mapkit.SRISMResult)
		fixture := p.Routes["route-lmsi"]
		if err != nil || !ok || r.NetworkNodeNumber != fixture.NetworkNodeNumber || r.IMSI != fixture.IMSI ||
			r.LMSI != mapkit.Some([4]byte{0, 0xa1, 0xb2, 0xc3}) {
			t.Fatal("unexpected HLR reply", err)
		}
		parts, err := (sms.Fields{Direction: sms.MT, DCS: sms.Binary, Address: sms.Address{TOA: 0x91, Value: "99900007"},
			Timestamp: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}).EncodeBinary([]byte("private-delivery"))
		if err != nil || len(parts) != 1 {
			t.Fatal("binary TPDU", err)
		}
		mt, err := caller.MSC.MTForwardSM(t.Context(), mapkit.MTForwardSMRequest{
			SMRPDA: mapkit.SMRPDA{LMSI: r.LMSI}, DestinationIMSI: r.IMSI,
			SMRPOA: mapkit.SMRPOA{ServiceCentre: mapkit.Some(mapkit.Address{Digits: p.ServiceCentreAddress})}, TPDU: parts[0],
		})
		if err != nil || mt != (mapkit.ForwardSMResult{}) {
			t.Fatal("expected ACK", err)
		}
		synctest.Wait()
		w := send(api, "GET", events, "", "")
		check(t, w, 200)
		var page sim.Page
		read(t, w, &page)
		if len(page.Events) != 3 || page.Events[0].BindingID != p.HLR || page.Events[1].BindingID != fixture.ServingNode ||
			page.Events[1].AddressForm != "lmsi" || page.Events[1].InboundID != page.Events[2].InboundID ||
			page.Events[2].Outcome != "accepted" || strings.Contains(w.Body.String(), "private-delivery") ||
			strings.Contains(w.Body.String(), fixture.LMSI) {
			t.Fatal("incomplete or unredacted history")
		}
	})
}

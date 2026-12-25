// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Readiness POST and policy validation, confirmation shape and private IMSI tests.
// SPDX-AI-Date: 2026-12-19

package control_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/skill215/mapsim/internal/control"
	"github.com/skill215/mapsim/internal/sim"
)

func TestReadyREST(t *testing.T) {
	example := func(name string) string {
		b, err := os.ReadFile("../../examples/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	p, err := sim.ReadProfile(strings.NewReader(example("ready-profile")))
	if err != nil {
		t.Fatal(err)
	}
	body, policy := example("ready"), example("ready-rules")
	synctest.Test(t, func(t *testing.T) {
		e, err := sim.NewEngine(p)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Shutdown(context.Background())
		api := control.New(e)
		check(t, send(api, "PUT", rules, policy, ""), 200)
		check(t, send(api, "PUT", rules, example("report-rules"), ""), 422)
		check(t, send(api, "GET", root+"/nodes/availability/rules", "", ""), 404)
		for _, edit := range [][2]string{
			{"ms-Present", "present"}, {`"absent"`, `"wrong"`}, {"ready-for-sm", "sri-sm"},
			{`"subscriber":`, `"imsi":"present","subscriber":`},
			{`"subscriber":`, `"deliveryOutcome":"absentSubscriber","subscriber":`},
			{`"error":`, `"resultParameter":"empty","error":`},
		} {
			check(t, send(api, "PUT", rules, strings.Replace(policy, edit[0], edit[1], 1), ""), 422)
		}
		for _, edit := range [][2]string{
			{"availability", "query"}, {"vlr-a", "msc-a"}, {"hlr-a", "msc-a"}, {"ms-Present", ""}, {"ms-Present", "0"},
			{"case-01", "n-001010000000043"}, {"{", `{"deliveryOutcome":"absentSubscriber",`},
			{"{", `{"routeRef":"x",`}, {"{", `{"message":"x",`}, {"{", `{"serviceCentre":"sc-a",`},
		} {
			check(t, send(api, "POST", ops, strings.Replace(body, edit[0], edit[1], 1), "denied"), 422)
		}
		for _, edit := range [][2]string{
			{`"ms-Present"`, "0"}, {`"ms-Present"`, "null"}, {"{", `{"imsi":"001010000000042",`},
			{"{", `{"resultParameter":"empty",`}, {"{", `{"alertreason":"ms-Present",`},
		} {
			check(t, send(api, "POST", ops, strings.Replace(body, edit[0], edit[1], 1), "denied"), 400)
		}
		missing := strings.Replace(body, `"alertReason": "ms-Present"`, `"message": ""`, 1)
		check(t, send(api, "POST", ops, missing, "denied"), 422)
		check(t, send(api, "POST", ops, strings.Replace(body, "sub-a", "foreign", 1), "denied"), 404)
		if len(page(t, api, "").Events) != 0 {
			t.Fatal("denied request sent")
		}
		for _, tc := range []struct{ key, reason, sub, outcome, form string }{
			{"present", "ms-Present", "sub-a", "result", "absent"},
			{"recovered", "memoryAvailable", "sub-a", "result", "empty"},
			{"unknown", "ms-Present", "sub-b", "map_error", ""},
		} {
			q := strings.NewReplacer("ms-Present", tc.reason, "sub-a", tc.sub).Replace(body)
			path := submit(t, api, tc.key, q)
			synctest.Wait()
			op := getOp(t, api, path)
			if op.Outcome != tc.outcome || op.ResultParameter != tc.form || op.AlertReason != tc.reason || op.BindingID != "availability" || op.LocalService != "vlr-a" ||
				op.RemotePeer != "hlr-a" || op.Result != nil || op.LookupID != "" || (op.LocalError == 1) != (tc.sub == "sub-b") || submit(t, api, tc.key, q) != path {
				t.Fatal(op)
			}
			if strings.Contains(send(api, "GET", path, "", "").Body.String(), "001010") {
				t.Fatal("IMSI in result")
			}
		}
		check(t, send(api, "POST", ops, body, "recovered"), 409)
		rows := page(t, api, "").Events
		if len(rows) != 12 {
			t.Fatal(rows)
		}
		for _, ev := range rows {
			if ev.AlertReason == "" || ev.AddressForm != "imsi" || ev.Procedure != "ready-for-sm" || ev.InboundID != "" && (ev.RuleRevision != 2 || ev.BindingID != "hlr-a") {
				t.Fatal(ev)
			}
		}
		history := send(api, "GET", events, "", "").Body.String()
		for _, s := range []string{"001010", "999000", "sub-a", "sub-b", "routeRef"} {
			if strings.Contains(history, s) {
				t.Fatal("private material in history")
			}
		}
	})
}

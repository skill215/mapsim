// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: REST validation of explicit delivery outcomes, shared Gateway rules and safe report results.
// SPDX-AI-Date: 2026-12-19

package control_test

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/skill215/mapsim/internal/control"
	"github.com/skill215/mapsim/internal/sim"
)

func TestReportREST(t *testing.T) {
	example := func(name string) string {
		data, err := os.ReadFile("../../examples/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	p, err := sim.ReadProfile(strings.NewReader(example("report-profile")))
	if err != nil {
		t.Fatal(err)
	}
	body, pol, sri := example("report"), example("report-rules"), example("gmsc-sri")
	synctest.Test(t, func(t *testing.T) {
		e, err := sim.NewEngine(p)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Shutdown(context.Background())
		api := control.New(e)
		check(t, send(api, "PUT", rules, pol, ""), 200)
		for _, pair := range [][2]string{
			{"stored-a", "stored-other"}, {"absentSubscriber", "delivered"}, {`"store"`, `"known"`},
			{`"fixture":`, `"storedMSISDN":"stored-a","fixture":`},
		} {
			check(t, send(api, "PUT", rules, strings.Replace(pol, pair[0], pair[1], 1), ""), 422)
		}
		var req sim.Request
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"deliveryOutcome", "serviceCentre"} {
			missing := req
			if field == "deliveryOutcome" {
				missing.DeliveryOutcome = ""
			} else {
				missing.ServiceCentre = ""
			}
			data, err := json.Marshal(missing)
			if err != nil || strings.Contains(string(data), field) {
				t.Fatal("missing field test", field, err)
			}
			check(t, send(api, "POST", ops, string(data), "missing"), 422)
		}
		for _, pair := range [][2]string{
			{"query", "other"}, {"gmsc-a", "hlr-a"}, {"hlr-a", "msc-a"}, {"sc-a", "other"}, {"absentSubscriber", ""}, {"absentSubscriber", "unsupported"},
			{"{", `{"routeRef":"x",`}, {"{", `{"message":"test",`},
		} {
			mutated := strings.Replace(body, pair[0], pair[1], 1)
			if mutated == body {
				t.Fatal("missing mutation", pair[0])
			}
			check(t, send(api, "POST", ops, mutated, "denied"), 422)
		}
		for _, field := range []string{"msisdn", "storedMSISDN", "serviceCentreAddress", "failedSMServingNodes", "registeredSMServingNodes", "imsi"} {
			check(t, send(api, "POST", ops, strings.Replace(body, "{", `{"`+field+`":"x",`, 1), "raw"), 400)
		}
		check(t, send(api, "POST", ops, strings.Replace(body, `"absentSubscriber"`, "0", 1), "bad"), 400)
		for _, v := range []string{`{"deliveryOutcome":"successfulTransfer",`, `{"serviceCentre":"sc-a",`} {
			check(t, send(api, "POST", ops, strings.Replace(sri, "{", v, 1), "bad"), 422)
		}
		if len(page(t, api, "").Events) != 0 {
			t.Fatal("invalid input sent traffic")
		}
		for _, value := range []string{"memoryCapacityExceeded", "absentSubscriber", "successfulTransfer"} {
			b := strings.Replace(body, "absentSubscriber", value, 1)
			path := submit(t, api, value, b)
			synctest.Wait()
			op := getOp(t, api, path)
			if op.Outcome != "result" || op.DeliveryOutcome != value || op.Result != nil || op.LookupID != "" ||
				(op.StoredMSISDN == "stored-a") != (value == "absentSubscriber") || submit(t, api, value, b) != path {
				t.Fatal(op)
			}
		}
		check(t, send(api, "POST", ops, body, "successfulTransfer"), 409)
		lookup := submit(t, api, "sri", sri)
		synctest.Wait()
		if op := getOp(t, api, lookup); op.Result == nil || op.DeliveryOutcome != "" || op.StoredMSISDN != "" {
			t.Fatal(op)
		}
		rows := page(t, api, "").Events
		if len(rows) != 15 {
			t.Fatal("unexpected events", len(rows))
		}
		history := send(api, "GET", events, "", "")
		check(t, history, 200)
		if strings.Contains(history.Body.String(), "sub-a") || !strings.Contains(history.Body.String(), "stored-a") {
			t.Fatal("redaction")
		}
	})
}

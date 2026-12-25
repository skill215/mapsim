// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: REST acceptance of standalone MO and its controlled Memory service centre.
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

func TestMOREST(t *testing.T) {
	example := func(name string) string {
		data, err := os.ReadFile("../../examples/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	p, err := sim.ReadProfile(strings.NewReader(example("mo-profile")))
	if err != nil {
		t.Fatal(err)
	}
	body, policy := example("mo"), example("iwmsc-rules")
	const path = root + "/nodes/smsc-a/rules"
	synctest.Test(t, func(t *testing.T) {
		e, err := sim.NewEngine(p)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Shutdown(context.Background())
		api := control.New(e)
		check(t, send(api, "PUT", path, policy, ""), 200)
		check(t, send(api, "GET", rules, "", ""), 404)
		check(t, send(api, "PUT", path, strings.Replace(policy, "mo-forward-sm", "mt-forward-sm", 1), ""), 422)
		check(t, send(api, "PUT", path, strings.Replace(policy, "sub-a", "sub-b", 1), ""), 422)
		check(t, send(api, "PUT", path, strings.Replace(policy, `"result"`, `"map_error","error":"smDeliveryFailure","cause":"memoryCapacityExceeded"`, 1), ""), 422)
		for _, pair := range [][2]string{{"sub-a", "sub-b"}, {"msc-a", "hlr-a"}, {"submit-a", "missing"}, {"smsc-a", "msc-a"}, {"{", `{"routeRef":"x",`}} {
			check(t, send(api, "POST", ops, strings.Replace(body, pair[0], pair[1], 1), "denied"), 422)
		}
		for _, field := range []string{"imsi", "msisdn", "destination", "text", "tpdu"} {
			check(t, send(api, "POST", ops, strings.Replace(body, "{", `{"`+field+`":"x",`, 1), "raw"), 400)
		}
		if len(page(t, api, "").Events) != 0 {
			t.Fatal("invalid requests created events")
		}
		op := submit(t, api, "private-key", body)
		synctest.Wait()
		done := getOp(t, api, op)
		if done.Outcome != "result" || done.LocalService != "msc-a" || done.RemotePeer != "smsc-a" || done.BindingID != "serving" ||
			done.Result != nil || done.LookupID != "" || submit(t, api, "private-key", body) != op {
			t.Fatal("wrong MO", done)
		}
		check(t, send(api, "POST", ops, strings.Replace(body, "submit-a", "binary-a", 1), "private-key"), 409)
		rows := page(t, api, "").Events
		if len(rows) != 4 || rows[0].Kind != "invoke" || rows[1].Kind != "result" || rows[1].InboundID == "" {
			t.Fatal("unexpected MO history", rows)
		}
		var reply, terminal bool
		for _, ev := range rows {
			if ev.Procedure != "mo-forward-sm" || ev.TPDU != "sms-submit" || ev.AddressForm != "msisdn" {
				t.Fatal("wrong leg")
			}
			if ev.Kind == "reply" {
				reply = ev.Outcome == "accepted" && ev.InboundID == rows[1].InboundID
			}
			if ev.Kind == "completed" {
				terminal = ev.OperationID == done.ID && ev.Outcome == "result"
			}
		}
		if !reply || !terminal || strings.Contains(send(api, "GET", events, "", "").Body.String(), "private-submit") {
			t.Fatal("missing evidence or content exposed")
		}
	})
}

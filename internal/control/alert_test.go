// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Alert REST limits, idempotency and redacted history.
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

func TestAlertREST(t *testing.T) {
	example := func(name string) string {
		data, err := os.ReadFile("../../examples/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	p, err := sim.ReadProfile(strings.NewReader(example("alert-profile")))
	if err != nil {
		t.Fatal(err)
	}
	body, policy := example("alert"), example("alert-rules")
	const path = root + "/nodes/smsc-a/rules"
	synctest.Test(t, func(t *testing.T) {
		e, err := sim.NewEngine(p)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Shutdown(context.Background())
		api := control.New(e)
		check(t, send(api, "PUT", path, policy, ""), 200)
		check(t, send(api, "PUT", path, strings.Replace(policy, "alert-sc", "mo-forward-sm", 1), ""), 422)
		check(t, send(api, "GET", root+"/nodes/home/rules", "", ""), 404)
		for _, pair := range [][2]string{{"home", "serving"}, {"hlr-a", "msc-a"}, {"smsc-a", "hlr-a"}, {"alert-sc", "sri-sm"}, {"alert-sc", "mo-forward-sm"}, {"{", `{"routeRef":"x",`}, {"{", `{"message":"submit-a",`}} {
			check(t, send(api, "POST", ops, strings.Replace(body, pair[0], pair[1], 1), "denied"), 422)
		}
		for _, field := range []string{"imsi", "msisdn", "serviceCentreAddress", "tpdu", "alertReason"} {
			check(t, send(api, "POST", ops, strings.Replace(body, "{", `{"`+field+`":"x",`, 1), "raw"), 400)
		}
		if len(page(t, api, "").Events) != 0 {
			t.Fatal("rejected requests created events")
		}
		op := submit(t, api, "secret-key", body)
		synctest.Wait()
		done := getOp(t, api, op)
		if done.Outcome != "result" || done.LocalService != "hlr-a" || done.RemotePeer != "smsc-a" || done.BindingID != "home" ||
			done.Result != nil || done.LookupID != "" || submit(t, api, "secret-key", body) != op {
			t.Fatal(done)
		}
		check(t, send(api, "POST", ops, strings.Replace(body, "sub-a", "sub-b", 1), "secret-key"), 409)
		rows := page(t, api, "").Events
		if len(rows) != 4 || rows[0].Kind != "invoke" || rows[1].Kind != "result" || rows[1].InboundID == "" ||
			rows[1].BindingID != "smsc-a" || rows[1].RemotePeer != "hlr-a" {
			t.Fatal(rows)
		}
		history := send(api, "GET", root+"/events", "", "")
		check(t, history, 200)
		for _, secret := range []string{p.ServiceCentreAddress, p.Subscribers["sub-a"], "secret-key", "sub-a", "routeRef", "tpdu"} {
			if strings.Contains(history.Body.String(), secret) {
				t.Fatal("exposed data")
			}
		}
	})
}

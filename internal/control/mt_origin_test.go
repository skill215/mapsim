// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Explicit REST origination using published synthetic fixtures, idempotency and event redaction.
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

func TestMTOriginREST(t *testing.T) {
	example := func(name string) string {
		b, err := os.ReadFile("../../examples/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	p, err := sim.ReadProfile(strings.NewReader(example("gmsc-profile")))
	if err != nil {
		t.Fatal(err)
	}
	sri, mt := example("gmsc-sri"), example("gmsc-mt")
	hlr, msc := example("hlr-rules"), example("msc-rules")
	synctest.Test(t, func(t *testing.T) {
		e, err := sim.NewEngine(p)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Shutdown(context.Background())
		api := control.New(e)
		check(t, send(api, "PUT", rules, hlr, ""), 200)
		check(t, send(api, "PUT", root+"/nodes/msc-a/rules", msc, ""), 200)
		check(t, send(api, "POST", ops, mt, "bogus"), 422)
		lookup := submit(t, api, "lookup", sri)
		synctest.Wait()
		parent := getOp(t, api, lookup)
		if parent.Result == nil || parent.Result.MTBindingID != "deliver" || parent.Result.ExpiresAt == "" {
			t.Fatal("missing authorization")
		}
		check(t, send(api, "POST", ops, strings.Replace(sri, "{", `{"routeRef":"x",`, 1), "wrong"), 422)
		body := strings.Replace(mt, "replace-with-routeRef", parent.Result.RouteRef, 1)
		check(t, send(api, "POST", ops, strings.Replace(body, "delivery-a", "not-configured", 1), "unknown"), 422)
		path := submit(t, api, "mt", body)
		synctest.Wait()
		done := getOp(t, api, path)
		if done.Outcome != "result" || done.Result != nil || done.LookupID != parent.ID || path == lookup || done.BindingID != "deliver" || done.RemotePeer != "msc-a" {
			t.Fatal("wrong delivery", done)
		}
		if submit(t, api, "mt", body) != path {
			t.Fatal("new operation on retry")
		}
		check(t, send(api, "POST", ops, body, "reuse"), 422)
		check(t, send(api, "POST", ops, strings.Replace(body, "delivery-a", "binary-a", 1), "mt"), 409)
		w := send(api, "GET", events, "", "")
		check(t, w, 200)
		var page sim.Page
		read(t, w, &page)
		if len(page.Events) != 7 {
			t.Fatal("unexpected messages", len(page.Events))
		}
		var outbound int
		for _, ev := range page.Events {
			if ev.OperationID == done.ID {
				outbound++
				if ev.LookupID != parent.ID || ev.Procedure != "mt-forward-sm" || ev.BindingID != "deliver" {
					t.Fatal("broken trace", ev)
				}
			}
		}
		if outbound != 2 || strings.Contains(w.Body.String(), parent.Result.RouteRef) || strings.Contains(w.Body.String(), "private-delivery") {
			t.Fatal("events or privacy")
		}
	})
}

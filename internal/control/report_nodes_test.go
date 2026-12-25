// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Report list JSON boundaries, rule isolation, order and redaction through REST.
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

func TestReportNodesREST(t *testing.T) {
	example := func(name string) string {
		b, err := os.ReadFile("../../examples/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	q, plain, policy := example("report-nodes"), example("report"), example("report-nodes-rules")
	with := func(src, raw string) string { return strings.Replace(src, "{", `{"failedSMServingNodes":`+raw+",", 1) }
	for _, name := range []string{"report", "report-nodes"} {
		p, err := sim.ReadProfile(strings.NewReader(example(name + "-profile")))
		if err != nil {
			t.Fatal(err)
		}
		synctest.Test(t, func(t *testing.T) {
			e, err := sim.NewEngine(p)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Shutdown(context.Background())
			api := control.New(e)
			if name == "report" {
				check(t, send(api, "POST", ops, q, "disabled"), 422)
				check(t, send(api, "PUT", rules, policy, ""), 422)
				if len(page(t, api, "").Events) != 0 {
					t.Fatal("default changed")
				}
				return
			}
			check(t, send(api, "PUT", rules, policy, ""), 200)
			for _, raw := range []string{`[]`, `null`, `{}`, `[""]`, `[null]`, `["a","b","c","d","e","f"]`, `[{"number":"123"}]`} {
				check(t, send(api, "POST", ops, with(plain, raw), "key"), 400)
				rule := `{"rules":[{"id":"r","match":{"procedure":"report-sm-delivery-status","failedSMServingNodes":["node-0"]},"action":{"kind":"result","registeredSMServingNodes":` + raw + `}}]}`
				check(t, send(api, "PUT", rules, rule, ""), 400)
			}
			for _, bad := range []string{
				with(plain, `["node-0","node-0"]`), with(plain, `["99900010"]`), with(plain, `["mme-2.lab.invalid"]`),
				with(example("gmsc-sri"), `["node-0"]`), strings.Replace(q, "absentSubscriber", "successfulTransfer", 1),
				strings.Replace(q, "case-01", "case-99900010", 1), strings.Replace(q, "case-01", "case-LAB.INVALID", 1),
			} {
				check(t, send(api, "POST", ops, bad, "key"), 422)
			}
			for _, bad := range []string{
				strings.Replace(policy, "node-5", "node-0", 1),
				strings.Replace(policy, "node-6", "unknown", 1),
				strings.Replace(policy, `"fixture":`, `"registeredSMServingNodes":["node-5"],"fixture":`, 1),
				strings.Replace(policy, `"procedure":`, `"failedSMServingNodes":["node-0"],"procedure":`, 1),
			} {
				check(t, send(api, "PUT", rules, bad, ""), 422)
			}
			if len(page(t, api, "").Events) != 0 {
				t.Fatal("invalid input sent")
			}
			path := submit(t, api, "key", q)
			synctest.Wait()
			done := getOp(t, api, path)
			if done.Outcome != "result" || done.StoredMSISDN != "stored-a" || done.FailedSMServingNodes != (sim.NodeList{"node-0", "node-1", "node-2", "node-3", "node-4"}) ||
				done.RegisteredSMServingNodes != (sim.NodeList{"node-5", "node-6", "node-7", "node-8", "node-9"}) || done.Result != nil || submit(t, api, "key", q) != path {
				t.Fatal(done)
			}
			var req sim.Request
			if err = json.Unmarshal([]byte(q), &req); err != nil {
				t.Fatal(err)
			}
			f := &req.FailedSMServingNodes
			f[0], f[1] = f[1], f[0]
			b, _ := json.Marshal(req)
			check(t, send(api, "POST", ops, string(b), "key"), 409)
			rows := page(t, api, "").Events
			if len(rows) != 4 {
				t.Fatal(rows)
			}
			for _, ev := range rows {
				if ev.FailedSMServingNodes != done.FailedSMServingNodes || ev.Kind != "invoke" && ev.RegisteredSMServingNodes != done.RegisteredSMServingNodes {
					t.Fatal(ev)
				}
			}
			ordinary := submit(t, api, "plain", plain)
			synctest.Wait()
			if op := getOp(t, api, ordinary); op.Outcome != "result" || op.StoredMSISDN != "stored-a" {
				t.Fatal(op)
			}
			for _, url := range []string{events, rules, path, ordinary} {
				resp := send(api, "GET", url, "", "")
				check(t, resp, 200)
				body := resp.Body.String()
				if strings.Contains(body, "9990001") || strings.Contains(body, "lab.invalid") || url == ordinary && strings.Contains(body, "SMServingNodes") {
					t.Fatal("unexpected disclosure", url)
				}
			}
		})
	}
}

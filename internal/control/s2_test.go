// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Typed direct lookups and explicit lab MO.
// SPDX-AI-Date: 2026-12-21

package control_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapsim/internal/sim"
)

func TestS2MemoryREST(t *testing.T) {
	data, err := os.ReadFile("../../examples/m6-profile.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := sim.ReadProfile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	const (
		y = "send-imsi-v2"
		s = "phase1-sri-sm"
	)
	for _, r := range []struct {
		name, query, want string
		present           bool
	}{
		{"Npresent", "", "", true}, {"Nomit", "", "", false}, {"Nytimeout", y, "timeout", false}, {"Nstimeout", s, "timeout", false}, {"Nyok", y, "result", false}, {"Nsok", s, "result", false},
		{"Ypresent", "", "", true}, {"Yok", y, "result", false}, {"Yerr", y, "map_error", false}, {"Yn", "", "", false},
		{"Slowerpresent", "", "", true}, {"Sok", s, "result", false}, {"Serr", s, "map_error", false}, {"Smismatch", s, "result", false}, {"Sy", y, "result", false},
	} {
		t.Run(r.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h, _ := setup(t, func(q *sim.Profile) { *q = p })
				body := func(q any) string {
					raw, err := json.Marshal(q)
					if err != nil {
						t.Fatal(err)
					}
					return string(raw)
				}
				put := func(id string, m sim.Match, a sim.Action) {
					check(t, send(h, "PUT", root+"/nodes/"+id+"/rules", policy(body(sim.Rule{ID: "decision", Match: m, Action: a})), ""), 200)
				}
				mo := sim.Request{CorrelationID: "case-01", Procedure: "mo-forward-sm", Source: "msc-a", Target: "smsc-a", BindingID: "serving", Message: "submit-a", TimeoutMS: 3000, Subscriber: "sub-a"}
				state := "present"
				if !r.present {
					mo.LabOrigin = "lab-a"
					check(t, send(h, "POST", ops, body(mo), "both"), 422)
					mo.Subscriber = ""
					state = "omitted"
				}
				put("smsc-a", sim.Match{Procedure: mo.Procedure, IMSI: state}, sim.Action{Kind: "result", DelayMS: 500})
				path := submit(t, h, "mo", body(mo))
				synctest.Wait()
				if r.query != "" {
					a := sim.Action{Kind: r.want}
					switch r.want {
					case "result":
						a.Fixture = "route-s"
						if r.query == y {
							a.Fixture = "route-y"
						}
						if r.name == "Smismatch" {
							a.Fixture = "route-other"
						}
						a.DelayMS = 10
					case "map_error":
						a.Error = "unknownSubscriber"
					case "timeout":
						a.Kind = "silence"
					}
					put("hlr-a", sim.Match{Procedure: r.query, Subscriber: "sub-a"}, a)
					q := sim.Request{CorrelationID: "case-01", Procedure: r.query, Source: "smsc-a", Target: "hlr-a", Subscriber: "sub-a", BindingID: "queries", TimeoutMS: 100}
					link := submit(t, h, "lookup", body(q))
					synctest.Wait()
					time.Sleep(150 * time.Millisecond)
					synctest.Wait()
					o := getOp(t, h, link)
					if o.IMSIPresent != (r.want == "result") || o.Outcome != r.want || !o.BeginEnqueued || o.LookupFixture != a.Fixture || o.MapError != a.Error || o.MapError != "" && o.LocalError != 1 || getOp(t, h, path).State == "completed" {
						t.Fatal(o)
					}
				}
				time.Sleep(time.Second)
				synctest.Wait()
				if o := getOp(t, h, path); o.Outcome != "result" || o.LocalService != "msc-a" || !o.BeginEnqueued {
					t.Fatal(o)
				}
				var hits, lookups int
				for _, v := range page(t, h, "").Events {
					if v.Direction == "inbound" && v.RuleID == "decision" {
						if v.Procedure == mo.Procedure && v.IMSIState == state {
							hits++
						} else if v.Procedure == r.query {
							lookups++
						}
					}
				}
				if hits != 1 || lookups != map[bool]int{true: 1}[r.query != ""] {
					t.Fatal(hits, lookups)
				}
			})
		})
	}
}

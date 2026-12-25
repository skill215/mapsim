// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Typed direct lookups and explicit lab MO.
// SPDX-AI-Date: 2026-12-21

//go:build mapkit_sctp

package sim

import (
	"bytes"
	"net/netip"
	"os"
	"testing"
	"time"
)

func m6Profile(t *testing.T) Profile {
	data, err := os.ReadFile("../../examples/m6-profile.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := ReadProfile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLookupPaths(t *testing.T) {
	p := m6Profile(t)
	for _, scope := range []string{"strict", "smsc", "hlr-cs"} {
		f := labIPSP(t, scope, "ipsp-m6.json")
		s, err := readIPSP(p, asJSON(t, f))
		if err != nil {
			t.Fatal(err)
		}
		if !s.services["home"].lookup.gateway() || s.services["retrieval"].lookup.gateway() {
			t.Fatal("permissions")
		}
		f.Bindings[2].Lookup.Shared = true
		if _, err = readIPSP(p, asJSON(t, f)); err == nil {
			t.Fatal("invalid sharing")
		}
	}
}

func TestSplitLookupExample(t *testing.T) {
	p := m6Profile(t)
	f := labIPSP(t, "hlr-cs", "ipsp-m6-split.json")
	s, err := readIPSP(p, asJSON(t, f))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.config.Bindings) != 4 || s.services["home"].lookup.gateway() || !s.services["home"].lookup.allows(phase1) ||
		!s.services["gateway"].lookup.gateway() || s.services["gateway"].lookup.allows(phase1) {
		t.Fatal("split SRI privileges")
	}
	phase, gateway := s.config.Bindings[0], s.config.Bindings[3]
	if phase.Inbound.Called != gateway.Inbound.Called || phase.Inbound.Calling == gateway.Inbound.Calling ||
		phase.Outbound.Called == gateway.Outbound.Called || len(phase.Receive) != 0 || len(gateway.Receive) != 1 {
		t.Fatal("version-specific routes")
	}
}

func TestLookupGrants(t *testing.T) {
	p := m6Profile(t)
	for name, mutate := range map[string]func(*ipspFile){
		"missing-v3":      func(f *ipspFile) { f.Bindings[0].Lookup.V3 = false },
		"missing-phase1":  func(f *ipspFile) { f.Bindings[0].Lookup.Phase1 = false },
		"missing-consent": func(f *ipspFile) { f.Bindings[0].Lookup.Shared = false },
		"wrong-role":      func(f *ipspFile) { f.Bindings[1].Lookup.SendIMSI = true },
		"lab-without-mo":  func(f *ipspFile) { f.Bindings[0].Lab = true },
		"mixed-ssn":       func(f *ipspFile) { f.Bindings[2].Lookup.Phase1 = true },
		"k12-without-v3":  func(f *ipspFile) { f.Bindings[2].Policy = "optional" },
	} {
		t.Run(name, func(t *testing.T) {
			f := labIPSP(t, "hlr-cs", "ipsp-m6.json")
			mutate(&f)
			if _, err := readIPSP(p, asJSON(t, f)); err == nil {
				t.Fatal("invalid permission combination")
			}
		})
	}
	f := labIPSP(t, "hlr-cs", "ipsp-m6.json")
	p.MO.LabOrigins = nil
	if _, err := readIPSP(p, asJSON(t, f)); err == nil {
		t.Fatal("lab sender with no fixture")
	}
	f.Bindings[1].Lab = false
	station, err := readIPSP(p, asJSON(t, f))
	if err != nil || station.interop["serving"].AllowLabMOWithoutIMSI {
		t.Fatal("ordinary sender gained lab rights", err)
	}
}

func TestSIGTRANGuestLookup(t *testing.T) {
	guestOnly(t)
	t.Run("BER", TestLabBudget)
	for i, scope := range []string{"strict", "smsc"} {
		t.Run(scope, func(t *testing.T) {
			p := m6Profile(t)
			longMO(&p)
			p.MO.LabOrigins["lab-long"] = "long-origin"
			f := labIPSP(t, scope, "ipsp-m6.json")
			f.Local = netip.AddrPortFrom(f.Local.Addr(), uint16(4310+i))
			if i == 1 {
				v := labIPSP(t, scope, "ipsp-mo.json").Bindings[0]
				v.ID = "gateway"
				v.In.Calling.GT.Digits = "99910008"
				v.Out.Called.GT.Digits = "99910008"
				f.Bindings = append(f.Bindings, v)
				f.Bindings[0].Lookup.Shared = false
				f.Bindings[0].Lookup.V3 = false
				f.Bindings[0].Policy = "legacy"
			}
			mt := labIPSP(t, scope, "ipsp-mo.json").Bindings[1]
			mt.ID = "deliver"
			mt.OriginateMO = false
			mt.In.Calling.GT.Digits = "99910009"
			mt.Out.Called.GT.Digits = "99910009"
			f.Bindings = append(f.Bindings, mt)
			gateway := "home"
			if i == 1 {
				gateway = "gateway"
			}
			g := f
			g.LocalNode = "station-b"
			g.Mode = "dial"
			g.Local, g.Remote = f.Remote, f.Local
			g.Up, g.Active = "remote", "remote"
			g.Bindings = append([]ipspBinding(nil), f.Bindings...)
			for j, b := range g.Bindings {
				b.In, b.Out = b.Out, b.In
				b.LocalService, b.RemotePeer = b.RemotePeer, b.LocalService
				b.Role = "smsc"
				if b.ID == "deliver" {
					b.OriginateMT = true
					b.ReceiveMT = false
				}
				if b.OriginateMO {
					b.Role = "iwmsc"
					b.ReceiveMO = true
					b.ReceiveMT = false
					b.OriginateMO = false
					b.Lab = false
				}
				g.Bindings[j] = b
			}
			remote := p.clone()
			remote.MT = gmscProfile(t).MT
			remote.MT.LookupBinding = gateway
			delete(remote.MT.Targets, "route-gw")
			remote.MO.BindingID = ""
			remote.MO.MSC = ""
			remote.MO.LabOrigins = nil
			remote.MO.MemoryLookups = false
			remote.MO.Receivers = map[string]MOReceiver{"serving": {RemotePeer: "msc-a", IMSI: "optional"}}
			open := func(p Profile, f ipspFile) *Engine {
				e, err := newIPSPEngine(p, asJSON(t, f), true)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { shutdownNow(e) })
				return e
			}
			var a, b *Engine
			if i == 1 {
				f.Mode, g.Mode = g.Mode, f.Mode
				f.Local, g.Local = g.Local, f.Local
				f.Remote, g.Remote = g.Remote, f.Remote
				b = open(remote, g)
				waitBound(t, b)
				a = open(p, f)
			} else {
				a = open(p, f)
				waitBound(t, a)
				b = open(remote, g)
			}
			for _, e := range []*Engine{a, b} {
				eventually(t, "IPSP ready", func() bool {
					l := e.Link()
					if !l.Ready {
						return false
					}
					for _, s := range l.SIGTRAN.IPSP.Bindings {
						if s.Discards == nil || !s.Eligible || s.Instance != l.SIGTRAN.Generation {
							return false
						}
					}
					return true
				})
			}
			rules := func(e *Engine, id string, r Rule) {
				if _, _, err := e.ReplaceRules(id, "", []Rule{r}); err != nil {
					t.Fatal(id, err)
				}
			}
			large := moSubmission()
			large.Subscriber = "long-origin"
			large.Message = "large"
			if _, err := a.Submit("oversize", large); err != ErrMOSize {
				t.Fatal("ordinary preflight", err)
			}
			large.Subscriber = ""
			large.LabOrigin = "lab-long"
			rules(b, "serving", Rule{ID: "long", Match: Match{Procedure: moProcedure, IMSI: "omitted", Subscriber: "long-origin"}, Action: Action{Kind: "result"}})
			guestCall(t, a, "large", large, "result")
			rules(b, "serving", moRule(Action{Kind: "result", DelayMS: 3000}))
			q := moSubmission()
			q.Subscriber = ""
			q.LabOrigin = "lab-a"
			q.TimeoutMS = 20000
			mo, err := a.Submit("mo", q)
			if err != nil || !mo.BeginEnqueued {
				t.Fatal(err)
			}
			eventually(t, "omitted MO", func() bool {
				page, _ := b.Events("", 20)
				for _, v := range page.Events {
					if v.IMSIState == "omitted" && v.RuleID == "accept-mo" {
						return true
					}
				}
				return false
			})
			done := func(e *Engine, id, want string) {
				eventually(t, want, func() bool {
					o, _ := e.Operation(id)
					if o.State != "completed" {
						return false
					}
					if o.Outcome != want {
						t.Fatal(o)
					}
					return true
				})
			}
			rules(a, gateway, Rule{ID: "gateway", Match: Match{Procedure: procedure, Subscriber: "sub-a"}, Action: Action{Kind: "result", Fixture: "route-a"}})
			rules(a, "deliver", mtRule(Action{Kind: "result"}))
			sri := guestCall(t, b, "gateway", Request{Procedure: procedure, BindingID: gateway, Source: p.GMSC, Target: p.HLR, Subscriber: "sub-a", TimeoutMS: 5000, CorrelationID: "routing"}, "result")
			if sri.Result == nil {
				t.Fatal("no route")
			}
			guestCall(t, b, "delivery", Request{Procedure: mtProcedure, BindingID: "deliver", Source: p.GMSC, Target: "msc-a", Subscriber: "sub-a", TimeoutMS: 5000, CorrelationID: "delivery", Message: "delivery-a", RouteRef: sri.Result.RouteRef}, "result")
			for _, row := range []struct{ id, n string }{{"retrieval", sendIMSI}, {"home", phase1}} {
				for j, act := range []Action{{Kind: "result", Fixture: "route-other", DelayMS: 10}, {Kind: "map_error", Error: unknownSubscriber}, {Kind: "silence"}, {Kind: "result", Fixture: "route-a", DelayMS: 2000}} {
					rules(a, row.id, Rule{ID: "respond", Match: Match{Procedure: row.n, Subscriber: "sub-a"}, Action: act})
					req := Request{Source: p.GMSC, Target: p.HLR, BindingID: row.id, Procedure: row.n, Subscriber: "sub-a", TimeoutMS: 5000, CorrelationID: "query"}
					if j == 2 {
						req.TimeoutMS = 250
					}
					op, err := b.Submit(row.n+act.Kind+act.Fixture, req)
					if err != nil || !op.BeginEnqueued {
						t.Fatal(err)
					}
					if j == 3 {
						time.Sleep(50 * time.Millisecond)
						if err = b.Cancel(op.ID); err != nil {
							t.Fatal(err)
						}
					}
					done(b, op.ID, []string{"result", "map_error", "timeout", "canceled"}[j])
					result, _ := b.Operation(op.ID)
					if result.Ownership != op.Ownership || j == 0 && (!result.IMSIPresent || row.n == phase1 && result.LookupFixture != "route-other") || j == 1 && (result.MapError != unknownSubscriber || result.LocalError != 1) {
						t.Fatal("lookup attribution", result)
					}
					if j == 0 {
						o, _ := a.Operation(mo.ID)
						if o.State == "completed" {
							t.Fatal("MO already completed")
						}
					}
				}
			}
			done(a, mo.ID, "result")
			for _, e := range []*Engine{a, b} {
				eventually(t, "drained", func() bool {
					for _, v := range e.Link().SIGTRAN.IPSP.Bindings {
						if v.Pending+v.Queued+v.Inbound+v.Dialogues != 0 {
							return false
						}
					}
					return true
				})
			}
			rules(a, "retrieval", Rule{ID: "disconnect", Match: Match{Procedure: sendIMSI, Subscriber: "sub-a"}, Action: Action{Kind: "result", Fixture: "route-y", DelayMS: 10000}})
			lost, err := b.Submit("disconnect", Request{Source: p.GMSC, Target: p.HLR, BindingID: "retrieval", Procedure: sendIMSI, Subscriber: "sub-a", TimeoutMS: 20000, CorrelationID: "loss"})
			if err != nil {
				t.Fatal(err)
			}
			eventually(t, "delayed lookup", func() bool {
				page, _ := a.Events("", 100)
				for _, ev := range page.Events {
					if ev.RuleID == "disconnect" {
						return true
					}
				}
				return false
			})
			shutdownNow(a)
			done(b, lost.ID, "transport_error")
			o, _ := b.Operation(lost.ID)
			if o.Ownership != lost.Ownership {
				t.Fatal("lost owner")
			}
		})
	}
}

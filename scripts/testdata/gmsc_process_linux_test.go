// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Controlled HLR, MSC and direct gateway verifying REST-originated MT over the same IPSP connection.
// SPDX-AI-Date: 2026-12-20

//go:build linux && mapkit_sctp

package sim

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

func (w *labWire) resolve(key, name string) (Operation, codec.TransactionID) {
	w.t.Helper()
	a, q := w.submit(0, key, 12000)
	r := w.p.Routes[name]
	w.respond(0, q, r.result())
	op := w.app.outcome(w.t, a.location, "result")
	target, enabled := w.p.MT.Targets[name]
	if op.Result == nil || op.Result.ServingNode != r.ServingNode || op.Result.MTBindingID != target.BindingID ||
		(op.Result.ExpiresAt != "") != enabled || op.Result.RouteRef == "" || op.BindingID != "query" {
		w.t.Fatal("wrong authorization", op.ID)
	}
	return op, q.OTID
}

func (w *labWire) deniedMT(q Request, code string) {
	w.t.Helper()
	r := w.app.request("POST", queries, "denied", q, "")
	var v struct{ Code string }
	r.check(w.t, 422, &v)
	if v.Code != code {
		w.t.Fatal("refusal", v.Code)
	}
}

// Each ordered wire read verifies the exact route and the next frame.
// A spurious MT from a refused POST or a retry fails the next assertion.
func (w *labWire) originate(i int, key, route string, lookup Operation, prior codec.TransactionID, ms int) (httpResult, codec.ForwardSMBegin) {
	t := w.t
	t.Helper()
	q := mtSubmission(lookup)
	q.TimeoutMS = ms
	if i == 2 {
		q.Message = "binary-a"
	}
	accepted := w.app.request("POST", queries, key, q, "")
	var op Operation
	accepted.check(t, 202, &op)
	if op.ID == lookup.ID || op.LookupID != lookup.ID || op.Ownership != w.status().Bindings[i].Ownership ||
		op.Instance != lookup.Instance || op.BindingGeneration == lookup.BindingGeneration {
		t.Fatal("unlinked MT", op)
	}
	if retry := w.app.request("POST", queries, key, q, ""); retry != accepted {
		t.Fatal("retry mismatch")
	}
	w.deniedMT(q, "invalid_route")
	begin, err := w.data(i).ForwardSMBegin()
	req, ok := begin.Request.(mapkit.MTForwardSMRequest)
	if err != nil || !ok || begin.OTID == prior || len(begin.OTID) != 4 || begin.InvokeID != 1 {
		t.Fatal("expected new MT Begin", err)
	}
	result := w.p.Routes[route].result()
	if req.SMRPOA.ServiceCentre != mapkit.Some(mapkit.Address{Digits: w.p.ServiceCentreAddress}) ||
		req.SMRPDA.LMSI != result.LMSI {
		t.Fatal("SC or LMSI mismatch")
	}
	if result.LMSI.Present() {
		if req.SMRPDA.IMSI.Present() || req.DestinationIMSI != result.IMSI {
			t.Fatal("lost MAP-OPEN destination")
		}
	} else if req.SMRPDA.IMSI != mapkit.Some(result.IMSI) || req.DestinationIMSI != "" {
		t.Fatal("wrong direct IMSI")
	}
	s, err := req.TPDU.Decode()
	if err != nil || s.Address.Value != "Lab" || i == 1 && s.Text != "private-delivery" ||
		i == 2 && string(s.Binary) != "\x00\x01\x02\xfe\xff" {
		t.Fatal("TPDU mismatch", err)
	}
	return accepted, begin
}

func (w *labWire) endMT(i int, q codec.ForwardSMBegin, r mapkit.ForwardSMReply) {
	w.write(w.path(i), codec.ForwardSMResponse{Procedure: mapkit.MTRelayV3, Kind: codec.End, Accept: true, DTID: q.OTID, InvokeID: q.InvokeID, Reply: r})
}

func (w *labWire) testGMSC(expiry bool) {
	t := w.t
	w.connect(1)
	st := w.status()
	if st.Bindings[0].OriginateMT || !st.Bindings[1].OriginateMT || !st.Bindings[2].OriginateMT {
		t.Fatal("wrong permissions")
	}
	failed, query := w.submit(0, "unknown", 12000)
	w.respond(0, query, mapkit.UnknownSubscriber{})
	if op := w.app.outcome(t, failed.location, "map_error"); op.Result != nil {
		t.Fatal("grant on SRI error")
	}
	unapproved, _ := w.resolve("smsf", "route-smsf")
	bad := mtSubmission(unapproved)
	bad.BindingID, bad.Target = "deliver", "msc-a"
	w.deniedMT(bad, "invalid_route")
	if expiry {
		short, _ := w.resolve("expires", "route-a")
		end, err := time.Parse(time.RFC3339Nano, short.Result.ExpiresAt)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Until(end) + time.Millisecond)
		w.deniedMT(mtSubmission(short), "invalid_route")
	}

	first, tid := w.resolve("direct", "route-a")
	bad = mtSubmission(first)
	bad.BindingID, bad.Target = "gateway", "ims-a"
	w.deniedMT(bad, "invalid_route")
	bad = mtSubmission(first)
	bad.Subscriber = "sub-b"
	w.deniedMT(bad, "invalid_route")
	ack := mapkit.ForwardSMResult{}
	a, mt := w.originate(1, "delivery", "route-a", first, tid, 12000)
	w.endMT(2, mt, ack)
	eventually(t, "wrong MT binding", func() bool { return w.status().Bindings[2].Rejections["owner"] == 1 })
	w.pending(a)
	w.endMT(1, mt, ack)
	if v := w.app.outcome(t, a.location, "result"); v.Result != nil || v.LookupID != first.ID {
		t.Fatal("wrong MT completion")
	}
	w.endMT(1, mt, ack)

	second, tid := w.resolve("local", "route-lmsi")
	bad = mtSubmission(second)
	bad.Message = "large"
	w.deniedMT(bad, "mt_too_large")
	if w.status().Bindings[1].Rejections["oversized"] != 0 {
		t.Fatal("oversized MT reached transport")
	}
	a, mt = w.originate(1, "local-mt", "route-lmsi", second, tid, 12000)
	w.endMT(1, mt, mapkit.ForwardSMError{Code: mapkit.SMDeliveryFailure, Parameter: mapkit.SMDeliveryFailureParam{Cause: mapkit.MemoryCapacityExceeded}})
	if v := w.app.outcome(t, a.location, "map_error"); v.LocalError != 32 || v.MapCause != "memoryCapacityExceeded" || v.MapError != "smDeliveryFailure" {
		t.Fatal("MAP failure", v)
	}

	gw, tid := w.resolve("ip", "route-gw")
	a, mt = w.originate(2, "ip-mt", "route-gw", gw, tid, 12000)
	w.endMT(2, mt, ack)
	w.app.outcome(t, a.location, "result")

	silent, tid := w.resolve("silent", "route-a")
	a, _ = w.originate(1, "timeout", "route-a", silent, tid, 800)
	w.app.outcome(t, a.location, "timeout")
	canceled, tid := w.resolve("cancel", "route-a")
	a, mt = w.originate(1, "canceled", "route-a", canceled, tid, 12000)
	w.app.request("POST", a.location+"/cancel", "", struct{}{}, "").check(t, 202, nil)
	w.app.outcome(t, a.location, "canceled")
	w.endMT(1, mt, ack)

	unused, _ := w.resolve("unused", "route-a")
	lost, tid := w.resolve("disconnect", "route-a")
	a, _ = w.originate(1, "lost", "route-a", lost, tid, 12000)
	w.retire()
	terminal := w.app.outcome(t, a.location, "transport_error")
	w.connect(2)
	w.deniedMT(mtSubmission(unused), "invalid_route")
	fresh, tid := w.resolve("new", "route-a")
	if fresh.Instance == unused.Instance || fresh.BindingGeneration == unused.BindingGeneration {
		t.Fatal("stale lookup path")
	}
	a, mt = w.originate(1, "fresh", "route-a", fresh, tid, 12000)
	w.endMT(1, mt, ack)
	if op := w.app.outcome(t, a.location, "result"); op.BindingGeneration == terminal.BindingGeneration {
		t.Fatal("stale MT path")
	}
	w.retire()

	events := w.app.events(t)
	lookups := map[string]bool{}
	pending := map[string]Event{}
	count := 0
	for _, ev := range events {
		if ev.Procedure == procedure && ev.Kind == "completed" && ev.Outcome == "result" {
			lookups[ev.OperationID] = true
		}
		if ev.Procedure != mtProcedure {
			continue
		}
		if !lookups[ev.LookupID] || ev.BindingGeneration != ev.Generation || ev.OperationID == ev.LookupID {
			t.Fatal("missing provenance", ev)
		}
		if ev.Kind == "invoke" {
			if _, dup := pending[ev.OperationID]; dup {
				t.Fatal("duplicate Begin")
			}
			pending[ev.OperationID] = ev
		} else if v, ok := pending[ev.OperationID]; ev.Kind == "completed" && ok && v.LookupID == ev.LookupID && v.Ownership == ev.Ownership {
			count++
			delete(pending, ev.OperationID)
			delete(lookups, ev.LookupID)
		} else {
			t.Fatal("unpaired event", ev)
		}
	}
	if count != 7 || len(pending) != 0 {
		t.Fatal("not exactly seven MT calls", count)
	}
	t.Log("7 MT Begins and terminal calls, direct MSC, LMSI, gateway, timeout, cancellation, loss and fresh generation")
	w.app.stop(t)
}

func TestSIGTRANGuestGMSC(t *testing.T) {
	guestOnly(t)
	for _, profile := range []string{"strict", "hlr-cs", "smsc"} {
		for _, mode := range []string{"listen", "dial"} {
			t.Run(profile+"/"+mode, func(t *testing.T) {
				f := labIPSP(t, profile, "ipsp-gmsc.json")
				if mode == "dial" {
					f.Local, f.Remote = f.Remote, f.Local
					f.Mode, f.Up, f.Active = mode, "remote", "remote"
				}
				p := gmscProfile(t)
				v := p.MT.Messages["delivery-a"]
				v.Originator, v.Text = "LONGADDRESS", strings.Repeat("A", 160)
				p.MT.Messages["large"] = v
				expiry := profile == "hlr-cs" && mode == "listen"
				if expiry {
					p.MT.TTLMS = 3000
				}
				data, err := json.Marshal(p)
				path := filepath.Join(t.TempDir(), "profile")
				if err != nil || os.WriteFile(path, data, 0600) != nil {
					t.Fatal("profile", err)
				}
				w := labWire{t: t, p: p, f: f, profilePath: path}
				w.testGMSC(expiry)
			})
		}
	}
}

// Both ends are real mapsim processes. Only symmetric DATA scopes
// can be paired this way. The directional HLR/CS case needs labWire.
func TestSIGTRANGuestMTProcesses(t *testing.T) {
	guestOnly(t)
	for _, profile := range []string{"strict", "smsc"} {
		t.Run(profile, func(t *testing.T) {
			launch := func(endpoint, app, addr string, dial bool) *labProcess {
				f := labIPSP(t, profile, endpoint)
				if dial {
					f.Local, f.Remote = f.Remote, f.Local
					f.Mode, f.Up, f.Active = "dial", "remote", "remote"
				}
				path := filepath.Join(t.TempDir(), "endpoint")
				if err := os.WriteFile(path, asJSON(t, f), 0600); err != nil {
					t.Fatal(err)
				}
				return launchLab(t, addr, "/examples/"+app, path)
			}
			g := launch("ipsp-gmsc.json", "gmsc-profile.json", "127.0.0.1:18083", false)
			eventually(t, "GMSC listener", func() bool { return g.link(t).SIGTRAN.Bound })
			h := launch("ipsp-mt.json", "mt-profile.json", "127.0.0.1:18084", true)
			eventually(t, "both ready", func() bool { return g.link(t).Ready && h.link(t).Ready })
			client, server := g.link(t).SIGTRAN, h.link(t).SIGTRAN
			home, serving := server.IPSP.Bindings[0].Ownership, server.IPSP.Bindings[1].Ownership
			if home.Instance != server.Generation || serving.Instance != home.Instance || home.BindingGeneration == serving.BindingGeneration {
				t.Fatal("expected two bindings on one association")
			}
			initial := discoverLab(t, h)
			origin := discoverLab(t, g)
			if initial.BootID == origin.BootID || initial.BuildID != origin.BuildID || initial.Bindings[0].SRIPolicy != "optional" {
				t.Fatal("unexpected process identities or HLR policy")
			}
			owned := map[string]string{}
			for _, path := range []string{homeRules, servingRules} {
				snapshot := h.request("GET", path, "", nil, "")
				var view RuleSet
				snapshot.check(t, 200, &view)
				if snapshot.etag == "" || len(view.Rules) != 0 {
					t.Fatal("expected empty initial policy")
				}
				owned[path] = snapshot.etag
			}
			replace := func(path string, rules ...Rule) {
				result := h.request("PUT", path, "", policyBody(rules...), owned[path])
				result.check(t, 200, nil)
				if result.etag == "" || result.etag == owned[path] {
					t.Fatal("missing owned revision")
				}
				owned[path] = result.etag
			}
			submit := func(key string, q Request, want string) Operation {
				target := Requirement{"home", "hlr", "inbound", procedure}
				if q.Procedure == mtProcedure {
					target = Requirement{"serving", "msc", "inbound", mtProcedure}
				}
				labGuard(t, h, discoverLab(t, h), target)
				c := discoverLab(t, g)
				tag := labGuard(t, g, c, Requirement{q.BindingID, "smsc", "outbound", q.Procedure})
				r := g.request("POST", guardedPath, key, q, tag)
				r.check(t, 202, nil)
				labResolve(t, g, key, c, q, r)
				return g.outcome(t, r.location, want)
			}
			q := sriRequest(gmscProfile(t))
			q.BindingID = "query"
			for i, fixture := range []string{"route-a", "route-lmsi"} {
				r := goodRule(0)
				r.Action.Fixture = fixture
				action, form := Action{Kind: "result"}, "imsi"
				if i == 1 {
					action = Action{Kind: "map_error", Error: "smDeliveryFailure", Cause: "memoryCapacityExceeded"}
					form = "lmsi"
				}
				replace(homeRules, r)
				replace(servingRules, mtRule(action))
				lookup := submit("sri-"+fixture, q, "result")
				if lookup.Result == nil || lookup.Result.MTBindingID != "deliver" || lookup.Ownership != client.IPSP.Bindings[0].Ownership {
					t.Fatal("wrong lookup")
				}
				mt := submit("mt-"+fixture, mtSubmission(lookup), action.Kind)
				if mt.LookupID != lookup.ID || mt.ID == lookup.ID || mt.Instance != lookup.Instance ||
					mt.Ownership != client.IPSP.Bindings[1].Ownership || mt.MapCause != action.Cause || i == 1 && mt.LocalError != 32 {
					t.Fatal("delivery mismatch")
				}
				var rows []Event
				eventually(t, "both decisions and reply", func() bool {
					rows = h.events(t)
					return len(rows) >= 3*(i+1)
				})
				sri, decision, reply := rows[3*i], rows[3*i+1], rows[3*i+2]
				if sri.Ownership != home || sri.Kind != "result" || decision.Ownership != serving || decision.Kind != action.Kind ||
					decision.AddressForm != form || decision.MapCause != mt.MapCause || reply.Ownership != serving ||
					reply.Kind != "reply" || reply.Outcome != "accepted" || reply.InboundID != decision.InboundID {
					t.Fatal("wrong responder evidence")
				}
			}
			failure := Rule{ID: "missing", Match: Match{Procedure: procedure}, Action: Action{Kind: "map_error", Error: unknownSubscriber}}
			replace(homeRules, failure)
			if op := submit("missing", q, "map_error"); op.Result != nil || op.MapError != unknownSubscriber {
				t.Fatal("unexpected grant on failure")
			}
			if len(g.events(t)) != 10 || len(h.events(t)) != 7 ||
				g.link(t).SIGTRAN.Generation != client.Generation || h.link(t).SIGTRAN.Generation != server.Generation {
				t.Fatal("unexpected exchange or changed association")
			}
			for _, path := range []string{servingRules, homeRules} {
				replace(path)
				var restored RuleSet
				h.request("GET", path, "", nil, "").check(t, 200, &restored)
				if len(restored.Rules) != 0 {
					t.Fatal("failed to restore policy")
				}
			}
			t.Log("two mapsim processes, guarded delivery, one association, IMSI ACK, LMSI error 32 and failed SRI without MT, both policies restored")
		})
	}
}

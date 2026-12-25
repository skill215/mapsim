// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: CLI, HTTP and independent raw SCTP counterpart for shared IPSP and SRI verification.
// SPDX-AI-Date: 2026-12-19

//go:build linux && mapkit_sctp

package sim

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	m3ua "github.com/gomaja/go-m3ua"
	"github.com/gomaja/go-m3ua/messages"
	"github.com/gomaja/go-m3ua/messages/params"
	"github.com/gomaja/go-sctp"
	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
	"github.com/skill215/mapkit/sigtran"
)

// Added only to the guest test binary via the Go test overlay.
// The controller is the complementary raw SCTP endpoint. It never
// constructs the reverse association through the adapter under test.
type labWire struct {
	profilePath string
	t           *testing.T
	app         *labProcess
	f           ipspFile
	conn        *sctp.Conn
	p           Profile
}

func (w *labWire) connect(round int) {
	t := w.t
	cfg := sctp.Config{}
	lo := &sctp.Addr{IPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	addr := &sctp.Addr{IPs: lo.IPs, Port: 2906}
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var ln *sctp.Listener
	var err error
	if w.f.Mode == "dial" {
		ln, err = cfg.Listen("sctp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		if err = ln.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
	}
	if round == 1 {
		path := filepath.Join(t.TempDir(), "endpoint")
		if err = os.WriteFile(path, asJSON(t, w.f), 0600); err != nil {
			t.Fatal(err)
		}
		w.app = launchLab(t, "127.0.0.1:18083", w.profilePath, path)
	} else {
		w.app.request("POST", reopen, "", struct{}{}, "").check(t, 202, nil)
	}
	if ln != nil {
		w.conn, err = ln.AcceptSCTP()
	} else {
		eventually(t, "bound", func() bool { return w.app.link(t).SIGTRAN.Bound })
		w.conn, err = cfg.Dial(ctx, "sctp4", lo, addr)
	}
	if err != nil {
		t.Fatal(err)
	}
	conn := w.conn
	t.Cleanup(func() { _ = conn.Close() })
	if err = conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if w.f.Up == "local" {
		if _, ok := w.read(0).(*messages.AspUp); !ok {
			t.Fatal("expected ASPUP")
		}
		w.control(messages.NewAspUpAck(nil, nil))
	} else {
		w.control(messages.NewAspUp(nil, nil))
		if _, ok := w.read(0).(*messages.AspUpAck); !ok {
			t.Fatal("expected ASPUP ACK")
		}
	}
	tm, rc := params.NewTrafficModeType(params.TrafficModeLoadshare), params.NewRoutingContext(*w.f.Activation)
	if w.f.Active == "local" {
		m, ok := w.read(0).(*messages.AspActive)
		if !ok || m.RoutingContext == nil || !slices.Equal(m.RoutingContext.RoutingContexts(), []uint32{*w.f.Activation}) ||
			m.TrafficModeType == nil || m.TrafficModeType.TrafficModeType() != params.TrafficModeLoadshare {
			t.Fatal("wrong ASPAC", m)
		}
		w.control(messages.NewAspActiveAck(tm, rc, nil))
	} else {
		w.control(messages.NewAspActive(tm, rc, nil))
		m, ok := w.read(0).(*messages.AspActiveAck)
		if !ok || m.RoutingContext == nil || !slices.Equal(m.RoutingContext.RoutingContexts(), []uint32{*w.f.Activation}) {
			t.Fatal("wrong ASPAC ACK", m)
		}
	}
	eventually(t, "IPSP ready", func() bool { return w.app.link(t).Ready })
	st := w.app.link(t).SIGTRAN
	if st.IPSP == nil || !st.IPSP.DataReady || st.IPSP.InboundStreams < 2 || st.IPSP.OutboundStreams < 2 || !st.SCTP || !st.AS || st.Generation == 0 ||
		st.IPSP.Inbound.scope() != w.f.In.scope() || st.IPSP.Outbound.scope() != w.f.Out.scope() ||
		st.IPSP.ActivationRC != *w.f.Activation || len(st.IPSP.Bindings) != len(w.f.Bindings) {
		t.Fatal("association", st)
	}
	seen := map[uint64]bool{}
	for i, b := range st.IPSP.Bindings {
		if !b.Eligible || b.Instance != st.Generation || b.BindingID != w.f.Bindings[i].ID ||
			b.BindingGeneration == 0 || seen[b.BindingGeneration] || b.MaxPending != 8 || b.MaxInbound != 8 || b.Depth != 8 || b.InboundLimit == 0 || b.OutboundLimit == 0 {
			t.Fatal("binding", b)
		}
		seen[b.BindingGeneration] = true
	}
}

func (w *labWire) send(stream uint16, b []byte) {
	w.t.Helper()
	n, err := w.conn.SendMsg(b, sctp.SendOptions{Info: &sctp.SndInfo{Stream: stream, PPID: m3ua.M3UAPPID}})
	if err != nil || n != len(b) {
		w.t.Fatal("send", n, err)
	}
}

func (w *labWire) control(m messages.M3UA) {
	b, err := messages.MarshalBinary(m)
	if err != nil {
		w.t.Fatal(err)
	}
	w.send(0, b)
}

func (w *labWire) read(stream uint16) messages.M3UA {
	w.t.Helper()
	for {
		b, info, err := w.conn.ReadMsg(65536)
		if err != nil || info.PPID != m3ua.M3UAPPID {
			w.t.Fatal("read", err)
		}
		m, err := messages.Parse(b)
		if err != nil {
			w.t.Fatal(err)
		}
		if _, ok := m.(*messages.Notify); ok && info.Stream == 0 {
			continue
		}
		if info.Stream != stream {
			w.t.Fatalf("unexpected %T on stream %d", m, info.Stream)
		}
		return m
	}
}

func (w *labWire) data(i int) codec.Envelope {
	w.t.Helper()
	m, ok := w.read(1).(*messages.Data)
	if !ok || m.NetworkAppearance == nil || m.NetworkAppearance.NetworkAppearance() != 8 ||
		(m.RoutingContext == nil) != (w.f.Out.RC == nil) || m.RoutingContext != nil && !slices.Equal(m.RoutingContext.RoutingContexts(), []uint32{*w.f.Out.RC}) {
		w.t.Fatal("wrong DATA scope", m)
	}
	buf, err := m.MarshalBinary()
	if err != nil {
		w.t.Fatal(err)
	}
	r, _, err := w.f.Bindings[i].Out.route(w.f.Out.scope())
	if err != nil {
		w.t.Fatal(err)
	}
	udt, err := r.ParseUDT(buf)
	if err != nil || !udt.ReturnOnError {
		w.t.Fatal("outbound route", i, err)
	}
	env, err := codec.ParseEnvelope(udt.Payload)
	if err != nil {
		w.t.Fatal(err)
	}
	return env
}

func (w *labWire) path(i int) sigtran.Route {
	r, _, err := w.f.Bindings[i].In.route(w.f.In.scope())
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

func (w *labWire) write(r sigtran.Route, frame interface{ Marshal() ([]byte, error) }) {
	w.t.Helper()
	payload, err := frame.Marshal()
	if err != nil {
		w.t.Fatal(err)
	}
	b, err := (sigtran.Data{Label: sigtran.Label{OPC: r.OPC, DPC: r.DPC, NI: r.NI}, Scope: r.Scope,
		Message: sigtran.UDT{Called: r.Called, Calling: r.Calling, Payload: payload}}).Marshal()
	if err != nil {
		w.t.Fatal(err)
	}
	w.send(1, b)
}

func (w *labWire) lookup(i int, tid string) codec.SRISMBegin {
	q := codec.SRISMBegin{OTID: codec.TransactionID(tid), InvokeID: -7, Request: w.p.request("sub-a")}
	w.write(w.path(i), q)
	return q
}

func (w *labWire) answer(i int, q codec.SRISMBegin, want mapkit.SRISMReply) {
	w.t.Helper()
	r, err := w.data(i).SRISMResponseWithProfile(mapkit.SRISMWithAbsentSubscriberSM)
	if err != nil || r.Kind != codec.End || !r.Accept || r.DTID != q.OTID || r.InvokeID != q.InvokeID || r.Reply != want {
		w.t.Fatal("SRI answer", i, err, r)
	}
}

func (w *labWire) rules(i int, a Action, status int) {
	w.t.Helper()
	v := Rule{ID: "rule", Match: Match{Procedure: procedure, Subscriber: "sub-a"}, Action: a}
	w.app.request("PUT", "/sim/v1/nodes/"+w.f.Bindings[i].ID+"/rules", "", policyBody(v), "").check(w.t, status, nil)
}

func (w *labWire) status() *IPSPStatus { return w.app.link(w.t).SIGTRAN.IPSP }

func (w *labWire) inbound() {
	t := w.t
	ok := Action{Kind: "result", Fixture: "route-a", DelayMS: 1200}
	unknown := Action{Kind: "map_error", Error: unknownSubscriber}
	absent := Action{Kind: "map_error", Error: absentSubscriber}
	w.rules(0, ok, 200)
	w.rules(1, absent, 422)
	w.rules(5, absent, 422)
	w.rules(1, Action{Kind: "map_error", Error: absentSubscriber, Fixture: "route-a"}, 200)
	w.rules(2, unknown, 404)
	w.rules(5, unknown, 200)
	start := time.Now()
	a := w.lookup(0, "\x00a")
	w.write(w.path(0), a)
	b := w.lookup(1, "\x00a")
	imsi := mapkit.SRISMAbsentSubscriberSM{Parameter: mapkit.Some(mapkit.AbsentSubscriberSMParam{IMSI: w.p.Routes["route-a"].IMSI})}
	w.answer(1, b, imsi)
	w.rules(0, absent, 200)
	w.answer(0, a, w.p.Routes["route-a"].result())
	if time.Since(start) < 1200*time.Millisecond {
		t.Fatal("early reply")
	}
	w.answer(0, w.lookup(0, "b"), mapkit.SRISMAbsentSubscriberSM{})
	w.answer(5, w.lookup(5, "c"), mapkit.UnknownSubscriber{})
	w.rules(0, Action{Kind: "silence"}, 200)
	w.lookup(0, "d")
	eventually(t, "inbound silence", func() bool {
		items := w.app.events(t)
		return len(items) == 5 && items[4].Kind == "silence"
	})
	for _, ev := range w.app.events(t) {
		if ev.Direction != "inbound" || ev.InboundID == "" || ev.OperationID != "" || ev.Instance == 0 ||
			ev.BindingGeneration != ev.Generation || ev.RuleRevision < 2 || ev.BindingID == "" {
			t.Fatal("inbound attribution", ev)
		}
	}
	// Two driver errors have no association-level counter. Exact scope
	// and route mismatches are observed separately above the driver.
	for _, bad := range []uint32{params.ErrInvalidRoutingContext, params.ErrInvalidNetworkAppearance} {
		r := w.path(0)
		if bad == params.ErrInvalidRoutingContext {
			r.Scope.RoutingContext = mapkit.Some(uint32(91))
		} else {
			r.Scope.NetworkAppearance = mapkit.Some(uint32(0))
		}
		w.write(r, a)
		m, yes := w.read(0).(*messages.Error)
		if !yes || m.ErrorCode == nil || m.ErrorCode.ErrorCode() != bad {
			t.Fatal("expected driver refusal", bad, m)
		}
	}
	r := w.path(0)
	r.Called.SSN = 9
	w.write(r, a)
	w.write(w.path(2), a)
	if w.f.Profile != "strict" {
		r = w.path(0)
		r.Scope.RoutingContext = mapkit.Some(uint32(0))
		w.write(r, a)
		r = w.path(0)
		r.Scope = sigtran.Scope{}
		w.write(r, a)
	}
	eventually(t, "rejections", func() bool {
		st := w.status()
		return st.Rejections["party"] == 1 && st.Bindings[2].Rejections["procedure"] == 1 &&
			st.Bindings[0].Rejections["duplicate"] == 1 && (w.f.Profile == "strict" || st.Rejections["scope"] == 2)
	})
	if len(w.app.events(t)) != 5 {
		t.Fatal("rejected Begin reached application")
	}
}

func (w *labWire) submit(i int, key string, ms int) (httpResult, codec.SRISMBegin) {
	t := w.t
	b := w.f.Bindings[i]
	q := Request{BindingID: b.ID, Source: b.LocalService, Target: b.RemotePeer, Procedure: procedure, CorrelationID: key, Subscriber: "sub-a", TimeoutMS: ms}
	a := w.app.request("POST", queries, key, q, "")
	var op Operation
	a.check(t, 202, &op)
	if op.Ownership != w.status().Bindings[i].Ownership {
		t.Fatal("wrong Call.Binding", op)
	}
	msg, err := w.data(i).SRISMBegin()
	if err != nil || msg.Request != w.p.request("sub-a") {
		t.Fatal("wrong Begin", err)
	}
	retry := w.app.request("POST", queries, key, q, "")
	retry.check(t, 202, nil)
	if retry.body != a.body || retry.location != a.location {
		t.Fatal("not idempotent")
	}
	return a, msg
}

func (w *labWire) respond(i int, q codec.SRISMBegin, v mapkit.SRISMReply) {
	w.write(w.path(i), codec.SRISMResponse{Kind: codec.End, Accept: true, DTID: q.OTID, InvokeID: q.InvokeID, Reply: v})
}

func (w *labWire) pending(a httpResult) {
	var op Operation
	w.app.request("GET", a.location, "", nil, "").check(w.t, 200, &op)
	if op.State != "pending" {
		w.t.Fatal("premature completion", op)
	}
}

func (w *labWire) outbound() {
	t := w.t
	bad := Request{BindingID: "serving", Source: "gmsc-a", Target: "hlr-a", CorrelationID: "bad", Procedure: procedure, Subscriber: "sub-a", TimeoutMS: 1000}
	w.app.request("POST", queries, "bad", bad, "").check(t, 422, nil)
	bad.BindingID = "unconfigured"
	w.app.request("POST", queries, "bad", bad, "").check(t, 404, nil)
	a, qa := w.submit(3, "first", 12000)
	b, qb := w.submit(4, "second", 12000)
	absent := mapkit.SRISMAbsentSubscriberSM{}
	w.respond(4, qb, absent)
	w.respond(4, qa, mapkit.UnknownSubscriber{})
	eventually(t, "owner rejection", func() bool { return w.status().Bindings[4].Rejections["owner"] == 1 })
	w.pending(a)
	w.pending(b)
	w.respond(4, qb, mapkit.SRISMAbsentSubscriberSM{Parameter: mapkit.Some(mapkit.AbsentSubscriberSMParam{IMSI: w.p.Routes["route-a"].IMSI})})
	op := w.app.outcome(t, b.location, "map_error")
	if op.MapError != absentSubscriber || op.LocalError != 6 || !op.IMSIPresent || op.Result != nil {
		t.Fatal("required IMSI", op)
	}
	w.respond(3, qa, absent)
	op = w.app.outcome(t, a.location, "map_error")
	if op.MapError != absentSubscriber || op.LocalError != 6 || op.IMSIPresent {
		t.Fatal("optional IMSI", op)
	}
	a, qa = w.submit(3, "success", 12000)
	w.respond(3, qa, w.p.Routes["route-a"].result())
	op = w.app.outcome(t, a.location, "result")
	if op.Result == nil || op.Result.ServingNode != "msc-a" || op.Result.RouteRef == "" {
		t.Fatal(op)
	}
	a, _ = w.submit(3, "timeout", 850)
	w.app.outcome(t, a.location, "timeout")
	a, qa = w.submit(3, "cancel", 12000)
	w.app.request("POST", a.location+"/cancel", "", struct{}{}, "").check(t, 202, nil)
	w.app.outcome(t, a.location, "canceled")
	w.respond(3, qa, mapkit.UnknownSubscriber{})
}

func (w *labWire) retire() {
	t := w.t
	if err := w.conn.Abort(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "retirement", func() bool {
		s := w.app.link(t).SIGTRAN
		return s.Reopenable && s.Retired && !s.Ready && s.Pending+s.Dialogues+s.Inbound == 0
	})
	for _, b := range w.status().Bindings {
		if b.Eligible || b.Queued+b.Inbound+b.Pending+b.Dialogues != 0 {
			t.Fatal("outstanding binding", b)
		}
	}
}

func TestSIGTRANGuestIPSP(t *testing.T) {
	guestOnly(t)
	for _, profile := range []string{"strict", "hlr-cs", "smsc"} {
		for _, mode := range []string{"listen", "dial"} {
			t.Run(profile+"/"+mode, func(t *testing.T) {
				f := sampleIPSP(t, profile)
				if mode == "dial" {
					f.Mode = mode
					f.Local, f.Remote = f.Remote, f.Local
					f.Active = "remote"
				}
				if profile == "strict" || (mode == "dial" && profile == "hlr-cs") {
					f.Up = "remote"
				}
				w := labWire{t: t, f: f, p: requireProfile(t)}
				w.connect(1)
				w.app.request("POST", reopen, "", struct{}{}, "").check(t, 409, nil)
				w.inbound()
				w.outbound()
				before := w.status().Bindings[3].Ownership
				lost, _ := w.submit(3, "loss", 15000)
				w.retire()
				if op := w.app.outcome(t, lost.location, "transport_error"); op.Ownership != before {
					t.Fatal("lost attribution", op)
				}
				w.connect(2)
				after := w.status().Bindings[3].Ownership
				if before.Instance == after.Instance || before.BindingGeneration == after.BindingGeneration {
					t.Fatal("stale binding")
				}
				if op := w.app.outcome(t, lost.location, "transport_error"); op.Ownership != before {
					t.Fatal("history rewritten")
				}
				fresh, q := w.submit(3, "fresh", 12000)
				w.respond(3, q, mapkit.UnknownSubscriber{})
				if op := w.app.outcome(t, fresh.location, "map_error"); op.MapError != unknownSubscriber || op.Ownership != after {
					t.Fatal("fresh", op)
				}
				// A late duplicate cannot create a second completion.
				w.respond(3, q, mapkit.UnknownSubscriber{})
				w.answer(5, w.lookup(5, "z"), mapkit.UnknownSubscriber{})
				w.retire()
				events := w.app.events(t)
				calls := map[string]Ownership{}
				for _, ev := range events {
					if ev.Direction == "inbound" {
						continue
					}
					if ev.OperationID == "" || ev.Generation != ev.BindingGeneration || ev.Instance == 0 {
						t.Fatal("outbound attribution", ev)
					}
					switch ev.Kind {
					case "invoke":
						if _, dup := calls[ev.OperationID]; dup {
							t.Fatal("replay", ev)
						}
						calls[ev.OperationID] = ev.Ownership
					case "completed":
						if calls[ev.OperationID] != ev.Ownership {
							t.Fatal("unpaired completion", ev)
						}
						delete(calls, ev.OperationID)
					default:
						t.Fatal("unexpected event", ev)
					}
				}
				if len(calls) != 0 || len(events) != 20 {
					t.Fatal("event ledger", len(events), calls)
				}
				t.Logf("%s: 6 inbound decisions, 7 terminal operations, 2 association instances, 6 bindings, no outstanding work", profile)
				w.app.stop(t)
			})
		}
	}
}

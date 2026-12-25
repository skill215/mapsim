// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Synthetic operation 66 wire checks, VLR, IMS and HLR fixtures and policy acceptance.
// SPDX-AI-Date: 2026-12-22

package sim

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

func readinessProfile(t *testing.T, name string) Profile {
	t.Helper()
	f, err := os.Open("../../examples/" + name + "-profile.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := ReadProfile(f)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func readinessRequest() Request {
	return Request{Source: "vlr-a", Target: "hlr-a", BindingID: "availability", Procedure: readyProcedure, Subscriber: "sub-a", AlertReason: "ms-Present", CorrelationID: "case-01", TimeoutMS: 3000}
}

func readinessRule(a Action) Rule {
	return Rule{ID: "ack", Match: Match{Procedure: readyProcedure}, Action: a}
}

// A distinct transaction and negative Invoke ID, CS IMSI and reason 0.
const readyBeginHex = "623f4804010203046b1e281c060700118605010101a011600f80020780a109060704000001001803" +
	"6c17a1150201fc020142300d800800010100000040f20a0100"

func wrongReadyContext(t *testing.T) []byte {
	t.Helper()
	b, err := hex.DecodeString(readyBeginHex)
	if err != nil {
		t.Fatal(err)
	}
	oid := []byte{6, 7, 4, 0, 0, 1, 0, 24, 3}
	if bytes.Count(b, oid) != 1 {
		t.Fatal("MWD OID")
	}
	b[bytes.Index(b, oid)+len(oid)-2] = 20
	if _, err := codec.ParseReadyForSMBegin(b); err == nil {
		t.Fatal("op 66 in Gateway")
	}
	return b
}

func TestReadyWire(t *testing.T) {
	p := readinessProfile(t, "ready")
	wrongReadyContext(t)
	for name, reason := range alertReasons {
		b, err := hex.DecodeString(readyBeginHex)
		if err != nil {
			t.Fatal(err)
		}
		if name == "memoryAvailable" {
			b[len(b)-1] = 1
		}
		q := p.Ready.request("sub-a", reason)
		begin, err := codec.ParseReadyForSMBegin(b)
		if err != nil || begin.Request != q || begin.OTID != "\x01\x02\x03\x04" || begin.InvokeID != -4 {
			t.Fatal("request", name, err)
		}
		if encoded, err := begin.Marshal(); err != nil || !bytes.Equal(encoded, b) || checkReadyBudget(q, len(b)) != nil || checkReadyBudget(q, len(b)-1) != ErrReadySize {
			t.Fatal("budget", err)
		}
		b[len(b)-1] = 2
		if _, err := codec.ParseReadyForSMBegin(b); err == nil {
			t.Fatal("reason 2")
		}
	}
	const accepted = "4904010203046b2a2828060700118605010101a01d611b80020780a109060704000001001803a203020100a305a103020100"
	for _, tc := range []struct {
		raw    string
		action Action
	}{
		{"6439" + accepted + "6c05a2030201fc", Action{Kind: "result", ResultParameter: "absent"}},
		{"6440" + accepted + "6c0ca20a0201fc30050201423000", Action{Kind: "result", ResultParameter: "empty"}},
		{"643c" + accepted + "6c08a3060201fc020101", Action{Kind: "map_error", Error: unknownSubscriber}},
	} {
		b, err := hex.DecodeString(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		env, err := codec.ParseEnvelope(b)
		if err != nil {
			t.Fatal(err)
		}
		v, err := env.ReadyForSMResponse()
		var want mapkit.ReadyForSMReply = readyResult(tc.action)
		if tc.action.Kind == "map_error" {
			want = mapkit.ReadyForSMError{Code: mapkit.UnknownSubscriberCode}
		}
		if err != nil || v.Reply != want || !v.Accept || v.DTID != "\x01\x02\x03\x04" || v.InvokeID != -4 || v.Kind != codec.End {
			t.Fatal("response", err, v)
		}
		rule := readinessRule(tc.action)
		if encoded, err := v.Marshal(); err != nil || !bytes.Equal(encoded, b) || !p.Ready.validRule(rule, len(b)) || p.Ready.validRule(rule, len(b)-1) {
			t.Fatal("response budget", err)
		}
	}
}

func TestReadyProfile(t *testing.T) {
	p := readinessProfile(t, "ready")
	for i, edit := range []func(*Profile){
		func(p *Profile) { p.Ready.VLR = p.HLR },
		func(p *Profile) { p.Ready.BindingID = p.HLR },
		func(p *Profile) { p.Ready.VLR = p.Ready.BindingID },
		func(p *Profile) { p.Ready.IMSIs = nil },
		func(p *Profile) { p.Ready.IMSIs["sub-b"] = "01234" },
		func(p *Profile) { p.Ready.IMSIs["sub-b"] = p.Ready.IMSIs["sub-a"] },
		func(p *Profile) { p.Ready.IMSIs["sub-a"] = "001010000000044" },
		func(p *Profile) { delete(p.Ready.IMSIs, "sub-a"); p.Ready.IMSIs["sub-b"] = p.Routes["route-a"].IMSI },
		func(p *Profile) { delete(p.Ready.IMSIs, "sub-a"); p.Ready.IMSIs["foreign"] = "001010000000044" },
		func(p *Profile) { p.Ready.BindingID = "n-" + p.Ready.IMSIs["sub-b"] },
	} {
		q := p.clone()
		edit(&q)
		if q.valid() {
			t.Fatal("bad profile", i)
		}
	}
	if !p.valid() {
		t.Fatal("clone")
	}
	if _, err := NewEngine(readinessProfile(t, "waiting")); err != ErrProfile {
		t.Fatal("ambiguous Memory role")
	}
	for _, action := range []Action{
		{Kind: "result", Fixture: "route-a"}, {Kind: "result", Error: "dataMissing"}, {Kind: "result", ResultParameter: "null"},
		{Kind: "map_error", Error: unknownSubscriber, ResultParameter: "absent"}, {Kind: "map_error", Error: "systemFailure"},
		{Kind: "map_error", Error: "messageWaitingListFull"}, {Kind: "silence", ResultParameter: "empty"}, {Kind: "silence", DelayMS: 1},
		{Kind: "result", StoredMSISDN: "stored-a"}, {Kind: "result", RegisteredSMServingNodes: NodeList{"node-0"}},
	} {
		if p.Ready.validRule(readinessRule(action), 0) {
			t.Fatal(action)
		}
	}
	rule := readinessRule(Action{Kind: "result"})
	for _, edit := range []func(*mapkit.ReadyForSMRequest){
		func(q *mapkit.ReadyForSMRequest) { q.IMSI = "001010000000099" },
		func(q *mapkit.ReadyForSMRequest) { q.Indicator = mapkit.GPRSNode },
		func(q *mapkit.ReadyForSMRequest) { q.Indicator = mapkit.IMSNode },
		func(q *mapkit.ReadyForSMRequest) { q.MaximumUEAvailabilityTime = mapkit.Some(uint32(0)) },
		func(q *mapkit.ReadyForSMRequest) { q.Extensions.Ignored = true },
		func(q *mapkit.ReadyForSMRequest) { q.AlertReason = 2 },
	} {
		q := p.Ready.request("sub-a", mapkit.MSPresent)
		edit(&q)
		ev := Event{}
		if _, ok := p.Ready.match(RuleSet{Rules: []Rule{rule}}, q, &ev); ok || ev.Outcome != "invalid_profile" {
			t.Fatal("wildcard accepted", ev)
		}
	}
	var extra mapkit.ReadyForSMResultParam
	extra.Extensions.Container = true
	op := &operation{}
	readyOutcome(op, mapkit.ReadyForSMResult{Parameter: mapkit.Some(extra)})
	if op.Outcome != "" || op.ResultParameter != "" {
		t.Fatal("nonempty result accepted as empty")
	}
}

func TestReadyIMSProfile(t *testing.T) {
	p := readinessProfile(t, "ready-ims")
	vlr := readinessProfile(t, "ready")
	if _, err := NewEngine(p); err != ErrProfile {
		t.Fatal("IMS receiver became a Memory caller", err)
	}
	for _, edit := range []func(*ReadyProfile){
		func(r *ReadyProfile) { r.VLR = "vlr-a" },
		func(r *ReadyProfile) { r.IMSPeer = "" },
		func(r *ReadyProfile) { r.IMSPeer = p.HLR },
		func(r *ReadyProfile) { r.IMSPeer = p.GMSC },
		func(r *ReadyProfile) { r.IMSPeer = r.BindingID },
		func(r *ReadyProfile) { r.IMSPeer = "peer-" + r.IMSIs["sub-a"] },
	} {
		bad := p.clone()
		edit(bad.Ready)
		if bad.valid() {
			t.Fatal("ambiguous or unsafe gateway profile")
		}
	}
	// Synthetic MWD v3 Begin, Invoke -4. [1] NULL is the additional
	// alert reason indicator. The unmarked VLR fixture is two bytes shorter.
	raw, err := hex.DecodeString("62414804010203046b1e281c060700118605010101a011600f80020780a109060704000001001803" +
		"6c19a1170201fc020142300f800800010100000040f20a01008100")
	if err != nil {
		t.Fatal(err)
	}
	b, err := codec.ParseReadyForSMBegin(raw)
	if err != nil || b.Request.Indicator != mapkit.IMSNode || b.Request != p.Ready.request("sub-a", mapkit.MSPresent) {
		t.Fatal("IMS fixture", err)
	}
	if checkReadyBudget(b.Request, len(raw)) != nil || checkReadyBudget(b.Request, len(raw)-1) != ErrReadySize {
		t.Fatal("IMS frame budget")
	}
	policy := RuleSet{Rules: []Rule{readinessRule(Action{Kind: "result"})}}
	check := func(r *ReadyProfile, q mapkit.ReadyForSMRequest, ok bool) {
		t.Helper()
		var ev Event
		rule, matched := r.match(policy, q, &ev)
		if matched != ok || !ok && (rule.ID != "" || ev.Outcome != "invalid_profile" || ev.NodeIndicator != "") {
			t.Fatal("profile admission", ev)
		}
		if ok && (rule.ID != "ack" || ev.NodeIndicator != "ims" || ev.AddressForm != "imsi") {
			t.Fatal("IMS evidence", ev)
		}
		data, err := json.Marshal(ev)
		if err != nil || bytes.Contains(data, []byte(q.IMSI)) {
			t.Fatal("unredacted event")
		}
	}
	check(vlr.Ready, b.Request, false)
	check(p.Ready, b.Request, true)
	check(p.Ready, p.Ready.request("sub-b", mapkit.MemoryAvailable), true)
	for _, edit := range []func(*mapkit.ReadyForSMRequest){
		func(q *mapkit.ReadyForSMRequest) { q.Indicator = mapkit.NoNodeIndicator },
		func(q *mapkit.ReadyForSMRequest) { q.Indicator = mapkit.GPRSNode },
		func(q *mapkit.ReadyForSMRequest) { q.IMSI = "001010000000099" },
		func(q *mapkit.ReadyForSMRequest) { q.AlertReason = 2 },
		func(q *mapkit.ReadyForSMRequest) { q.Extensions.Ignored = true },
		func(q *mapkit.ReadyForSMRequest) { q.Extensions.Container = true },
		func(q *mapkit.ReadyForSMRequest) { q.MaximumUEAvailabilityTime = mapkit.Some(uint32(0)) },
	} {
		q := b.Request
		edit(&q)
		check(p.Ready, q, false)
	}
}

func TestReadyMemory(t *testing.T) {
	p := readinessProfile(t, "ready")
	p.Limits.Pending = 1
	synctest.Test(t, func(t *testing.T) {
		e, err := NewEngine(p)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Shutdown(context.Background())
		delete(p.Ready.IMSIs, "sub-a")
		slow := readinessRule(Action{Kind: "result", ResultParameter: "empty", DelayMS: 75})
		slow.Match.AlertReason = "ms-Present"
		rev := setPolicy(t, e, p.HLR, slow)
		q := readinessRequest()
		first, err := e.Submit("once", q)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if _, err = e.Submit("busy", q); err != ErrLimit {
			t.Fatal("pending limit", err)
		}
		setPolicy(t, e, p.HLR, readinessRule(Action{Kind: "silence"}))
		time.Sleep(75 * time.Millisecond)
		synctest.Wait()
		op, _ := e.Operation(first.ID)
		if op.Outcome != "result" || op.ResultParameter != "empty" || op.Result != nil || len(e.grants) != 0 {
			t.Fatal(op)
		}
		rows, err := e.Events("", 100)
		if err != nil || len(rows.Events) != 4 {
			t.Fatal(rows, err)
		}
		// The caller may observe completion before the responder logs its reply.
		// Match the two sides by their own IDs without ordering those final writes.
		invoke, decision := rows.Events[0], rows.Events[1]
		reply, completion := rows.Events[2], rows.Events[3]
		if reply.Kind == "completed" {
			reply, completion = completion, reply
		}
		if invoke.Kind != "invoke" || invoke.OperationID != first.ID ||
			decision.Kind != "result" || decision.InboundID == "" || decision.RuleRevision != rev ||
			reply.Kind != "reply" || reply.InboundID != decision.InboundID || reply.RuleRevision != rev ||
			reply.RuleID != slow.ID || reply.Outcome != "accepted" ||
			completion.Kind != "completed" || completion.OperationID != first.ID || completion.Outcome != "result" {
			t.Fatal(rows)
		}
		for key, want := range map[string]string{"timeout": "timeout", "cancel": "canceled"} {
			a, err := e.Submit(key, q)
			if err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if key == "cancel" {
				if err = e.Cancel(a.ID); err != nil {
					t.Fatal(err)
				}
			} else {
				time.Sleep(time.Duration(q.TimeoutMS) * time.Millisecond)
			}
			synctest.Wait()
			op, _ = e.Operation(a.ID)
			if op.Outcome != want || op.ResultParameter != "" || e.pending != 0 || e.localInbound != 0 {
				t.Fatal(op)
			}
		}
		for name, code := range readyErrors {
			setPolicy(t, e, p.HLR, readinessRule(Action{Kind: "map_error", Error: name, DelayMS: 15}))
			a, err := e.Submit(name, q)
			if err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			time.Sleep(15 * time.Millisecond)
			synctest.Wait()
			op, _ = e.Operation(a.ID)
			if op.Outcome != "map_error" || op.LocalError != int(code) || op.MapError != name || op.ResultParameter != "" {
				t.Fatal(op)
			}
		}
		rows, _ = e.Events("", 100)
		if len(rows.Events) != 26 || e.pending != 0 || e.localInbound != 0 {
			t.Fatal("unexpected events", len(rows.Events))
		}
		if again, err := e.Submit("once", q); err != nil || again != first {
			t.Fatal("retained acceptance", err)
		}
	})
}

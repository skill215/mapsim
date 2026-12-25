// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Home Routing provisioning, exact virtual pairs and independent MT grants.
// SPDX-AI-Date: 2026-12-23

package sim

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/skill215/mapkit"
)

func homeProfile(t *testing.T) Profile {
	t.Helper()
	p := gmscProfile(t)
	p.MT.Targets = nil
	p.MT.HomeRouting = &HomeRouting{RealRoute: "route-a", VirtualMSC: "virtual-a", VirtualNumber: "99900006", BindingID: "deliver", CorrelationPrefix: "00101001"}
	if !p.valid() {
		t.Fatal("home profile")
	}
	return p
}

func TestHomeRoutingProvisioning(t *testing.T) {
	p := homeProfile(t)
	if e, err := NewEngine(p); err == nil || e != nil {
		t.Fatal("IPSP profile admitted to Memory")
	}
	for _, change := range []func(*Profile){
		func(q *Profile) { q.MT.HomeRouting.RealRoute = "missing" },
		func(q *Profile) { q.MT.HomeRouting.RealRoute = "route-lmsi" },
		func(q *Profile) { q.MT.HomeRouting.VirtualMSC = "msc-a" },
		func(q *Profile) { q.MT.HomeRouting.VirtualNumber = "99900003" },
		func(q *Profile) { q.MT.HomeRouting.VirtualNumber = "invalid" },
		func(q *Profile) { q.MT.HomeRouting.OnwardServiceCentre = "invalid" },
		func(q *Profile) { q.MT.HomeRouting.OnwardServiceCentre = "1234567890123456" },
		func(q *Profile) { q.MT.HomeRouting.CorrelationPrefix = "001010" },
		func(q *Profile) { q.MT.HomeRouting.CorrelationPrefix = "00101101" },
		func(q *Profile) { q.MT.HomeRouting.BindingID = q.MT.LookupBinding },
		func(q *Profile) { q.MT.Targets = map[string]MTTarget{"route-a": {BindingID: "deliver", Role: "msc"}} },
	} {
		v := p.clone()
		change(&v)
		if v.valid() || !p.valid() {
			t.Fatal("unsafe or aliased home profile")
		}
	}
}

func TestHomeRoutingOnwardServiceCentre(t *testing.T) {
	p := homeProfile(t)
	base := gmscProfile(t)
	req := delivery(t, base, base.Routes["route-a"].result())
	rules := RuleSet{Rules: []Rule{mtRule(Action{Kind: "result"})}}
	match := func() (bool, string) {
		ev := Event{Ownership: Ownership{LocalService: "msc-a"}, Procedure: mtProcedure}
		_, ok := p.matchMT(rules, req, &ev)
		return ok, ev.Outcome
	}
	if ok, _ := match(); !ok {
		t.Fatal("default service centre")
	}
	p.MT.HomeRouting.OnwardServiceCentre = "99900008"
	if !p.valid() || p.safeLabel("relay-99900008") {
		t.Fatal("private onward address")
	}
	if ok, reason := match(); ok || reason != "invalid_profile" {
		t.Fatal("original service centre still accepted")
	}
	req.SMRPOA.ServiceCentre = mapkit.Some(mapkit.Address{Digits: "99900008"})
	if ok, _ := match(); !ok {
		t.Fatal("exact onward service centre")
	}
}

func TestHomeRoutingSubstitute(t *testing.T) {
	p := homeProfile(t)
	h := p.MT.HomeRouting
	a := mapkit.SRISMResult{IMSI: "001010011234567", NetworkNodeNumber: h.VirtualNumber}
	for _, bad := range []mapkit.SRISMResult{
		p.Routes["route-a"].result(),
		{IMSI: a.IMSI, NetworkNodeNumber: "99900003"},
		{IMSI: "001010021234567", NetworkNodeNumber: h.VirtualNumber},
		{IMSI: a.IMSI[:14], NetworkNodeNumber: h.VirtualNumber},
		{IMSI: a.IMSI, NetworkNodeNumber: h.VirtualNumber, LMSI: mapkit.Some([4]byte{1})},
	} {
		if _, ok := p.resolveRemote("sub-a", bad); ok {
			t.Fatal("unsafe routing answer accepted")
		}
	}
	if _, ok := p.resolveRemote("sub-b", a); ok {
		t.Fatal("wrong subscriber")
	}
	source := Ownership{BindingID: p.MT.LookupBinding, LocalService: p.GMSC, RemotePeer: p.HLR, Instance: 1, BindingGeneration: 1}
	target := Ownership{BindingID: h.BindingID, LocalService: p.GMSC, RemotePeer: h.VirtualMSC, Instance: 1, BindingGeneration: 2}
	e := Engine{profile: p, grants: map[string]mtGrant{}, network: &networkSide{bindings: map[string]serviceBinding{}, mtPath: func(id string) (Ownership, int, bool) {
		if id == source.BindingID {
			return source, 230, true
		}
		return target, 230, id == target.BindingID
	}}}
	op := operation{Operation: Operation{ID: "op-demo", Ownership: source}, request: Request{Source: p.GMSC, Target: p.HLR, Subscriber: "sub-a"}}
	e.sriOutcome(&op, a)
	if op.Result == nil || op.Result.MTBindingID != h.BindingID || op.Result.ServingNode != h.VirtualMSC {
		t.Fatal("missing home grant")
	}
	wire, _ := json.Marshal(op.Operation)
	if strings.Contains(string(wire), a.IMSI) || strings.Contains(string(wire), h.VirtualNumber) {
		t.Fatal("private route leaked")
	}
	q := mtSubmission(op.Operation)
	_, req, err := e.mtRequest(q)
	if err != nil || req.SMRPDA.IMSI != mapkit.Some(a.IMSI) {
		t.Fatal("original returned identity not preserved", err)
	}
	target.BindingGeneration++
	if _, _, err = e.mtRequest(q); err != ErrRoute {
		t.Fatal("stale grant")
	}
}

func TestHomeRoutingInstances(t *testing.T) {
	p := homeProfile(t)
	h := p.MT.HomeRouting
	a := h.destinations()[0]
	b := VirtualRoute{VirtualMSC: "virtual-b", VirtualNumber: "99900007", BindingID: "transfer-b", CorrelationPrefix: "00101002"}
	*h = HomeRouting{RealRoute: h.RealRoute, Instances: []VirtualRoute{a, b}}
	if !p.valid() || p.safeLabel("leak-"+b.VirtualNumber) || p.safeLabel("leak-"+b.CorrelationPrefix) {
		t.Fatal("instance provisioning or privacy")
	}
	// A valid instance prefix alone does not make a real IMSI a substitute.
	collision := p.clone()
	real := collision.Routes[h.RealRoute]
	collision.MT.HomeRouting.Instances[1].CorrelationPrefix = real.IMSI[:8]
	if !collision.valid() {
		t.Fatal("invalid collision fixture")
	}
	if _, ok := collision.resolveRemote(real.Subscriber, mapkit.SRISMResult{IMSI: real.IMSI, NetworkNodeNumber: b.VirtualNumber}); ok {
		t.Fatal("real IMSI granted a virtual path")
	}
	for i, change := range []func(*HomeRouting){
		func(x *HomeRouting) { x.Instances = []VirtualRoute{} },
		func(x *HomeRouting) { x.BindingID = a.BindingID },
		func(x *HomeRouting) { x.Instances[1].VirtualNumber = a.VirtualNumber },
		func(x *HomeRouting) { x.Instances[1].CorrelationPrefix = a.CorrelationPrefix },
		func(x *HomeRouting) { x.Instances[1].VirtualMSC = a.VirtualMSC },
		func(x *HomeRouting) { x.Instances[1].BindingID = a.BindingID },
		func(x *HomeRouting) { x.Instances[1].BindingID = p.MT.LookupBinding },
		func(x *HomeRouting) { x.Instances[1].VirtualMSC = p.HLR },
		func(x *HomeRouting) { x.Instances[1].VirtualNumber = p.Routes[h.RealRoute].NetworkNodeNumber },
		func(x *HomeRouting) { x.Instances[1].CorrelationPrefix = "001010xx" },
	} {
		v := p.clone()
		change(v.MT.HomeRouting)
		if v.valid() || !p.valid() || h.Instances[1] != b {
			t.Fatal("unsafe instances or shared clone", i)
		}
	}
	paths := map[string]Ownership{}
	add := func(id, peer string) Ownership {
		o := Ownership{BindingID: id, LocalService: p.GMSC, RemotePeer: peer, Instance: 1, BindingGeneration: uint64(len(paths) + 1)}
		paths[id] = o
		return o
	}
	source := add(p.MT.LookupBinding, p.HLR)
	add(a.BindingID, a.VirtualMSC)
	add(b.BindingID, b.VirtualMSC)
	e := Engine{profile: p, grants: map[string]mtGrant{}, network: &networkSide{bindings: map[string]serviceBinding{}, mtPath: func(id string) (Ownership, int, bool) {
		o, ok := paths[id]
		return o, 230, ok
	}}}
	query := func(answer mapkit.SRISMResult) Operation {
		op := operation{Operation: Operation{ID: "op-test", Ownership: source}, request: Request{Source: p.GMSC, Target: p.HLR, Subscriber: "sub-a"}}
		e.sriOutcome(&op, answer)
		return op.Operation
	}
	for _, v := range []mapkit.SRISMResult{
		{IMSI: a.CorrelationPrefix + "1234567", NetworkNodeNumber: b.VirtualNumber},
		{IMSI: b.CorrelationPrefix + "1234567", NetworkNodeNumber: a.VirtualNumber},
		{IMSI: "001010031234567", NetworkNodeNumber: b.VirtualNumber},
		{IMSI: b.CorrelationPrefix + "123456x", NetworkNodeNumber: b.VirtualNumber},
	} {
		if op := query(v); op.Result != nil || len(e.grants) != 0 {
			t.Fatal("unexpected grant")
		}
	}
	var requests []Request
	order := []VirtualRoute{b, a}
	for _, d := range order {
		v := mapkit.SRISMResult{IMSI: d.CorrelationPrefix + "1234567", NetworkNodeNumber: d.VirtualNumber}
		op := query(v)
		if op.Result == nil || op.Result.ServingNode != d.VirtualMSC || op.Result.MTBindingID != d.BindingID {
			t.Fatal("wrong grant")
		}
		requests = append(requests, mtSubmission(op))
	}
	if len(e.grants) != 2 {
		t.Fatal("overwritten outstanding grant")
	}
	for i, q := range requests {
		other := requests[1-i]
		other.RouteRef = q.RouteRef
		if _, _, err := e.mtRequest(other); err != ErrRoute {
			t.Fatal("crossed grant")
		}
		_, req, err := e.mtRequest(q)
		if err != nil || req.SMRPDA.IMSI != mapkit.Some(order[i].CorrelationPrefix+"1234567") {
			t.Fatal("incorrect identity", err)
		}
	}
	delete(paths, b.BindingID)
	if _, _, err := e.mtRequest(requests[0]); err != ErrRoute {
		t.Fatal("stale path")
	}
	if _, _, err := e.mtRequest(requests[1]); err != nil {
		t.Fatal("unrelated path invalidated", err)
	}
}

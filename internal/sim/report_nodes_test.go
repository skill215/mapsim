// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Serving-node profile, independent wire fixtures and Memory report policy tests.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"bytes"
	"encoding/hex"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

func nodeProfile(t *testing.T) Profile {
	t.Helper()
	f, err := os.Open("../../examples/report-nodes-profile.json")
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

func nodeReportRule() Rule {
	r := reportRule(Action{Kind: "result", RegisteredSMServingNodes: NodeList{"node-5"}})
	r.Match.FailedSMServingNodes = NodeList{"node-0"}
	return r
}

func TestReportNodesWire(t *testing.T) {
	// Gateway v3 op 47, failed [18] containing number [0] 99900010.
	// End includes registered [0] with number [0] 99900015 and no stored number.
	const begin = "624e48040012a0076b1e281c060700118605010101a011600f80020780a109060704000001001403" +
		"6c26a12402010702012f301c0407919909001032f4040591990900200a0101b20780059199090001"
	const end = "644949040012a0076b2a2828060700118605010101a01d611b80020780a109060704000001001403a203020100a305a103020100" +
		"6c15a213020107300e02012f3009a00780059199090051"
	p := nodeProfile(t)
	b, err := hex.DecodeString(begin)
	if err != nil {
		t.Fatal(err)
	}
	v, err := codec.ParseReportSMDeliveryStatusBegin(b)
	if err != nil {
		t.Fatal(err)
	}
	if v.Request.DeliveryOutcome != mapkit.DeliveryAbsentSubscriber {
		t.Fatal("delivery outcome")
	}
	rule := nodeReportRule()
	ev := Event{}
	if got, ok := p.matchReport(RuleSet{Rules: []Rule{rule}}, v.Request, &ev); !ok || got != rule || ev.FailedSMServingNodes != rule.Match.FailedSMServingNodes {
		t.Fatal(ev)
	}
	if encoded, err := v.Marshal(); err != nil || !bytes.Equal(encoded, b) || checkReportBudget(v.Request, len(b)) != nil || checkReportBudget(v.Request, len(b)-1) != ErrReportSize {
		t.Fatal("Begin", err)
	}
	reply, err := p.reportResult(rule)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := (codec.ReportSMDeliveryStatusResponse{Kind: codec.End, DTID: v.OTID, InvokeID: v.InvokeID, Accept: true, Reply: reply}).Marshal()
	if err != nil || hex.EncodeToString(wire) != end || !fitsReportResult(reply, true, len(wire)) || fitsReportResult(reply, true, len(wire)-1) || fitsReportResult(reply, false, 0) {
		t.Fatalf("End %x %v", wire, err)
	}
	rule.Action.StoredMSISDN = "stored-a"
	if p.validReportRule(rule, len(wire)) || !p.validReportRule(rule, len(wire)+9) {
		t.Fatal("partial reply budget")
	}
}

func TestReportNodesProfile(t *testing.T) {
	p := nodeProfile(t)
	for i, edit := range []func(*ReportProfile){
		func(r *ReportProfile) { r.SMServingNodeLists = false },
		func(r *ReportProfile) { r.ServingNodes = nil },
		func(r *ReportProfile) { r.ServingNodes["n"] = ServingNode{} },
		func(r *ReportProfile) { r.ServingNodes["n"] = ServingNode{Number: "bad"} },
		func(r *ReportProfile) { r.ServingNodes["n"] = ServingNode{DiameterRealm: "lab.invalid"} },
		func(r *ReportProfile) {
			r.ServingNodes["n"] = ServingNode{DiameterName: "m.invalid", DiameterRealm: "lab.invalid", Number: "12345"}
		},
		func(r *ReportProfile) {
			r.ServingNodes["n"] = ServingNode{DiameterName: "MME-2.LAB.INVALID", DiameterRealm: "lab.invalid"}
		},
		func(r *ReportProfile) { r.ServingNodes["n"] = r.ServingNodes["node-0"] },
		func(r *ReportProfile) { r.ServingNodes["n-99900011"] = ServingNode{Number: "12345"} },
		func(r *ReportProfile) { r.BindingID = "n-LAB.invalid" },
	} {
		q := p.clone()
		edit(q.Report)
		if q.valid() {
			t.Fatal("invalid node profile", i)
		}
	}
	if !p.valid() {
		t.Fatal("clone mutated source")
	}
	r := nodeReportRule()
	for _, edit := range []func(*Rule){
		func(r *Rule) { r.Match.FailedSMServingNodes = NodeList{} },
		func(r *Rule) { r.Match.DeliveryOutcome = "successfulTransfer" },
		func(r *Rule) { r.Match.FailedSMServingNodes = NodeList{"unknown"} },
		func(r *Rule) { r.Action.RegisteredSMServingNodes = NodeList{"node-5", "node-0"} },
		func(r *Rule) { r.Action.RegisteredSMServingNodes = NodeList{"node-5", "node-5"} },
		func(r *Rule) { r.Action.RegisteredSMServingNodes = NodeList{"node-5", "", "node-6"} },
		func(r *Rule) { r.Action.RegisteredSMServingNodes = NodeList{"unknown"} },
		func(r *Rule) { r.Action.Kind = "map_error"; r.Action.Error = "dataMissing" },
		func(r *Rule) { r.Action.Kind = "silence" },
	} {
		bad := r
		edit(&bad)
		if p.validReportRule(bad, 0) {
			t.Fatal("bad rule", bad)
		}
	}
	if reportProfile(t).validReportRule(r, 0) {
		t.Fatal("implicit capability")
	}
}

func TestReportNodesMemory(t *testing.T) {
	p := gmscProfile(t)
	p.Report = nodeProfile(t).Report
	synctest.Test(t, func(t *testing.T) {
		e := gmscEngine(t, p)
		delete(p.Report.ServingNodes, "node-0")
		r := nodeReportRule()
		r.Action.DelayMS = 60
		list := []Rule{reportRule(Action{Kind: "result"}), r}
		list[0].ID = "plain"
		if _, _, err := e.ReplaceRules(p.HLR, "", list); err != nil {
			t.Fatal(err)
		}
		list[1].Action.RegisteredSMServingNodes[0] = "node-7"
		q := reportSubmission()
		q.FailedSMServingNodes = r.Match.FailedSMServingNodes
		q.DeliveryOutcome = "memoryCapacityExceeded"
		receipt, err := e.Submit("delayed", q)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		setPolicy(t, e, p.HLR, list[0])
		unmatched, err := e.Submit("unmatched", q)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		time.Sleep(time.Duration(q.TimeoutMS) * time.Millisecond)
		synctest.Wait()
		op, _ := e.Operation(receipt.ID)
		other, _ := e.Operation(unmatched.ID)
		if op.Outcome != "result" || op.RegisteredSMServingNodes != r.Action.RegisteredSMServingNodes || op.StoredMSISDN != "" || op.Result != nil || op.LookupID != "" || len(e.grants) != 0 || other.Outcome != "timeout" {
			t.Fatal(op, other)
		}
		rows, _ := e.Events("", 100)
		if len(rows.Events) != 7 || rows.Events[1].RuleID != r.ID || rows.Events[3].Kind != "unmatched" || e.pending != 0 || e.localInbound != 0 {
			t.Fatal(rows.Events)
		}
		forged := Request{Source: p.GMSC, Target: "msc-a", Subscriber: "sub-a", BindingID: "deliver", CorrelationID: "denied", Procedure: mtProcedure, TimeoutMS: 3000, RouteRef: op.RegisteredSMServingNodes[0], Message: "delivery-a"}
		if _, err = e.Submit("no-route", forged); err != ErrRoute {
			t.Fatal("report accepted as route", err)
		}
	})
}

func TestReportNodesAtomicResults(t *testing.T) {
	p := nodeProfile(t)
	e := Engine{profile: p}
	r := nodeReportRule()
	q := reportSubmission()
	q.FailedSMServingNodes = r.Match.FailedSMServingNodes
	known := p.Report.ServingNodes["node-5"].address()
	foreign := ServingNode{Number: "99900099"}.address()
	for _, tc := range []struct {
		sub   string
		nodes []mapkit.SMServingNodeAddress
	}{
		{"sub-a", []mapkit.SMServingNodeAddress{known, foreign}},
		{"sub-a", []mapkit.SMServingNodeAddress{known, known}},
		{"sub-a", []mapkit.SMServingNodeAddress{known, p.Report.ServingNodes["node-0"].address()}},
		{"sub-b", []mapkit.SMServingNodeAddress{known}},
	} {
		nodes, err := mapkit.NewSMServingNodeList(tc.nodes...)
		if err != nil {
			t.Fatal(err)
		}
		param, _ := storedReport(p.Subscribers[tc.sub]).Parameter.Get()
		param.RegisteredSMServingNodes = nodes
		op := &operation{request: q}
		e.reportOutcome(op, mapkit.ReportSMDeliveryStatusResult{Parameter: mapkit.Some(param)})
		if op.Outcome != "" || op.RegisteredSMServingNodes != (NodeList{}) || op.StoredMSISDN != "" {
			t.Fatal("partial result")
		}
	}
	req := p.reportRequest("sub-a", mapkit.DeliveryAbsentSubscriber)
	req.FailedSMServingNodes, _ = p.Report.resolve(NodeList{"node-1", "node-0"})
	r.Match.FailedSMServingNodes = NodeList{"node-0", "node-1"}
	if _, ok := p.matchReport(RuleSet{Rules: []Rule{r}}, req, &Event{}); ok {
		t.Fatal("reordered list matched")
	}
	req.FailedSMServingNodes, _ = mapkit.NewSMServingNodeList(known, known)
	var ev Event
	if _, ok := p.matchReport(RuleSet{Rules: []Rule{r}}, req, &ev); ok || ev.Outcome != "invalid_profile" || ev.FailedSMServingNodes != (NodeList{}) {
		t.Fatal("duplicate inbound node")
	}
}

// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Report profile bounds, Memory admission, concurrency, outcomes and no redelivery.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"context"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapkit"
)

func reportProfile(t *testing.T) Profile {
	t.Helper()
	f, err := os.Open("../../examples/report-profile.json")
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

func reportSubmission() Request {
	return Request{CorrelationID: "case-01", BindingID: "query", Source: "gmsc-a", Target: "hlr-a", Subscriber: "sub-a", Procedure: reportProcedure, ServiceCentre: "sc-a", DeliveryOutcome: "absentSubscriber", TimeoutMS: 3000}
}

func reportRule(a Action) Rule {
	return Rule{ID: "notify", Match: Match{Procedure: reportProcedure, Subscriber: "sub-a"}, Action: a}
}

func TestReportProfile(t *testing.T) {
	p := reportProfile(t)
	for _, edit := range []func(*Profile){
		func(q *Profile) { q.Report.BindingID = q.HLR },
		func(q *Profile) { q.Report.ServiceCentre = "" },
		func(q *Profile) { q.Report.StoredAliases["missing"] = "other" },
		func(q *Profile) { q.Report.StoredAliases["sub-a"] = "s-" + q.Subscribers["sub-a"] },
		func(q *Profile) { q.Report.StoredAliases["sub-b"] = "stored-a" },
		func(q *Profile) { q.Subscribers["sub-b"] = mapkit.DummyMSISDN },
	} {
		q := p.clone()
		edit(&q)
		if q.valid() {
			t.Fatal("invalid report profile accepted")
		}
	}
	rule := reportRule(Action{Kind: "result"})
	rule.Match.Subscriber = ""
	policy := RuleSet{Rules: []Rule{rule}}
	req := p.reportRequest("sub-a", mapkit.DeliveryMemoryCapacityExceeded)
	for _, edit := range []func(*mapkit.ReportSMDeliveryStatusRequest){
		func(r *mapkit.ReportSMDeliveryStatusRequest) { r.MSISDN = "99900007" },
		func(r *mapkit.ReportSMDeliveryStatusRequest) { r.ServiceCentreAddress = "99900008" },
		func(r *mapkit.ReportSMDeliveryStatusRequest) { r.IMSI = "001010000000042" },
		func(r *mapkit.ReportSMDeliveryStatusRequest) { r.GPRSSupport = true },
		func(r *mapkit.ReportSMDeliveryStatusRequest) { r.SingleAttemptDelivery = true },
		func(r *mapkit.ReportSMDeliveryStatusRequest) { r.DeliveryOutcome = 3 },
		func(r *mapkit.ReportSMDeliveryStatusRequest) { r.Extensions.Ignored = true },
	} {
		bad := req
		edit(&bad)
		ev := Event{}
		if _, ok := p.matchReport(policy, bad, &ev); ok || ev.Outcome != "invalid_profile" {
			t.Fatal("wildcard admitted unexpected request")
		}
	}
	p.Report.ShareSRI = false
	p.Routes = nil
	synctest.Test(t, func(t *testing.T) {
		e, err := NewEngine(p)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Shutdown(context.Background())
		sri := sriRequest(p)
		sri.BindingID = "query"
		if _, err = e.Submit("sri", sri); err != ErrInvalid {
			t.Fatal("implicit lookup")
		}
		if _, _, err = e.ReplaceRules(p.HLR, "", []Rule{{ID: "sri", Match: Match{Procedure: procedure}, Action: Action{Kind: "silence"}}}); err != ErrInvalid {
			t.Fatal("implicit SRI rule")
		}
		for _, bad := range []Rule{
			{ID: "bad", Match: Match{Procedure: reportProcedure, Message: "x"}, Action: Action{Kind: "result"}},
			{ID: "bad", Match: Match{Procedure: reportProcedure, IMSI: "present"}, Action: Action{Kind: "result"}},
			{ID: "bad", Match: Match{Procedure: reportProcedure, DeliveryOutcome: "unknown"}, Action: Action{Kind: "result"}},
			{ID: "bad", Match: Match{Procedure: reportProcedure}, Action: Action{Kind: "result", StoredMSISDN: "stored-a"}},
			reportRule(Action{Kind: "result", StoredMSISDN: "unexpected"}),
			reportRule(Action{Kind: "result", Fixture: "route-a"}),
			reportRule(Action{Kind: "map_error", Error: "systemFailure"}),
			reportRule(Action{Kind: "map_error", Error: "dataMissing", StoredMSISDN: "stored-a"}),
			reportRule(Action{Kind: "silence", DelayMS: 1}),
		} {
			if _, _, err = e.ReplaceRules(p.HLR, "", []Rule{bad}); err != ErrInvalid {
				t.Fatal("bad report rule", bad, err)
			}
		}
		setPolicy(t, e, p.HLR, rule)
		q := reportSubmission()
		q.DeliveryOutcome = "memoryCapacityExceeded"
		receipt, err := e.Submit("zero", q)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		op, err := e.Operation(receipt.ID)
		if err != nil || op.Outcome != "result" || op.DeliveryOutcome != q.DeliveryOutcome || op.Result != nil {
			t.Fatal(op, err)
		}
	})
}

func TestReportSharedGateway(t *testing.T) {
	p := gmscProfile(t)
	p.Report = reportProfile(t).Report
	synctest.Test(t, func(t *testing.T) {
		e := gmscEngine(t, p)
		p.Report.StoredAliases["sub-a"] = "changed"
		slow := reportRule(Action{Kind: "result", DelayMS: 250, StoredMSISDN: "stored-a"})
		slow.Match.DeliveryOutcome = "absentSubscriber"
		wildcard := reportRule(Action{Kind: "map_error", Error: "messageWaitingListFull"})
		wildcard.ID = "catch"
		wildcard.Match.Subscriber = ""
		if _, _, err := e.ReplaceRules(p.HLR, "", []Rule{slow, wildcard, goodRule(0)}); err != nil {
			t.Fatal(err)
		}
		q := reportSubmission()
		first, err := e.Submit("report", q)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		other := q
		other.DeliveryOutcome = "successfulTransfer"
		if _, err = e.Submit("report", other); err != ErrConflict {
			t.Fatal("key reused")
		}
		second, err := e.Submit("other", other)
		if err != nil {
			t.Fatal(err)
		}
		sri := sriRequest(p)
		sri.BindingID = q.BindingID
		lookup, err := e.Submit("lookup", sri)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		op, _ := e.Operation(first.ID)
		failure, _ := e.Operation(second.ID)
		route, _ := e.Operation(lookup.ID)
		if op.State != "pending" || failure.Outcome != "map_error" || failure.LocalError != 33 || failure.DeliveryOutcome != "successfulTransfer" ||
			route.Outcome != "result" || route.Result == nil || route.Result.MTBindingID != "deliver" || len(e.grants) != 1 {
			t.Fatal(op, failure, route)
		}
		setPolicy(t, e, p.HLR, reportRule(Action{Kind: "silence"}))
		time.Sleep(250 * time.Millisecond)
		synctest.Wait()
		op, _ = e.Operation(first.ID)
		if op.Outcome != "result" || op.StoredMSISDN != "stored-a" || op.Result != nil || op.LookupID != "" || op.DeliveryOutcome != "absentSubscriber" || len(e.grants) != 1 {
			t.Fatal(op)
		}
		rows, _ := e.Events("", 100)
		if len(rows.Events) != 11 || e.pending != 0 || e.localInbound != 0 {
			t.Fatal("unexpected work", len(rows.Events))
		}
		mt, err := e.Submit("explicit-mt", mtSubmission(route))
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if delivered, _ := e.Operation(mt.ID); delivered.Outcome != "result" || delivered.LookupID != route.ID {
			t.Fatal(delivered)
		}
	})
}

func TestReportStoredNumberAuthorization(t *testing.T) {
	p := reportProfile(t)
	e := Engine{profile: p}
	for _, tc := range []struct {
		reply       mapkit.ReportSMDeliveryStatusResult
		want, label string
	}{
		{mapkit.ReportSMDeliveryStatusResult{}, "result", ""},
		{mapkit.ReportSMDeliveryStatusResult{Parameter: mapkit.Some(mapkit.ReportSMDeliveryStatusResultParam{})}, "result", ""},
		{storedReport(p.Subscribers["sub-a"]), "result", "stored-a"},
		{storedReport(p.Subscribers["sub-b"]), "", ""},
		{storedReport("99900009999"), "", ""},
	} {
		op := &operation{request: reportSubmission()}
		e.reportOutcome(op, tc.reply)
		if op.Outcome != tc.want || op.StoredMSISDN != tc.label || op.Result != nil {
			t.Fatal(op)
		}
	}
	e.profile.Report.StoredAliases = nil
	op := &operation{request: reportSubmission()}
	e.reportOutcome(op, storedReport(p.Subscribers["sub-a"]))
	if op.Outcome != "" || op.StoredMSISDN != "" {
		t.Fatal("unapproved alias", op)
	}
}

func TestReportTerminals(t *testing.T) {
	p := reportProfile(t)
	p.Limits.Pending = 1
	synctest.Test(t, func(t *testing.T) {
		e, err := NewEngine(p)
		if err != nil {
			t.Fatal(err)
		}
		defer e.Shutdown(context.Background())
		q := reportSubmission()
		for _, tc := range []struct {
			key, want string
			code      int
		}{
			{unknownSubscriber, "map_error", 1}, {"messageWaitingListFull", "map_error", 33}, {"dataMissing", "map_error", 35}, {"unexpectedDataValue", "map_error", 36},
			{"timeout", "timeout", 0}, {"cancel", "canceled", 0}, {"loss", "transport_error", 0},
		} {
			action := Action{Kind: "silence"}
			if tc.code != 0 {
				action = Action{Kind: "map_error", Error: tc.key, DelayMS: 10}
			}
			setPolicy(t, e, p.HLR, reportRule(action))
			r, err := e.Submit(tc.key, q)
			if err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if _, err = e.Submit("busy", q); err != ErrLimit {
				t.Fatal(err)
			}
			switch tc.key {
			case "timeout":
				time.Sleep(3 * time.Second)
			case "cancel":
				if err = e.Cancel(r.ID); err != nil {
					t.Fatal(err)
				}
			case "loss":
				e.binding.Close()
			default:
				time.Sleep(10 * time.Millisecond)
			}
			synctest.Wait()
			op, err := e.Operation(r.ID)
			if err != nil || op.Outcome != tc.want || op.DeliveryOutcome != q.DeliveryOutcome || op.LocalError != tc.code || op.MapError != action.Error ||
				op.Result != nil || op.StoredMSISDN != "" || op.LookupID != "" || op.Ownership != r.Ownership || op.BindingGeneration == 0 {
				t.Fatal(op, err)
			}
			if retry, err := e.Submit(tc.key, q); retry != r || err != nil {
				t.Fatal("lost receipt", err)
			}
		}
		rows, _ := e.Events("", 100)
		if len(rows.Events) != 25 || e.pending != 0 || e.localInbound != 0 || len(e.grants) != 0 {
			t.Fatal("unexpected work", len(rows.Events))
		}
		for _, ev := range rows.Events {
			if ev.Procedure != reportProcedure || ev.DeliveryOutcome != q.DeliveryOutcome || ev.AddressForm != "msisdn" || ev.LookupID != "" || ev.TPDU != "" || ev.MapError != "" && ev.LocalError == 0 {
				t.Fatal(ev)
			}
		}
	})
}

// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Public call correlation, route authorization, cleanup and MT envelope budget checks.
// SPDX-AI-Date: 2026-12-17

package sim

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
	"github.com/skill215/mapkit/sigtran"
	"github.com/skill215/mapkit/sms"
)

func TestMemoryIdentity(t *testing.T) {
	i := mapkit.CallInfo{LocalID: "g", PeerID: "h", Generation: 7, TransactionID: "\x00\x01", InvokeID: -1}
	h := mapkit.InboundInfo{LocalID: "h", PeerID: "g", Generation: 7, TransactionID: "\x00\x01", InvokeID: -1}
	if outbound(i) != inbound(h) {
		t.Fatal("memory key mismatch")
	}
	for _, change := range []func(*mapkit.InboundInfo){
		func(v *mapkit.InboundInfo) { v.Generation++ },
		func(v *mapkit.InboundInfo) { v.TransactionID = "\x01" },
		func(v *mapkit.InboundInfo) { v.InvokeID = 1 },
		func(v *mapkit.InboundInfo) { v.PeerID, v.LocalID = v.LocalID, v.PeerID },
	} {
		other := h
		change(&other)
		if outbound(i) == inbound(other) {
			t.Fatal("distinct identities collided")
		}
	}
}

func TestWrongMemoryBinding(t *testing.T) {
	for _, fault := range []string{"request", "procedure", "generation"} {
		t.Run(fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, err := DefaultProfile()
				if err != nil {
					t.Fatal(err)
				}
				link, err := connect(p)
				if err != nil {
					t.Fatal(err)
				}
				start := link.Start
				link.Start = func(ctx context.Context, q mapkit.SRISMRequest) (mapkit.CallInfo, <-chan mapkit.SRISMOutcome, error) {
					if fault == "request" {
						q.Priority = !q.Priority
					}
					f, d, err := start(ctx, q)
					if fault == "procedure" {
						f.Procedure = mapkit.GatewayV3ReportSMDeliveryStatus
					}
					if fault == "generation" {
						f.Generation++
					}
					return f, d, err
				}
				e, err := NewEngineWithMemory(p, link)
				if err != nil {
					t.Fatal(err)
				}
				q := Request{CorrelationID: "test", Source: p.GMSC, Target: p.HLR, Subscriber: "sub-a", Procedure: procedure, TimeoutMS: 1}
				op, err := e.Submit("k", q)
				if err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				time.Sleep(time.Millisecond)
				synctest.Wait()
				e.Shutdown(t.Context())
				got, err := e.Operation(op.ID)
				want := "local_error"
				if fault == "generation" {
					want = "timeout"
				}
				if err != nil || got.Outcome != want || len(e.live) != 0 || e.pending != 0 || e.written != 2 {
					t.Fatalf("state after %s: %+v", fault, got)
				}
			})
		})
	}
}

func TestRouteAuthorization(t *testing.T) {
	p, err := DefaultProfile()
	if err != nil {
		t.Fatal(err)
	}
	q := p.Routes["route-a"].result()
	for _, tc := range []struct {
		name string
		edit func(*mapkit.SRISMResult)
	}{
		{"IMSI", func(v *mapkit.SRISMResult) { v.IMSI = "001010000000043" }},
		{"network node", func(v *mapkit.SRISMResult) { v.NetworkNodeNumber = "99900004" }},
		{"SMSF", func(v *mapkit.SRISMResult) { v.Indicator = mapkit.SMSF3GPPNode }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := q
			tc.edit(&v)
			e := &Engine{profile: p, pending: 1, events: make([]Event, 1)}
			op := &operation{request: Request{Subscriber: "sub-a"}, route: "route-a"}
			e.complete(op, mapkit.SRISMOutcome{Reply: v}, nil)
			if op.Result != nil || op.Reason != "invalid_reply" {
				t.Fatal("issued an unauthorized reference")
			}
		})
	}
}

func TestUnmatchedMustWin(t *testing.T) {
	for _, err := range []error{mapkit.ErrTransport, mapkit.ErrTimeout, context.DeadlineExceeded} {
		e := &Engine{pending: 1, events: make([]Event, 2), profile: Profile{Limits: Limits{Results: 1}}}
		op := new(operation)
		e.complete(op, mapkit.SRISMOutcome{Err: err}, errUnmatched)
		if e.written != 1 || e.events[0].Kind != "completed" || op.Reason == "unmatched" {
			t.Fatal("reported a losing cancellation")
		}
	}
}

// A single valid TPDU can exceed the budget of a single UDT. Use the
// actual M2 fixture and a fixed synthetic OTID for this offline vector.
func TestMTProfileBudget(t *testing.T) {
	p, err := DefaultProfile()
	if err != nil {
		t.Fatal(err)
	}
	parts, err := (sms.Fields{Direction: sms.MT, DCS: sms.GSM7, Address: sms.Address{TOA: 0xd0, Value: "Lab"}, Timestamp: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}).EncodeText(strings.Repeat("A", 160))
	if err != nil || len(parts) != 1 || len(parts[0].Bytes()) != 156 {
		t.Fatal("unexpected TPDU")
	}
	request := mapkit.MTForwardSMRequest{
		SMRPDA: mapkit.SMRPDA{IMSI: mapkit.Some(p.Routes["route-a"].IMSI)},
		SMRPOA: mapkit.SMRPOA{ServiceCentre: mapkit.Some(mapkit.Address{Digits: p.ServiceCentreAddress})},
		TPDU:   parts[0],
	}
	payload, err := (codec.ForwardSMBegin{OTID: "\x00\x00\x00\x01", InvokeID: 1, Request: request}).Marshal()
	if err != nil || len(payload) != 232 {
		t.Fatal("unexpected Begin size")
	}
	party := func(ssn uint8, gt string) sigtran.Address {
		return sigtran.Address{SSN: ssn, RouteOnGT: true, GlobalTitle: mapkit.Some(sigtran.GlobalTitle{Digits: gt, NumberingPlan: 1, NatureOfAddress: 4})}
	}
	called, calling := party(8, "999000000000008"), party(6, "999000000000006")
	for _, want := range []int{234, 232, 230} {
		if want == 232 {
			called.PointCode = mapkit.Some(uint16(22))
		}
		if want == 230 {
			calling.PointCode = mapkit.Some(uint16(11))
		}
		limit, err := sigtran.MaxPayload(called, calling)
		if err != nil || limit != want {
			t.Fatalf("budget %d, want %d", limit, want)
		}
		wire, err := (sigtran.UDT{Called: called, Calling: calling, Payload: payload, ReturnOnError: true}).Marshal()
		if len(payload) > limit {
			if err != sigtran.ErrTooLarge || wire != nil {
				t.Fatal("oversize was not refused")
			}
		} else if err != nil || len(wire) == 0 {
			t.Fatal("failed within budget", err)
		}
	}
}

// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Fixed Alert v2 bytes and caller-side Continue, Abort and Reject evidence.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"context"
	"encoding/hex"
	"testing"
	"testing/synctest"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

// Fixed BER, derived from the M1 envelope, the synthetic numbers in
// alert-profile.json, context 23 version 2, operation 64 and Invoke 7.
// The ACK has just the Invoke ID. A nested operation with an empty
// SEQUENCE is a different wire value and must fail decoding.
func TestAlertWire(t *testing.T) {
	const tid = "\x00\x12\xa0\x07"
	const begin = "624248040012a0076b1e281c060700118605010101a011600f80020780a109060704000001001702" +
		"6c1aa11802010702014030100407919909001032f404059199090020"
	const accepted = "49040012a0076b2a2828060700118605010101a01d611b80020780a109060704000001001702a203020100a305a103020100"
	want := codec.AlertServiceCentreBegin{OTID: tid, InvokeID: 7, Request: alertProfile(t).alertRequest("sub-a")}
	wire, err := want.Marshal()
	if err != nil || hex.EncodeToString(wire) != begin {
		t.Fatalf("unexpected Begin %x %v", wire, err)
	}
	if got, err := codec.ParseAlertServiceCentreBegin(wire); err != nil || got != want {
		t.Fatal("Begin decode", err)
	}
	for _, tc := range []struct {
		raw   string
		reply mapkit.AlertServiceCentreReply
	}{
		{"6439" + accepted + "6c05a203020107", mapkit.AlertServiceCentreResult{}},
		{"643c" + accepted + "6c08a306020107020123", mapkit.AlertServiceCentreError{Code: mapkit.DataMissing}},
		{"6440" + accepted + "6c0ca20a02010730050201403000", nil},
	} {
		raw, err := hex.DecodeString(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		env, err := codec.ParseEnvelope(raw)
		if err != nil {
			t.Fatal(err)
		}
		got, err := env.AlertServiceCentreResponse()
		if tc.reply == nil {
			if err == nil {
				t.Fatal("accepted a result parameter")
			}
			continue
		}
		expected := codec.AlertServiceCentreResponse{Kind: codec.End, Accept: true, DTID: tid, InvokeID: 7, Reply: tc.reply}
		if err != nil || got != expected {
			t.Fatal("response decoding", err)
		}
		b, err := expected.Marshal()
		if err != nil || hex.EncodeToString(b) != tc.raw {
			t.Fatal("response encoding", err)
		}
	}
}

// A controlled Memory peer emits TCAP decisions outside the normal
// receiver's rule vocabulary. All requests go through Engine.Submit.
func TestAlertDialogue(t *testing.T) {
	p := alertProfile(t)
	synctest.Test(t, func(t *testing.T) {
		h, err := newNode(p, p.HLR)
		if err != nil {
			t.Fatal(err)
		}
		sc, err := newNode(p, p.Alert.IWMSC)
		if err != nil {
			h.Close()
			t.Fatal(err)
		}
		caller, _, err := mapkit.ConnectMemory(h, sc, p.Limits.Pending)
		if err != nil {
			h.Close()
			sc.Close()
			t.Fatal(err)
		}
		side := &networkSide{memory: true, startAlert: memoryStart(caller.StartAlertServiceCentre), bindings: map[string]serviceBinding{
			p.Alert.BindingID: {service: p.HLR, peer: p.Alert.IWMSC, role: "hlr", originateAlert: true},
		}}
		e := startEngine(p, Binding{Receive: h.Receive, Close: func() { h.Close(); sc.Close() }}, side)
		defer e.Shutdown(context.Background())
		ctx := t.Context()
		for _, tc := range []struct{ kind, want, reason string }{
			{"continue", "result", ""},
			{"accept", "map_error", ""},
			{"refusal", "abort", "dialogue_refusal"},
			{"user", "abort", "user_abort"},
			{"provider", "abort", "provider_abort"},
			{"reject", "reject", "component_reject"},
		} {
			r, err := e.Submit(tc.kind, alertSubmission())
			if err != nil {
				t.Fatal(err)
			}
			raw, err := sc.Receive(ctx)
			if err != nil {
				t.Fatal(err)
			}
			in := raw.(*mapkit.AlertServiceCentreInbound)
			switch tc.kind {
			case "continue":
				err = in.RespondInContinue(ctx, mapkit.AlertServiceCentreResult{})
			case "accept":
				if err = in.Continue(ctx); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if op, _ := e.Operation(r.ID); op.State != "pending" {
					t.Fatal("empty Continue settled call")
				}
				err = in.ReturnError(ctx, mapkit.AlertServiceCentreError{Code: mapkit.SystemFailure})
			case "refusal":
				err = in.Abort(ctx, mapkit.DialogueRefusal{Diagnostic: 2})
			case "user":
				err = in.Abort(ctx, mapkit.UserAbort{Reason: mapkit.UserResourceLimitation})
			case "provider":
				err = in.Abort(ctx, mapkit.ProviderAbort{Source: mapkit.DialogueProvider})
			case "reject":
				err = in.Reject(ctx, mapkit.Problem{Class: mapkit.InvokeProblem, Code: 1})
			}
			if err != nil {
				t.Fatal(tc.kind, err)
			}
			synctest.Wait()
			op, err := e.Operation(r.ID)
			if err != nil || op.Outcome != tc.want || op.Reason != tc.reason || tc.want == "map_error" && op.LocalError != 34 ||
				tc.reason != "" && op.Layer != "tcap" || h.Stats() != (mapkit.Stats{}) || sc.Stats() != (mapkit.Stats{}) {
				t.Fatal(tc.kind, op, h.Stats(), sc.Stats(), err)
			}
		}
		if rows, _ := e.Events("", 100); len(rows.Events) != 12 {
			t.Fatal("extra events")
		}
	})
}

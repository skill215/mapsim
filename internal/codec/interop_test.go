// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Synthetic identity queries and matching result and error dialogues.
// SPDX-AI-Date: 2026-12-25

package codec_test

import (
	"bytes"
	"testing"

	"github.com/skill215/mapkit/codec"
)

func TestSyntheticLookupReplies(t *testing.T) {
	msisdn := codec.Address{Digits: "99900001234"}
	sc := codec.Address{Digits: "99900002"}
	const imsi = "001010000000042"

	wire := func(m interface{ Marshal() ([]byte, error) }) []byte {
		t.Helper()
		raw, err := m.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	send := codec.SendIMSIBegin{OTID: tid, InvokeID: 7, Request: codec.SendIMSIRequest{MSISDN: msisdn}}
	first := codec.Phase1SRISMBegin{OTID: tid, InvokeID: 8, Request: codec.Phase1SRISMRequest{MSISDN: msisdn, Priority: true, ServiceCentreAddress: sc}}
	if got, err := codec.ParseSendIMSIBegin(wire(send)); err != nil || got != send {
		t.Fatal("identity request", err)
	}
	if got, err := codec.ParsePhase1SRISMBegin(wire(first)); err != nil || got != first {
		t.Fatal("routing request", err)
	}
	for _, raw := range [][]byte{wire(send), wire(first)} {
		if _, err := codec.ParseSRISMBegin(raw); err == nil {
			t.Fatal("accepted legacy dialogue as gateway v3")
		}
	}
	for _, e := range []codec.SendIMSIEnd{
		{DTID: send.OTID, InvokeID: send.InvokeID, Reply: codec.SendIMSIResult{IMSI: imsi}},
		{DTID: send.OTID, InvokeID: send.InvokeID, Reply: codec.SendIMSIUnknownSubscriber{}},
	} {
		raw := wire(e)
		got, err := codec.ParseSendIMSIEnd(raw)
		if err != nil || got.DTID != e.DTID || got.InvokeID != e.InvokeID || got.Reply != e.Reply || !bytes.Equal(raw, wire(got)) {
			t.Fatal("identity reply", err)
		}
	}
	loc := codec.Phase1LocationInfoWithLMSI{MSCNumber: codec.Address{Digits: "99900003"}}
	for _, e := range []codec.Phase1SRISMEnd{
		{DTID: first.OTID, InvokeID: first.InvokeID, Reply: codec.Phase1SRISMResult{IMSI: imsi, Location: loc}},
		{DTID: first.OTID, InvokeID: first.InvokeID, Reply: codec.Phase1SRISMUnknownSubscriber{}},
	} {
		raw := wire(e)
		got, err := codec.ParsePhase1SRISMEnd(raw)
		if err != nil || got.DTID != e.DTID || got.InvokeID != e.InvokeID || got.Reply != e.Reply || !bytes.Equal(raw, wire(got)) {
			t.Fatal("routing reply", err)
		}
	}
}

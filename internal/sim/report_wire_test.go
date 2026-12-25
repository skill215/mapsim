// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Independent Gateway v3 operation 47 fixtures and malformed procedure checks.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

// The M1 synthetic addresses, Invoke 7 and Gateway v3 envelope. The
// argument contains two ISDN addresses and the mandatory ENUMERATED.
// Neither the request nor the results contain serving-node lists.
const reportBeginHex = "624548040012a0076b1e281c060700118605010101a011600f80020780a109060704000001001403" +
	"6c1da11b02010702012f30130407919909001032f4040591990900200a0101"

func wrongReportContext(t *testing.T) []byte {
	t.Helper()
	wire, err := hex.DecodeString(reportBeginHex)
	if err != nil {
		t.Fatal(err)
	}
	gateway := []byte{6, 7, 4, 0, 0, 1, 0, 20, 3}
	if bytes.Count(wire, gateway) != 1 {
		t.Fatal("Gateway OID")
	}
	wire[bytes.Index(wire, gateway)+len(gateway)-2] = 24
	if _, err := codec.ParseReportSMDeliveryStatusBegin(wire); err == nil {
		t.Fatal("operation 47 accepted under MwdMngt v3")
	}
	return wire
}

func TestReportWire(t *testing.T) {
	const tid = "\x00\x12\xa0\x07"
	const accepted = "49040012a0076b2a2828060700118605010101a01d611b80020780a109060704000001001403a203020100a305a103020100"
	p := reportProfile(t)
	wrongReportContext(t)
	for _, tc := range []struct {
		name  string
		value byte
	}{
		{"memoryCapacityExceeded", 0}, {"absentSubscriber", 1}, {"successfulTransfer", 2},
	} {
		wire, err := hex.DecodeString(reportBeginHex)
		if err != nil {
			t.Fatal(err)
		}
		wire[len(wire)-1] = tc.value
		want := codec.ReportSMDeliveryStatusBegin{OTID: tid, InvokeID: 7, Request: p.reportRequest("sub-a", deliveryOutcomes[tc.name])}
		got, err := codec.ParseReportSMDeliveryStatusBegin(wire)
		if err != nil || got != want || got.Request.FailedSMServingNodes.Present() {
			t.Fatalf("report %s: %v", tc.name, err)
		}
		if b, err := want.Marshal(); err != nil || !bytes.Equal(wire, b) {
			t.Fatalf("wrong Begin %x %v", b, err)
		}
		if checkReportBudget(want.Request, len(wire)) != nil || checkReportBudget(want.Request, len(wire)-1) != ErrReportSize {
			t.Fatal("UDT budget")
		}
		if _, err := codec.ParseSRISMBegin(wire); err == nil {
			t.Fatal("report decoded as SRI")
		}
	}
	for _, tc := range []struct {
		raw   string
		reply mapkit.ReportSMDeliveryStatusReply
	}{
		{"6439" + accepted + "6c05a203020107", mapkit.ReportSMDeliveryStatusResult{}},
		{"6449" + accepted + "6c15a213020107300e02012f30090407919909001032f4", storedReport(p.Subscribers["sub-a"])},
		{"643c" + accepted + "6c08a306020107020121", mapkit.ReportSMDeliveryStatusError{Code: mapkit.MessageWaitingListFull}},
	} {
		b, err := hex.DecodeString(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		env, err := codec.ParseEnvelope(b)
		if err != nil {
			t.Fatal(err)
		}
		got, err := env.ReportSMDeliveryStatusResponse()
		want := codec.ReportSMDeliveryStatusResponse{Kind: codec.End, Accept: true, DTID: tid, InvokeID: 7, Reply: tc.reply}
		if err != nil || got != want {
			t.Fatalf("wrong End %v %v", tc.reply, err)
		}
		if data, err := want.Marshal(); err != nil || !bytes.Equal(data, b) {
			t.Fatalf("wrong End %x %v", data, err)
		}
	}
}

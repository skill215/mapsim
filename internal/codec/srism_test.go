// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Independent synthetic fixtures, malformed input and SRI-SM profile tests.
// SPDX-AI-Date: 2026-12-17

package codec_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/skill215/mapkit/codec"
)

// See docs/validation.md for construction and independent checks.
const tid codec.TransactionID = "\x00\x12\xa0\x07"

func query() codec.SRISMBegin {
	return codec.SRISMBegin{OTID: tid, InvokeID: 7, Request: codec.SRISMRequest{
		MSISDN: "99900001234", Priority: true, ServiceCentreAddress: "99900002",
	}}
}

func success() codec.SRISMEnd {
	return codec.SRISMEnd{DTID: tid, InvokeID: 7, Reply: codec.SRISMResult{
		IMSI: "001010000000042", NetworkNodeNumber: "99900003",
	}}
}

func unknown() codec.SRISMEnd {
	return codec.SRISMEnd{DTID: tid, InvokeID: 7, Reply: codec.UnknownSubscriber{}}
}

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name + ".hex")
	if err != nil {
		t.Fatal(err)
	}
	return unhex(t, strings.Join(strings.Fields(string(data)), ""))
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	data, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestBeginFixture(t *testing.T) {
	wire := fixture(t, "begin")
	got, err := codec.ParseSRISMBegin(wire)
	if err != nil || got != query() {
		t.Fatalf("parse Begin = %+v, %v", got, err)
	}
	data, err := query().Marshal()
	if err != nil || !bytes.Equal(data, wire) {
		t.Fatalf("marshal Begin = %x, %v, want %x", data, err, wire)
	}
}

func TestEndFixtures(t *testing.T) {
	for name, want := range map[string]codec.SRISMEnd{"result": success(), "unknown": unknown()} {
		t.Run(name, func(t *testing.T) {
			wire := fixture(t, name)
			got, err := codec.ParseSRISMEnd(wire)
			if err != nil || got != want {
				t.Fatalf("parse End = %+v, %v", got, err)
			}
			data, err := want.Marshal()
			if err != nil || !bytes.Equal(data, wire) {
				t.Fatalf("marshal End = %x, %v, want %x", data, err, wire)
			}
		})
	}
}

func TestProfileBounds(t *testing.T) {
	for _, id := range []codec.TransactionID{"\x00", "\x00\x00", "\xff\x00\xff", tid} {
		for _, invoke := range []int8{-128, 0, 127} {
			b := query()
			b.OTID, b.InvokeID, b.Request.Priority = id, invoke, false
			data, err := b.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			got, err := codec.ParseSRISMBegin(data)
			if err != nil || got != b {
				t.Fatalf("Begin = %+v, %v", got, err)
			}
			e := success()
			e.DTID, e.InvokeID = id, invoke
			data, err = e.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			reply, err := codec.ParseSRISMEnd(data)
			if err != nil || reply != e {
				t.Fatalf("End = %+v, %v", reply, err)
			}
		}
	}
}

func TestInvalidInputs(t *testing.T) {
	for _, id := range []codec.TransactionID{"", "12345"} {
		b, e := query(), unknown()
		b.OTID, e.DTID = id, id
		if _, err := b.Marshal(); !errors.Is(err, codec.ErrTCAP) {
			t.Fatalf("OTID %x: %v", id, err)
		}
		if _, err := e.Marshal(); !errors.Is(err, codec.ErrTCAP) {
			t.Fatalf("DTID %x: %v", id, err)
		}
	}
	for _, value := range []string{"", "*12", "+1", "1 2", "1234567890123456"} {
		b := query()
		b.Request.MSISDN = value
		if _, err := b.Marshal(); err != codec.ErrParameter {
			t.Fatalf("MSISDN: %v", err)
		}
		b = query()
		b.Request.ServiceCentreAddress = value
		if _, err := b.Marshal(); err != codec.ErrParameter {
			t.Fatalf("SC: %v", err)
		}
		e := success()
		e.Reply = codec.SRISMResult{IMSI: "001010000000042", NetworkNodeNumber: value}
		if _, err := e.Marshal(); err != codec.ErrParameter {
			t.Fatalf("node: %v", err)
		}
	}
	e := success()
	e.Reply = codec.SRISMResult{IMSI: "00101", NetworkNodeNumber: "99900003"}
	if _, err := e.Marshal(); err != codec.ErrParameter {
		t.Fatalf("IMSI: %v", err)
	}
	e.Reply = nil
	if _, err := e.Marshal(); err != codec.ErrComponent {
		t.Fatalf("empty reply: %v", err)
	}
}

func TestRejectDamagedFrames(t *testing.T) {
	for _, name := range []string{"begin", "result", "unknown"} {
		wire := fixture(t, name)
		reject := func(b []byte) {
			t.Helper()
			if _, err := codec.ParseSRISMBegin(b); err == nil {
				t.Fatalf("accepted bad Begin %x", b)
			}
			if _, err := codec.ParseSRISMEnd(b); err == nil {
				t.Fatalf("accepted bad End %x", b)
			}
		}
		for i := range wire {
			reject(wire[:i])
		}
		reject(append(wire, 0))
		reject(append(wire, make([]byte, 4096)...))
		if name == "begin" {
			if _, err := codec.ParseSRISMEnd(wire); err == nil {
				t.Fatal("Begin accepted as End")
			}
		} else if _, err := codec.ParseSRISMBegin(wire); err == nil {
			t.Fatal("End accepted as Begin")
		}
	}
}

func TestRejectWrongSemantics(t *testing.T) {
	tests := []struct {
		name, frame, from, to string
		want                  error
	}{
		{"gateway v2", "begin", "001403", "001402", codec.ErrDialogue},
		{"other family v3", "result", "001403", "001903", codec.ErrDialogue},
		{"error context", "unknown", "001403", "001402", codec.ErrDialogue},
		{"protocol version", "begin", "80020780", "80020700", codec.ErrDialogue},
		{"diagnostic", "result", "a305a103020100", "a305a103020101", codec.ErrDialogue},
		{"invoke code", "begin", "02012d", "02012e", codec.ErrComponent},
		{"result code", "result", "02012d", "02012c", codec.ErrComponent},
		{"error code", "unknown", "020101", "020106", codec.ErrComponent},
		{"partial result", "result", "a21d02", "a71d02", codec.ErrComponent},
		{"missing priority", "begin", "8101ff", "8301ff", codec.ErrParameter},
		{"reserved numbering plan", "begin", "800791", "800792", codec.ErrParameter},
		{"interior filler", "begin", "99090010", "99f90010", codec.ErrParameter},
		{"nondecimal IMSI", "result", "00010100", "0a010100", codec.ErrParameter},
		{"missing node", "result", "810591", "820591", codec.ErrParameter},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := fixture(t, tc.frame)
			old := unhex(t, tc.from)
			if bytes.Count(b, old) != 1 {
				t.Fatal("fixture pattern must occur once")
			}
			b = bytes.Replace(b, old, unhex(t, tc.to), 1)
			var err error
			if tc.frame == "begin" {
				_, err = codec.ParseSRISMBegin(b)
			} else {
				_, err = codec.ParseSRISMEnd(b)
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestOptionalRequestFields(t *testing.T) {
	// Unknown plan is valid on the wire but differs from the configured M2 request.
	wire := bytes.Replace(fixture(t, "begin"), unhex(t, "800791"), unhex(t, "800790"), 1)
	if got, err := codec.ParseSRISMBegin(wire); err != nil || got.Request.MSISDNType.Plan() != 0 || got.Request == query().Request {
		t.Fatal("lost numbering plan")
	}
	wire = splice(t, "begin", 71, 71, "8b00", 1, 41, 43, 51)
	got, err := codec.ParseSRISMBegin(wire)
	if err != nil || got.Request == query().Request {
		t.Fatal("lost guidance indicator")
	}
	encoded, err := got.Marshal()
	if err != nil || !bytes.Equal(encoded, wire) {
		t.Fatal("guidance indicator did not round trip")
	}
}

func TestBERTrue(t *testing.T) {
	wire := bytes.Replace(fixture(t, "begin"), unhex(t, "8101ff"), unhex(t, "810101"), 1)
	if got, err := codec.ParseSRISMBegin(wire); err != nil || got != query() {
		t.Fatalf("BER TRUE = %+v, %v", got, err)
	}
}

func FuzzSRISM(f *testing.F) {
	for _, name := range []string{"begin", "result", "unknown"} {
		f.Add(fixture(f, name))
	}
	f.Add(splice(f, "begin", 71, 71, "910155", 1, 41, 43, 51))
	f.Add(splice(f, "unknown", 62, 62, "3003820155", 1, 53, 55))
	f.Fuzz(func(t *testing.T, data []byte) {
		check := func(err error) bool {
			t.Helper()
			d, inspectErr := codec.InspectSRISM(data)
			if inspectErr != nil {
				t.Fatal("typed decoder and inspector disagree")
			}
			if d.Count > 0 {
				if err != codec.ErrIgnoredFields {
					t.Fatal("encoded a value containing omitted fields")
				}
				return false
			}
			if err != nil {
				t.Fatal(err)
			}
			return true
		}
		if b, err := codec.ParseSRISMBegin(data); err == nil {
			encoded, err := b.Marshal()
			if !check(err) {
				return
			}
			if got, err := codec.ParseSRISMBegin(encoded); err != nil || got != b {
				t.Fatal("unstable Begin")
			}
		}
		if e, err := codec.ParseSRISMEnd(data); err == nil {
			encoded, err := e.Marshal()
			if !check(err) {
				return
			}
			if got, err := codec.ParseSRISMEnd(encoded); err != nil || got != e {
				t.Fatal("unstable End")
			}
		}
	})
}

// BenchmarkSRISMBegin measures the fixed request, without sockets or HTTP.
func BenchmarkSRISMBegin(b *testing.B) {
	data := fixture(b, "begin")
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := codec.ParseSRISMBegin(data); err != nil {
			b.Fatal(err)
		}
	}
}

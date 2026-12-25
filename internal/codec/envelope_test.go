// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Public mapkit decoder checks against mutations of the independent M1 fixtures.
// SPDX-AI-Date: 2026-12-17

package codec_test

import (
	"bytes"
	"testing"

	"github.com/skill215/mapkit/codec"
)

// Only the short lengths in these three fixed M1 fixtures are edited.
// Each offset identifies a containing length octet in the original tree.
func splice(t testing.TB, name string, start, end int, hex string, lengths ...int) []byte {
	t.Helper()
	b := fixture(t, name)
	data := unhex(t, hex)
	for _, i := range lengths {
		b[i] = byte(int(b[i]) + len(data) - (end - start))
	}
	return bytes.Join([][]byte{b[:start], data, b[end:]}, nil)
}

func TestBeginStructure(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire []byte
		want error
	}{
		{"missing AARQ", splice(t, "begin", 8, 40, "", 1), codec.ErrDialogue},
		{"missing invoke", splice(t, "begin", 40, 71, "", 1), codec.ErrComponent},
		{"linked invoke", splice(t, "begin", 47, 47, "800102", 1, 41, 43), codec.ErrComponent},
		{"global code", splice(t, "begin", 47, 50, "06022a2d", 1, 41, 43), codec.ErrComponent},
		{"missing argument", splice(t, "begin", 50, 71, "", 1, 41, 43), codec.ErrParameter},
		{"bad IP guidance", splice(t, "begin", 71, 71, "8b0100", 1, 41, 43, 51), codec.ErrParameter},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := codec.ParseSRISMBegin(tc.wire); err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestEndStructure(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire []byte
		want error
	}{
		{"missing AARE", splice(t, "result", 8, 52, "", 1), codec.ErrDialogue},
		{"bare End", splice(t, "result", 52, 85, "", 1), codec.ErrComponent},
		{"empty acknowledgement", splice(t, "result", 59, 85, "", 1, 53, 55), codec.ErrComponent},
		{"malformed result", splice(t, "result", 64, 85, "3000", 1, 53, 55, 60), codec.ErrParameter},
		{"invalid error data", splice(t, "unknown", 62, 62, "0500", 1, 53, 55), codec.ErrParameter},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := codec.ParseSRISMEnd(tc.wire); err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	// mapkit preserves the distinction between an omitted and an empty parameter.
	for _, param := range []string{"3000", "30030a0100"} {
		got, err := codec.ParseSRISMEnd(splice(t, "unknown", 62, 62, param, 1, 53, 55))
		if err != nil {
			t.Fatal(err)
		}
		v, ok := got.Reply.(codec.UnknownSubscriber)
		p, present := v.Parameter.Get()
		if !ok || !present || p.Diagnostic.Present() != (param != "3000") {
			t.Fatal("lost error parameter presence")
		}
	}
}

func TestUnknownAddition(t *testing.T) {
	// An unknown well-formed extension preserves known fields. Only
	// complete values can be sent again or authorize an exact route.
	wire := splice(t, "begin", 71, 71, "910155", 1, 41, 43, 51)
	got, err := codec.ParseSRISMBegin(wire)
	want := query()
	want.Request.Extensions.Ignored = true
	if err != nil || got != want {
		t.Fatalf("unknown addition: %v", err)
	}
	if _, err = got.Marshal(); err != codec.ErrIgnoredFields {
		t.Fatal("partial request encoded")
	}
	if _, err = codec.ParseSRISMBegin(splice(t, "begin", 71, 71, "910255", 1, 41, 43, 51)); err == nil {
		t.Fatal("accepted truncated extension")
	}
}

func TestComponentDiagnostics(t *testing.T) {
	result := fixture(t, "result")
	partial := bytes.Clone(result)
	partial[54] = 0xa7
	mixed := append(bytes.Clone(partial), result[54:]...)
	mixed[1] += 31
	mixed[53] += 31
	for form, wire := range map[codec.ComponentForm][]byte{codec.SingleComponent: result, codec.PartialResult: partial, codec.MultipleComponents: mixed} {
		got, err := codec.InspectComponents(wire)
		if err != nil || got != form {
			t.Fatalf("component %v, %v", got, err)
		}
		env, err := codec.ParseEnvelope(wire)
		if err != nil || env.Inspect().Components != form {
			t.Fatal("envelope inspection mismatch")
		}
		if _, err = env.SRISMResponse(); form != codec.SingleComponent && err != codec.ErrComponent {
			t.Fatal("unsupported reply was not rejected")
		}
	}
}

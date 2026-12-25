// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Synthetic origin lookup fixtures and Gateway v3 isolation.
// SPDX-AI-Date: 2026-12-21

package codec_test

import (
	"testing"

	"github.com/skill215/mapkit/codec"
)

// Rebuild the S2 shapes with the M1 addresses and OTID. Neither the
// IMSI retrieval v2 dialogue nor the phase 1 Invoke belongs to Gateway v3.
func TestS2OriginLookupIsolation(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire string
	}{
		{
			"sendIMSI-v2",
			"623948040012a0076b1e281c060700118605010101a011600f80020780a109060704000001001a02" +
				"6c11a10f02013702013a0407919909001032f4",
		},
		{
			"SRI-SM-v1",
			"622548040012a0076c1da11b02013c02012d" +
				"30138007919909001032f48101ff82059199090020",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, err := codec.ParseEnvelope(unhex(t, tc.wire))
			if err != nil || env.Kind() != codec.Begin || env.OTID() != tid {
				t.Fatalf("invalid TCAP Begin fixture: %v", err)
			}
			if _, err := env.SRISMBegin(); err != codec.ErrDialogue {
				t.Fatalf("Gateway v3 returned %v, want ErrDialogue", err)
			}
		})
	}

	// Same SRI argument and Invoke ID as the phase 1 fixture with the
	// Gateway v3 dialogue present. Operation 45 alone cannot select it.
	v3 := splice(t, "begin", 46, 47, "3c")
	got, err := codec.ParseSRISMBegin(v3)
	want := query()
	want.InvokeID = 60
	if err != nil || got != want {
		t.Fatalf("Gateway v3 control failed: %v", err)
	}
}

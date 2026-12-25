// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Malformed, ambiguous and oversized-depth JSON rejection tests.
// SPDX-AI-Date: 2026-12-16

package strictjson_test

import (
	"strings"
	"testing"

	"github.com/skill215/mapsim/internal/strictjson"
)

func TestDecode(t *testing.T) {
	type testRecord struct {
		Values []struct{ Subscriber string }
	}
	var record testRecord
	if err := strictjson.Decode([]byte(`{"values":[{"subscriber":"sub-a"},{"subscriber":"sub-b"}]}`), &record); err != nil || len(record.Values) != 2 {
		t.Fatal("valid input rejected")
	}
	for name, data := range map[string]string{
		"array":             `[]`,
		"second object":     `{} {}`,
		"truncated array":   `{"values":[`,
		"trailing syntax":   `{} !`,
		"invalid UTF-8":     `{"values":[{"subscriber":"` + "\xff" + `"}]}`,
		"deep object":       `{"values":` + strings.Repeat("[", 16) + strings.Repeat("]", 16) + "}",
		"unknown":           `{"values":[{"extra":true}]}`,
		"null":              `{"values":[null]}`,
		"wrong type":        `{"values":1}`,
		"escaped duplicate": `{"values":[],"\u0076alues":[]}`,
		"case duplicate":    `{"values":[{"subscriber":"one","Subscriber":"two"}]}`,
		"unicode fold":      `{"values":[{"subscriber":"one","ſubscriber":"two"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := strictjson.Decode([]byte(data), &testRecord{}); err == nil || err.Error() != "invalid JSON object" {
				t.Fatalf("expected a redacted error, got %v", err)
			}
		})
	}
}

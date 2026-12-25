// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Strict decoding for bounded startup and control JSON objects.
// SPDX-AI-Date: 2026-12-16

// Package strictjson rejects ambiguous inputs before applying API defaults.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

var errInvalid = errors.New("invalid JSON object")

// Decode expects a single object without duplicate fields or nulls.
// The caller bounds data. Decoder errors never include the input.
func Decode(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return errInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') || !contents(d, true, 1) {
		return errInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return errInvalid
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return errInvalid
	}
	return nil
}

func contents(d *json.Decoder, object bool, depth int) bool {
	if depth > 16 {
		return false
	}
	seen := make(map[string]bool)
	for d.More() {
		if object {
			tok, err := d.Token()
			key, ok := tok.(string)
			// Field names and fixture aliases are ASCII. Reject Unicode
			// alternatives that encoding/json could fold onto the same field.
			if len(key) != utf8.RuneCountInString(key) {
				return false
			}
			key = strings.ToLower(key)
			if err != nil || !ok || seen[key] {
				return false
			}
			seen[key] = true
		}
		tok, err := d.Token()
		if err != nil || tok == nil {
			return false
		}
		if delim, ok := tok.(json.Delim); ok && !contents(d, delim == '{', depth+1) {
			return false
		}
	}
	_, err := d.Token()
	return err == nil
}

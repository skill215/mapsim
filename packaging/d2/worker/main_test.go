// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Fixed qualification Guest and bounded private Ethernet/serial session.
// SPDX-AI-Date: 2026-12-26

//go:build linux && amd64

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestFixedInputs(t *testing.T) {
	for _, v := range []string{"stop", "take alert", "expect-error ready", "reconnect"} {
		if !command.MatchString(v) {
			t.Error(v)
		}
	}
	for _, v := range []string{"read", "take other", "stop\nconnect", "set endpoint", "stop ", "open"} {
		if command.MatchString(v) {
			t.Error(v)
		}
	}
	if !challenge.MatchString(hash([]byte("id"))) || challenge.MatchString("stale") || challenge.MatchString(hash(nil)+"0") {
		t.Fatal("invalid challenge grammar")
	}
}

func TestFrameBounds(t *testing.T) {
	for _, n := range []int{0, 13, 14, 256, maxFrame, maxFrame + 1} {
		src := bytes.Repeat([]byte{0x42}, n)
		want := n >= 14 && n <= maxFrame
		raw := append(binary.BigEndian.AppendUint32(nil, uint32(n)), src...)
		enc := []byte(base64.StdEncoding.EncodeToString(src))
		packet, e := decodeFrame(enc)
		b, err := readFrame(bytes.NewReader(raw))
		if (err == nil) != want || (e == nil) != want || want && (!bytes.Equal(packet, raw) || !bytes.Equal(b, src)) {
			t.Errorf("length %d", n)
		}
		if _, err = readFrame(bytes.NewReader(raw[:len(raw)-1])); err == nil {
			t.Errorf("truncated %d", n)
		}
		if _, e = decodeFrame(append(enc, '\r')); e == nil {
			t.Error("embedded delimiter")
		}
	}
}

func TestCheckedFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "local")
	data := []byte("fixture")
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p, p+".link"); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	f := checked(p, hash(data), int64(len(data)), &b)
	defer f.Close()
	got, e := io.ReadAll(f)
	if e != nil || !bytes.Equal(got, data) || !bytes.Equal(b.Bytes(), data) {
		t.Fatal("wrong content")
	}
	refuse := func(path, expected string, maximum int64) {
		defer func() {
			if recover() == nil {
				t.Error("accepted wrong file")
			}
		}()
		checked(path, expected, maximum, io.Discard).Close()
	}
	refuse(p, hash(nil), 12)
	refuse(p, hash(data), 2)
	refuse(p+".link", hash(data), 64)
}

func TestCleanRead(t *testing.T) {
	for _, input := range []string{"", "bad", "D1 {}\n"} {
		q := make(chan event, 3)
		readLines(bytes.NewBufferString(input), true, q)
		if len(input) > 3 {
			if v := <-q; v.tag != 'S' || string(v.data) != "{}" {
				t.Fatal("serial response")
			}
		}
		if (<-q).tag != 0 {
			t.Fatal("expected EOF")
		}
	}
}

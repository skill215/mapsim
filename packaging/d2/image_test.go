// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Integrated image command dispatch and argument isolation.
// SPDX-AI-Date: 2026-12-26

//go:build linux && amd64

package main

import (
	"reflect"
	"testing"
)

func TestImageDispatch(t *testing.T) {
	for _, cmd := range []string{"smoke", "pair", "serve", "health", "status", "runtime-kit", "peer-kit", "verify", "preflight", "--version"} {
		if imageDispatch([]string{"image", cmd}, "/opt/mapsim") != nil {
			t.Fatal(cmd)
		}
	}
	for _, cmd := range []string{"plan", "attach"} {
		input := []string{"image", "peer", cmd, "--profile", "/p"}
		want := []string{"image", cmd, "--profile", "/p"}
		if cmd == "attach" {
			want = append(want, "--guest", "/opt/mapsim")
		}
		if !reflect.DeepEqual(imageDispatch(input, "/opt/mapsim"), want) {
			t.Fatal(cmd)
		}
	}
	for _, args := range [][]string{{"image", "peer"}, {"image", "peer", "serve"}, {"image", "peer", "--guest"}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("invalid peer command")
				}
			}()
			imageDispatch(args, "/opt/mapsim")
		}()
	}
}

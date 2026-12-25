// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Socket-free fallback on untagged builds and non-Linux systems.
// SPDX-AI-Date: 2026-12-17

//go:build !linux || !mapkit_sctp

package sim

import (
	"errors"
	"io"
)

func NewSIGTRANEngine(Profile, io.Reader, bool) (*Engine, error) {
	return nil, errors.New("SIGTRAN requires Linux and a build with -tags mapkit_sctp")
}

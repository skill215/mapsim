<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: Public reproducible verification and supported test boundaries.
SPDX-AI-Date: 2026-12-25
-->

# Validation

## Evidence by layer

| Layer | Check | Boundary |
| --- | --- | --- |
| [Codec](../internal/codec) | Synthetic Begin and End fixtures, optional fields, error replies, BER fuzzing and separation of dialogue versions | Selected protocol subset |
| [Engine](../internal/sim) | Binding ownership, lookup permissions, expiration, cancellation, timeout, duplicate admission and shutdown | In-process and simulated peers |
| [HTTP](../internal/control) | Rule revisions, metadata, event cursors, identity and lost-receipt recovery | Loopback clients |
| [Distribution](distribution.md) | Version, commit, file hashes, boot identity, static executables, examples and smoke tests | No Go environment required |
| [Linux guest](sigtran-lab.md) | Opt-in tests of independent processes and SCTP associations | Dedicated guest required |

## Reproduce offline checks

Use the reference toolchain in [.go-version](../.go-version) and a populated module
cache. A C compiler is required for the race detector.

```sh
export GOWORK=off GOTOOLCHAIN=local GOPROXY=off MAPSIM_SCTP_GUEST=0
go mod verify
go vet -mod=readonly ./...
go test -mod=readonly -race -count=1 -shuffle=on ./...
go test -mod=readonly -race -count=1 -tags mapkit_sctp -overlay=scripts/guest-overlay.json ./...
go test -mod=readonly -race -count=1 -tags mapkit_sctp,mapsim_guest_lab ./...
go test ./internal/codec -run='^$' -fuzz=FuzzSRISM -fuzztime=100000x -parallel=2
```

The [acceptance workflow](../.github/workflows/ci.yml) also repeats the core race
suite, builds the archive and verifies an independent installation. Run
`python3 -IB scripts/package.py /absolute/new/output` from a clean tagged
checkout to reproduce the archive. Use `bash scripts/test-release.sh /absolute/new/output "$(git rev-parse HEAD)"`
to verify it twice and check rejection of mismatched revisions and changed files.

## Operating limits

Only synthetic data is included. The loopback checks neither load SCTP nor
qualify external networks. Test signaling in a dedicated guest. Record the
actual role, profile, direction, bindings and expected result for each peer.
A successful MAP operation cannot on its own establish delivery to a handset.

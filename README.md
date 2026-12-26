<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: Public simulator guide, coverage, architecture and reproducible workflows.
SPDX-AI-Date: 2026-12-26
-->

<div align="center">

# mapsim

**Programmable GSM MAP peers for SMS signaling tests**

[![Build](https://github.com/skill215/mapsim/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/skill215/mapsim/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v0.1.0-177c66)](https://github.com/skill215/mapsim/releases/tag/v0.1.0)
[![mapkit](https://img.shields.io/badge/mapkit-v0.4.0-365574)](https://github.com/skill215/mapkit/releases/tag/v0.4.0)
[![License](https://img.shields.io/badge/license-Apache--2.0-694b97)](LICENSE)

[中文](README.zh-CN.md) · [Install](#install) · [Coverage](#coverage) · [Architecture](#architecture) · [Workflows](#workflows) · [REST reference](docs/rest-api.md) · [Docker and offline Guest](packaging/d1/README.md)

</div>

Run a synthetic HLR, MSC, VLR or SMS gateway. Choose the response for each
subscriber, introduce a delay or keep the peer silent. Follow the TCAP dialogue
through a single operation ID and a cursor-based event stream.

| Goal | Start here |
| --- | --- |
| Try a routing query | [Local Memory walkthrough](#1--ask-the-hlr-for-a-route) |
| Automate a repeatable scenario | [Discovery, role checks and recovery](docs/rest-api.md#offline-ta-contract) |
| Review an isolated single-peer connection | [Source preview](packaging/d2/README.md) · [Peer declarations](packaging/d2/external.md) · [Version plan](packaging/d2/release.md) |
| Test a signaling peer | [Isolated Linux guest](docs/sigtran-lab.md) · [IPSP bindings](docs/ipsp.md) |

[Docker Hub](https://hub.docker.com/r/skill215/mapsim/tags) · Linux amd64 · `0.1.0-r1-memory` and `0.1.0-r1-sigtran`. The SIGTRAN image exports a runtime preparation kit and boots a dedicated kernel using a verified read-only runtime. See [installation and checksums](packaging/d1/README.md).

## Install

**Linux x86-64** · Ordinary user · Python 3.11+ for verification · No Go toolchain or source checkout required.

In an empty directory, download the [release assets](https://github.com/skill215/mapsim/releases/tag/v0.1.0).
For offline installation, transfer all three files and start at `sha256sum`.

```sh
set -eu
version=v0.1.0
name=mapsim-$version-linux-amd64
url=https://github.com/skill215/mapsim/releases/download/$version
for file in "$name.tar.gz" "$name.manifest.json" SHA256SUMS; do
  curl -fL --retry 3 -o "$file" "$url/$file"
done
sha256sum -c SHA256SUMS
test ! -e "$name"
tar -xzf "$name.tar.gz"
cmp "$name.manifest.json" "$name/manifest.json"
export MAPSIM_HOME="$PWD/$name"
"$MAPSIM_HOME/bin/mapsim" --version
python3 -IB "$MAPSIM_HOME/scripts/verify-install.py" --smoke
```

Expect `PASS private Memory acceptance`. The checks start and stop their own
loopback processes. They verify the installed executable digest, exercise 15
originating-message cases, run a message-waiting sequence and recover a lost
submission receipt. [File inventory and upgrade guide →](docs/distribution.md)

## Coverage

| Procedure | Initiator → responder | What to check |
| --- | --- | --- |
| [SRI-SM](docs/rest-api.md#configure-the-hlr) | SMS-GMSC → HLR | Route, unknown subscriber, delay or silence |
| [MT-ForwardSM](docs/rest-api.md#submit-mt-after-a-lookup) | SMS-GMSC → MSC | Second dialogue on an authorized route |
| [MO-ForwardSM](docs/rest-api.md#submit-mo-from-an-msc) | MSC → SMS-IWMSC | SMS-SUBMIT with mandatory or explicitly optional IMSI |
| [SendIMSI v2](docs/rest-api.md#direct-queries-and-lab-mo) | Query client → HLR | Identity lookup on an enabled binding |
| [Phase 1 SRI-SM](docs/rest-api.md#direct-queries-and-lab-mo) | Query client → HLR | Legacy routing query with independent permissions |
| [ReportSM-DeliveryStatus](docs/rest-api.md#report-an-mt-attempt) | SMS-GMSC → HLR | Delivery outcome and optional serving nodes |
| [ReadyForSM](examples/ready-profile.json) | VLR → HLR | Reachability and memory recovery |
| [AlertServiceCentre](docs/rest-api.md#send-an-alert-from-the-hlr) | HLR → SMS-IWMSC | Acknowledgement for the configured subscriber |

Profiles select direction, addressing and allowed outcomes. Check the actual
[capabilities](docs/rest-api.md#discover-and-approve) before each run.
[Protocol versions and limits →](docs/architecture.md#map-version-policy)

## Architecture

```mermaid
flowchart TB
    Client["REST client"] -->|"HTTP · 127.0.0.1"| API
    subgraph App["mapsim"]
      API["Admission and idempotency"] --> Roles["HLR · MSC · VLR · SMS gateways"]
      Config["Profiles and rules"] --> Roles
      Roles --> History["Operations and event cursor"]
    end
    History -->|"Receipts and outcomes"| Client
    Roles <--> Stack["mapkit v0.4.0 · MAP and TCAP"]
    Stack <--> Memory["Memory · local peers"]
    Stack <--> Guest["Isolated guest · SCCP / M3UA / SCTP"]
    Guest <--> Peer["Test peer"]
```

mapsim manages profiles, roles, operation history and route grants.
[mapkit](https://github.com/skill215/mapkit) handles the protocol and transports.
Memory exchanges encoded messages locally. An isolated Linux guest can run
independent endpoints over SIGTRAN.

> **Lab safety** · Use synthetic data. The unauthenticated control API only binds
> to loopback. Keep signaling experiments on a dedicated guest kernel.
> Containers and network namespaces share the host kernel.

## Workflows

### 1 · Ask the HLR for a route

Start `"$MAPSIM_HOME/bin/mapsim"`. In another terminal, change to the extracted
directory and install the HLR rules before submitting the query.

```sh
api=http://127.0.0.1:8080/sim/v1
curl -fsS -X PUT -H 'Content-Type: application/json' \
  --data-binary @examples/hlr-rules.json "$api/nodes/hlr-a/rules"
curl -isS -H 'Content-Type: application/json' -H 'Idempotency-Key: case-01-query' \
  --data-binary @examples/sri-sm.json "$api/operations"
```

Poll the returned `Location` on the same origin until `state=completed`.
Expect `result` with `msc-a` and three events in order, `invoke → result → completed`.
Use `sub-b` and a fresh key for `unknownSubscriber`.
[Automated polling and event inspection →](docs/rest-api.md#run-the-example)

### 2 · Deliver a message after a successful lookup

```mermaid
sequenceDiagram
    participant C as Client
    participant G as SMS-GMSC
    participant H as HLR
    participant M as MSC
    C->>G: Submit routing query
    G->>H: SRI-SM
    alt Route available
        H-->>G: IMSI and serving node
        G-->>C: Route reference and MT binding
        C->>G: Submit MT with reference
        G->>M: MT-ForwardSM
        M-->>G: Acknowledgement
        G-->>C: Completed operation
    else Unknown subscriber
        H-->>G: MAP error 1
        G-->>C: No MT grant
    end
```

Use the [two-step profile](examples/gmsc-profile.json). The client submits each leg
explicitly. A failed query grants no permission to send MT. A successful MAP reply
confirms the peer response. Verify end delivery independently.
[Try the complete example →](docs/rest-api.md#submit-mt-after-a-lookup)

### 3 · Exercise message waiting

Use the [waiting profile](examples/waiting-profile.json) for three separate
dialogues. Report the failed delivery, signal renewed reachability and alert the
service centre. The runner correlates operations and checks twelve events.

```sh
python3 -EBs "$MAPSIM_HOME/scripts/test-waiting-memory.py" "$MAPSIM_HOME/bin/mapsim"
```

If a submit response is lost, [resolve the existing receipt](docs/rest-api.md#recover-a-lost-receipt)
with the same key and boot identity. This avoids duplicate messages.

<details>
<summary><strong>Build and test from source</strong></summary>

Use the [pinned Go version](.go-version) and a C compiler for race tests.

```sh
export GOWORK=off GOTOOLCHAIN=local
go mod download
go mod verify
go mod tidy -diff
go build -mod=readonly ./...
go vet -mod=readonly ./...
go test -race -shuffle=on -count=1 ./...
go run ./cmd/mapsim
```

The default source build runs Memory. [Validation](docs/validation.md) describes
the optional build tags, test layers and isolated guest checks.

</details>

[Changelog](CHANGELOG.md) · [Apache-2.0](LICENSE) · [AI disclosure](AI_DISCLOSURE.md)

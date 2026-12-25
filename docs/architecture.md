<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: Roles, isolation, approval and protocol scope.
SPDX-AI-Date: 2026-12-25
-->

# Architecture

The [HTTP service](../cmd/mapsim/main.go) binds a loopback IP. A startup profile
provisions aliases, addresses, fixtures and permitted operations. The
[controller](../internal/control) validates requests before passing them to the
[simulation engine](../internal/sim). The engine owns rule revisions, bindings,
operation state, event cursors and route references.

## Phase 1 protocol scope

| Role | Operations |
| --- | --- |
| SMS-GMSC | SRI-SM, authorized MT-ForwardSM and delivery reports |
| HLR | Routing and identity replies, delivery reports, readiness and alerts |
| MSC | Accept MT and originate MO transfers |
| SMS-IWMSC | Accept MO transfers and service centre alerts |
| VLR | Originate subscriber readiness |

Availability depends on the profile, direction and binding. Query
[capabilities](rest-api.md#discover-and-approve) for the live grants.
An operation can complete before a responder records its reply. Match events by
operation or inbound ID and the owning binding. Do not infer a second invocation
from the order in which two independent participants write their events.

## MAP version policy

The development reference is 3GPP TS 29.002 V19.1.0. The default compatibility
target is the tested subset of V17.3.0. Enable [serving-node lists](rest-api.md#exchange-serving-node-lists)
explicitly. The Phase 1 lookup and SendIMSI v2 have their own decoders and
binding permissions. Neither lookup authorizes MT.

[mapkit v0.4.0](https://github.com/skill215/mapkit/releases/tag/v0.4.0)
supplies typed MAP calls, TCAP and transports. Only the supported typed replies
can be used. A parameterless SRI-SM systemFailure (local error 34) is outside
the supported reply set. A timeout alone cannot distinguish that case from
silence. Never grant a route on a failed or unrecognized reply.

## Transport boundaries

Memory runs both sides locally. [SIGTRAN](sigtran-lab.md) uses isolated Linux
endpoints. An [IPSP association](ipsp.md) can carry multiple roles, each with
an explicit binding. Reopening an association changes the generation. Obtain
fresh capabilities before sending more traffic. Retain the exact profile,
binding identities and external observations for reproducible tests.

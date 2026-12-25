<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: MAP role controls, events, guarded submission and receipt reconciliation.
SPDX-AI-Date: 2026-12-23
-->

# MAP simulator REST API

The [IPSP profile](ipsp.md#http-workflow) adds
binding selection, per-binding rule IDs and ETags, SRI error 6, optional
local cancellation and binding ownership on receipts and events. The
default Memory and dedicated ASP/SGP behavior is documented below.

By default Memory runs one SMS-GMSC and one HLR in the same process. In the
[SIGTRAN lab](sigtran-lab.md) they run as independent endpoints.
Both use mapkit v0.4.0. On shutdown the service stops new submissions and rule
writes. HTTP and protocol work drain concurrently for up to five
seconds. Unresolved calls see a disconnect if transport loss wins.
The API version `/sim/v1` is independent of the MAP application context
and the [3GPP release policy](architecture.md#map-version-policy).
The default profile accepts `sri-sm`. An enabled MSC accepts
[incoming MT](#configure-the-msc). The opt-in GMSC can
[submit MT after a lookup](#submit-mt-after-a-lookup) over Memory or
shared IPSP. An enabled MSC can [submit MO](#submit-mo-from-an-msc)
independently. An [SMS-IWMSC](#receive-mo-at-an-sms-iwmsc) can receive
MO on separate IPSP bindings. The HLR can [send a confirmed alert](#send-an-alert-from-the-hlr)
to an authorized SMS-IWMSC. The SMS-GMSC can
[report an MT attempt](#report-an-mt-attempt) to the HLR and optionally
[exchange serving-node lists](#exchange-serving-node-lists).
The VLR can [notify the HLR](#notify-the-hlr-from-a-vlr) of renewed
reachability or available memory.
Dedicated ASP/SGP remains SRI-only.

## Run the example

Start `go run ./cmd/mapsim` from the repository root. In a second terminal
in the same directory, use Bash, curl and jq to run a complete test.

```sh
set -euo pipefail
api=http://127.0.0.1:8080/sim/v1
curl -fsS "$api/links" | jq -e '.links[0].ready'
curl -fsS -X PUT -H 'Content-Type: application/json' \
  --data-binary @examples/hlr-rules.json "$api/nodes/hlr-a/rules"
id=$(curl -fsS -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: case-01-query' --data-binary @examples/sri-sm.json \
  "$api/operations" | jq -er .id)
for attempt in {1..50}; do
  op=$(curl -fsS "$api/operations/$id")
  if jq -e '.state == "completed"' <<<"$op" >/dev/null; then break; fi
  sleep 0.1
done
jq -e 'select(.outcome == "result" and .result.servingNode == "msc-a")' <<<"$op"
curl -fsS "$api/events?limit=100" | jq --arg id "$id" '.events[] | select(.operationId == $id)'
```

On a fresh server, expect revision 2, one successful operation and three
events in order (`invoke`, `result`, `completed`). Repeating the example with
the same key returns the retained operation. Use a fresh key after a rule
change to exercise the new behavior. To test the fallback rule, change
`subscriber` to `sub-b` and use a new key. Expect `outcome` of `map_error`
and `mapError` of `unknownSubscriber`.

## Startup profile

The HTTP listener has no authentication. Use it on a trusted local machine.
`-listen` accepts a numeric loopback address and port. For example,
`-listen 127.0.0.1:0` selects a free port and prints the base URL.
On interrupt or SIGTERM the server allows up to five seconds to drain
HTTP and pending work. A forced disconnect ends outstanding calls.

The [embedded profile](../internal/sim/default.json) provisions link
`memory-a`, source `gmsc-a`, target `hlr-a`, subscribers `sub-a` and `sub-b`,
and route `route-a` for `sub-a` to `msc-a`. It sets the service centre
address and priority. Use `-profile path/to/profile.json` to replace the
profile at startup. Use synthetic data only. The file limit is 1 MiB.
The server checks unique subscriber numbers, endpoint roles, supported
capabilities and the encodability of the requests and routes before binding.
An empty `allowedErrors` array disables the `unknownSubscriber` action.

| Profile setting | Default | Allowed |
| --- | ---: | ---: |
| `limits.pending` | 64 | 1–1024 |
| `limits.results` | 256 | 1–65536 |
| `limits.events` | 1024 | 1–65536 |
| `limits.rules` | 64 | 1–1024 |
| Number of subscribers | 2 | 1–1024 |
| Number of routes | 1 | 0–1024 |

Aliases, rule IDs and correlation IDs start with an ASCII letter followed
by up to 63 letters, digits, underscores, dots or hyphens. They must omit
configured subscriber, service centre and serving node numbers, IMSIs and LMSIs.
Use opaque test labels. Only aliases can select fixtures in HTTP requests.

## Resources

Paths are relative to `/sim/v1`. Send one UTF-8 JSON object up to 64 KiB
with `Content-Type: application/json` for POST and PUT. The decoder rejects
unknown or duplicate fields, nulls, trailing values and nesting beyond
16 levels. Responses are JSON with `Cache-Control: no-store`.

| Method and path | Purpose | Normal response |
| --- | --- | --- |
| `GET /links` | Inspect per-link readiness and blocking layer | `200` |
| `GET /capabilities` | Inspect process identity, grants, rule revisions and event position | `200` |
| `POST /preflight` | Compare the approved baseline and check one exact grant, read-only | `200` with `ETag` |
| `POST /commands/submit` | Admit one operation subject to that outbound preflight | `202` with ID and `Location` |
| `POST /commands/resolve` | Look up a retained acceptance without sending | `200` with original receipt and `Location` |
| `POST /links/{alias}/reopen` | Explicitly restart a fully retired SIGTRAN link with body `{}` | `202` |
| `GET /nodes/{node}/rules` | Read the current ordered rule set and revision | `200` with `ETag` |
| `PUT /nodes/{node}/rules` | Atomically replace an ordered responder rule set | `200` with revision and `ETag` |
| `POST /operations` | Admit a single outbound operation | `202` with ID and `Location` |
| `GET /operations/{id}` | Read progress or a retained terminal outcome | `200` |
| `POST /operations/{id}/cancel` | Request local cancellation with `{}` on shared IPSP or a GMSC, MO, Alert or report Memory profile | `202` |
| `GET /events?after={cursor}&limit={n}` | Read a bounded page in observation order | `200` with next cursor |

`GET /links` returns a `links` array. Each entry includes `alias`, `kind`
(`memory` or `sigtran`) and `ready`. Single-path profiles also identify
the `source` and `target`. Readiness measures engine
availability. Check the HLR rules separately. While draining, the
engine reports `ready: false` and `blockingLayer: "engine"`.

### SIGTRAN control

For dedicated ASP/SGP links, source and target remain GMSC and HLR.
Only the local HLR serves rules. The GMSC returns 404 for remote rules.
Only the local GMSC accepts operation submissions. The HLR returns 422
for attempts to originate SRI-SM. Retained retries still return their
original 202 during a link outage. Fresh requests require a ready peer.

The nested `sigtran` object includes `localNode`, `role`, `mode`, `bound`,
`sctpEstablished`, `asActive`, `destinationAvailable`, `routeBound`,
`generation`, `retired`, `reopenable`, both payload limits, pending
invokes, dialogues, inbound handles, notices, rejected routes and
generation-scoped discard counts. The first blocking layer can be
`sctp`, `as`, `destination`, `route`, `peer`, `closed` or `engine`.
Counters cannot identify which call was affected.

POST an empty JSON object to `/links/lab-a/reopen` after `reopenable`
becomes true. A 202 with `{"state":"starting"}` means setup started.
Poll readiness again. An unknown alias or Memory returns 404, a busy
generation returns 409 and shutdown returns 503. Route changes require
a fresh startup. No automatic reconnect or replay occurs.

## Configure the HLR

Initially `GET /nodes/hlr-a/rules` returns `{"revision":1,"rules":[]}`
and an opaque `ETag`. To replace the rules, PUT only the `rules` array
inside an object, as in [hlr-rules.json](../examples/hlr-rules.json).
An empty array clears the rules. Each successful PUT returns the new
`revision` and `ETag`. For concurrent updates supply the previous quoted tag
in `If-Match`. A stale tag returns `412`. Omitting the header or using
`*` replaces the current rules unconditionally. A failed update leaves the
entire previous revision intact.

```json
{
  "rules": [
    {
      "id": "known",
      "match": {"procedure": "sri-sm", "subscriber": "sub-a"},
      "action": {"kind": "result", "fixture": "route-a"}
    },
    {
      "id": "other",
      "match": {"procedure": "sri-sm"},
      "action": {"kind": "map_error", "error": "unknownSubscriber"}
    }
  ]
}
```

Rule IDs must be unique. The first matching rule wins at inbound Begin.
The HLR matches the decoded MSISDN to the selected subscriber. Omit
`match.subscriber` for a catch-all. Each rule requires `procedure: "sri-sm"`.

| Action | Requirements | Effect |
| --- | --- | --- |
| `result` | Specific subscriber and a `fixture` for that subscriber | Return a routing result |
| `map_error` | `error` set to an enabled `unknownSubscriber` | Return a MAP error |
| `silence` | No fixture, error or delay | No End, ultimately a timeout |

For either reply, set `delayMs` to 1–60000 to delay it. Zero or omission
means no intentional delay. Memory admission freezes the rule revision.
A delay starts at rule selection and retains the action and revision
across rule changes. Expiry cancels the local reply. If no rule matches,
the HLR records `unmatched` and the operation completes with a local
`abort`. No TCAP Abort is encoded for this local miss.

On SIGTRAN the local HLR selects at ingress. A result requires an exact
request fixture. A miss and silence both send no reply. Only the remote
caller knows its operation deadline. A successful result requires one
unambiguous authorized route at the GMSC before a reference is issued.

## Configure the MSC

The [IPSP example](../examples/ipsp-mt.json) provisions a single
association with `home` (HLR) and `serving` (MSC). Its controlled
counterpart acts as the GMSC. The application profile has two authorized
routes for the same subscriber. The ordinary one uses IMSI. The other
includes a four-octet `lmsi` encoded as eight hexadecimal characters.
Omission is distinct from `00000000`. The SRI answer determines which
destination form the **caller** sends in its new Begin.

In an isolated loopback guest, start the tagged executable with the
following arguments. A complementary raw test peer is supplied by the
[guest suite](sigtran-lab.md#run-the-isolated-suite).

```sh
./mapsim -listen 127.0.0.1:18083 -isolated-sctp \
  -profile examples/mt-profile.json -sigtran examples/ipsp-mt.json
```

Install one rule set per binding, then inspect the local association
and history. The rule resource supports ETag and If-Match independently
on each binding.

```sh
api=http://127.0.0.1:18083/sim/v1
curl -fsS -X PUT -H 'Content-Type: application/json' \
  --data-binary @examples/hlr-rules.json "$api/nodes/home/rules"
curl -fsS -X PUT -H 'Content-Type: application/json' \
  --data-binary @examples/msc-rules.json "$api/nodes/serving/rules"
curl -fsS "$api/links"
curl -fsS "$api/events"
```

Use `route-lmsi` in place of `route-a` on the HLR to exercise LMSI.
The MSC requires a matching MAP-OPEN IMSI with that LMSI. Direct IMSI
requires a matching direct fixture. Exactly one fixture must match the
serving node and destination. A missing subscriber filter permits any
authorized subscriber on that service. Neither a wildcard nor a previous
SRI lookup authorizes an unknown route. The MSC checks the service centre
address and a decodable MT SMS-DELIVER before selecting the first match.
Ignored extensions, IP-only requests and correlation IDs are outside this
ordinary CS profile.

The following rule simulates a full subscriber memory.

```json
{"rules":[{"id":"full","match":{"procedure":"mt-forward-sm","subscriber":"sub-a"},
  "action":{"kind":"map_error","error":"smDeliveryFailure","cause":"memoryCapacityExceeded"}}]}
```

| MSC action | Constraints and behavior |
| --- | --- |
| `result` | Send an empty ForwardSM success component in End. No fixture, error or cause. |
| `map_error` | Use `absentSubscriberSM` (6) or `systemFailure` (34) without a cause, or `smDeliveryFailure` (32) with `memoryCapacityExceeded`. No fixture. |
| `silence` | Release without sending. No delay, fixture, error or cause. |

Result and error accept `delayMs` from 0 through 60000. Ingress captures
the rule revision. The event stream records an inbound decision and, for
an attempted or interrupted reply, a local `reply` event with the same
`inboundId`, binding, instance, generation and revision. A local outcome
of `accepted` means the library accepted the reply. Check the actual
peer for receipt. Other outcomes are `send_failed` and `canceled`.
The evidence includes `addressForm`, `tpdu` and, when applicable,
`mapError`, `localError` and `mapCause`. Unmatched or silent requests
produce no reply. Transport rejections can occur before any application
event. No subscriber number, destination reference or message body is
returned by these events.

## Submit and poll

Send [sri-sm.json](../examples/sri-sm.json) to `POST /operations` with
one nonblank `Idempotency-Key` of up to 128 bytes. All six fields are
required. The deadline starts at admission and `timeoutMs` must be an
integer from 1 to 60000. The deadline includes scheduling and reply
delay. Expiry wins at equality. The 10-second HTTP write timeout
does not shorten an accepted operation.

```json
{
  "correlationId": "case-01",
  "source": "gmsc-a",
  "target": "hlr-a",
  "procedure": "sri-sm",
  "subscriber": "sub-a",
  "timeoutMs": 3000
}
```

A successful Start commits application admission. The handler waits
zero milliseconds for a local rule decision. A pre-Call error leaves
no receipt or event. A returned Call keeps the same receipt even when
local submission immediately fails. The response contains the original
`queued` state, HTTP `202` and a relative `Location`
such as `/sim/v1/operations/op-a`. IDs below are illustrative.

```json
{"id": "op-a", "state": "queued", "correlationId": "case-01"}
```

Poll the location with GET. A `pending` operation can already be
`completed` by the first poll. Disconnecting the submitting HTTP client
leaves accepted work running. A successful completion looks like this.

```json
{
  "id": "op-a",
  "correlationId": "case-01",
  "state": "completed",
  "outcome": "result",
  "result": {"routeRef": "route-ref-a", "servingNode": "msc-a"}
}
```

The server issues an opaque `routeRef` after matching the decoded
answer to a configured subscriber route. Only an authorized result
also includes `mtBindingId` and `expiresAt`. Treat a reference without
these fields as a lookup receipt only.

GET returns HTTP `200` for every retained operation, including failures.
The following outcomes apply to the default SRI workflow.

| Outcome | Additional fields |
| --- | --- |
| `result` | `result.routeRef`, `result.servingNode` |
| `map_error` | `layer: "map"`, `mapError: "unknownSubscriber"` |
| `timeout` | `layer: "dialogue"`, `reason: "deadline_expired"` |
| `abort` | `layer: "sim"`, `reason: "unmatched"` |
| `transport_error` | `layer: "link"`, `reason: "link_failed"` |
| `local_error` | `layer: "sim"`, `reason` of `invalid_exchange` or `invalid_reply` |

For the configured source, an identical decoded request with the same
key returns the original `202` and location even after completion. A
conflicting request returns `409`. Pending operations have their own
capacity limit. Each completion beyond `limits.results` evicts the oldest
completion, its key and its route reference. A restart clears all state.
Reusing an evicted key can send a new Invoke.

A peer can also terminate a call at the TCAP layer. The outcome is
`abort` with `user_abort`, `provider_abort` or `dialogue_refusal`, or
`reject` with `component_reject`. These cases carry `layer: "tcap"`.
The rule schema generates only the local unmatched abort.
A losing cancellation cannot produce an unmatched event.

## Offline TA contract

Use `mapsim.ta.v1` on loopback with an exclusive owner. The
[delivery rehearsal](../scripts/test-delivery-memory.py) exercises all four resources.
The existing `POST /operations` remains unconditional. Use
`POST /commands/submit` for guarded admission.

### Discover and approve

Compare `GET /capabilities` with the reserved build and profile. All
digest fields and `buildId` use lowercase SHA-256 hex. For the CLI,
`buildId` covers the executable, `profileDigest` covers the exact
startup JSON bytes (including whitespace, or the embedded default),
and `endpointDigest` covers the separate SIGTRAN file when present.
An unreadable executable blocks guarded admission. Each CLI restart
has a new `bootId`. Explicit reopen preserves this identity and both
input hashes. It changes the SIGTRAN generation.

Verify the contract, `link`, `transport`, `ready`, generation and the
entire sorted `bindings` array. Each entry identifies the local role,
local service, remote peer, binding ID and applicable IPSP instance
and binding generation. The `originate` and `receive` lists grant the
[supported contexts](architecture.md#phase-1-protocol-scope). Missing
lists grant nothing. Check `sriPolicy`, `moImsiPolicy`,
`smServingNodeLists` and receiver `ruleRevision` where applicable.
Memory call generations become available at admission. For a classic
SRI-only link use the local node name as the preflight binding ID
and omit `bindingId` from the operation itself.

Before replacing rules save each original snapshot and exact ETag.
Write with that tag and retain the returned revision and ETag. Verify
all changes against discovery. Drain events from every observed
instance through an empty page. Require the saved cursor to match
discovery's high-water `cursor`. A changed generation, boot, ownership
or unexplained event requires investigation.

### Check a grant and submit once

Send `POST /preflight` with `expected` equal to the approved discovery
object **excluding only the bindings array**. Keep `bindingsDigest`
verbatim. The server recomputes it over all grants, owners, policies
and revisions. This bounds the request size on large profiles.
For example, construct this object in Python for the GMSC example
after independently checking `approved`.

```python
body = {
    "expected": {k: v for k, v in approved.items() if k != "bindings"},
    "require": {"bindingId": "query", "role": "smsc",
                "direction": "outbound", "procedure": "sri-sm"},
}
```

Repeat for every required grant. Use `inbound` for receiving roles.
Each response contains `contract`, `bootId`, `cursor` and one HTTP
`ETag`. Supply the **outbound** grant's exact quoted tag as
`If-Match` on `POST /commands/submit` with one new `Idempotency-Key`
and the ordinary operation JSON. At admission the engine compares
current local state under the same lock as rule replacement and
link reopen. A new event also invalidates the tag. Repeat observation
before the next independent leg. A preflight reserves no resources.
It cannot freeze a remote peer's policy. The actual MAP call can
still time out or fail. Confirm ingress using its own evidence.

### Recover a lost receipt

Before sending, save the original boot, protected unique key, request
digest, baseline and recovery reference. Use canonical request fields
as in [gmsc-sri.json](../examples/gmsc-sri.json). The digest covers
the decoded operation, omitting empty optional fields and preserving
array order. Sort keys and use compact UTF-8 JSON. For a canonical
request `q`, Python can reproduce it as follows.

```python
import hashlib
import json

data = json.dumps(q, sort_keys=True, separators=(",", ":")).encode()
body = {"contract": "mapsim.ta.v1", "bootId": original_boot,
        "requestDigest": hashlib.sha256(data).hexdigest()}
```

Send that body to `POST /commands/resolve` with the original
`Idempotency-Key` header. Keep keys out of URLs and logs. The lookup
never submits or cancels. A match returns the original queued
acceptance, even after completion or explicit link reopen. Poll its
`Location` for the outcome. A digest conflict gives 409. An unknown
key, evicted result or different boot gives 410 `command_uncertain`.
The retention window covers pending calls and the last `limits.results`
completions in one engine, with no time guarantee. Never reuse a key
across attempts, even after eviction. Missing evidence or uncertain
acceptance requires reconciliation or quarantine. Never replay a
lost submission or fall back to the unguarded API.

After collection restore each original rule list with the exact last
owned ETag and verify its new revision and contents. Leave a changed
resource untouched and report unresolved recovery. Continue restoring
other owned resources.

## Read events

`GET /events` starts at the oldest retained event. The response contains
an `events` array and a `next` cursor. Pass that cursor as `after` on the
next GET. The page size `limit` defaults to 50 and ranges from 1 to 100.
An empty array means the reader has caught up. For a complete test record,
capture a cursor at the end of the stream before submitting work and
continue from that cursor. A `410` means evidence has been lost. Start a
fresh read without `after` to resume from the oldest retained event.

The engine records outbound `invoke` only when the Begin enters the local
queue. This is local evidence. A local send refusal can produce only
`completed`. A dropped Begin or link failure can produce `invoke` and
`completed` without any inbound decision. One typed Call outcome produces
exactly one completion. An operation can finish without a Continue.

During a normal Memory exchange the engine records `invoke`, an inbound decision
(`result`, `map_error`, `silence` or `unmatched`) and an outbound
`completed` with the actual outcome. A delayed result decision can
still end in a timeout. Each event carries `operationId`, `correlationId`,
`link`, `procedure`, `direction` and `kind`. The decision has an `inboundId`.
It and the completion include `ruleRevision` and the matching `ruleId`
when available. Correlation IDs are local metadata. Events omit protocol
bytes, idempotency keys and fixture identities.

On SIGTRAN each side reports its own `generation`. The GMSC reports
invoke and completion locally. The HLR reports a standalone decision
with an `inboundId` and local revision, omitting `operationId` and
`correlationId`. Never join the streams by generation or arrival order.

## HTTP errors

Errors contain a stable `code` and a redacted `message`. For example,
`{"code":"capacity","message":"pending operation limit reached"}` means
the engine refused admission before sending.

| Status | Code |
| --- | --- |
| 400 | `invalid_json`, `invalid_idempotency_key`, `invalid_precondition`, `invalid_cursor` |
| 404 | `not_found` for an unknown resource, alias or evicted operation |
| 405 | `method_not_allowed` |
| 409 | `idempotency_conflict` or `link_busy` |
| 410 | `event_gap` for an overwritten or foreign cursor, `command_uncertain` for unresolved commands |
| 412 | `stale_revision` for rule writes or `preflight_failed` for a mismatched baseline, grant or guard |
| 413 | `body_too_large` |
| 415 | `unsupported_media_type` |
| 422 | `invalid_request` for an incompatible operation, rule or capability, `invalid_route` for an unavailable grant, `mt_too_large` or `mo_too_large` for a Begin exceeding the target UDT budget |
| 428 | `precondition_required` when guarded submission lacks exactly one nonblank `If-Match` |
| 429 | `capacity` |
| 503 | `link_inactive` |
| 500 | `internal_error` |

## Submit MT after a lookup

Start a fresh Memory process with
`go run ./cmd/mapsim -profile examples/gmsc-profile.json`. In a second
terminal at the repository root, run the following Bash example. It uses
the provided [lookup](../examples/gmsc-sri.json) and
[delivery](../examples/gmsc-mt.json) bodies with separate command keys.
Use fresh keys for a new test.

```sh
set -euo pipefail
api=http://127.0.0.1:8080/sim/v1
json='Content-Type: application/json'
for node in hlr msc; do
  curl -fsS -X PUT -H "$json" --data-binary "@examples/$node-rules.json" \
    "$api/nodes/$node-a/rules" >/dev/null
done
poll_operation() {
  local op
  for attempt in {1..60}; do
    op=$(curl -fsS "$api/operations/$1") || return 1
    if jq -e '.state == "completed"' <<<"$op" >/dev/null; then
      jq -ce 'select(.outcome == "result")' <<<"$op"
      return $?
    fi
    sleep 0.1
  done
  return 1
}
sri=$(curl -fsS -H "$json" -H 'Idempotency-Key: case-01-query' \
  --data-binary @examples/gmsc-sri.json "$api/operations" | jq -er .id)
answer=$(poll_operation "$sri")
delivery=$(jq -e --argjson answer "$answer" '
  $answer.result as $r | select($r.mtBindingId and $r.expiresAt and $r.routeRef)
  | .target=$r.servingNode | .bindingId=$r.mtBindingId | .routeRef=$r.routeRef
' examples/gmsc-mt.json)
mt=$(curl -fsS -H "$json" -H 'Idempotency-Key: case-01-mt' \
  --data-binary "$delivery" "$api/operations" | jq -er .id)
poll_operation "$mt" | jq -e --arg id "$sri" \
  'select(.id != $id and .lookupId == $id and .bindingId == "deliver")'
```

The [profile](../examples/gmsc-profile.json) enables the GMSC with an
explicit `mt` section. `lookupBinding` selects the query path. Each
`targets` key selects a unique route fixture, a delivery binding and
role. The decoded IMSI, serving number and optional LMSI must match.
For `route-lmsi` the MSC sees LMSI and a MAP-OPEN destination IMSI.
For `route-gw`, install MSC rules on `ims-a` and expect `gateway`.
This is a direct IMSI-only MAP test. `route-smsf` grants no delivery.
The `messages` map provisions a fixed alphanumeric originator, RFC3339
timestamp and either GSM 7-bit `text` or 8-bit `binaryHex` for one
SMS-DELIVER. Clients submit only the alias. Multipart data is rejected.

The [Home Routing profile](../examples/home-routing-profile.json) uses
IPSP, an empty `targets` map and `mt.homeRouting`. Follow the same two
POSTs. Use the returned virtual service alias, MT binding and opaque
reference. The dynamic substitute stays in the grant. Neither POST
accepts digits or a new destination.

For multiple virtual destinations, use the
[instances profile](../examples/home-routing-instances-profile.json) with
its [IPSP file](../examples/ipsp-home-routing-instances.json).
Keep `realRoute` and optional `onwardServiceCentre` at the top level
of `mt.homeRouting`. Set either the original four fields or a nonempty
`instances` array. Each entry supplies its own `virtualMSC`, `virtualNumber`,
`bindingId` and `correlationPrefix`. Each of these values must be unique
across entries. Prefixes contain the first six digits of the real IMSI and
two instance digits, allowing up to 100 entries subject to station limits.
Provision exactly one `originateMT` path per entry. Its peer and outbound
called GT must match that entry.

An SRI result must match both the virtual number and the eight-digit
prefix in the **same** entry. A real IMSI, an unknown or crossed pair,
or additional routing fields yield no MT grant. Copy `result.servingNode`,
`result.mtBindingId` and `result.routeRef` from that lookup into `target`,
`bindingId` and `routeRef` on the MT request. Using a different configured
pair with the reference returns HTTP 422 `invalid_route`. The original
pair can still use the unspent reference.

The grant lasts `ttlMs` (1–60000 ms, 30000 in the example) from lookup
validation. At expiry, parent eviction, link replacement or process
restart, perform a fresh lookup. The historical receipt stays unchanged
while retained. The service checks the source, subscriber, peer, binding
and route again before starting a new TCAP dialogue. A failed preflight
leaves the grant unused. Once Start returns a Call, the grant is spent
even on timeout, cancellation or link loss. No automatic retry occurs.
Repeating the same request and key returns the retained receipt. A
different key cannot spend that grant again.

The new operation and its outbound events include `lookupId`. A positive
MT response has `outcome=result` without a second routing result. Read
`mapError`, `localError` and applicable `mapCause` on a MAP error. A
Memory success pair produces seven events, including one MSC reply.
No route reference, subscriber digits or SMS body appear in events.
For the isolated Linux setup see the [IPSP contract](ipsp.md#endpoint-contract).

## Direct queries and lab MO

Start Memory with `-profile examples/m6-profile.json`. The default profile
keeps its original permissions. In this profile `mo.memoryLookups=true`
enables two independent caller operations on `queries`. The HLR rule table
is `hlr-a`. Install both rules in one replacement so one revision covers
the two procedures. Send JSON with `Content-Type: application/json`.

`PUT /sim/v1/nodes/hlr-a/rules`

```json
{"rules":[
  {"id":"retrieve","match":{"procedure":"send-imsi-v2","subscriber":"sub-a"},
   "action":{"kind":"result","fixture":"route-y","delayMs":20}},
  {"id":"route","match":{"procedure":"phase1-sri-sm","subscriber":"sub-a"},
   "action":{"kind":"result","fixture":"route-other"}}
]}
```

For a parameterless local error 1 use
`{"kind":"map_error","error":"unknownSubscriber"}`, optionally with
`delayMs`. For intentional silence use `{"kind":"silence"}`.
Only `sri-sm` supports Gateway v3 absence policies. In IPSP use the HLR
binding ID in the rule URL. For the [shared example](../examples/ipsp-m6.json)
install the v2 rule on `retrieval` and the phase 1 rule on `home` alongside
any authorized v3 rules. The [split example](../examples/ipsp-m6-split.json)
moves v3 to `gateway`. Active IPSP queries need the corresponding `smsc`
role and originate grant on the peer. Configure both directions statically.

For Memory, install the independent MO response with
`PUT /sim/v1/nodes/smsc-a/rules`.

```json
{"rules":[{"id":"accept","match":{"procedure":"mo-forward-sm","subscriber":"sub-a","imsi":"omitted"},
"action":{"kind":"result","delayMs":700}}]}
```

Send each body to `POST /sim/v1/operations` with a **different**
`Idempotency-Key`. Use a fresh key for each new operation. An identical
retry with the retained key returns the same admission receipt.

```json
{"correlationId":"trial-a","source":"msc-a","target":"smsc-a","bindingId":"serving",
 "procedure":"mo-forward-sm","labOrigin":"lab-a","message":"submit-a","timeoutMs":5000}
```

```json
{"correlationId":"trial-a","source":"smsc-a","target":"hlr-a","bindingId":"queries",
 "procedure":"phase1-sri-sm","subscriber":"sub-a","timeoutMs":1000}
```

Use `send-imsi-v2` for the other lookup. The caller supplies neither raw
addresses nor priority. They come from the startup profile. The two requests
can overlap. The [CLI rehearsal](../scripts/test-lookup-memory.py) coordinates them
and verifies the overlap. The correlation label is local to the orchestrator.

An ordinary MO uses `subscriber` and the required `mo.origins` entry.
A lab MO selects only a named `mo.labOrigins` entry via `labOrigin`. The
entry refers to a subscriber alias for SM-RP-OA. The service centre, SMS-SUBMIT
and direction are unchanged. Provisioning the named list authorizes the
Memory lab sender. IPSP also requires `allowLabMOWithoutIMSI=true` on the
MO originator. No REST flag can grant this permission. A receiver
configured with `imsiPolicy=optional` changes ingress only.

A failed preflight returns an HTTP error without an operation. An oversized
MO returns 422 `mo_too_large`. A 202 receipt records admission. A true
`beginEnqueued` and an `invoke` event mean the local queue accepted the
Begin. Poll the returned Location for terminal protocol or transport status.
Use `POST /sim/v1/operations/{id}/cancel` to signal the original call.
The event history retains the responding binding, inbound ID, rule ID and
revision. An inbound decision and an outbound `reply` are separate events.
A successful lookup sets `imsiPresent` and `lookupFixture` and grants no
MT route reference. Check `mapError`, `localError`, `timeout`, `canceled`
or `transport_error` independently of the MO result.

## Submit MO from an MSC

Start a fresh Memory service from the repository root with
`go run ./cmd/mapsim -profile examples/mo-profile.json`. The MSC
connects directly to a controlled SMS-IWMSC. The SMSC starts with no
rules. Run the following Bash example in a second terminal.

```sh
set -euo pipefail
api=http://127.0.0.1:8080/sim/v1
json='Content-Type: application/json'
curl -fsS -X PUT -H "$json" --data-binary @examples/iwmsc-rules.json \
  "$api/nodes/smsc-a/rules" >/dev/null
id=$(curl -fsS -H "$json" -H 'Idempotency-Key: case-01-mo' \
  --data-binary @examples/mo.json "$api/operations" | jq -er .id)
for attempt in {1..60}; do
  op=$(curl -fsS "$api/operations/$id")
  if jq -e '.state == "completed"' <<<"$op" >/dev/null; then break; fi
  sleep 0.1
done
jq -e 'select(.state == "completed" and .outcome == "result"
  and .bindingId == "serving" and .localService == "msc-a"
  and .remotePeer == "smsc-a" and .lookupId == null)' <<<"$op"
curl -fsS "$api/events" | jq -e '.events | map({procedure,kind,bindingId,outcome})'
```

The [POST body](../examples/mo.json) specifies `procedure=mo-forward-sm`,
`bindingId=serving`, `source=msc-a`, `target=smsc-a`, `subscriber=sub-a`,
`message=submit-a`, a correlation ID and a timeout. Do not send a
`routeRef`. No routing query is issued. An identical retry with the same
retained key returns the same receipt. Use a fresh key for another MO.

| [Profile](../examples/mo-profile.json) setting | Meaning on the wire |
| --- | --- |
| `mo.origins[sub-a]` | Mandatory originating IMSI. Only configured senders are eligible. |
| `subscribers[sub-a]` | Originating MSISDN in SM-RP-OA. |
| `serviceCentreAddress` | Service centre in SM-RP-DA. |
| `mo.messages[submit-a].recipient` | Subscriber alias for the SMS-SUBMIT destination. The example selects `sub-b`. |
| `reference`, `text` or `binaryHex` | One TP-MR from 0 through 255 and one GSM 7-bit or binary payload. The `binary-a` example uses TP-MR 255. |

Use only synthetic aliases in the request. Configure the numbers and
message contents at startup. The encoder rejects invalid addresses,
conflicting payloads and multipart messages. MO and GMSC MT origination
use separate Memory profiles. The [IPSP example](../examples/ipsp-mo.json)
enables sending MO and receiving MT on one MSC binding. In that lab
configure the response on the remote peer. The local MSC rule table
controls incoming MT only.

The [Memory rule](../examples/iwmsc-rules.json) matches the originator.
Use `result`, `silence`, `map_error` with `systemFailure`, or this
congestion action. Results and errors accept an optional `delayMs`.

```json
{"kind":"map_error","error":"smDeliveryFailure","cause":"serviceCentreCongestion"}
```

The congestion outcome includes `mapError=smDeliveryFailure`,
`localError=32` and `mapCause=serviceCentreCongestion`. A successful
Memory exchange produces four events, covering the MO Invoke, the
decision, local reply and completion. Check the final operation even
when the peer accepted its reply locally. Timeout, cancellation and
link loss cause no retry. A MAP result alone proves no application
delivery.

## Receive MO at an SMS-IWMSC

Use [iwmsc-profile.json](../examples/iwmsc-profile.json) with
[ipsp-iwmsc.json](../examples/ipsp-iwmsc.json) inside a dedicated
Linux guest meeting the [isolation checks](sigtran-lab.md).
The receiver uses the tagged executable. The profile has two
receive-only paths and no originating MSC. For the local Memory
pair use the [MSC example](#submit-mo-from-an-msc) instead.

```sh
./mapsim -listen 127.0.0.1:18083 -isolated-sctp \
  -profile examples/iwmsc-profile.json -sigtran examples/ipsp-iwmsc.json
```

Use a second shell in the same guest for the HTTP controls. The
SMSC DATA example requires a complementary peer. Confirm
`sigtran.ipsp.bindings[]` contains the expected `bindingId`,
`remotePeer`, `receiveMO`, `moImsiPolicy`, `eligible` and current
generation before triggering the caller.

```sh
api=http://127.0.0.1:18083/sim/v1
curl -fsS "$api/links"
curl -fsS -X PUT -H 'Content-Type: application/json' \
  --data-binary @examples/iwmsc-rules.json "$api/nodes/cs-in/rules"
curl -fsS -X PUT -H 'Content-Type: application/json' \
  --data-binary @examples/iwmsc-gateway-rules.json "$api/nodes/gw-in/rules"
curl -fsS "$api/events"
```

| Binding | Allowed peer | IMSI requirement | Example rule behavior |
| --- | --- | --- | --- |
| `cs-in` | `msc-a` | `required` | [ACK](../examples/iwmsc-rules.json) for a validated submission from `sub-a`. |
| `gw-in` | `ims-a` | `optional` | [ACK the exact text fixture when omitted](../examples/iwmsc-gateway-rules.json). Return error 32 with `serviceCentreCongestion` for a verified supplied IMSI. |

Each binding starts with empty rules and has its own ETag. Pass the
current ETag in `If-Match` for a conditional PUT. A stale or cross-path
tag yields 412. A request already admitted retains its rule revision.

For `match.procedure=mo-forward-sm`, optional selectors are
`subscriber` (originator), `message` (a configured SMS-SUBMIT) and
`imsi` (`present` or `omitted`). Only an optional path permits an
`omitted` rule. The Memory peer accepts `present`. The first matching
rule wins. Use `result`, `silence` or the [MO errors](#submit-mo-from-an-msc).
MO selectors on SRI or MT rules are rejected.

Before consulting rules, the receiver validates the MSISDN against
the sender roster, checks any supplied IMSI, verifies the service
centre and matches the entire TPDU to a configured fixture. This
includes destination, TP-MR, encoding and content. Even a wildcard
cannot accept an unauthorized submission. A correctly omitted IMSI
stays omitted in the evidence. No SRI request or automatic lookup
is started. A negative validation produces an `unmatched` event and
no reply. Examples of `outcome` include `invalid_origin`, `imsi_required`,
`imsi_mismatch`, `invalid_profile`, `invalid_destination` and
`invalid_message`. The protocol stack may reject malformed data
before the application sees it.

Inspect `imsiState` (`present` or `omitted`), `tpdu`, `bindingId`,
`instance`, `bindingGeneration`, `ruleId` and `ruleRevision`. Join the
decision to its local `reply` by `inboundId`. Read the initiating peer's
outcome separately. No peer operation ID or correlation ID crosses MAP.
Use the [guest suite](sigtran-lab.md) for a two-process rehearsal.

## Send an alert from the HLR

Start a fresh Memory pair from the repository root with
`go run ./cmd/mapsim -profile examples/alert-profile.json`. The
[profile](../examples/alert-profile.json) binds HLR `hlr-a` to
SMS-IWMSC `smsc-a` over `home`. Run this Bash example in another
terminal. The receiver starts with no rules.

```sh
set -euo pipefail
api=http://127.0.0.1:8080/sim/v1
json='Content-Type: application/json'
curl -fsS -X PUT -H "$json" --data-binary @examples/alert-rules.json \
  "$api/nodes/smsc-a/rules" >/dev/null
id=$(curl -fsS -H "$json" -H 'Idempotency-Key: case-01-alert' \
  --data-binary @examples/alert.json "$api/operations" | jq -er .id)
for attempt in {1..60}; do
  op=$(curl -fsS "$api/operations/$id")
  if jq -e '.state == "completed"' <<<"$op" >/dev/null; then break; fi
  sleep 0.1
done
jq -e 'select(.state == "completed" and .outcome == "result"
  and .bindingId == "home" and .localService == "hlr-a"
  and .remotePeer == "smsc-a" and .lookupId == null and .result == null)' <<<"$op"
curl -fsS "$api/events" | jq -e '.events | select(length == 4
  and all(.procedure == "alert-sc")
  and (map(.kind) | sort) == ["completed","invoke","reply","result"])
  | map({procedure,kind,bindingId,outcome})'
```

The [request](../examples/alert.json) uses `procedure=alert-sc`, a
subscriber alias, the authorized binding and both service aliases.
Use a fresh key for a new alert. Repeating a retained request returns
the original receipt. The HLR sends the stored MSISDN and configured
`serviceCentreAddress` in shortMsgAlertContext-v2. There is no
`routeRef`, `message`, IMSI or address override on this POST.

The [receiver rule](../examples/alert-rules.json) matches the procedure
and optionally a subscriber. Even a catch-all only matches a known
subscriber and the exact configured service centre in the stored-number
form. Other decoded forms produce `unmatched` with `invalid_profile`.
An empty table or a miss stays silent. No MO selector or SRI fixture
is accepted. The permitted actions are

| Action | Caller observes |
| --- | --- |
| `{"kind":"result"}` | `outcome=result`. ReturnResultLast contains only the Invoke ID. No routing result is issued. |
| `{"kind":"map_error","error":"systemFailure"}` | `outcome=map_error`, `mapError=systemFailure`, `localError=34`. Also supported are `dataMissing` (35) and `unexpectedDataValue` (36). |
| `{"kind":"silence"}` | Timeout if the caller's deadline wins. |

Results and errors accept `delayMs`. The decision and local `reply`
share an `inboundId`. Only the caller can confirm the outcome. An
ACK never triggers another MAP operation or a delivery retry.

For [isolated IPSP](ipsp.md), PUT the rule on the
SMS-IWMSC's `/nodes/home/rules` using the **binding ID**. POST the
operation to the HLR process. The HLR's own `home` rule table controls
incoming SRI only. Check `originateAlert`, `receiveAlert` and the local
binding generations. A wrong context version is counted under
`discards.unsupportedContext` before application admission.

## Report an MT attempt

Use `POST /sim/v1/operations` to originate a new Gateway v3 operation
47. The runner selects the delivery outcome. It can submit a report
independently of any earlier MT or SRI. A successful MAP reply confirms
that the HLR accepted the report even if delivery failed.

Start a fresh Memory pair with
`go run ./cmd/mapsim -profile examples/report-profile.json`. In another
terminal run the following Bash example from the repository root.
It submits the [report](../examples/report.json) three times with
distinct keys and then runs one independent SRI on the same binding.

```sh
set -euo pipefail
api=http://127.0.0.1:8080/sim/v1
json='Content-Type: application/json'
curl -fsS -X PUT -H "$json" --data-binary @examples/report-rules.json \
  "$api/nodes/hlr-a/rules" >/dev/null
submit_and_wait() {
  local id op attempt
  id=$(curl -fsS -H "$json" -H "Idempotency-Key: $1" \
    --data-binary @- "$api/operations" | jq -er .id)
  for attempt in {1..60}; do
    op=$(curl -fsS "$api/operations/$id")
    if jq -e '.state == "completed"' <<<"$op" >/dev/null; then
      printf '%s\n' "$op"
      return 0
    fi
    sleep 0.1
  done
  return 1
}
for value in memoryCapacityExceeded absentSubscriber successfulTransfer; do
  jq --arg v "$value" '.deliveryOutcome = $v' examples/report.json |
    submit_and_wait "report-$value" |
    jq -e --arg v "$value" 'select(.outcome == "result" and .deliveryOutcome == $v
      and .result == null and .lookupId == null and .bindingId == "query"
      and .storedMSISDN == (if $v == "absentSubscriber" then "stored-a" else null end))'
done
submit_and_wait lookup <examples/gmsc-sri.json |
  jq -e 'select(.result.routeRef != null and .deliveryOutcome == null)'
curl -fsS "$api/events" | jq -e '.events | select(length == 15)
  | group_by(.procedure) | map({procedure: .[0].procedure, count: length})'
```

The [profile](../examples/report-profile.json) authorizes the following
fields. Keep the node aliases and `bindingId` on every report POST.

| Field | Meaning |
| --- | --- |
| `procedure` | `report-sm-delivery-status` |
| `source`, `target`, `bindingId` | `gmsc-a`, `hlr-a`, `query` in the example |
| `subscriber`, `serviceCentre` | `sub-a` selects its stored MSISDN. The configured alias `sc-a` selects the profile's fixed `serviceCentreAddress`. |
| `deliveryOutcome` | Required. Use `memoryCapacityExceeded` (0), `absentSubscriber` (1) or `successfulTransfer` (2). The API rejects numeric inputs and missing or unknown names. |
| `correlationId`, `timeoutMs` | Local correlation label and deadline. Reuse the retained key with an identical body to recover a receipt. A changed outcome needs a new key. |

The [HLR rules](../examples/report-rules.json) select the procedure
before matching an optional subscriber or `match.deliveryOutcome`.
Wildcards still require a known MSISDN, exact service centre and
ordinary CS arguments. A mismatch stays silent and records
`unmatched` with `invalid_profile`. A missing rule also stays silent.

| Action | Effect |
| --- | --- |
| `{"kind":"result"}` | ReturnResultLast with no MAP parameter. |
| `{"kind":"result","storedMSISDN":"stored-a"}` | Return the stored number for the rule's explicit subscriber. The label must match `report.storedAliases[subscriber]`. |
| `{"kind":"map_error","error":"messageWaitingListFull"}` | MAP error 33. Also supported are `unknownSubscriber` (1), `dataMissing` (35) and `unexpectedDataValue` (36). |
| `{"kind":"silence"}` | No response. The caller records timeout if its deadline wins. |

Use `delayMs` on results and errors. Read `deliveryOutcome` separately
from the operation's `outcome`. The latter describes the MAP exchange.
Only a verified stored number is returned as the approved
`storedMSISDN` alias. A mismatched or unapproved returned number yields
`local_error/invalid_reply`. Reports never supply a route reference,
consume an MT grant, initiate Alert or cause automatic retries.

In [isolated IPSP](ipsp.md), install these rules at
`/nodes/query/rules` on the **HLR** and submit to the **SMS-GMSC**.
Set `report.shareSRI=true` to share the report binding with SRI.
Omitting it dedicates this binding to reports. Remove SRI rules on
the dedicated path. No raw numbers, route references or messages are
accepted on the report POST. The ordinary example disables both lists.

## Exchange serving-node lists

Use a fresh Memory process for the [Release 19 profile](../examples/report-nodes-profile.json).
Run `go run ./cmd/mapsim -profile examples/report-nodes-profile.json`.
From another terminal at the repository root, install the
[mixed rules](../examples/report-nodes-rules.json) and submit the
[five-node report](../examples/report-nodes.json).

```sh
set -euo pipefail
api=http://127.0.0.1:8080/sim/v1
json='Content-Type: application/json'
curl -fsS -X PUT -H "$json" --data-binary @examples/report-nodes-rules.json \
  "$api/nodes/hlr-a/rules" >/dev/null
id=$(curl -fsS -H "$json" -H 'Idempotency-Key: listed' \
  --data-binary @examples/report-nodes.json "$api/operations" | jq -er .id)
for attempt in {1..60}; do
  op=$(curl -fsS "$api/operations/$id")
  if jq -e '.state == "completed"' <<<"$op" >/dev/null; then break; fi
  sleep 0.1
done
jq -e 'select(.outcome == "result" and .storedMSISDN == "stored-a"
  and .failedSMServingNodes == ["node-0","node-1","node-2","node-3","node-4"]
  and .registeredSMServingNodes == ["node-5","node-6","node-7","node-8","node-9"]
  and .result == null and .lookupId == null)' <<<"$op"
curl -fsS "$api/events" | jq -e '.events | select(length == 4)
  | map({kind, ruleId, failedSMServingNodes, registeredSMServingNodes})'
```

Enable `report.smServingNodeLists` and provide `report.servingNodes`
at startup. Each alias selects a distinct number or a Diameter name
and realm. Use the [IPSP templates](ipsp.md#serving-node-permissions)
to opt in on a network binding. Only aliases cross the control API.

| Where | Field | Contract |
| --- | --- | --- |
| Report POST | `failedSMServingNodes` | Optional for `absentSubscriber` or `memoryCapacityExceeded`. Forbidden on success and other procedures. The order is part of the idempotency key comparison. |
| HLR match | `failedSMServingNodes` | Match the exact ordered list. An omitted selector matches only reports without a list. A rule can still omit subscriber or outcome. |
| HLR result | `registeredSMServingNodes` | Optional, requires an explicit failed list in the match. Return only untried nodes. A stored number can accompany the list. |
| Receipts and events | Both alias arrays | Receipts and invokes show only the failed list. HLR decisions and replies show the selected aliases. A completed GMSC result includes only verified aliases. Absent fields stay omitted. |

Use one to five distinct aliases per list. Empty arrays, six entries,
nulls, empty strings and malformed values return HTTP 400. An unknown
alias, overlap, duplicate, missing permission or invalid combination
returns 422. Reordering a valid request under a retained key returns
409. For oversized IPSP frames the submitting GMSC returns 422
`report_too_large` and an oversized HLR rule returns 422
`invalid_request` without replacing the active policy.

An unknown incoming address records `invalid_profile` with no reply.
An otherwise valid report with no matching list rule stays unanswered.
mapkit discards a registered list on a reply to a list-free request.
The caller can still receive a valid reply before its deadline. If a
reply reaches mapsim with a foreign, repeated or already tried node,
the result is `local_error/invalid_reply` and no returned aliases are
published. These nodes confer no MT permission and start no retries.

## Notify the HLR from a VLR

Use a fresh Memory process with the [VLR profile](../examples/ready-profile.json).
Run `go run ./cmd/mapsim -profile examples/ready-profile.json` and
execute the following Bash commands from the repository root in a
second terminal. This installs the [HLR rules](../examples/ready-rules.json)
and submits three variations of the [ReadyForSM request](../examples/ready.json).

```sh
set -euo pipefail
api=http://127.0.0.1:8080/sim/v1
json='Content-Type: application/json'
curl -fsS -X PUT -H "$json" --data-binary @examples/ready-rules.json \
  "$api/nodes/hlr-a/rules" >/dev/null
notify_vlr() {
  local id op attempt
  id=$(jq --arg reason "$2" --arg sub "$3" \
    '.alertReason=$reason | .subscriber=$sub' examples/ready.json |
    curl -fsS -H "$json" -H "Idempotency-Key: $1" \
      --data-binary @- "$api/operations" | jq -er .id)
  for attempt in {1..60}; do
    op=$(curl -fsS "$api/operations/$id")
    if jq -e '.state == "completed"' <<<"$op" >/dev/null; then
      jq -e --arg reason "$2" 'select(.alertReason == $reason
        and .bindingId == "availability" and .result == null)' <<<"$op"
      return 0
    fi
    sleep 0.1
  done
  return 1
}
notify_vlr present ms-Present sub-a |
  jq -e 'select(.outcome == "result" and .resultParameter == "absent")'
notify_vlr memory memoryAvailable sub-a |
  jq -e 'select(.outcome == "result" and .resultParameter == "empty")'
notify_vlr unknown ms-Present sub-b |
  jq -e 'select(.outcome == "map_error" and .localError == 1)'
curl -fsS "$api/events" | jq -e '.events | length | select(. == 12)'
```

| Field | Contract |
| --- | --- |
| `procedure`, `bindingId` | Use `ready-for-sm` on the explicitly configured VLR binding `availability`. |
| `source`, `target` | Use `vlr-a` and `hlr-a` in the example. The VLR role requires its own permission. |
| `subscriber` | Select a synthetic subscriber mapped in `ready.imsis`. The POST never carries a raw IMSI. Each IMSI must be unique and consistent with any route or MO origin for the same subscriber. |
| `alertReason` | Required. `ms-Present` encodes zero, `memoryAvailable` encodes one. Omission, empty strings and unknown names return 422. Numeric input, nulls and use on another procedure return 400. |
| `correlationId`, `timeoutMs` | Use a local case label and a deadline. Changing a retained request's reason requires a new idempotency key. |

The HLR can select `match.subscriber` and `match.alertReason`
independently. On a VLR binding a wildcard still requires a known IMSI
and the unmarked CS request. Unknown IMSIs, node indicators, maximum
availability time and extensions produce an unanswered `invalid_profile` event.
The example returns `unknownSubscriber` deliberately for a provisioned
subscriber. An unanswered request expires at the caller.

| HLR action | Caller evidence |
| --- | --- |
| `{"kind":"result"}` or `{"kind":"result","resultParameter":"absent"}` | `result` and `resultParameter: "absent"`. ReturnResultLast contains only the Invoke ID. |
| `{"kind":"result","resultParameter":"empty"}` | `result` and `resultParameter: "empty"`. The component includes operation 66 and an empty MAP SEQUENCE. |
| `{"kind":"map_error","error":"unknownSubscriber"}` | `map_error` with local code 1. Also supported are `facilityNotSupported` (21), `dataMissing` (35) and `unexpectedDataValue` (36). |
| `{"kind":"silence"}` | No reply. The caller can cancel while pending. |

Use `delayMs` on results and errors. A first accepting End without an
Invoke reply produces `local_error/invalid_exchange`. An unsupported
nonempty result produces `local_error/invalid_reply`. No readiness
response returns a route or automatically sends an alert.

## Receive IMS ReadyForSM at the HLR

Pair the [IMS profile](../examples/ready-ims-profile.json) with the
[loopback HLR binding](../examples/ipsp-ready-ims-hlr.json) and install
the same [HLR rules](../examples/ready-rules.json) as above. The remote
IMS peer initiates operation 66. A local readiness POST cannot originate
an IMS request. The [guest test](../scripts/test-sigtran-guest.sh)
includes a controlled peer for both alert reasons.

Configure exactly one of `ready.vlr` and `ready.imsPeer`. The latter
names the remote peer on the receive-enabled IPSP HLR binding and is
unavailable in Memory. Provision each subscriber in `ready.imsis`.
Before rule selection the HLR checks the complete request against the
fixture, including the IMS node indicator. A missing or different
indicator, an unknown IMSI, a different reason outside the two supported
values, a maximum availability time or extensions cannot match even a
wildcard. The HLR leaves these requests unanswered.

For an admitted IMS request the events include `nodeIndicator: "ims"`.
The indicator comes from the selected peer profile. It is neither a
rule selector nor a field accepted by the operations API. The reply
actions and their wire forms are the same as for the VLR profile.

## Run the message waiting scenario

For a local check, run the [Memory runner](../scripts/test-waiting-memory.py)
with Python 3 on Linux. It starts three private CLI processes using
ephemeral loopback ports, sends one report, one readiness notification
and one alert, and checks 12 events before shutting down.

```sh
work=$(mktemp -d)
go build -mod=readonly -o "$work/mapsim" ./cmd/mapsim
python3 scripts/test-waiting-memory.py "$work/mapsim"
```

For [shared IPSP](ipsp.md#message-waiting-on-one-association),
use two CLI processes and three bindings inside the isolated guest.
Give each leg a distinct idempotency key and its own deadline. The
runner reuses the same correlation label on local submissions. It is
not a MAP field and does not identify inbound traffic remotely.

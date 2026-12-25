<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: IPSP profiles, SRI policy, HTTP control and offline replication.
SPDX-AI-Date: 2026-12-21
-->

# Isolated IPSP with mapkit v0.4.0

Use one isolated association for multiple explicitly bound local services.
The [REST API](rest-api.md) describes rules, admission and operation outcomes.

## Reproduce

Use Linux amd64, Go 1.27.5 with a C compiler and a populated module
cache. From the mapsim root, verify the module and run the socket-free
checks. The final command boots a [guest](sigtran-lab.md#run-the-isolated-suite).

```sh
export GOWORK=off GOTOOLCHAIN=local GOPROXY=off MAPSIM_SCTP_GUEST=0
go mod verify
go list -mod=readonly -m -json github.com/skill215/mapkit
go test -mod=readonly -tags mapkit_sctp -race -run '^TestIPSP' ./internal/sim
KERNEL=/lab/bzImage SCTP_MODULE=/lab/sctp.ko BUSYBOX=/lab/busybox \
  bash scripts/test-sigtran-guest.sh
```

The [controlled peer](../scripts/testdata/ipsp_process_linux_test.go)
imports the lower transport libraries in the test binary only. A Go
test overlay keeps those imports out of the application and leaves
mapkit as the sole direct module requirement. The release path needs
no sibling checkout.

Supply a matching kernel/module pair, static BusyBox, cpio, QEMU TCG
and firmware. Set `QEMU_SHARE` for an extracted bundle. No external
NIC, disk or host mount is provided. Only guest PID 1 loads SCTP after
checking the boot marker and `lo`. The app never loads a module. Never
enable the kernel SCTP stack on a host with an existing signaling stack. Containers and network
namespaces share their kernel.

For a temporary Ubuntu amd64 bundle, extract `qemu-system-x86`,
`qemu-system-data`, `seabios`, `cpio`, `busybox-static` and their required
shared libraries into one directory before going offline. The recorded
run used QEMU package `1:10.2.1+ds-1ubuntu3.4`. With `KERNEL` and
`SCTP_MODULE` set to absolute paths, run the following in a subshell.

```sh
(
  bundle=/lab/tools
  export PATH="$bundle/usr/bin:$PATH" QEMU_SHARE="$bundle/usr/share"
  export LD_LIBRARY_PATH="$bundle/usr/lib/x86_64-linux-gnu"
  export BUSYBOX="$bundle/usr/bin/busybox"
  for boot in 1 2 3; do
    bash scripts/test-sigtran-guest.sh || exit 1
  done
)
```

## Endpoint contract

Inside this guest the test launches the actual binary using the normal
CLI. For example, the HLR/CS listener uses these arguments with a
controlled peer on the other end.

```sh
/mapsim -listen 127.0.0.1:18083 -isolated-sctp -sigtran /examples/ipsp-hlr-cs.json
```

See the [full fixture](../examples/ipsp-hlr-cs.json) and
[parser](../internal/sim/ipsp_profile_linux.go). The endpoint is a strict
JSON object up to 64 KiB. The separate application profile still supplies
subscriber, route, service centre and capacity fixtures. The `role` must
be `ipsp`. The link alias and local Node identify one association. Every
binding has its own ID, local service, remote peer, role, SRI policy,
positive limit within the Node budget and two exact independent paths.

- `mode` is `dial` or `listen`. Addresses must be numeric IPv4
  loopback. Use a nonzero listener port and a known remote listener port
  when dialing. Set `aspUp` and `aspActive` separately to `local` or
  `remote`. Only Single Exchange and Loadshare are provisioned.
- Both `inboundData` and `outboundData` objects are required. Missing
  `rc` or `na` means absent. Zero is present. Null is rejected.
  All paths on a link use the same pair of scopes. The table is from
  the local mapsim perspective.

| dataProfile | activationRC | inboundData | outboundData |
| --- | --- | --- | --- |
| strict | Explicit R | Explicit RC R with optional NA | Same RC and same NA presence/value |
| hlr-cs | 0 | `{"na":8}` | `{"rc":0,"na":8}` |
| smsc | 0 | `{"na":8}` | `{"na":8}` |

For strict, validate the configured activation value against both routes
and pass an unset activation override to `OpenIPSPWithDataRC`. For the
other two profiles pass an explicitly present zero. The HLR/CS counterpart
must accept RC 0 and send absent RC. An SMSC profile cannot do that.
The guest uses an independent raw SCTP socket and the public message
codecs. A controlled socket does not establish independent stack interop.

- Each path provisions OPC, DPC, NI, calling and called SCCP parties
  as in the [static endpoint](sigtran-lab.md#static-endpoint-files).
  No automatic reversal or fallback is permitted. mapkit validates
  uniqueness and the wire profile before opening. Changing permissions
  cannot distinguish two identical paths.
- `hlr` receives Gateway v3 SRI. `smsc` originates it in the
  SMS-GMSC role. An `msc` reserves the exact CS path with both procedure
  lists explicitly empty by default. Only an MSC with
  `"receiveMT":true`, `"sriPolicy":"legacy"` and a provisioned local
  serving node may receive MT relay v3. Origination requires a
  separate permission.
  The [two-binding endpoint](../examples/ipsp-mt.json) and
  [application profile](../examples/mt-profile.json) demonstrate this
  mode. Role and DATA profile are independent.
- For the [GMSC endpoint](../examples/ipsp-gmsc.json), use the
  [GMSC profile](../examples/gmsc-profile.json). All three bindings
  have local role `smsc`. The query path originates SRI only. Set
  `"originateMT":true` and `"sriPolicy":"legacy"` on the two MT-only
  paths. The MT target role describes the remote service. The remote
  peer alias and outbound called GT must agree with the selected route.
  Configure return paths separately. Check `originateMT` in each link
  binding and use the [two-step API](rest-api.md#submit-mt-after-a-lookup).
  Configure responses on the remote test peer.
- The [Home Routing endpoint](../examples/ipsp-home-routing.json) and
  [profile](../examples/home-routing-profile.json) separate the original
  SRI, forwarded SRI, upstream MT and onward MT. Only the `lookup` HLR
  binding selects `sriRequestProfile=gateway-deliver`, an alias for
  `ims-gateway-deliver`. Both require priority false, GPRS support and
  explicit MTI 0.
- The [MSC MO endpoint](../examples/ipsp-mo.json) and
  [MO profile](../examples/mo-profile.json) authorize exactly one
  `msc` binding with `"originateMO":true`. Its ID, local service
  and remote peer must match `mo.bindingId`, `mo.msc` and `mo.smsc`.
  Use `sriPolicy=legacy`. Omit `receiveMT` for an outbound-only path.
  A separate HLR binding is optional. Check `originateMO` and eligibility
  in the link status before [submitting MO](rest-api.md#submit-mo-from-an-msc).
  Provision each SCCP direction explicitly, including translated GTs.
  The MSC originates MO. Use a separate binding for receiving MO.
- Pair the [SMS-IWMSC endpoint](../examples/ipsp-iwmsc.json) with
  [its application profile](../examples/iwmsc-profile.json).
  `role=iwmsc`, `receiveMO=true` and `sriPolicy=legacy` grant only
  reception of MO Relay v3. The ID must occur in `mo.receivers`,
  `localService` must equal `mo.smsc`, and `remotePeer` must match
  the configured peer for that ID. Every receiver needs a path.
  `mo.receivers[id].imsiPolicy` is explicitly `required` or `optional`.
  The latter permits a missing IMSI only for a verified MSISDN and
  provisioned message. Status exposes `receiveMO` and `moImsiPolicy`.
  Use the [SMS-IWMSC rule example](rest-api.md#receive-mo-at-an-sms-iwmsc).
- For [Alert v2](rest-api.md#send-an-alert-from-the-hlr) use the
  [application profile](../examples/alert-profile.json) on both sides.
  Start the [HLR listener](../examples/ipsp-alert-hlr.json) before
  the [SMS-IWMSC dialer](../examples/ipsp-alert-iwmsc.json) inside the
  guest. Both files use Strict RC 37 and NA 8. Only the `home` binding
  carries alerts. The HLR also has an independent serving MSC path.
  Each side checks `alert.bindingId`, `hlr` and `alert.iwmsc` against
  its own endpoints. Set `originateAlert=true` on the local HLR or
  `receiveAlert=true` on the receiving `iwmsc` with `sriPolicy=legacy`.
  A dual receiver also needs explicit `receiveMO` and a matching MO
  receiver profile for the same peer. A single permission grants only
  its own procedure.

### Delivery reporting

Use the [report profile](../examples/report-profile.json) in both
processes. Start the [SMS-GMSC listener](../examples/ipsp-report-gmsc.json)
and then the [HLR dialer](../examples/ipsp-report-hlr.json) in the same
isolated guest with separate HTTP ports. Both templates use Strict RC
37 and NA 8. Their static SCCP paths specify both directions explicitly.

| Local role | Required permission | Endpoint aliases |
| --- | --- | --- |
| `smsc` | `originateReport=true` | Local `gmsc`, remote `hlr` |
| `hlr` | `receiveReport=true` | Local `hlr`, remote `gmsc` |

The binding ID must equal `report.bindingId` in the local application
profile. The example grants reports on `query`. The `alternate` binding
is SRI-only. A report path cannot be an outbound MT path. Inspect
`originateReport`, `receiveReport`, `reportOnly`, eligibility,
generation and the binding's rejection and discard counts. Flags
omitted from the status are false.

- By default the selected binding carries only reports. Use
  `sriPolicy=legacy` and only report rules on that path.
- The example sets `report.shareSRI=true`. Both operation 45 and
  operation 47 can use the same peer. The [mixed rules](../examples/report-rules.json)
  can be installed on the HLR's `query` binding. SRI policy affects
  only SRI. The SMS-GMSC can submit a report without a lookup.

Use the [REST workflow](rest-api.md#report-an-mt-attempt) with the
two different API addresses. No report procedure is added to dedicated
ASP/SGP.

### Serving-node permissions

For the [listed report](rest-api.md#exchange-serving-node-lists), use
[this application profile](../examples/report-nodes-profile.json) in
both CLI processes. In the isolated guest, start the
[SMS-GMSC listener](../examples/ipsp-report-nodes-gmsc.json) followed
by the [HLR dialer](../examples/ipsp-report-nodes-hlr.json). Use
different loopback HTTP ports. PUT the
[mixed policy](../examples/report-nodes-rules.json) to the HLR at
`/sim/v1/nodes/query/rules` and POST the [request](../examples/report-nodes.json)
to the SMS-GMSC at `/sim/v1/operations`.

Both `report.smServingNodeLists` and the report binding's
`smServingNodeLists` must be true locally. A mismatch at startup is
invalid. This flag confers no procedure permission. Check the flag on
`query` in `sigtran.ipsp.bindings`. It must remain absent on
`alternate`. Reopen retains the static selection with new ownership.

There is no service negotiation during activation. An active HLR with
lists disabled drops an incoming listed report before rule selection.
Expect one increase in `discards.other`, no HLR decision and caller
timeout. A plain report on the SRI-only path instead increments
`rejections.procedure`. Neither case triggers a retry without the list.

## Message waiting on one association

In the isolated guest use the [waiting profile](../examples/waiting-profile.json)
in both processes. Use different loopback HTTP ports. Start the
[services listener](../examples/ipsp-waiting-services.json), then
the [HLR dialer](../examples/ipsp-waiting-hlr.json). The templates use
Strict RC 37, NA 8 and exact SCCP routes. The VLR uses SSN 7.

| Binding | Local caller | Responder and rules endpoint | Fixture |
| --- | --- | --- | --- |
| `query` | Services, SMS-GMSC | HLR at `/sim/v1/nodes/query/rules` | [Report rules](../examples/report-rules.json) |
| `availability` | Services, VLR | HLR at `/sim/v1/nodes/availability/rules` | [Ready rules](../examples/ready-rules.json) |
| `home` | HLR | Services, SMS-IWMSC at `/sim/v1/nodes/home/rules` | [Alert rules](../examples/alert-rules.json) |

The VLR needs `role=vlr` and `originateReady=true`. The receiving HLR
needs `role=hlr` and `receiveReady=true`. Set `sriPolicy=legacy` on this
dedicated path. Neither end grants SRI or any relay operation on it.
Confirm each service pair, permission, generation and eligibility in
`GET /sim/v1/links`. Install the rules before sending stimuli.

POST [report](../examples/report.json) to Services. Wait for
`deliveryOutcome=absentSubscriber` and `outcome=result`. POST
[ready](../examples/ready.json) to Services. Wait for
`resultParameter=absent`. Finally POST [alert](../examples/alert.json)
to the HLR. Use distinct keys, track each operation on its originating
process and collect both event streams. The [guest test](../scripts/testdata/ready_process_linux_test.go)
checks that each step adds exactly two events on each side and no
implicit operation. An endpoint's generation is local to that process.

## HTTP workflow

Use the [existing API](rest-api.md) with the following IPSP extensions.

1. Inspect `GET /sim/v1/links`. The link has no single source/target
   pair. Read `sigtran.ipsp` for scopes, activation initiators, stream
   counts, readiness, rejection reasons and the ordered bindings.
   `sigtran.generation` is the association instance. On a binding,
   `bindingGeneration` identifies the peer. Counters apply to that
   local lifetime. Where a current peer is available, `discards` shows
   verified peer drops such as `unsupportedContext`. Some overlap the
   binding's rejection counts. Do not sum these counters.
   Capture them before reopen. Check transport, AS,
   DATA, binding eligibility and application permission separately.
2. For a local HLR, [enabled MSC](rest-api.md#configure-the-msc)
   or SMS-IWMSC, use the **binding ID** in
   `/sim/v1/nodes/{id}/rules`. Each binding owns a separate revision
   and ETag. For example PUT this body on `alternate`.

```json
{"rules":[{"id":"unreachable","match":{"procedure":"sri-sm","subscriber":"sub-a"},
"action":{"kind":"map_error","error":"absentSubscriberSM","fixture":"route-a"}}]}
```

   `legacy` permits no local 6. `optional` permits omission of the
   fixture and sends a parameterless error in that case. `required`
   needs a matching subscriber route for its IMSI. The fixture only
   supplies digits, with no route authorization resulting from an error.
   Unknown subscriber remains subject to the existing application
   allowlist. Delay and silence rules retain their admission snapshot.

3. For an originating binding, POST an operation with a unique
   `Idempotency-Key`. Supply the configured service and peer aliases.
   The binding ID is mandatory in IPSP mode and participates in key
   conflict detection. No raw destination is accepted.

```json
{"bindingId":"query","source":"gmsc-a","target":"hlr-a","subscriber":"sub-a",
"procedure":"sri-sm","correlationId":"run-001","timeoutMs":5000}
```

4. Follow Location and read the event cursor. Local error 6 yields
   `outcome=map_error`, `layer=map`, `mapError=absentSubscriberSM`,
   `localError=6` and, if the response includes an IMSI, `imsiPresent=true`. No
   digits are returned. A required-IMSI violation leaves the invoke
   pending for a valid response or deadline. A successful response must
   still resolve to one exact configured route.
5. POST `{}` to `/sim/v1/operations/{id}/cancel` to request local
   cancellation of an IPSP call. An already enqueued frame may still
   arrive. The sole outcome reader records the winner. A retained
   terminal result remains unchanged. After link loss wait for
   `reopenable` before POSTing `{}` to `/sim/v1/links/{alias}/reopen`.
   The service never replays pending calls. New operations require
   fresh handles. Historical receipts and events retain the original
   ownership until normal eviction. A decision event alone cannot
   prove that the other side received a reply.

<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: Isolated kernel requirements, static route schema, guest execution and independent qualification.
SPDX-AI-Date: 2026-12-20
-->

# SRI-SM, MT, MO, alerts and reports on isolated Linux SIGTRAN

The pinned mapkit v0.4.0 build supports dedicated ASP and SGP links
and the [shared IPSP profile](ipsp.md). All three use the
same Linux build tag, guest isolation and loopback guards. The separate
`mapsim-guest` build adds one narrowly scoped IPSP listener.
The instructions below cover the standard loopback suite.

**Isolated lab only.** Use synthetic data in a dedicated guest. Never load or remove kernel
SCTP on a host running another signaling stack. Containers and network namespaces
share the host kernel. A missing SCTP registration is insufficient
evidence that enabling it would be safe. Keep the product host unchanged.

The normal build offers Memory only. The Linux build with
`-tags mapkit_sctp` still defaults to Memory. The SIGTRAN startup
path requires both CLI options, a guest boot parameter
`mapsim.sctp_lab=1`, only the loopback interface, registered kernel
SCTP and numeric IPv4 loopback endpoints. The parameter is an explicit
lab opt-in. It cannot detect proprietary software or prove isolation.
Use it only on a separate lab kernel. mapsim does not load modules.

## Run the isolated suite

On Linux amd64 prepare QEMU x86_64 with its firmware and TCG, GNU cpio,
a C compiler and Go 1.27.5. Supply a trusted guest kernel with initramfs,
devtmpfs and serial console support, its matching standalone SCTP module
and a static BusyBox with sh, mount, insmod, ip and poweroff. Use paths
to guest inputs. No host SCTP installation or root access is needed.

```sh
KERNEL=/lab/bzImage SCTP_MODULE=/lab/sctp.ko BUSYBOX=/lab/busybox \
  bash scripts/test-sigtran-guest.sh
```

The [harness](../scripts/test-sigtran-guest.sh) builds two local race
binaries, copies their runtime libraries, examples and guest inputs into
a temporary initramfs, then boots QEMU with two CPUs, 1536 MiB, no disk,
no host mounts and `-nic none`. Only guest PID 1 installs the module,
after checking the boot marker and interface inventory. A custom QEMU
bundle can supply `QEMU_SHARE` with `qemu/` and `seabios/` underneath.
The harness checks routing, both transfer directions, alerts, delivery
reports, serving-node lists, message waiting and guarded command recovery.
The current test deadline is 600 seconds inside the guest. QEMU has
a 660-second outer limit including startup and shutdown.
A [Go overlay](../scripts/guest-overlay.json) adds the raw SCTP peer
to the test binary only. The harness rejects skips, data races,
failures and empty selections. It deletes its temporary staging area.
The guest powers off after testing. Hosted CI builds and tests the
adapter with the guest suite disabled.

## Static endpoint files

Use [GMSC](../examples/sigtran-gmsc.json) and [HLR](../examples/sigtran-hlr.json)
with the [synthetic application profile](../internal/sim/default.json).
Keep the latter's two aliases and route fixtures consistent on both sides.
The endpoint file is a strict JSON object up to 64 KiB.

| Field | Meaning |
| --- | --- |
| `alias`, `localNode` | Public link alias and one role from the application profile. The opposite alias identifies the logical peer. |
| `role`, `mode` | Independent choices of `asp` or `sgp` and `dial` or `listen`. ASP activates in both orientations. |
| `local`, `remote` | Numeric IPv4 loopback and port. Pin the listener. A dialer's local port and a listener's expected source port may be zero. |
| `setupTimeoutMs` | Setup only, 1–60000. Request and inbound limits are 60 s and pending capacity sets queue depth. |
| `routingContext`, `networkAppearance` | One required uint32 RC and optional uint32 NA shared by both directions. Present zero is preserved. |
| `outbound`, `inbound` | Separate routes with distinct 14-bit `opc` and `dpc`, `ni` from 0 to 3, `calling` and `called`. Configure the other process to accept each direction exactly. |
| Party | Required `ssn`, optional `pointCode`, `routeOnGT` and `globalTitle`. GT routing requires title digits and supported metadata. The GT fields are `digits`, `translationType`, `numberingPlan` and `natureOfAddress`. |

The examples send from 11 to 22 and return from 33 to 44. The ASP
requires DAVA for its actual outbound DPC. A ready association alone
cannot prove that an inbound SCCP address will match. The limit in each
direction applies to the whole TCAP envelope carried by one UDT.
Use the [IPSP schema](ipsp.md#endpoint-contract) for a shared
association. Segmentation and dynamic registration remain unsupported.

## Manual walkthrough inside a dedicated guest

The automated guest has no interactive shell. For manual testing, stage
the tagged executable, examples, curl and jq in a separate loopback-only
guest that meets all startup checks. Run the following there, starting
the listener first. Use the repository root as working directory.

```sh
set -eu
./mapsim -listen 127.0.0.1:18081 -isolated-sctp -sigtran examples/sigtran-hlr.json &
hlr=$!
h=http://127.0.0.1:18081/sim/v1
g=http://127.0.0.1:18080/sim/v1
wait_link() {
  for attempt in $(seq 1 100); do
    if curl -fsS "$1/links" 2>/dev/null | jq -e "$2" >/dev/null; then return 0; fi
    sleep 0.1
  done
  return 1
}
wait_link "$h" '.links[0].sigtran.bound'
curl -fsS -X PUT -H 'Content-Type: application/json' \
  --data-binary @examples/hlr-rules.json "$h/nodes/hlr-a/rules"
./mapsim -listen 127.0.0.1:18080 -isolated-sctp -sigtran examples/sigtran-gmsc.json &
gmsc=$!
wait_link "$g" '.links[0].ready'
wait_link "$h" '.links[0].ready'
id=$(curl -fsS -H 'Content-Type: application/json' -H 'Idempotency-Key: lab-01' \
  --data-binary @examples/sri-sm.json "$g/operations" | jq -er .id)
for attempt in $(seq 1 60); do
  result=$(curl -fsS "$g/operations/$id")
  if echo "$result" | jq -e '.state == "completed"' >/dev/null; then break; fi
  sleep 0.1
done
echo "$result" | jq -e '.outcome == "result" and .result.servingNode == "msc-a"'
curl -fsS "$h/events"
curl -fsS "$g/events"
kill -TERM "$gmsc" "$hlr"
wait "$gmsc"
wait "$hlr"
```

The HLR sees a decision under its own inbound ID. The GMSC sees an invoke
and completion under its operation ID. See [SIGTRAN control](rest-api.md#sigtran-control)
for outage handling and explicit reopen. A request that times out locally
cannot cancel a remote delay. The remote HLR knows only its local deadline.
Call completion always belongs to the initiating process.

## Single-peer guest

The separate `mapsim-guest` executable uses a dedicated VM and the
`mapkit_sctp,mapsim_guest_lab` build tags. Require synthetic identities,
a reviewed private endpoint file, a pinned SHA-256 in the guest kernel
command line, a single peer route and an external filter enforcing the
approved SCTP tuple. The [listener checks](../internal/sim/ipsp_lab_linux.go)
enforce the guest layout. Neither the host nor a container on the same
kernel provides the required isolation. No third-party stack is required
for the loopback suite.

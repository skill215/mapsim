<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: D1 offline installation, integration and lifecycle in English.
SPDX-AI-Date: 2026-12-26
-->

# mapsim D1 · offline deployment

[中文](README.zh-CN.md) · [Acceptance](acceptance.md) · [Image lock](images.lock.json) · [Rebuild and provenance](supply-chain.md)

**[Docker Hub · skill215/mapsim](https://hub.docker.com/r/skill215/mapsim/tags)** · Both Linux amd64 images were published and retested by registry digest. Version 0.1.0-r2 is packaging revision 2 of the v0.1.0 program. The standalone Guest is version 1.0.1.

**Single-peer attachment in r2** · The SIGTRAN image now includes `mapsim-peer`, `peer plan`, `peer attach` and `peer-kit`. See the [integrated guide](integrated.md). The default UID 65532 needs read and traverse access to the runtime and execute access to the loader. Extract the verified local kit under a protected parent with `umask 022` to preserve these modes.

The SIGTRAN image contains the supervisor, the core initramfs and the runtime preparation kit. The kernel, modules, BusyBox, firmware, QEMU and its libraries are assembled from locked Ubuntu packages on the staging host. Mount this runtime read-only. Its digest is pinned in the image and cannot be replaced by an environment variable. The complete local kit already includes this runtime. Keep it local.

| Asset | Contents | Target |
| --- | --- | --- |
| `mapsim:0.1.0-r2-memory` | Static restricted client and official executable | Local Docker, 1 CPU and 192 MiB tested |
| `mapsim-guest-1.0.1-linux-amd64.tar.gz` | Foreground manager, core initramfs and pinned endpoints | Ordinary Linux amd64 user and separately approved runtime |
| `mapsim:0.1.0-r2-sigtran` | Same manager in a scratch image | Read-only runtime mount and disposable /tmp. Tested with a 2 CPU and 3 GiB total limit |

The program, image and Guest versions are independent. All bind [v0.1.0](https://github.com/skill215/mapsim/releases/tag/v0.1.0). No compiler or checkout is needed on the target. The optional host client uses Python 3.11+ and a local Docker CLI.

## Start from Docker Hub

Use `skill215/mapsim:0.1.0-r2-memory` and `skill215/mapsim:0.1.0-r2-sigtran`. The example pins their digests. On a connected Linux amd64 preparation host use Bash, Docker, Python 3.14, curl, dpkg-deb and readelf. Only pull and fetch need connectivity. No system installs. Offline users can skip to the next section.

```bash
set -euo pipefail
M=skill215/mapsim@sha256:e811ceb22b6fb4f0646abf8658c3845cedbd8e5b87cee2a5d5ccd749366714bf
G=skill215/mapsim@sha256:ce12f257f56a5d0ad58a487b1176dc8b37e9f3f2132d0580f4e6a122b9f02263
docker pull "$M"
docker pull "$G"
flags=(--pull=never --rm --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=128)
docker run "${flags[@]}" --cpus 1 --memory 192m "$M" smoke
mkdir mapsim-runtime && cd mapsim-runtime
docker run "${flags[@]}" "$G" runtime-kit > kit.tar
echo "6d09d26ca58b6edbb27020570d139858c1e1ffa16838d7120e8c90c7cf5f6e15  kit.tar" | sha256sum -c -
tar xf kit.tar
python3 -B fetch.py debs
python3 -B runtime.py debs runtime
echo "39b9bb58cc6a1a54340fe1c668ace9341c2e0a74d1f13df0f3b79a2c476373f4  runtime/runtime.json" | sha256sum -c -
for test in preflight smoke pair; do
  docker run "${flags[@]}" --cpus 2 --memory 3g \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=96m,mode=1777 \
    --mount "type=bind,src=$PWD/runtime,dst=/opt/mapsim/runtime,readonly" "$G" "$test" || exit 1
done
```

## Install the offline kit

After verifying the outer file, unpack with `tar --no-same-owner -xpf /path/to/local.tar` as a regular user in a fresh Linux directory. Preserve the runtime file modes, including loader execution and read access for container UID 65532.

Verify the outer archive SHA-256 through a trusted channel before extraction into a fresh folder. Run these commands inside that folder. Checksums shipped with the bundle detect damage. Keep a separate trusted copy of the record hashes. The Docker engine must already be running. No login or pull is needed.

```bash
sha256sum -c SHA256SUMS
M=604969c0068210625400da7082e7c99290c16bd95fffc71367a6faab12b9405c
G=8f4bcf73645cd9793556f6e196cfd586f62f074efa125a7684a66ffff5cbedcf
memory() { python3 -IB run.py memory "$M" "$@"; }
memory verify
memory load
memory smoke
cid=$(memory create | python3 -c 'import json,sys; print(json.load(sys.stdin)["instanceId"])')
memory start --id "$cid"
memory status --id "$cid"
echo '{"method":"GET","path":"capabilities"}' | memory api --id "$cid"
memory stop --id "$cid"
memory remove --id "$cid"
```

On a host without Python, verify the archive and existing tag first, then run Docker directly. Export an installed tag with `docker save -o export.tar mapsim:0.1.0-r2-memory` and record the checksum separately.

```bash
docker load -i memory/mapsim-0.1.0-r2-memory.tar
docker run --pull=never --rm --network=none --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges --pids-limit=128 --memory=192m --cpus=1 \
  mapsim:0.1.0-r2-memory smoke
```

## Automation

The entry point accepts `serve`, `profile`, `--version`, `verify`, `smoke`, `health`, `status`, `api` and `rules`. A persistent service replaces PID 1 with the official binary to receive SIGTERM directly. The one-shot smoke installs an HLR rule and checks that SRI-SM returns msc-a.

1. Keep the full ID returned by `create`. The host client checks the image ID, asset label and container ID before acting. `start` only requests startup. Poll `status` with a deadline, then verify readiness, fresh bootId, executable buildId, contract, profileDigest and binding grants. Never reuse cursors or route grants across boots.
2. For synthetic profiles mount only readable regular files named `profile.json` and `rules.json`. The supplied example targets hlr-a. Apply rules after readiness. Other nodes use the API with the current ETag. Abort if configuration fails.

```bash
# Only the two public synthetic files packaged here, including under umask 077
chmod 0644 examples/profile.json examples/rules.json
cid=$(memory create --config examples | python3 -c 'import json,sys; print(json.load(sys.stdin)["instanceId"])')
memory start --id "$cid"
memory status --id "$cid"
memory rules --id "$cid"
echo '{"method":"GET","path":"nodes/hlr-a/rules"}' | memory api --id "$cid"
memory stop --id "$cid"
memory remove --id "$cid"
```

3. Send one object on stdin to `api` with `method`, relative `path` and optional `key`, `ifMatch` and `body`. Responses contain HTTP status, ETag, location and body under `response`. Errors exit nonzero with HTTP details on stderr. Keep input below 1 MiB and observe all API limits. No remote host, URL or shell command is accepted.
4. GET capabilities and node rules. Verify service, direction, link generation and grants. POST preflight and use the exact quoted ETag and a fresh idempotency key for commands/submit. Retain the exact body bytes. Recover lost receipts through commands/resolve with the original key and request digest. Poll operations/{id} to one terminal state and collect cursor-based events. Stop on gaps or identity changes. See the [REST contract](https://github.com/skill215/mapsim/blob/v0.1.0/docs/rest-api.md).
5. The local client invokes `docker exec -i <ID> /opt/mapsim/control api`. The unauthenticated service is confined to `127.0.0.1:8080/sim/v1`. Limit Docker access to trusted operators. A shared network namespace would grant full loopback access. Do not share the Docker socket, use host networking, publish management ports or enable shared-kernel SCTP.

## Guest and cleanup

```bash
guest() { python3 -IB run.py guest "$G" "$@"; }
guest load
guest preflight
guest smoke
guest pair

mkdir -m 700 instance
tar xzf guest/mapsim-guest-1.0.1-linux-amd64.tar.gz -C instance
cp -a runtime instance/
export MAPSIM_INSTANCE=lab01
instance/control verify
instance/control create
instance/control preflight
instance/control smoke
instance/control pair
instance/control cleanup
```

The guest function mounts the sibling runtime directory automatically. Alternatively specify `--runtime /absolute/path/runtime`. Standalone requires runtime/ beside control. The complete local `mapsim-guest-1.0.1-local-linux-amd64.tar.gz` already has both. Skip the copy for that archive.

Use `verify` for the core and `preflight` for core plus runtime. For long-lived containers retain the full ID from guest create and pass it to start, status, stop and remove. For standalone run `MAPSIM_TIMEOUT=5m instance/control serve` in the foreground. In a second terminal set the same MAPSIM_INSTANCE and call status, health or stop. Wait for the original process to exit before cleanup. Allocate unique instance names per owner. The manager locks a private 0700 directory, uses a Unix socket and cleans up only its own stale socket and empty directory. Capture JSON lines on stdout and diagnostics on stderr.

The `mapsim.runtime.v1` envelope provides version, revision, mapkit, contract, platform, imageId, buildId, releaseManifest, guestManifest, mode, instanceId, bootId, state, ready, failure and cleanup. Unknown evidence stays null. The host client supplies imageId. Standalone uses null. Guest runs also report runId, kernel boot identities, startup and response timing. Treat installation, verification, boot, link readiness, MAP outcome and reaping as separate gates. Require a fresh boot, result, clean exit and cleanup. A timeout is a failed run.

A uses two official processes inside one NIC-free VM. B uses an anonymous socket pair between two VMs with pinned /32 routes, an official listener and a synthetic peer using public mapkit codecs. C is design only. A future adapter would need a single approved SCTP tuple, enforced directions, route and endpoint hash. No external adapter or port publishing is implemented. Ordinary TCP/UDP mappings cannot provide SCTP.

`MAPSIM_TIMEOUT` defaults to five minutes and accepts 1s to 24h. Boot and shutdown limits are 90s and 12s. Allow 20s for Docker stop. Inspect logs, lock and owned processes before cleanup after a crash.

## Upgrade, rollback and removal

Install into a new folder and verify the complete image or Guest runtime set. Smoke under a fresh ID while retaining the old installation. Drain operations, save evidence and configuration, stop the old instance and check cleanup. Reapply rules on a new boot. In-memory grants, cursors and pending operations cannot be migrated. On failure, stop the candidate and start the retained image by ID or complete prior Guest folder. Recheck identity and smoke before resuming. For removal, use `stop` and `remove`, then delete only an unused exact Docker tag. For standalone run `cleanup` and remove only the owned installation after preserving logs.

Reject drift in hashes or IDs. For startup failures inspect exit status, UID, mount permissions, configuration and Docker logs. For Guest failures check runtime.json, serial diagnostics, firmware, kernel ABI, routes and endpoint digest. Keep all isolation and protocol checks enabled.

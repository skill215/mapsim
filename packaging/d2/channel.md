<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: Single-peer deployment, isolation boundary, recovery and offline conformance.
SPDX-AI-Date: 2026-12-26
-->

# D2.4 · 外部单对端接入 / Single-peer channel

**Linux amd64 · local preview · `mapsim.channel.v1` · `mapsim.ta.v1` · [协议与回执合同 / Control contract](README.md)**

```text
TA ── JSON lines ── mapsim-peer ── serial ── Guest A / mapsim v0.1.0
                       │                              │
                 frame checks ◀──── socketpair ──────▶│ e1000
                       │
                   peer.sock ── dedicated provider ── one isolated peer
```

**适用边界**　调用方提供仅连接一个已审批对端的二层通道。适配器只连接本机的私有 Unix 流套接字，核对身份，过滤双向帧并管理模拟器生命周期。无需宿主 SCTP、特权容器、宿主网络模式、端口映射、网卡创建或防火墙修改。只有 IP 地址和端口时无法直接启动。这里没有为现场创建隧道、网桥或网络配置。验收使用第二台独立 Guest 作为隔离对端。

The provider owns a point-to-point Ethernet circuit, physical or virtual isolation and any protection required beyond the local machine. It must restrict access independently to the same tuple. The operator, provider and controller share a trust boundary. A digest detects input changes and a MAC identifies an expected address. Neither authenticates a remote party. Keep operational files and business logic outside the package.

## 1 · 集成部署 / Integrated deployment

Use the pinned `skill215/mapsim:0.1.0-r2-sigtran` image. The controller is built into this image. Use `peer-kit` to export the local automation helpers and examples. The public image excludes the local kernel, QEMU, real network configuration and credentials. See [deployment instructions](release.md).

The Python launcher uses an already installed image selected by full local ID. It passes only a read-only runtime at `/opt/mapsim/runtime`, a dedicated channel directory and two regular JSON files. Only the profile and endpoint are mounted for `peer plan`. It never mounts a Docker socket. Native tests below use the internal qualification archive and a pinned reference Guest.

## 2 · 对端通道合同 / Provider contract

| Item | Contract |
| --- | --- |
| Local boundary | One canonical absolute directory owned by the caller, mode `0700`. Its only entry is `peer.sock`, an already listening `AF_UNIX/SOCK_STREAM` socket, mode `0600`. The socket inode and directory are pinned before boot. The controller rechecks directory mode, ownership and contents at activation. On open the peer UID must equal the controller's effective UID. Symlinks and replacement of the pinned socket are refused. |
| Framing | A four-byte unsigned big-endian frame length followed by one complete untagged Ethernet frame, up to 1514 bytes without FCS. No handshake bytes, line protocol, capture headers, offload metadata or credentials on this stream. Complete each partial frame within five seconds. Idle time is bounded by the session. |
| Ethernet | Guest MAC `52:54:00:00:01:01`. Pin a distinct canonical lower-case unicast peer MAC. Use a separate circuit per instance. The provider must avoid unrelated broadcasts, multicast, network discovery and other traffic. |
| Address resolution | Only Ethernet/IPv4 ARP requests and replies for this exact address pair and MACs. The request may use broadcast. IPv4 traffic must be unicast. |
| Data | One private IPv4 pair. Guest listens on 2905 or 8411, opposite endpoint uses 2905. SCTP only. No default route, VLAN, IP options, fragments, IPv6 or translation. Require complete IPv4 checksums and a maximum IP packet size of 1500. Optional Ethernet minimum-length padding must be zero. SCTP and MAP checks remain in the Guest. |
| Provider loss | EOF, stalled partial frames, invalid lengths or denied frames stop forwarding in both directions. The adapter never dials again in this session. The provider owns the socket and removes it after shutdown. |

调用方在独立的专用目录内创建监听端，先保持对端静默。控制程序校验文件类型、属主、权限及套接字身份。启动后由调用方显式打开，单个会话只允许连接一次。不要把普通 TCP、SCTP 套接字或未经隔离的共享网络直接当作该通道。完整的本地提供方与独立 Guest 对接示例见完整验收包中的 `test_channel.py`，其中已连接的描述符交给第二台 QEMU 的 `socket` 网络后端。

## 3 · 审批与启动 / Review and start

Use non-sensitive synthetic inputs. Set `PROFILE`, `ENDPOINT`, `PEER_MAC` and `CHANNEL_DIR` independently. Review the returned tuple, MACs, protocol identity, executable, runtime and both input digests. Persist only a separately approved digest in `APPROVED`. The host path is a deployment parameter controlled by the caller, outside the portable approval. Adding `--peer-mac` changes the plan identity. The older `--peer-fd` mode and new channel mode are mutually exclusive.

```sh
./mapsim-peer plan --profile "$PROFILE" --endpoint "$ENDPOINT" --peer-mac "$PEER_MAC"

# Native foreground controller.
./mapsim-peer attach --guest "$GUEST" --profile "$PROFILE" --endpoint "$ENDPOINT" \
  --peer-mac "$PEER_MAC" --channel-dir "$CHANNEL_DIR" --approved "$APPROVED" --timeout 5m

# Equivalent container foreground controller. Start one controller per circuit.
python3 -IB deploy.py run --image "$IMAGE" --name mapsim-peer-check \
  --runtime "$RUNTIME" --profile "$PROFILE" --endpoint "$ENDPOINT" \
  --peer-mac "$PEER_MAC" --channel-dir "$CHANNEL_DIR" --approved "$APPROVED" --timeout 5m
```

The controller exchanges UTF-8 JSON lines over stdin/stdout. No control TCP port is opened. Do not allocate a TTY. Send one request at a time, use a unique `id` and verify `session` plus `bootId` on responses. Always drain stdout. A `bound` event confirms only the Guest listener. Before opening the channel, inspect identities and install rules using the existing conditional API.

```json
{"id":"one","session":"<session>","bootId":"<bootId>","method":"GET","path":"channel"}
{"id":"two","session":"<session>","bootId":"<bootId>","method":"POST","path":"channel/open","body":{}}
{"id":"three","session":"<session>","bootId":"<bootId>","method":"GET","path":"capabilities"}
```

| Phase | Action |
| --- | --- |
| `closed` | No provider connection. Review inputs, install rules and request `channel/open` once. |
| `open` | Check `GET channel` and `GET capabilities` together. Require `ready`, current identity, matching grants and a fresh successful preflight for each call. `received` counts frames accepted from the provider and `transmitted` counts the opposite direction, including ARP. Neither count is a delivery verdict. |
| `lost` | Keep collecting events, operations and retained receipts. New preflights, submits and association reopen requests are refused. A second open returns 409. Reconcile pending operations and stop. Start a new approved session after restoring the provider. |

**区别两层故障**　仅 SCTP 关联中断且通道仍为 `open` 时，可按 [D2.2](README.md#duplex) 等待原关联完全退出，再按实际代次显式重开并重新预检。底层流断开、帧被拒绝或连接失败时，通道进入 `lost`。此时不再接收新提交。留在原进程内查询既有回执和事件，不自动重发。调用方必须结合通道状态与 Guest 能力判定就绪。未完成的操作可能等到原截止时间才结束。

**Diagnostics.** A startup failure can mean a missing installation, invalid approval or unsafe path. `connect` indicates provider availability or identity failure. `policy` identifies disallowed Ethernet, address resolution or IPv4/SCTP headers. `length` and `truncated` indicate a framing problem. `disconnected` or `io` denotes an unavailable stream. Inspect the provider configuration without widening the allow-list. A 503 `channel_unavailable` blocks new work. A 410 receipt or event result requires reconciliation.

## 4 · 自动验收与升级 / Qualification and maintenance

From a source checkout, build the preview with `python3 -IB packaging/d2/preview.py --qualification-guest "$GUEST" mapsim-d2.9-qualification-linux-amd64.tar.gz`. Run the following in its independently verified extracted directory. Each command uses its own private temporary provider. Both ends stay local. Each command must finish successfully with an adapter record for policy rejection, duplex SRI-SM, inbound and outbound. `lost` at the end is expected because the test provider closes first. `--only` is diagnostic only.

```sh
python3 -IB test_channel.py ./mapsim-peer "$GUEST" .
python3 -IB test_channel.py ./mapsim-peer "$GUEST" . --image "$IMAGE"
```

The original [anonymous-channel suites](README.md#multi) remain available. Keep a protected copy of the previous verified archives and image ID. End a session with `STOP` and an empty path, then wait for `stopped`, `cleanup=reaped` and process exit. Check for any uncollected receipts before shutdown. Install upgrades into a new directory, verify identities and repeat qualification. Roll back using the previous assets and a new session. Never transfer a live cursor, key or grant between boots. For uninstall, stop owned sessions, let the provider release its own socket and remove only the dedicated installation and unused local image ID.

现场链路、实际对端、跨主机传输安全及业务判定均由调用方负责。D2.4 验证本机独立 Guest、无特权容器和离线交付。D2.5 的跨主机合成对端与实测范围见 [部署说明](pair.md)。升级或回滚前先收齐证据并结束旧会话，不能复用旧授权。卸载时不要清理共享的 D1 安装或其他镜像。

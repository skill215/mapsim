<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: D2.9 image integration, two-party admission, explicit peer and channel deployment and multi-procedure single-peer preview, operator boundary, isolated qualification and TA integration.
SPDX-AI-Date: 2026-12-26
-->

# SIGTRAN · 单对端接入与验收 / Single-peer integration

**D2.9 · Linux amd64 · mapsim v0.1.0 · mapkit v0.4.0 · container revision 0.1.0-r2**

面向使用者的交付仅有 Memory 与 SIGTRAN 两种镜像。`mapsim-peer` 已集成到 SIGTRAN。先读[使用与版本说明](release.md)。以下原生命令行及独立合成端仅用于维护者的本地回归，使用保留的 D1 Guest 1.0.0。

The SIGTRAN image includes the controller. Native commands and preview archives below are internal fixtures for the original standalone Guest 1.0.0. They are never released separately.

| 责任方 / Owner | 范围 / Responsibility |
| --- | --- |
| mapsim | 校验单对端计划，管理独立内核，开放受限的 `mapsim.ta.v1` 控制接口，提供协议操作、回执和事件。 / Plan validation, Guest lifecycle, guarded protocol operations, receipts and events. |
| 调用方 / Caller | 保管环境参数，审批计划，为指定对端提供隔离链路，安排业务流程和清理。结合外部日志与收件证据做最终判定。 / Own site configuration, isolation, authorization, workflow, external evidence, verdict and restoration. |

**[D2.9 · 双镜像使用说明 / Integrated image guide](release.md)**

两个控制器包均可运行 `python3 -IB test_external.py --offline`。仅完整验收包包含多操作测试与对端程序。Both controller archives support the offline declaration suite. The qualification archive adds the test peers and multi-procedure suites.

**[D2.7 · 外部对端声明与建链验收 / External peer declaration and association check](external.md)**

对照双方声明，按独立审批摘要连接调用方提供的专用线路，逐项预检后退出。仅在隔离双 Guest 中验证。The external check validates the opposite wire perspective and tests a quiet association. Site provisioning, peer authentication and business acceptance remain with the caller.

**[D2.6 · 双主机完整 Guest 部署 / Full Guest on each host](full-guest.md)**

The qualification package adds a static second-host worker and a separate in-flight disconnect case. A peer-only package is available for the second host. D2.6 支持远端无 Python 的完整对端，旧内核资源查询兼容组件须显式构建和选择。控制器随 SIGTRAN 镜像升级。

**[D2.5 · 单对端部署与跨主机验收 / Deploy and qualify one peer](pair.md)**

D2.5 adds an explicit choice between a complete peer Guest and a split synthetic peer. Only the qualification archive includes the pair scripts, overlays and endpoint executables. Use the integrated r2 image for Docker runs. 两种模式的网络验收范围不同，请先检查部署指南中的判定表。

**[D2.4 · 外部单对端适配器与容器部署 / Channel and Docker deployment](channel.md)**

The optional channel adapter consumes a caller-provided private Unix stream. Only isolated synthetic peers have been exercised. Keep site configuration and network provisioning outside the repository, preview and image builds. 本包提供单对端通道适配器，现场链路由调用方提供。未连接真实对端。

[D2.2 · SRI-SM](#duplex) · [D2.3 · 多操作验收 / Multi-procedure tests](#multi)

## 离线自测 / Offline qualification

Start with an independently verified [D1 standalone Guest](https://github.com/skill215/mapsim/blob/e344baf958cfb3e76e5830a9aa361cf2013aaf7a/packaging/d1/README.md) including its pinned `runtime/`. Keep that installation read-only to other processes. The preview contains neither QEMU nor a kernel. Run as an ordinary Linux amd64 user. Allow two 1 GiB virtual machines plus overhead. The self-test needs Python 3.11+ and the standard library. The target needs no Go, Docker or checkout.

在可信环境核对预览包外部摘要，解压到空目录。将 `GUEST` 指向含 `control`、`core.cpio` 和 `runtime/` 的独立安装。下列命令从预览包目录执行。第二台 Guest 是内置合成对端。只使用匿名套接字，不创建宿主网卡，不探测宿主 SCTP。

```sh
set -eu
sha256sum -c SHA256SUMS
"$GUEST/control" preflight
./mapsim-peer plan --profile examples/profile.json --endpoint examples/endpoint.json
python3 -IB test_peer.py ./mapsim-peer "$GUEST"
```

Expect four `passed` lines. One covers the exchange, three cover timeout, EOF and SIGTERM. A skipped or missing line leaves the run incomplete. Remove the extracted preview after all sessions stop. The D1 installation remains unchanged.

从源码生成本地预览包时，在仓库根目录执行以下命令。输出文件必须不存在。 / To build from the source root with Go 1.27.5 and a populated module cache, choose a new output file.

```sh
GOWORK=off GOPROXY=off go test -mod=readonly -race ./packaging/d2
python3 -IB packaging/d2/preview.py mapsim-d2.9-controller-linux-amd64.tar.gz
```

## 原有匿名通道 / Inherited socketpair contract

For mounted channels use the separate [D2.4 instructions](channel.md). This section covers the original descriptor interface.

1. **Review.** `plan` reads a regular profile file up to 1 MiB and an endpoint up to 64 KiB. Use distinct private IPv4 addresses, listener port 2905 or 8411, remote port 2905, IPSP `listen`, local ASPUP and ASPAC, `hlr-cs`, activation RC 0, inbound NA 8 without RC, outbound NA 8 and RC 0. The plan pins the exact file bytes, executable and runtime identities. Only the official Guest validates application semantics, routes and grants. A plan alone does not establish readiness.
2. **Pin.** Record the reviewed `approval` from the plan in the caller's trusted settings. Compare it to the planned value before every launch. This SHA-256 value detects changes. It confers no access rights. Never automatically approve a freshly supplied plan. Verify the preview archive and Guest separately.
3. **Isolate.** The caller supplies one connected, unnamed Linux `AF_UNIX/SOCK_STREAM` socketpair endpoint. The other end carries QEMU Ethernet frames, each prefixed by a four-byte big-endian length. It must be dedicated to one peer. The external transport must independently restrict traffic to the approved SCTP address and port tuple and required address resolution. Keep peer traffic gated until rules are installed. No default route, host SCTP, TAP setup, host mount or public control listener is provided.
4. **Attach.** Pass the descriptor via `pass_fds`, close the caller's copy after spawning and continuously drain stdout. The process needs a writable private temp directory for an unlinked initramfs. Lifetime defaults to 5 minutes and ranges from 1 second to 24 hours. A hard deadline can interrupt pending work.

先核对两份输入、对端及版本，再由调用方独立保存已审批摘要。调用方提供专属于这个对端的已隔离通道，限制允许的地址、端口和协议。加载规则前保持对端静默。计划不等于授权，监听成功也不等于业务就绪。

```python
# The caller owns channel, guest_dir, endpoint, profile and approved_digest.
import json
import subprocess

fd = channel.fileno()
proc = subprocess.Popen(
    ["./mapsim-peer", "attach", "--guest", guest_dir,
     "--profile", profile, "--endpoint", endpoint,
     "--approved", approved_digest, "--peer-fd", str(fd), "--timeout", "5m"],
    pass_fds=(fd,), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
channel.close()
# See test_peer.py for bounded reads, exception handling and shutdown.
```

## 自动化接口 / Control stream

Exchange UTF-8 JSON lines. Send one compact object at a time, at most 96 KiB per request. The first `bound` record must match `schema=mapsim.peer.v1`, `contract=mapsim.ta.v1`, the approved digest and build. Save `session`, `kernelBootId` and `bootId`. Check the session and boot on every response. `bound` confirms the listener only.

```json
{"session":"<session>","bootId":"<bootId>","id":"one","method":"GET","path":"capabilities"}
```

A `response` echoes `id` and contains `http`, `body`, `etag` and `location`. Handle the HTTP status even if the envelope succeeded. A `rejected` record indicates a local request error. Stop on `failed`, stale identity, lost output, or an event gap. Reconcile pending work before beginning another session. Inputs and bodies follow the [v1 contract](https://github.com/skill215/mapsim/blob/e344baf958cfb3e76e5830a9aa361cf2013aaf7a/docs/rest-api.md). Paths omit `/sim/v1/`.

| Method | Path | Check |
| --- | --- | --- |
| GET | `links`, `capabilities` | Match identities, profiles, link generation, `ready`, exact binding, role, direction and procedure. |
| GET / PUT | `nodes/{node}/rules` | Save original rules. PUT the rule object in `body` with the exact quoted `ifMatch` from the previous read. Stop on 412. |
| POST | `preflight` | Use `body.expected` equal to approved capabilities excluding only `bindings`. Provide `body.require` with `bindingId`, `role`, `direction` and `procedure`. Check each grant separately. |
| POST | `commands/submit` | Only for approved outbound grants. Pass the preflight `etag` in `ifMatch`, a unique `key` and an operation object in `body`. Save the key, original boot and canonical request digest privately before submission. |
| POST | `commands/resolve` | Pass the original `key` and `body` with `contract`, `bootId` and `requestDigest`. A 410 leaves acceptance uncertain. Never retry the submission automatically. |
| GET | `operations/{id}`, `events?after={cursor}&limit=100` | Poll to completion. Page from the approved cursor. Track `next`, generation, ownership and identifiers. Keep pages small. |
| POST | `links/{alias}/reopen` | Specify the retired positive `generation` as a top-level integer and `body` as `{}`. Only a fully retired association can reopen. |
| STOP | empty string | Send the normal envelope with `method=STOP` and `path=""`. Wait for `stopped`, `cleanup=reaped` and exit code 0. EOF also requests shutdown. |

规则更新后重读能力和游标，按实际角色与方向逐项预检。授权过期时停止本次操作。回执不确定时仅查询，禁止自动重发。独立 Guest 退出后不保留状态。下游须先收集证据，再停止实例并释放通道。丢失事件或启动标识变化时不能判通过。

**Evidence.** For inbound SRI-SM the v0.1.0 listener records a rule decision. The independent synthetic peer verifies the actual TCAP transaction, invoke ID, MAP result, return route and M3UA scope. A decision alone cannot prove delivery. The self-test also rejects stale sessions, stale rule tags, unsupported paths, wrong direction and an inbound tag used for outbound submission. It checks unknown-receipt handling. The separate D2.2 test below covers outbound SRI-SM and recovery.

**判定边界**　入站 SRI-SM 的本端事件只证明规则命中。自测由独立对端核实实际响应。下列 D2.2 套件另测出站查询与控制回执恢复。未连接真实对端，未检验任何产品业务流程。

<a id="duplex"></a>

## D2.2 双向验收 / Bidirectional qualification

Run this section with the optional qualification bundle. The standard preview omits both test overlays. Both use the same controller and D1 runtime. The overlay affects only a temporary initramfs in the **second** synthetic VM. It never modifies the installed core, the application under test or a published image.

在源码根目录构建含验收工具的预览包。需要已核验的 D1 Guest 许可文件。交付清单列出测试程序用到的模块及摘要。通用控制程序本身不依赖测试对端。

```sh
python3 -IB packaging/d2/preview.py --qualification-guest "$GUEST" mapsim-d2.9-local.tar.gz
```

解压到空目录，在该目录运行以下命令。目标环境只需已核验的 D1 安装和 Python 标准库。基础自测应输出四个 `passed`，双向验收另输出两个。任一脚本非零退出、漏项或证据不足都不能算通过。

```sh
set -eu
sha256sum -c SHA256SUMS
python3 -IB test_peer.py ./mapsim-peer "$GUEST"
python3 -IB test_duplex.py ./mapsim-peer "$GUEST" duplex.cpio
```

| Test | Evidence |
| --- | --- |
| Two inbound SRI-SM calls | One correct rule decision and one independently verified peer result in each association. |
| Two simultaneous outbound calls | Two distinct transactions. The synthetic peer replies in reverse order with `unknownSubscriber` and a successful route. Each call has one terminal event. |
| Silence and loss | A request deliberately gets no answer. A different request is in flight when the peer terminates the association. Expect `timeout` and `transport_error` respectively. Neither may return a route. |
| Lost acceptance | Discard two client response frames after submission. Recover one while pending and one after transport loss. Check the original acceptance after completion and across reopen. |
| Explicit reopen | Reject busy, unknown and stale requests. A fresh association must use new binding identities. A new grant permits one new query with its own route. |
| Process restart | A new boot returns `410 command_uncertain` for a previous receipt and `410 event_gap` for a foreign cursor. No replay. |

The test covers a lost **control acceptance**. It does not simulate message delivery receipts or promise durable storage. For the two associations expect two inbound decisions plus five invoke/completion pairs, 12 events in total. Test order is independent of operation identifiers. The responder only uses the public mapkit v0.4.0 codecs, fixed synthetic data and a private guest-to-guest channel.

### 断链与恢复 / Recovery sequence

1. Persist the original boot, a unique key, canonical request digest and correlation ID before submission. Keep receipt material private. The digest covers the typed operation JSON as documented in the v1 contract. On missing acceptance, use `commands/resolve` with the original identity. A `200` returns the queued acceptance and `location`. Poll the operation for its terminal status. A `409 idempotency_conflict` or `410 command_uncertain` requires reconciliation. Never resubmit to recover a receipt.
2. Stop new submissions after link loss. Record the original positive `links[0].sigtran.generation`. Wait for `retired` and `reopenable` with zero outstanding calls. If no association was established and generation is zero, end the session. Reconcile any missing evidence before starting over.
3. Send exactly one reopen command on the existing session. The example uses an observed generation of 1. A local `reopen_precondition` response means unknown alias (404), busy (409), stale generation (412) or unavailable link data (503). A `202` only acknowledges setup. If the reply is lost, inspect link state before taking further action.
4. Wait for `bound` before allowing the isolated peer to connect. The association instance can still be zero at this point. Wait for `ready` and rediscover the actual positive generation and binding identities. Check each event's `instance` against the association and its `generation` against that binding's `bindingGeneration`. Never infer a successor by adding one.
5. Verify that the original boot and retained operations are unchanged. Check the new capabilities against the approved inputs. Obtain a fresh preflight before each independent call. Do not reuse a previous grant or route.

```json
{"session":"<session>","bootId":"<bootId>","id":"reopen-1","method":"POST","path":"links/lab-a/reopen","generation":1,"body":{}}
```

回执恢复只查询原操作。`200` 表示找回受理记录，最终结果仍须按原操作号读取。`409` 表示键与请求不一致，`410` 表示受理情况无法确认，两者都不得自动补发。断链后等原链路完全退出，再携带实测的旧代次显式重开。先等监听恢复，允许隔离对端接入，再检查就绪和新身份。实例号可能跳变，事件中 `instance` 是关联实例，`generation` 是绑定代次。进程重启后不可跨启动标识续用旧游标、回执或授权。

<a id="multi"></a>

## D2.3 多操作及异常恢复 / Multi-procedure qualification

The qualification bundle adds `multi.cpio` and two independently pinned test plans. `cases.py` creates only synthetic profiles with dedicated routes. The application remains the original D1 Guest executable. The second kernel boots a fixed test peer built using public mapkit v0.4.0 codecs. No site settings, external adapters or extra host services are required.

从含验收工具的预览包运行。沿用上方的 D1 独立安装，先核对外部及包内摘要。每个方向使用一对独立的 TCG Guest，测试依次进行。接收和发起角色分别配置，脚本会验证反方向预检被拒绝。

```sh
set -eu
sha256sum -c SHA256SUMS
python3 -IB test_peer.py ./mapsim-peer "$GUEST"
python3 -IB test_duplex.py ./mapsim-peer "$GUEST" duplex.cpio
python3 -IB test_multi.py ./mapsim-peer "$GUEST" multi.cpio
```

For a complete local run expect four, two and two `passed` records respectively and zero exit status for every command. `--only inbound` and `--only outbound` select diagnostic subsets. Neither alone qualifies both directions. The build command above with `--qualification-guest` includes both suites. Fixture modules, digests and approved plan identities are listed in `manifest.json`. Do not substitute a newly generated approval after a mismatch.

| Procedure | Binding | Caller → receiver | Negative response verified in both directions |
| --- | --- | --- | --- |
| `mt-forward-sm` | `deliver` | SMS-GMSC → MSC | `systemFailure`, local 34 |
| `mo-forward-sm` | `submit` | MSC → SMS-IWMSC | `systemFailure`, local 34 |
| `send-imsi-v2` | `lookup` | SMSC → HLR | `unknownSubscriber`, local 1 |
| `report-sm-delivery-status` | `report` | SMS-GMSC → HLR | `unknownSubscriber`, local 1 |
| `ready-for-sm` | `ready` | VLR → HLR | `unknownSubscriber`, local 1 |
| `alert-sc` | `alert` | HLR → SMS-IWMSC | `systemFailure`, local 34 |

**Inbound.** Install exact rules and check the six positive and six negative replies on the independent peer. A successful `sri-sm` query precedes MT. Match 13 inbound decisions and 12 local reply events by inbound ID, rule revision and binding. SRI-SM contributes one decision and no local reply event. The test peer uses independently encoded Begin and End messages, including transaction and invoke identities, under the fixed SCCP routes and M3UA scope.

**Outbound.** For each batch, perform a separate SRI-SM lookup to obtain one MT grant and retain its operation ID. Require all six different operations to be pending together. Cover reverse-order success and errors, silence until each deadline, interruption of all six outstanding calls and fresh success after explicit reopen. Issue one extra successful SRI-SM for a deliberately unused grant. Check that consumed grants and the old unused grant after reopen are refused with `422 invalid_route`. Verify a new preflight for every new submission and reject stale preflights. Correlate 36 unique operations with 72 events and exactly one terminal event per operation.

**Recovery.** The harness deliberately discards the six error-batch and six interrupted-batch control responses after submission. Reconcile them using the original key, canonical digest and boot identity. Verify the original operation IDs and terminal results after reopen without replay. Restart behavior is covered separately in D2.2. These checks concern simulator operation acceptance. They do not establish end-to-end message delivery.

**验收口径**　入站 13 笔、25 条事件。出站 36 笔、72 条事件，其中六笔 SRI-SM 成功，六类操作各有两笔成功、一笔协议错误、一笔无回包超时及一笔断链失败。要求丢弃的 12 份控制回执全部找回。每笔 MT 必须关联到独立 SRI-SM 的路由授权。已使用的授权和重连前保留的未使用授权均须拒绝。两个方向的证据分别核对，不能将单侧命中或受理记录当作最终业务送达。

**范围**　这里只覆盖表中的指定错误。`systemFailure` 的测试限于表中三类操作，不扩展 SRI-SM 错误集。版本基线、严格协议校验和既有路由规则保持不变。真实对端、多站点、容量与业务闭环应另行验收。

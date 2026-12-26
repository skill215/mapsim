<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: External single-peer deployment contract and quiet isolated admission.
SPDX-AI-Date: 2026-12-26
-->

# D2.7 · 外部单对端接入 / External single-peer admission

**SIGTRAN 0.1.0-r2 · Linux amd64 · Python 3.11+ · mapsim v0.1.0 · mapkit v0.4.0 · mapsim.ta.v1**

用户请优先按[双镜像指南](release.md)导出 `peer-kit` 并使用 `--image` 和 `--runtime`。下文原生方式仅用于本地回归。在原生控制器目录运行 `external.py`。`plan` 和 `verify` 只核对声明，不需要已存在的线路。`probe` 使用正式 Guest、建立一次关联并验证本地能力，结束时回收本次控制器和 Guest。它会产生真实的建链流量。必须由线路方先隔离业务，保持对端的 MAP 流量静默。此工具不主动提交 MAP 操作，不改规则，不能阻止对端主动发起操作。

For deployed use, pass the same full image ID to plan, verify and probe. The image ID and launcher digest participate in approval. The examples below use the native test harness. The offline steps do not open a channel. A probe emits ARP, SCTP and M3UA control traffic. Arrange a dedicated, authenticated test circuit with a **quiet** peer before running it. An unsolicited invoke could still reach the Guest. A changed event cursor during the check fails the probe. The reported frame counts do not prove that the wire carried no application traffic. Validation here used isolated synthetic peers only.

| mapsim 提供 / Provided here | 调用方负责 / Caller responsibility |
| --- | --- |
| 双方声明比对、审批摘要、Guest 生命周期及逐项预检 / Declaration comparison, digest binding, lifecycle and preflight | 取得双方独立参数、审核差异、保护配置、核实对端身份 / Obtain independent inputs, review and protect them, authenticate the peer |
| 一个受限的本地二层接口 / One restricted local Ethernet channel | 提供并隔离线路，授权测试窗口、建立专用套接字、安排对端拨入和恢复 / Provision and isolate the circuit, arrange the window, socket, dial-in and restoration |
| 标准协议事件与回执接口 / Protocol events and receipts | 产品配置、业务数据、日志、抓包、业务判定 / Site configuration, traffic, logs, captures and verdicts |

## 1 · 接入条件 / Compatibility

```text
local declaration  +  independent peer declaration
                    |
         plan -> review -> verify
                              |
                      probe (one session)
                              |
    Guest listener <-> mapsim-peer <-> peer.sock <-> dedicated provider <-> dialling IPSP
```

| 层 / Layer | 本端 / Guest | 对端 / Peer |
| --- | --- | --- |
| Link | `52:54:00:00:01:01` | Distinct canonical unicast MAC as seen on this circuit |
| SCTP | Private IPv4, `listen` on 2905 or 8411 | Another private IPv4, `dial` from 2905 |
| M3UA | `ipsp`, local ASPUP and ASPAC, `hlr-cs` | `ipsp`, acknowledge both, `aspUp` and `aspActive` set to `remote` |
| Activation | RC 0 | RC 0 |
| DATA | TX NA 8 with RC 0, RX NA 8 with RC absent | TX NA 8 with RC absent, RX NA 8 with RC 0 |
| SCCP | Explicit inbound **and** outbound paths | Each wire path must match the other side's opposite direction |

不同的对端角色、端口、网络外观、RC 语义、多宿主或共享链路不能直接套用这份合同。报告差异并停止。管理地址不能替代线路参数。不得自动补 RC、翻转 GT、放宽校验或改用其他路由。

Use the [channel contract](channel.md) for the exact framing and isolation requirements. The provider must already be listening on a same-user 0600 `peer.sock` in a dedicated absolute 0700 directory. A provider carries one untagged Ethernet frame per four-byte big-endian length prefix, up to 1514 bytes without FCS. It must independently restrict the pair and exclude unrelated traffic. Start the remote SCTP dial only when the provider has accepted the stream. An IP address alone does not supply this circuit. A routed or shared network must first supply the exact approved point-to-point interface. No network provisioning, remote discovery, tunnelling or fallback is performed here.

## 2 · 双方声明 / Independent declarations

本端使用既有 `profile.json` 和 `endpoint.json`。对端维护独立 `peer.json`，字段以对端为视角，绑定 ID 是双方约定的关联键。不要从待测本端文件自动生成对端确认。仅在受控目录内存放实际参数，禁止将其放入源代码、镜像或发行包。

Use the packaged `examples/external/outbound/` and `examples/external/inbound/` for synthetic inputs. Direction names refer to the Guest. Use regular UTF-8 JSON files without duplicate keys, nulls or floating-point values. Limits are 1 MiB for the profile, 64 KiB for the endpoint and 256 KiB for the peer. The official Guest remains authoritative for application semantics.

* `schema` is `mapsim.external.v1`. `local`, `remote`, `localMAC` and `remoteMAC` are in the peer's order. Set `role`, `mode`, `aspUp`, `aspActive`, `activationRC`, `outboundData` and `inboundData` exactly as above.
* `bindings` lists every agreed ID exactly once. Its `id` matches the Guest ID. The peer's `localService` equals the Guest's `remotePeer` and vice versa. These names are agreed labels, not credentials or proof of remote identity.
* Compare peer `outbound` to Guest `inbound` and peer `inbound` to Guest `outbound`. Keep OPC, DPC, NI, called and calling addresses (including SSN and GT) in **wire order**. Do not swap addresses again. Two independent asymmetric paths are valid.
* Each binding has two lists. `originate` requires Guest inbound support. `receive` requires Guest outbound support. Supply at least one requirement. This is a requested subset of local capabilities, not an access control list or an assertion that the peer implements those procedures.

本版本接受 `sri-sm`、`send-imsi-v2`、`mo-forward-sm`、`mt-forward-sm`、`report-sm-delivery-status`、`ready-for-sm` 和 `alert-sc`。声明相符只表明双方描述一致。实际操作能力以本次 Guest 的绑定、方向、代次及预检为准。未支持的类型等待上游正式支持。

## 3 · 操作流程 / Runbook

Verify the archive against an independent trusted checksum and extract to a new protected directory. Use the ordinary runtime user and the same absolute channel directory for all steps. Keep the package, files and provider under trusted control throughout. No Go toolchain, Docker or checkout is required on the target.

```sh
set -eu
sha256sum --quiet -c SHA256SUMS
# Offline example. The directory need not exist.
D="$PWD/examples/external/outbound"
python3 -IB external.py plan --profile "$D/profile.json" --endpoint "$D/endpoint.json" \
  --peer "$D/peer.json" --peer-mac 52:54:00:00:01:02 --channel-dir "$PWD/example-channel"
```

在独立审核前，不要把计划输出直接作为许可。摘要绑定工具、控制器、精确配置与声明字节、通道目录及有效 UID。更换目录、用户、版本或文件后必须重新核对。摘要不认证对端，也不授予业务发流权限。

```sh
# Set D, PEER_MAC and CHANNEL_DIR from the approved installation, outside the package.
set -- --profile "$D/profile.json" --endpoint "$D/endpoint.json" --peer "$D/peer.json" \
       --peer-mac "$PEER_MAC" --channel-dir "$CHANNEL_DIR"
python3 -IB external.py plan "$@"
# Obtain APPROVED from the caller's independent review record.
python3 -IB external.py verify "$@" --approved "$APPROVED"
# Only in a separate, approved quiet window, with the provider already listening.
"$GUEST/control" preflight
python3 -IB external.py probe "$@" --approved "$APPROVED" --guest "$GUEST"
```

| Result | Meaning |
| --- | --- |
| `planned` | Controller plan and counterparty declaration agree. Review `digest` and all inputs independently. |
| `verified` | `digest` matches the supplied approval. `controllerDigest` is the underlying channel plan digest. No Guest or provider was started. |
| `association_checked` | Closed-gate identity and grants checked, one open, active link, fresh binding generations, every requested preflight, stable cursor and capabilities, bidirectional frames and confirmed shutdown. The session has ended. |
| `rejected` | Exit 1 for a failed check or 2 for CLI syntax. Do not proceed. Treat missing or incomplete output as failure. |

**排查顺序**　`transport_plan` 检查本端文件与网络约束。`peer.*` 和 `binding[i].*` 指出对端字段，索引从零开始。`approval_mismatch` 重新审查输入。`controller_bound` 核对安装、权限、监听套接字及应用语义。`grant[i]` 检查按声明先后展开的操作与方向。`channel_lost` 检查线路及帧格式。`activation_timeout` 核对对端拨入时序和 M3UA 角色。`unexpected_activity`、`baseline_changed` 或 `cleanup` 需停止并由线路方核查。无自动重试。

The activation window starts when the stream opens and uses `setupTimeoutMs`, at most 60 seconds. The controller session is capped at three minutes. A successful probe reports **local** grants and observed link readiness. It does not verify remote SCCP routing, MAP outcomes or delivery. For a separately authorized application run, reverify the same inputs and pass `controllerDigest` to [mapsim-peer attach](channel.md) as `--approved`. Recheck identities, install approved rules before opening, then preflight each operation in that new session. Never reuse a probe session, grant, generation or cursor. The provider owns its socket and restoration. Keep artifacts outside the installation and roll back by restoring a previously verified bundle and its separately reviewed inputs.

## 4 · 隔离回归 / Isolated regression

```sh
# Qualification archive only, with a verified D1 standalone Guest.
python3 -IB test_external.py "$GUEST"
python3 -IB test_channel.py ./mapsim-peer "$GUEST" .
```

首项覆盖独立声明、审批漂移、开通道前拒绝、断流、静默超时和两个方向的七项能力预检。第二项由固定合成对端执行实际操作和回执回归。两项均使用临时本地通道。The tests need no site inputs. Neither test demonstrates connectivity to an existing installation.

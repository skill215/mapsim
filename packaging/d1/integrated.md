<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: Integrated SIGTRAN distribution and two-image operator interface.
SPDX-AI-Date: 2026-12-26
-->

# 两个镜像 / Two-image distribution

**D2.9 · Linux amd64 · [Docker Hub](https://hub.docker.com/r/skill215/mapsim/tags)**

| Image | Functions / 用途 |
| --- | --- |
| `skill215/mapsim:0.1.0-r2-memory` | Memory only, no SCTP runtime. 纯内存场景。 |
| `skill215/mapsim:0.1.0-r2-sigtran` | Guest lifecycle, loopback, pair, runtime kit, peer planning, attachment and automation. 内置对端控制器。 |

`mapsim-peer` is part of the SIGTRAN image. It follows the image version. There is no separate controller image, release, candidate tag or installation. The stable program remains mapsim `v0.1.0` with mapkit `v0.4.0`. The Guest supervisor package is `1.0.1`. Its core and approved runtime remain compatible with the previous runtime. The core protocol contract remains `mapsim.ta.v1`. Refer to the repository file `packaging/d1/images.lock.json` for pinned identities.

控制器随 SIGTRAN 镜像统一升级。无需另外安装控制器、挂载整个 Guest 或在目标机编译 Go 程序。运行时仍需先按仓库 `packaging/d1/README.zh-CN.md`准备，现有运行时通过摘要核验后可以复用。容器只读挂载运行时、两个合成输入文件与调用方的专用通道目录。内核、QEMU、真实线路及现场参数不进入公开镜像。

## 从镜像导出工具 / Export the tools

Use Bash on Linux amd64 with an existing local Docker engine and an ordinary user. Only the pull needs registry access. The optional host helpers require Docker CLI and Python 3.11+ with its standard library. Use an empty directory. Validate digests against an independently trusted record.

```bash
set -euo pipefail
G=skill215/mapsim@sha256:ce12f257f56a5d0ad58a487b1176dc8b37e9f3f2132d0580f4e6a122b9f02263
docker pull "$G"
IMAGE=$(docker image inspect "$G" --format '{{.Id}}')
flags=(--rm --pull=never --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges)
docker run "${flags[@]}" "$IMAGE" verify
docker run "${flags[@]}" "$IMAGE" peer-kit > peer-kit.tar
echo '6dbce0f985483367b12bd01f750030d7f00f04670541456ea7665370f5c3e373  peer-kit.tar' | sha256sum -c -
mkdir -m 700 tools
tar -xf peer-kit.tar -C tools
(cd tools && sha256sum -c SHA256SUMS)
```

The following check only starts a short-lived controller container. It needs neither a runtime nor a provider. Use the examples only for offline checks. The plan records the actual image ID, the independent peer declaration and the intended channel location in its approval digest.

```bash
D="$PWD/tools/examples/outbound"
CHANNEL_DIR="$PWD/example-channel"
PEER_MAC=52:54:00:00:01:02
inputs=(--profile "$D/profile.json" --endpoint "$D/endpoint.json" --peer-mac "$PEER_MAC")
common=(--image "$IMAGE" "${inputs[@]}" --channel-dir "$CHANNEL_DIR")
python3 -IB tools/external.py plan "${common[@]}" --peer "$D/peer.json"
```

## 审批后建链 / Approved association

以下步骤需单独审批。使用专用隔离线路、独立确认的参数、可信用户和绝对路径。替换样例目录、对端 MAC 和通道目录后重新构造 `inputs` 与 `common`，执行 `plan` 并独立审核。禁止从刚生成的计划自动授予权限。`RUNTIME` 必须直接指向含 `runtime.json` 的已核验目录。线路方提供的同用户 `peer.sock` 必须先监听，确认对端保持 MAP 静默。建链会产生控制流量。

```bash
python3 -IB tools/external.py verify "${common[@]}" --peer "$D/peer.json" --approved "$APPROVED"
python3 -IB tools/external.py probe "${common[@]}" --peer "$D/peer.json" \
  --runtime "$RUNTIME" --approved "$APPROVED"
```

`probe` checks local grants before opening, then validates link generation, capabilities and each requested preflight. It terminates its session. It does not submit MAP traffic. A changed event cursor fails the check. A successful link alone does not establish a remote delivery result.

For a separately authorized application session, reverify and use the returned `controllerDigest` as `CONTROLLER_APPROVED`. Create a fresh provider socket. Connect stdin and stdout to the caller's JSON-lines client and keep stderr separate.

```bash
python3 -IB tools/deploy.py run "${common[@]}" --runtime "$RUNTIME" --approved "$CONTROLLER_APPROVED"
```

The helper invokes `peer attach` under the caller UID/GID with no external network or extra capabilities. It disables the default service health probe for the foreground session. Monitor `bound`, `GET channel`, `GET capabilities` and per-operation `preflight`. Open explicitly with `POST channel/open` after configuration. Require `STOP`, `stopped`, `cleanup=reaped` and exit 0. See the [channel](../d2/channel.md) and [declaration](../d2/external.md) contracts.

直接使用 Docker 时，命令为 `peer plan` 与 `peer attach`。镜像内部固定 Guest 路径，必须提供 `--peer-mac`，禁止传入 `--guest` 或 `--peer-fd`。普通 `serve`、`health`、`smoke`、`pair`、`runtime-kit` 使用原有接口。使用 `--no-healthcheck` 启动前台 peer 会话，通过控制接口判断就绪。

## 升级与回滚 / Upgrade and rollback

Stop owned sessions and reconcile receipts. Install the new pair by digest, export a fresh kit and recheck inputs. A changed image requires a new approval. Keep `0.1.0-r1-memory` and `0.1.0-r1-sigtran` for the previous baseline. Reverting to r1 removes the integrated peer commands. Never reuse an approval, session, receipt key or cursor across deployments.

开发用 `preview.py` 仅构建本地合成验收夹具，不对外发布。保留旧版原生 D1 Guest 1.0.0 作为独立合成端。发布对象只有两个镜像。更新时同步调整构建版本、辅助脚本、清单和文档，复建并核对依赖许可后再发布。

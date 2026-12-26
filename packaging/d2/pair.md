<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: Single-peer deployment and reproducible cross-host qualification.
SPDX-AI-Date: 2026-12-26
-->

# D2.5 · 单对端部署 / One-peer deployment

**[D2.6 双主机静态对端 / Static full peer](full-guest.md)**

**Linux amd64 · mapsim v0.1.0 · mapkit v0.4.0 · mapsim.ta.v1 · local preview**

使用 [D2.4 通道](channel.md) 和一组固定的合成输入，验证 [控制与回执合同](README.md)。主控端 A 运行 mapsim 和隔离的 Guest。应用、路由、协议校验与 D1 保持一致。以下命令只用于合成互通，不能指定任意信令目的地。

| Peer selection | Where the peer runs | What the result proves |
| --- | --- | --- |
| `--split --local` | A runs two Guests and a separate unprivileged process | Same-host split transport baseline |
| `--split --host ALIAS` | A runs both SCTP Guests. B originates and checks M3UA, SCCP, TCAP and MAP using the pinned peer | Cross-host application protocol exchange over authenticated SSH. SCTP remains on A |
| `--peer-root PATH --local` | A runs two independently installed Guests | Full peer and Ethernet framing on one host |
| `--peer-root PATH --host ALIAS` | A and B each boot a Guest. An SSH session carries the isolated Ethernet frames | Cross-host Guest-to-Guest SIGTRAN over a private virtual link if the entire suite passes |

**判定边界**　只有最后一种模式可标记为双主机各运行一个 Guest。四种模式均不测试现场设备、宿主原生 SCTP、无封装的公网 SCTP 或业务投递。调用方必须明确选择部署，失败时不会切换模式。`differentHostBoot` 基于本轮随机值与 Linux 启动标识，只用于排除同一内核误配。主机身份由 SSH 主机密钥校验。不能用启动标识代替 SSH 身份。

## 1 · 准备 / Prepare

Use the local D2.9 **qualification** archive. From a reviewed source tree and verified D1 installation it can be made offline with `python3 -IB packaging/d2/preview.py --qualification-guest "$GUEST" mapsim-d2.9-qualification-linux-amd64.tar.gz`. Use independently verified external digests before extracting either archive. Do not upload the local D1 kit to registries. Use only a runtime approved for each machine. Use a new dedicated directory owned by an ordinary user.

```sh
set -eu
umask 077
# ROOT, BUNDLE and RUNTIME are absolute paths. ROOT must not exist yet.
mkdir -m 700 "$ROOT"
mkdir "$ROOT/controller" "$ROOT/guest"
tar -xzf "$BUNDLE" -C "$ROOT/controller"
tar -xzf "$RUNTIME" -C "$ROOT/guest"
(cd "$ROOT/guest" && sha256sum -c SHA256SUMS)
cd "$ROOT/controller"
sha256sum -c SHA256SUMS
GUEST="$ROOT/guest"
python3 -IB test_pair.py
python3 -IB pair.py --guest "$GUEST" --split --local --check
python3 -IB pair.py --guest "$GUEST" --split --local
```

A requires Python 3.11+, a working D1 Guest with QEMU TCG, about 1 GiB of Guest RAM plus overhead per kernel, and a local OpenSSH client for remote tests. Use `--image "$IMAGE"` to run the controller from the verified r2 SIGTRAN image, following [offline import](channel.md). The provider and SSH client stay outside the container. Do not mount credentials or Docker sockets. The image does not contain the synthetic peers or runtime.

下列默认 Python 完整 Guest 模式需要在 B 的全新目录安装同一份 controller 和核验过的 guest。先在 B 运行 `guest/control preflight` 并验证实际可启动性。B 还需要 Python 3.11+ 和可用的 QEMU TCG。目录名只用英文字母、数字、点、横线或下划线。分离模式只要求 B 能以普通用户执行临时静态程序，具有 Linux amd64、可读的内核启动标识、现有 SSH、常用命令及可执行的临时目录。无需预装 Go、Python、Docker、QEMU 或启用宿主 SCTP。

## 2 · 实测 / Run

Use a trusted absolute SSH configuration file owned by the caller with mode 0600. One explicit host alias must resolve to an approved ordinary user and a previously verified host key. Provision authentication separately. The tool requests batch access, strict host checking, no TTY, no port forwarding and no agent forwarding. Keep credentials, site addresses and client configuration outside both the package and the build context. The remote shell must have a clean stdout.

```sh
# On A, run from the verified controller directory.
python3 -IB pair.py --guest "$GUEST" --split --host "$ALIAS" --ssh-config "$CONFIG" --check
python3 -IB pair.py --guest "$GUEST" --split --host "$ALIAS" --ssh-config "$CONFIG"

# Independently installed peer Guest on the same machine.
python3 -IB pair.py --guest "$GUEST" --peer-root "$SECOND_ROOT" --local

# Full remote Guest. PEER_ROOT is the parent of controller/ and guest/ on B.
python3 -IB pair.py --guest "$GUEST" --peer-root "$PEER_ROOT" --host "$ALIAS" --ssh-config "$CONFIG" --check
python3 -IB pair.py --guest "$GUEST" --peer-root "$PEER_ROOT" --host "$ALIAS" --ssh-config "$CONFIG"
```

分离模式会在每个用例开始时，通过本次 SSH 会话把对应的合成对端程序放入 B 的新建私有临时目录。先核对长度、摘要和程序自报身份，随后才允许测试。`--check` 也会部署和回收程序，输出 `verified` 及 `protocolTested=false`，不发送信令。完整 Guest 模式核对已部署清单和本机运行时。仅验证版本启动无法代替实际引导。隔离的第二个 Guest 只连接固定的合成地址对，不配置宿主接口和路由。

## 3 · 验收 / Evidence

Require exit zero plus three `state=passed` records containing `provider` for `duplex`, `inbound` and `outbound`, with the requested placement, `cleanup=confirmed` and the expected boot comparison. SRI-SM also emits a separate receipt summary. `--only` selects one diagnostic case. A partial run does not qualify the suite. Keep stderr separate from the machine-readable JSON lines. An initial refusal message during `test_pair.py` is expected only for the explicit negative cases.

| Case | Evidence per complete run |
| --- | --- |
| SRI-SM | 2 inbound and 5 outbound, reverse-order answers, 2 discarded receipts recovered, 12 events |
| Seven procedures inbound | 7 results and 6 MAP errors independently checked, 25 events |
| Seven procedures outbound | 36 calls, 18 results and 6 each of MAP error, timeout and transport failure, 12 discarded receipts recovered, 72 events |

`mapsim.pair.v1` records distinguish host placement and transport. Counts of M3UA messages and Ethernet frames are different units. The split peer uses sequenced transport requests and the public mapkit message codecs. The complete peer runs those same checks inside the second Guest. The provider closes first at the end of each case, so `lost/disconnected` is expected when accompanied by the verified results and cleanup. The controller never retries an uncertain submission.

## 4 · 故障处理与回滚 / Recovery

- SSH 或身份核对失败时先核对别名、主机密钥、普通用户权限和两个安装摘要。不要跳过校验。摘要正确仍可能遇到宿主兼容性问题。默认 Python 模式缺少 Python 或 QEMU 无法启动时预检拒绝。D2.6 可单独选择静态对端，预检与验收结果须分别记录。
- On EOF, invalid sequence, missing receipt, timeout or nonzero exit, record the failure and stop the run. Split-mode success requires positive cleanup from the remote process. If SSH is lost before confirmation, verify the session's temporary files and processes on the approved host. Do not remove other sessions' files or rerun uncertain work automatically.
- 升级时在新目录安装并复测。回滚时关闭本次会话，切回原有已校验目录和镜像 ID，重新生成会话与授权。卸载只移除本次独占安装，不清理共享 Guest、系统服务或其他镜像。现场环境配置与最终业务结论由调用方管理。

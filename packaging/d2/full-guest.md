<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: Full synthetic Guest placement, compatibility selection and acceptance.
SPDX-AI-Date: 2026-12-26
-->

# D2.6 · 双主机完整 Guest / Full Guest on each host

**Local qualification · Linux amd64 · D1 Guest 1.0.0 · mapsim v0.1.0 · mapkit v0.4.0 · mapsim.ta.v1**

```text
Host A                                            Host B
mapsim-peer ── serial ── Guest A                  guest-worker ── serial ── Guest B
     │                  SCTP / M3UA / MAP              │                 SCTP / M3UA / MAP
     └── private frames ─────┘                         └── private frames ─────┘
     │                                                 │
     └──── pair.py ═════ authenticated SSH stdio ══════┘
```

两台主机各运行一个 QEMU TCG Guest，各自有独立的 Linux 内核、SCTP 关联端点和 MAP 协议处理。虚拟以太网帧经现有 SSH 会话传输。主控端 A 使用私有单对端通道，B 只启动固定合成夹具。此验收不代表公网原生 SCTP，可用性、真实路由和业务结果需另行确认。站点参数、密钥和最终业务判定由调用方管理。

## 1 · 选择对端 / Select the worker

| `--peer-engine` | Requirements on B | Selection |
| --- | --- | --- |
| `python` | Full qualification archive, Python 3.11+, working D1 runtime | Default D2.5 implementation |
| `native` | Static worker from either archive, working D1 runtime | Recommended for a new peer without Python |
| `compat` | Both archives built with `--with-compat` and a verified D1 installation | Explicit legacy Linux amd64 resource query support |

Selecting a worker requires `--peer-root`. There is no automatic retry with another engine. `--split` keeps both SCTP endpoints on A and has a different acceptance scope. A successful `--check` verifies prerequisites only. It does not run a signalling test.

兼容模式专用于随包 QEMU 在旧 Linux amd64 上读取资源限制时遇到 `prlimit64` 缺失的环境。仅当内核返回 `ENOSYS`，才用原生 `getrlimit` 读取本进程的实际限制，其他错误原样返回。组件不设置资源限制，不修改系统库或 D1 文件。它只由已校验的 QEMU 加载器通过已核验文件描述符加载。常规模式不使用该组件。不同旧内核、架构或发行版须分别实测。版本检查成功不能代替引导与协议测试。

## 2 · 发行包与安装 / Build and install

A needs Python 3.11+, a trusted local OpenSSH client for remote runs and a working D1 runtime. B needs an ordinary Linux amd64 user, an existing SSH server, a shell, `sha256sum`, readable process information and a working approved D1 installation. Budget 1 GiB of Guest RAM plus emulator overhead per host. Both hosts must be under the operator's control. Use private directories and separate verified archives. D1 contains its own runtime and is supplied separately. Do not publish local runtime assets.

从仓库离线构建需 Go 1.27.5、已核验的依赖缓存和 D1 安装。以下命令包含可选兼容组件，复现使用 GCC 15.2.0 和 GNU ld 2.46，产物摘要不符即拒绝打包。常规环境可从两条命令同时移除 `--with-compat`，此时无需 C 编译器。B 无需 Go、Docker 或 Python 即可运行静态对端。

```sh
set -eu
python3 -IB packaging/d2/preview.py --qualification-guest "$GUEST" --with-compat mapsim-d2.8-qualification-linux-amd64.tar.gz
python3 -IB packaging/d2/preview.py --qualification-guest "$GUEST" --with-compat --peer-only mapsim-d2.8-peer-linux-amd64.tar.gz
```

Verify archive digests against the approved external manifest **before** extraction. On A use the qualification archive as `PACKAGE`. On B use the peer-only archive for the static worker or the same full archive for any mode. Set `RUNTIME` to the approved D1 archive. Run the following separately on each machine. `ROOT` must be an unused absolute path without symbolic links. Use letters, digits, dashes, underscores and dots in path segments.

```sh
set -eu
umask 077
mkdir -m 700 "$ROOT"
mkdir "$ROOT/controller" "$ROOT/guest"
tar -xmzf "$PACKAGE" -C "$ROOT/controller"
tar -xmzf "$RUNTIME" -C "$ROOT/guest"
(cd "$ROOT/controller" && sha256sum -c SHA256SUMS)
(cd "$ROOT/guest" && sha256sum -c SHA256SUMS && ./control preflight)
```

B 的静态对端包只含启动程序、两个固定测试夹具、摘要清单、文档、许可与可选组件及其源码。A 启动前再次核对 B 的执行文件、两个夹具及所选组件。B 校验 D1 控制程序、运行时、内核、驱动与实际启动身份。未在宿主创建网卡、监听信令端口、加载 SCTP 或配置防火墙。

## 3 · 验收 / Qualification

On A set `GUEST` to the local D1 directory and `PEER_ROOT` to B's installation root containing `controller/` and `guest/`. Choose one approved SSH alias with batch authentication and a previously verified host key. Use an absolute, caller-owned mode 0600 SSH configuration file stored outside the packages. Do not include credentials on the command line. The host proof compares boot identities with a session challenge, while SSH authenticates the host. Keep the remote shell stdout clean. Use `ENGINE=native` for the usual static deployment or choose `compat` explicitly on a verified compatible host.

```sh
cd "$ROOT/controller"
GUEST="$ROOT/guest"
python3 -IB test_pair.py
set -- --guest "$GUEST" --peer-root "$PEER_ROOT" --peer-engine "$ENGINE" --host "$ALIAS" --ssh-config "$CONFIG"
python3 -IB pair.py "$@" --check
python3 -IB pair.py "$@" --cut
python3 -IB pair.py "$@"
# Optional, using the verified D2.4 controller image on A
python3 -IB pair.py "$@" --image "$IMAGE"
```

`--cut` is an independent negative test for the static worker only. It closes the current provider input after the remote Guest observes an in-flight request. It never stops SSH services. The worker reports a closed stream on stderr and exits with code 2. The test driver must return zero, confirm loss, reject new preflight, reopen and submit requests, and recover one receipt with exactly one deadline timeout. Run the full suite in fresh sessions afterward.

完整验收应同时满足以下条件。

- 整套命令退出码为零，`duplex`、`inbound`、`outbound` 各有一条 `state=passed` 且 `provider.cleanup=confirmed` 的记录。SRI-SM 另有一条回执摘要，不能重复计数。
- 三条记录均为 `placement=ssh-guest`、`differentHostBoot=true`、`sctp=separate-host-guests`，`engine` 与所选模式一致，双向帧计数为正。`--local` 只验证本机两份安装。`--only` 只用于定位问题。
- 双向 SRI-SM 入 2 出 5，多操作入站 13、出站 36，合计 109 个事件。主动丢弃的 14 份控制回执均可找回。对端先退出时 `lost/disconnected` 是预期收尾。以上为单套结果，断流负例独立统计。

## 4 · Recovery / 恢复

If a digest or host check fails, stop and verify the approved deployment. If the worker fails to start QEMU, record that failure separately from D1 asset verification. Do not change the engine silently. A link loss ends that channel. Reconcile retained receipts before stopping the controller. Start a new session instead of replaying an uncertain submission. If confirmation is missing, check only the test instance's worker, child process and private directory.

升级时分别使用新目录并核对清单，复跑预检、断流负例和完整套件。回滚时结束当前会话，切回上次验证的匹配安装和控制镜像。卸载时先确认进程退出，再移除测试专用目录，保留共享运行时和其他会话。部署与接入均不需要系统服务变更。

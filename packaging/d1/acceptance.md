<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: D1 acceptance evidence, compatibility, costs and explicit unexecuted gates.
SPDX-AI-Date: 2026-12-26
-->

# D1 验收报告 · Local acceptance (r1)

历史记录仅适用于 r1。当前版本见 [r2 验收](acceptance-r2.md)。

2026-12-25 · Linux amd64 · [镜像锁与摘要](images.r1.lock.json) · [使用说明](README.zh-CN.md) · [Reproduce](supply-chain.md)

**Memory、独立 Guest 和 QEMU 容器通过本地验收。** [两份固定版本已公开发布](https://hub.docker.com/r/skill215/mapsim/tags)。验证范围为受控合成流量和隔离 Linux 内核。

| 固定项 | 值 |
| --- | --- |
| mapsim | v0.1.0 · `4a878c3a524f006850ccd5a779735f1410f7c62d` |
| mapkit 与接口 | v0.4.0 · mapsim.ta.v1 · /sim/v1 |
| 外层生命周期 | mapsim.runtime.v1 |
| 正式 tar.gz | `2976dc5427baacccb999093b99aca1876a2da8f242eacfe2b769d81415d2d356` |
| 正式 manifest | `752b0be83daabe3b0baf71162429558b71c6aaee027791c5a93a8a80ca38d274` |
| Memory buildId | `4866f4a64367a77d764f3745a329331692f8b0b1eae3019f4329bcec8c2d0f8b` |
| Guest buildId | `9d0cbb6dfa5c2dc8961e0b607237d33952c2e60be8302c3f0ee27905adde46f7` |
| Memory 资产清单 | `65397dc80c86403db637342be5da227fbd4a7a7d7f574c091e60e91fb49c89d9` |
| Guest 核心清单 | `58bf0d69c8e4462e9c032208121de3bb48d2d105beee7355263ddee8d228f82a` |
| 本地运行时清单 | `39b9bb58cc6a1a54340fe1c668ace9341c2e0a74d1f13df0f3b79a2c476373f4` |
| Docker Hub · 0.1.0-r1-memory | `sha256:157e16a67b7ea80a349f2d2eb8b7561f32bc85c6297918c163c46d8c8abe844c` |
| Docker Hub · 0.1.0-r1-sigtran | `sha256:45efd210240b25d95f7a75553c398f6842ff293cb2575acb7c9ce1a39224d668` |

## 正式验收

| 项目 | 实测结果 |
| --- | --- |
| 正式发行包 | 三个输入摘要、完整文件集合、构建标签、revision、两个可执行文件的版本和 mapkit 依赖一致。未修改正式发行附件 |
| 原版 verify-install.py --smoke | 完整包在无外网、无 Go 的 Python 容器通过。消息等待 3 项操作 12 个事件、15 条 MO、关联投递、拒绝不发 MT、丢回执与恢复分支通过 |
| Memory | 20 次串行查询，10 个成功、10 个预期 MAP 错误。规则 ETag、重复键、事件、可执行身份和健康检查通过 |
| 限制与异常 | 非 root、无网络、只读、全部能力移除、禁止提权、无发布端口。非法参数、越界 API 路径、错误版本、错误摘要、损坏二进制与截断包均拒绝。正常停止与强杀回收通过 |
| 构建与安装 | 公开镜像单层文件集分别为 26 和 27 个文件。两次构建摘要相同。检查嵌套 cpio、准备工具、组件版本和许可文本。Docker save/load、合成配置只读挂载和重复启动通过 |
| 运行时 | Ubuntu 本机 InRelease 签名和索引校验通过。53 个固定输入按 SHA-256 核对。48 个提供程序或库的软件包进入本地运行时。导出工具后重新组装 104 个运行时文件，与首次组装逐字节一致 |
| 独立 Guest | 7.0.0-14-generic 与 SCTP 及其依赖模块的 vermagic 匹配。QEMU TCG 无 KVM、无宿主文件共享、无磁盘。正式 mapsim-guest 身份与 bootId 通过。启停、状态、超时、并发、锁冲突、错误摘要和清理通过 |
| A 回环 | 同一 Guest 内两份正式进程实现 GMSC 与 HLR，SCTP、M3UA 和 SRI-SM 通过，核对 msc-a 及终态。无网卡 |
| B 双内核 | 两个不同内核启动 ID，独立 /32 路由，匿名 socketpair。正式 IPSP 监听方和独立合成发起方使用公开编解码 API 完成 SRI-SM。校验事务号、调用号、返回路由和响应。未将两个监听方计为互通 |
| 真实负例 | 四项独立引导拒绝，分别缺少启动标识、内核不符、对端摘要错误以及回环模式多出网卡。额外网卡没有宿主网络后端 |
| 异常恢复 | SIGKILL 强杀自有 QEMU 和管理器，分别核对原始子进程消失。容器强杀返回 137 且 PID 为零。docker stop 返回 0，最后事件为 stopped 和 reaped。并发启动独立实例后前一实例继续运行 |
| 升级和回滚 | Memory 包装版与独立 Guest 均执行原版、临时新版、原版验证，获得三个不同启动身份。未升级底层 mapsim 可执行程序 |
| 完整协议回归 | 真实 TCG 开发测试虚机通过 23 个顶层组，共 105 个含子用例的 PASS 记录。无跳过、竞态告警或失败。退出前 SCTP 关联为零。该套件使用开发竞态二进制，正式程序另行验证 |
| 宿主 | 前后检查本机接口名称、IPv4 和 IPv6 路由表一致。未发现宿主 SCTP 模块或关联入口。无主动 SCTP 探测、系统安装、主机网络改动、特权容器或外部信令 |
| 远端 | Docker Hub 公开状态和两个标签摘要通过未认证 API 核对。空客户端配置执行匿名 pull，复用同一本地 Docker 引擎缓存。按远端摘要重跑 Memory、单机、双机及工具提取，全部通过 |

覆盖的顶层协议组包括 Lookup、LookupObserver、Pair、Negative、Pressure、Processes、IPSP、MT、GMSC、MTProcesses、MO、IWMSC、MOProcesses、Alert、AlertProcesses、Report、ReportProcesses、ReportNodes、ReportNodeProcesses、Ready、ReadyIMS、ReadyProcesses 和 Automation。

## 性能与兼容性

实测环境为 WSL Ubuntu 26.04 amd64、Docker 29.7.2、Go 1.27.5、Python 3.14.4、QEMU 10.2.1 TCG。构建机负责工具链，预制套件目标机无需源码和编译器。容器资源上限为 Memory 1 CPU 和 192 MiB，SIGTRAN 2 CPU 和 3 GiB。每台虚机 2 vCPU、1 GiB。原型每台 512 MiB 的双机试验曾因内核内存不足失败，正式版提高到 1 GiB 后重复验证通过。

| 观测项 | 数值 |
| --- | --- |
| Memory 镜像 / Docker save | 9,108,275 / 9,115,648 字节 |
| SIGTRAN 镜像 / Docker save | 12,582,613 / 12,589,568 字节，未含独立运行时 |
| Guest 发行核心 / 本地运行时 | 12,366,115 / 82,249,379 字节，分别为压缩归档和未压缩文件总量 |
| Memory 就绪 / 中位 / P95 | 505.49 / 322.54 / 345.13 ms。20 次串行提交与轮询，含 Docker exec，测试期间另有 TCG 回归 |
| Memory Docker stats | 活跃抽样 20.31%、2.727 MiB，结束时 0.00%、4.285 MiB |
| 独立 Guest 单机 / 双机 | 单机就绪 6.923 秒、查询 393 ms。双机就绪 9.356 秒、查询 169 ms |
| QEMU 容器单机 / 双机 | 单机就绪 9.258 秒、查询 390 ms。双机就绪 13.227 秒、查询 236 ms |
| QEMU 容器 Docker stats | 常驻单机抽样 71.81%、471.5 MiB |
| 发布后按摘要复测 | 单机 8.724 秒和 387 ms，双机 14.320 秒和 355 ms，均为就绪时间和一次查询耗时 |

数据为这次机器上的样本，不能代表峰值、最低硬件需求或吞吐承诺。原生 Linux、其他 Docker 存储后端、其他 CPU 架构、KVM、外部信令和第二台物理机未验。未对 Docker Desktop 内部宿主单独做内核取证。SRI-SM 无参数 systemFailure 34 仍等待 mapkit 正式支持。

## Release scope

Memory and both TCG modes passed with distinct boots and successful cleanup. The 23-group race regression is separate from the release-binary runs. The two registry tags were checked anonymously and rerun by digest using the local engine cache. No external peer was connected. The public images exclude Ubuntu binaries. Keep combined runtime archives local pending a separate corresponding-source and licensing review. See [supply chain](supply-chain.md).

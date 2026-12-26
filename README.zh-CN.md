<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: Chinese installation guide and synthetic MAP scenarios.
SPDX-AI-Date: 2026-12-26
-->

<div align="center">

# mapsim · 短信信令模拟器

**用可编程 MAP 对端验证路由查询、短信投递和消息等待**

[English](README.md) · [下载 v0.1.0](https://github.com/skill215/mapsim/releases/tag/v0.1.0) · [REST 接口](docs/rest-api.md) · [配置示例](examples) · [测试说明](docs/validation.md) · [Docker 与离线 Guest](packaging/d1/README.zh-CN.md)

</div>

在一台机器上启动合成的 HLR、MSC、VLR 或短信网关。用规则控制对端返回成功、错误、延迟或静默，再通过操作号和事件游标检查每一次调用。默认使用 Memory，无需外部信令连接。

[Docker Hub](https://hub.docker.com/r/skill215/mapsim/tags) · Linux amd64 · `0.1.0-r1-memory` 与 `0.1.0-r1-sigtran`。SIGTRAN 镜像可导出准备工具，使用摘要固定的只读运行时启动独立内核。[安装步骤与校验值](packaging/d1/README.zh-CN.md)

**单对端接入预览**　[通用控制器](packaging/d2/README.md) 支持核对[双方信令声明](packaging/d2/external.md)，在专用隔离线路上检查关联及操作权限。当前提供源码和本地构建方法，详见[版本计划](packaging/d2/release.md)。

## 安装与自检

**Linux x86-64** · 普通用户 · 自检使用 Python 3.11 及以上版本和标准库，运行无需 Go 或源码。

从空目录开始。离线使用时，先将同一版本的三个文件传入目标机，再从校验命令开始。

```sh
set -eu
version=v0.1.0
name=mapsim-$version-linux-amd64
url=https://github.com/skill215/mapsim/releases/download/$version
for file in "$name.tar.gz" "$name.manifest.json" SHA256SUMS; do
  curl -fL --retry 3 -o "$file" "$url/$file"
done
sha256sum -c SHA256SUMS
test ! -e "$name"
tar -xzf "$name.tar.gz"
cmp "$name.manifest.json" "$name/manifest.json"
export MAPSIM_HOME="$PWD/$name"
"$MAPSIM_HOME/bin/mapsim" --version
python3 -IB "$MAPSIM_HOME/scripts/verify-install.py" --smoke
```

看到 `PASS private Memory acceptance` 表示文件、进程身份、15 个 MO 场景、消息等待、投递与拒绝、丢失回执恢复均已通过。自检自动关闭临时进程。[安装目录与升级回退](docs/distribution.md)

## 功能覆盖

| 测试目的 | MAP 接口 | 配置与观察点 |
| --- | --- | --- |
| 路由与身份查询 | SRI-SM、SendIMSI v2、Phase 1 SRI-SM | [查询配置](examples/m6-profile.json) · 匹配用户、错误应答、静默和超时 |
| 提交与投递 | MO-ForwardSM、MT-ForwardSM | [提交配置](examples/mo-profile.json) · [路由授权与投递](docs/rest-api.md#submit-mt-after-a-lookup) |
| 失败上报 | ReportSM-DeliveryStatus | [投递结果](examples/report-profile.json) · [可选服务节点列表](examples/report-nodes-profile.json) |
| 用户恢复与提醒 | ReadyForSM、AlertServiceCentre | [消息等待](examples/waiting-profile.json) · 三次独立对话与十二条事件 |

协议兼容性以 3GPP TS 29.002 V17.3.0 公共子集为基线，V19.1.0 扩展按配置启用。运行前查询 `/sim/v1/capabilities` 核对方向、角色和绑定。[支持范围](docs/architecture.md)

## 架构

```mermaid
flowchart TB
    Client["测试客户端"] -->|"HTTP · 127.0.0.1"| API
    subgraph App["mapsim"]
      API["操作准入与幂等"] --> Roles["HLR · MSC · VLR · SMS gateways"]
      Config["合成配置与应答规则"] --> Roles
      Roles --> History["操作历史与事件游标"]
    end
    History -->|"回执与终态"| Client
    Roles <--> Stack["mapkit v0.4.0 · MAP and TCAP"]
    Stack <--> Memory["Memory · 本机对端"]
    Stack <--> Guest["隔离虚机 · SCCP / M3UA / SCTP"]
    Guest <--> Peer["实验对端"]
```

mapsim 负责配置、角色、操作记录和路由授权。mapkit 负责编解码、对话与传输。控制接口仅监听回环地址，无身份认证。请使用合成数据。SIGTRAN 需要独立虚机，容器和网络命名空间仍共享宿主机内核。[虚机测试说明](docs/sigtran-lab.md)

## 典型测试流程

### 1 · 查询用户路由

启动 `"$MAPSIM_HOME/bin/mapsim"`。另开终端进入解压目录，加载规则后提交请求。

```sh
api=http://127.0.0.1:8080/sim/v1
curl -fsS -X PUT -H 'Content-Type: application/json' \
  --data-binary @examples/hlr-rules.json "$api/nodes/hlr-a/rules"
curl -isS -H 'Content-Type: application/json' -H 'Idempotency-Key: case-01-query' \
  --data-binary @examples/sri-sm.json "$api/operations"
```

按响应头 `Location` 轮询至 `completed`。成功时返回 `msc-a`，事件依次为 `invoke → result → completed`。改用 `sub-b` 和新的幂等键可验证 `unknownSubscriber`。[自动轮询示例](docs/rest-api.md#run-the-example)

### 2 · 成功查询后发送 MT

```mermaid
sequenceDiagram
    participant C as 测试客户端
    participant G as SMS-GMSC
    participant H as HLR
    participant M as MSC
    C->>G: 提交路由查询
    G->>H: SRI-SM
    alt 取得路由
        H-->>G: IMSI 与服务节点
        G-->>C: 路由引用与投递绑定
        C->>G: 携带引用提交 MT
        G->>M: MT-ForwardSM
        M-->>G: 确认
        G-->>C: 操作完成
    else 未知用户
        H-->>G: MAP 错误 1
        G-->>C: 无投递授权
    end
```

查询和投递由客户端分别发起。使用[两步配置](examples/gmsc-profile.json)核对路由引用、绑定、有效期和单次使用限制。MAP 应答只表示对端的处理结果，最终收件需要独立证据。

### 3 · 投递失败后恢复

按顺序发起失败上报、用户恢复和业务中心提醒。若提交回执丢失，使用原幂等键与启动标识[查询原操作](docs/rest-api.md#recover-a-lost-receipt)，避免重复提交。

```sh
python3 -EBs "$MAPSIM_HOME/scripts/test-waiting-memory.py" "$MAPSIM_HOME/bin/mapsim"
```

[版本变更](CHANGELOG.md) · [开源许可](LICENSE) · [AI 使用说明](AI_DISCLOSURE.md)

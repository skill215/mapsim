<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: D1 offline installation, automation and recovery guide in Chinese.
SPDX-AI-Date: 2026-12-26
-->

# mapsim D1 离线交付

[English](README.md) · [验收报告](acceptance.md) · [镜像锁](images.lock.json) · [构建与来源](supply-chain.md)

**[Docker Hub · skill215/mapsim](https://hub.docker.com/r/skill215/mapsim/tags)**　Linux amd64 的两种正式镜像已发布并通过按摘要复测。`0.1.0-r2` 表示正式程序 v0.1.0 的第 2 个容器包装版本，独立 Guest 为 1.0.1。

**r2 单对端接入**　SIGTRAN 镜像内置 `mapsim-peer`，新增 `peer plan`、`peer attach`、`peer-kit`。导出工具与合成样例即可在下游核对参数。接入只挂载已审批运行时和通道输入。详见[接入指南](integrated.md)。若以默认 UID 65532 运行，请确保其可读取运行时并执行加载器。私有模式解包可能限制读取，解压官方本地包时可使用 `umask 022` 并保留受控父目录。

公开镜像只含已核对许可的程序、控制器及配套文件。SIGTRAN 镜像带核心 initramfs 和准备工具，QEMU、内核、模块、BusyBox、固件及库从固定 Ubuntu 包在本地生成，只读挂载。管理器将运行时摘要固定在构建产物中，外部参数不能替换信任基线。**本地完整套件已含运行时，无需联网，限本地使用。**

| 资产 | 用途 | 运行条件 |
| --- | --- | --- |
| `mapsim:0.1.0-r2-memory` | 受限回环控制，合成 MAP 场景 | Docker Linux amd64，可用 1 CPU 和 192 MiB 配额 |
| `mapsim-guest-1.0.1-linux-amd64.tar.gz` | 静态管理器、核心 initramfs、正式程序、固定端点 | 普通 Linux amd64 用户，独立运行时，串口，无需 KVM |
| `mapsim:0.1.0-r2-sigtran` | 在隔离容器内托管同一管理器 | 只读运行时挂载，单独可写的 /tmp，已测总配额 2 CPU 和 3 GiB |

三者共用 [v0.1.0 正式发行包](https://github.com/skill215/mapsim/releases/tag/v0.1.0)。程序版本、包装版本、Guest 版本分别锁定。目标机无需源码或编译器。`run.py` 仅在管理端用 Python 3.11+ 标准库和 Docker CLI。直接用 Docker 可省略 Python。

## 从 Docker Hub 开始

固定标签为 `skill215/mapsim:0.1.0-r2-memory` 和 `skill215/mapsim:0.1.0-r2-sigtran`。下例用摘要锁定发布内容。在已批准联网的 Linux amd64 准备机上使用 Bash、Docker、Python 3.14、curl、dpkg-deb 和 readelf。仅拉取镜像和 fetch 步骤联网，无需系统安装。离线用户直接进入下一节。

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

## 离线安装与第一次运行

将完整 tar 的摘要与交付记录核对。用普通用户在新的空目录中执行 `tar --no-same-owner -xpf /path/to/local.tar`，保留已核验的读权限与加载器执行权限。若在 Windows 磁盘下载，建议解压到 WSL 的 Linux 文件系统。

以下命令在解压后的离线套件目录中执行。先从独立可信渠道取得套件 SHA-256，校验外层归档后再解压到新目录。目录内的校验表只用于检测损坏。`image.json` 的两个批准值也在镜像锁中。Docker 必须已运行，使用本机引擎。全程无需登录仓库。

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

不使用管理端脚本时可直接执行下列命令。加载前确认本地没有同名异物。`docker save -o export.tar mapsim:0.1.0-r2-memory` 可再次导出。单独记录新导出文件的摘要，不覆盖原档。

```bash
docker load -i memory/mapsim-0.1.0-r2-memory.tar
docker run --pull=never --rm --network=none --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges --pids-limit=128 --memory=192m --cpus=1 \
  mapsim:0.1.0-r2-memory smoke
```

## 业务自动化

默认入口只接受 `serve`、`profile`、`--version`、`verify`、`health`、`status`、`smoke`、`api` 和 `rules`。常驻服务通过 exec 替换为正式程序，PID 1 直接接收 SIGTERM。一次性 `smoke` 启动私有 Memory 实例并验证 SRI-SM 返回 msc-a。无需信令网络。

- `create` 返回完整容器 ID。保存 ID 和安装时核对的 image.json 摘要。后续操作绑定镜像 ID、标签中的资产摘要和完整容器 ID。`start` 只表示已请求启动。限时重试 `status`，直到 `ready=true` 并核对本次 `bootId`、`buildId`、contract、profileDigest 和 capabilities。重启后丢弃旧游标、授权和终态缓存。
- 合成配置仅挂载 `profile.json`、`rules.json` 两个普通只读文件，容器 UID 65532 需要读权限。示例配置的 `rules` 动作只更新 hlr-a。其他节点使用 `api` 及原合同的 ETag。每次启动后单独应用规则，拒绝错误时停止后续业务。

```bash
# 仅处理离线套件附带的公开合成样例，兼容 umask 077
chmod 0644 examples/profile.json examples/rules.json
cid=$(memory create --config examples | python3 -c 'import json,sys; print(json.load(sys.stdin)["instanceId"])')
memory start --id "$cid"
memory status --id "$cid"
memory rules --id "$cid"
echo '{"method":"GET","path":"nodes/hlr-a/rules"}' | memory api --id "$cid"
memory stop --id "$cid"
memory remove --id "$cid"
```

- 通过标准输入给 `api` 传单个 JSON 对象，字段为 `method`、相对 `path`、可选的 `key`、`ifMatch` 和原始 `body` 对象。返回 `response.http`、`etag`、`location` 和 `body`。失败返回非零，HTTP 错误详情在标准错误流。命令行参数不承载业务正文。输入小于 1 MiB，仍须满足原 API 的更小上限。
- 先 GET capabilities 和节点 rules，核对服务、方向、链路代次和精确授权，再 POST preflight。使用原样带引号的 ETag、新的幂等键和固定请求字节提交 commands/submit。回执丢失时沿用原键和请求摘要调用 commands/resolve，禁止盲目重发。轮询 operations/{id} 至唯一终态，按游标读取 events，遇到缺口或身份变化停止判定。原有 operations 快捷入口仍用于合成自检。详见 [REST 合同](https://github.com/skill215/mapsim/blob/v0.1.0/docs/rest-api.md)。
- API 只在容器内 `127.0.0.1:8080/sim/v1` 提供，未做认证。受信任的本机操作者通过固定路径 `docker exec -i <ID> /opt/mapsim/control api` 访问。能够控制 Docker 的用户权限很高，不能把 Docker 权限开放给不受信任的任务。共用网络命名空间会获得完整的回环访问权，未采用这种部署。禁止主机网络、暴露管理端口、挂载 Docker socket 或共享内核加载 SCTP。

## Guest 运行与清理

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

`guest` 命令默认挂载套件内的 runtime 目录，仅允许匹配给定摘要的文件。也可以显式传 `--runtime /absolute/path/runtime`。独立运行只需将正式 Guest 包解压，并将 runtime 放在 control 同级。若使用本地整合版 `mapsim-guest-1.0.1-local-linux-amd64.tar.gz`，直接解压即可，跳过复制步骤。

`verify` 只检查核心，`preflight` 进一步检查运行时。容器长期运行使用 `guest create` 返回的完整 ID，按 ID 调用 start、status、stop 和 remove。独立程序使用 `MAPSIM_TIMEOUT=5m instance/control serve` 前台运行。另一个终端设置相同的 `MAPSIM_INSTANCE`，用 status、health 和 stop 管理，等待主进程正常退出后 cleanup。实例名按使用者唯一分配。目录权限 0700，目录锁防止并发占用，清理仅移除遗留套接字和自有空目录。保留标准输出 JSON 行和标准错误串口诊断。

- `mapsim.runtime.v1` 包含 version、revision、mapkit、contract、platform、imageId、buildId、releaseManifest、guestManifest、mode、instanceId、bootId、state、ready、failure 和 cleanup。底层控制器无法读取 Docker ID，由管理端填入，独立运行时为 null。未知证据保持 null。Guest 另有 runId、各内核启动 ID、启动与应答耗时。`image-installed` 或 `installed`、`verified`、`booted`、`sigtran-ready`、`passed`、`stopped` 分别判定。单次测试要求 result、唯一启动身份、正常退出与回收。超时为失败，即使清理成功也不能计为业务通过。
- A 在无网卡 Guest 中用 HLR 和 GMSC 两个正式进程验证回环 SCTP 与 MAP。B 只在两个独立内核之间传递匿名套接字，单个 /32 路由，固定合成对端。正式程序作为监听方，另一侧是使用公开 mapkit 编解码接口的合成测试程序。C 仅为将来接口设计，须由外部受控适配器限制唯一对端、地址、端口、路由和方向，预先审批端点摘要。没有外接入口，普通 TCP/UDP 映射不能替代 SCTP。
- 默认运行上限 5 分钟，可设置 `MAPSIM_TIMEOUT` 在 1 秒到 24 小时之间。启动上限 90 秒，正常关机等待 12 秒，Docker 停止宽限建议 20 秒。异常退出后先核对控制进程、原实例锁、日志和残留，再清理。不得对其他实例执行全局终止或通配清理。

## 升级、回滚与卸载

1. 将新包置于单独只读目录。重新校验锁、清单和版本，使用不同 ID 或实例名做 smoke，保留旧包和测试输出。Guest 同时绑定内核、模块、固件、启动器、独立运行时和端点，禁止混用。
2. 停止接收新操作，等在途操作终态，导出事件、判定和规则快照，再停止旧实例，核对退出和资源回收。新实例重新预检并应用合成规则。运行状态只在内存中，未完成事务、游标和路由授权不能跨实例迁移。
3. 如果升级检查失败，停止新实例，切回旧 image.json、旧镜像 ID 或完整旧 Guest 目录，在新启动身份下恢复配置并复测。确认成功后才删除退役实例。卸载使用 `stop` 和 `remove`，按精确标签删除无人使用的本地镜像，独立 Guest 使用 `cleanup` 后仅移除自有安装目录。保留必要证据。无需更改系统服务。
4. 摘要或 ID 不符时停止加载并重新取得可信包。无法就绪时检查容器退出码、UID、只读挂载、配置和 `docker logs`。Guest 预检失败检查 runtime.json 和目录权限，启动失败看串口、BIOS、内核版本、模块 ABI、接口和端点摘要。不要通过特权、禁用检查、宿主网卡或回退路由恢复。

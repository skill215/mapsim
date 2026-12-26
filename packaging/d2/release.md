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

[安装、核验、升级及回滚 / Install, verify and roll back](../d1/integrated.md)

The internal test harness exports a copy of the image guide for use without a checkout. Use `packaging/d1/build.py` to rebuild the two images. Never use a repository directory as a Docker build context.

<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: Evidence and limitations of the integrated two-image distribution.
SPDX-AI-Date: 2026-12-26
-->

# 0.1.0-r2 · 集成验收 / Integrated acceptance

2026-12-26 · Linux amd64 · [Docker Hub](https://hub.docker.com/r/skill215/mapsim/tags) · [镜像锁 / Image lock](images.lock.json) · [使用说明 / Usage](integrated.md)

正式程序仍为 mapsim v0.1.0，mapkit v0.4.0，控制合同 mapsim.ta.v1。控制器集成在 SIGTRAN 镜像中，复用固定的本地运行时。只发布了两个新标签，原有 r1 可供回滚。Public layers contain neither a local runtime nor deployment configuration.

| 检查 / Check | 实测 / Observed |
| --- | --- |
| Rebuild | Two builds per role on one host. Identical IDs and export checksums. |
| Contents | Single scratch layer per role. Memory 26 files, SIGTRAN 29 files. Compared licenses and notices for 11 modules, Go and mapsim. |
| Memory | Release identity, corrupt inputs, smoke, configuration, repeat start, termination, kill, offline load and ownership checks passed. |
| SIGTRAN | Foreground manager, isolated loopback and paired kernels, startup failure, health, stop, ownership and offline load passed. |
| Kit | Runtime export unchanged. Peer kit has 11 files. Tested both offline plans and rejection of wrong image roles and stale approvals. |
| Peer channel | Two independent synthetic Guests. Per-direction preflights 7/7. Wrong grant blocked before connect. EOF and activation timeout rejected. |
| MAP | 56 synthetic calls, 109 events and 14/14 discarded acceptance receipts recovered. Includes expected errors, timeouts and disconnects. |
| Registry | Verified both remote digests and anonymous pulls with an empty Docker client configuration. The local daemon reused cached layers. Ran Memory smoke, SIGTRAN loop and pair and compared both exported kits by digest. |
| Rollback | Memory smoke and SIGTRAN runtime preflight on r1 and r2. No session or approval migration. |

首次临时解压的权限过严。保留归档读取和目录遍历权限后，重新完整通过默认非 root 用户回归。宿主 SCTP 未启用，未改宿主网络或系统服务。现场线路、实际业务、吞吐容量、其他架构和跨主机回归不在本次验证范围内。

The test channel used only local isolated synthetic peers. A plan, a live association and a delivery outcome are separate observations. Site provisioning and acceptance remain the caller's responsibility.

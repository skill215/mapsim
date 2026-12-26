<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: Single-peer release plan, reproducibility checks and operator responsibilities.
SPDX-AI-Date: 2026-12-26
-->

# mapsim-peer · 版本计划 / Release plan

**D2.8 · `0.1.0-dev.d2.8` · local preview · Linux amd64**

[接入指南 / Admission](external.md) · [通道 / Channel](channel.md) · [验收 / Qualification](README.md)

`mapsim-peer` is a separately packaged controller. Use `peerVersion` to identify the tool suite, `stage` for development milestones and `role` to select a bundle. Check the declared versions **and** pinned binary identities. The development version identifies local builds. No candidate, stable controller archive or controller image has been published by this step.

| Component / 组件 | Baseline / 基线 | Change policy / 变更原则 |
| --- | --- | --- |
| Core | mapsim `v0.1.0`, mapkit `v0.4.0` | Core releases use their own version and validation pipeline. |
| Runtime | D1 Guest `1.0.0`, Linux amd64 | Supply separately. Recheck identities before approving a different runtime. |
| Controller | `0.1.0-dev.d2.8` | Proposed tags `mapsim-peer-v0.1.0-rc.1` then `mapsim-peer-v0.1.0`. |
| Contracts | `mapsim.ta.v1`, `mapsim.peer.v1`, `mapsim.channel.v1`, `mapsim.external.v1` | Incompatible wire or admission changes need an explicit contract revision. |
| Images | `0.1.0-r1-memory` and `0.1.0-r1-sigtran` | Existing tags stay fixed. The optional controller image retains the local `0.1.0-d2.4-local` label for its unchanged executable. |

控制器单独规划版本。本次没有修改核心 VERSION、正式发行工作流或已发布的镜像。候选标签只是提议。现有核心发行工作流仅匹配 `v0.1.0`，不负责控制器发布。后续若核心功能或对外接口有变化，再单独评估核心 `v0.2.0`，不要用核心标签代替控制器版本。

## 从已审查的源码构建 / Rehearse a reviewed checkout

Use the pinned Go version, a verified module cache and Python 3.11+ with the standard library. Run from a clean source root as an ordinary user. Choose a fresh `OUT` directory outside the repository. Keep all operational files outside the checkout. The default test creates the controller twice and compares the compressed bytes, exact inventory, metadata, checksums and identities. It also runs the offline declaration suite from an isolated extraction.

```sh
set -eu
export GOPROXY=off GOWORK=off GOTOOLCHAIN=local
python3 -IB packaging/d2/test_preview.py
mkdir -m 700 "$OUT"
python3 -IB packaging/d2/preview.py "$OUT/mapsim-d2.8-controller-linux-amd64.tar.gz"
```

如需完整验收，先独立核验 D1 Guest，再执行以下命令。默认包不需要旧平台兼容组件。若明确需要该组件，按[双主机说明](full-guest.md)使用指定工具链，在两个含对端的构建命令中同时加 `--with-compat`。不要混用不同的构建选项。

```sh
"$GUEST/control" preflight
python3 -IB packaging/d2/preview.py --qualification-guest "$GUEST" \
  "$OUT/mapsim-d2.8-qualification-linux-amd64.tar.gz"
python3 -IB packaging/d2/preview.py --qualification-guest "$GUEST" --peer-only \
  "$OUT/mapsim-d2.8-peer-linux-amd64.tar.gz"
(cd "$OUT" && sha256sum mapsim-d2.8-*.tar.gz > SHA256SUMS)
```

| `role` | Intended use / 用途 |
| --- | --- |
| `controller` | Offline plan, verified admission and native controller. No synthetic peer binaries. |
| `qualification` | Controller plus fixed synthetic peers, overlays, tests and corresponding notices. |
| `fixed-guest-peer` | Reduced test worker for a separate approved host. No controller or site settings. |

## 候选版前的检查 / Before proposing a candidate

1. Review the exact Git tree, commit metadata, archive allow-list and notices. Exclude environment data, captures, local records, runtime kits and credentials. Build from an immutable reviewed commit. Record the source revision and independent archive hashes in the delivery record.
2. Rebuild twice on the same pinned toolchain. Verify each bundle in a fresh directory. Run `sha256sum -c SHA256SUMS` inside it after checking its outer digest against a trusted copy. Use `python3 -IB test_external.py --offline` in either controller bundle. Report skipped checks separately.
3. Using the qualification bundle and a separately verified Guest, run `test_external.py "$GUEST"`, `test_pair.py` and the native and optional container [channel suites](channel.md). Include loss, timeout, recovery, teardown, and an installation without a checkout. Rehearse upgrade and rollback with new sessions. Confirm the provider releases its own socket.
4. Publish only after separate release approval and review of the exact artifacts, licenses, version, immutable tag and release notes. Keep a verified previous set for rollback. Never include a site-specific approval, credentials or a private network configuration.

隔离通过只说明通用能力在合成条件下可用。对端身份、实际线路、业务验证和恢复由调用方负责。声明相符、建链成功、操作受理和业务成功分别记录。

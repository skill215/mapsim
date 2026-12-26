<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: Public version history.
SPDX-AI-Date: 2026-12-26
-->

# Changelog

## Container packaging 0.1.0-r2 · 2026-12-26

- Integrated single-peer operation into the [SIGTRAN image](packaging/d1/integrated.md).
  Export `peer-kit` for independent peer declarations and per-binding admission checks.
- Kept the two image roles and stable core v0.1.0. The pinned runtime can be reused.
  The supervisor package is 1.0.1. Keep r1 for rollback.
- Added repeatable offline checks for the local qualification harness.
- Reproduce the locked Docker archives after a Hub pull. The builder checks the
  full archive digest after removing the cached repository annotation.

## [v0.1.0](https://github.com/skill215/mapsim/releases/tag/v0.1.0) · 2026-12-25

- First stable Linux x86-64 release with a self-contained archive, manifest,
  checksums, dependency notices and [installation checks](docs/distribution.md).
- Programmable peer roles, binding permissions, synthetic routing and transfer
  profiles, delivery reporting, subscriber readiness and service centre alerts.
- Local control API with guarded submission, receipt resolution and event cursors.
- Memory by default and explicit guest-only signaling support.
- [Protocol scope and limitations](docs/architecture.md) with mapkit v0.4.0.

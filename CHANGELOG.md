<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: Public version history.
SPDX-AI-Date: 2026-12-26
-->

# Changelog

## Unreleased

- Added a [single-peer controller preview](packaging/d2/README.md) for a dedicated
  Guest and a caller-provided channel, with independent peer declarations,
  per-binding preflight and synthetic multi-procedure qualification.
- Added offline controller packaging checks and a [separate version plan](packaging/d2/release.md).
  Existing stable archives and image tags remain unchanged.

## [v0.1.0](https://github.com/skill215/mapsim/releases/tag/v0.1.0) · 2026-12-25

- First stable Linux x86-64 release with a self-contained archive, manifest,
  checksums, dependency notices and [installation checks](docs/distribution.md).
- Programmable peer roles, binding permissions, synthetic routing and transfer
  profiles, delivery reporting, subscriber readiness and service centre alerts.
- Local control API with guarded submission, receipt resolution and event cursors.
- Memory by default and explicit guest-only signaling support.
- [Protocol scope and limitations](docs/architecture.md) with mapkit v0.4.0.

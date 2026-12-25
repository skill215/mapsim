// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Keep the ordinary SIGTRAN build loopback only.
// SPDX-AI-Date: 2026-12-21

//go:build linux && mapkit_sctp && !mapsim_guest_lab

package sim

func guestLabAllowed(ipspFile, string) bool { return false }

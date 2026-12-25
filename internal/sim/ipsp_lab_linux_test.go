// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Pinned private IPSP listener in a dedicated single-peer guest.
// SPDX-AI-Date: 2026-12-21

//go:build linux && mapkit_sctp && mapsim_guest_lab

package sim

import (
	"net/netip"
	"strings"
	"testing"
)

func TestGuestLabRequiresPinnedSinglePeer(t *testing.T) {
	f := sampleIPSP(t, "hlr-cs")
	f.Local = netip.MustParseAddrPort("10.12.1.2:2905")
	f.Remote = netip.MustParseAddrPort("10.12.1.3:2905")
	hash := digest(asJSON(t, f))
	cmd := "quiet mapsim.sctp_lab=1 mapsim.ipsp_sha256=" + hash
	route := "Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 03010C0A 00000000 0005 0 0 0 FFFFFFFF\n"
	if !guestLabPinned(f, hash, cmd, route) {
		t.Fatal("valid lab pair refused")
	}
	smsc := f
	smsc.Local = netip.MustParseAddrPort("10.12.1.2:8411")
	smscHash := digest(asJSON(t, smsc))
	if !guestLabPinned(smsc, smscHash, strings.Replace(cmd, hash, smscHash, 1), route) ||
		guestLabPinned(smsc, smscHash, cmd, route) {
		t.Fatal("asymmetric port must have its own endpoint pin")
	}
	for _, bad := range []string{"", cmd + "0", cmd + " " + cmd, strings.Replace(cmd, "lab=1", "lab=0", 1)} {
		if guestLabPinned(f, hash, bad, route) {
			t.Error("accepted kernel cmdline", bad)
		}
	}
	for _, bad := range []string{"", route + "eth0 00000000\n", strings.Replace(route, "03010C0A", "03020C0A", 1), strings.Replace(route, "FFFFFFFF", "00FFFFFF", 1), strings.Replace(route, "00000000", "01020304", 1)} {
		if guestLabPinned(f, hash, cmd, bad) {
			t.Error("accepted route", bad)
		}
	}
	for _, mutate := range []func(*ipspFile){
		func(v *ipspFile) { v.Mode = "dial" },
		func(v *ipspFile) { v.Local = netip.MustParseAddrPort("10.12.1.2:8412") },
		func(v *ipspFile) { v.Remote = netip.MustParseAddrPort("10.12.1.3:8411") },
		func(v *ipspFile) { v.Profile = "smsc" },
		func(v *ipspFile) { v.Up = "remote" },
		func(v *ipspFile) { v.Active = "remote" },
		func(v *ipspFile) { v.Local = v.Remote },
		func(v *ipspFile) { v.Local = netip.MustParseAddrPort("192.0.2.1:2905") },
		func(v *ipspFile) { v.Remote = netip.MustParseAddrPort("10.12.1.3:0") },
	} {
		v := f
		mutate(&v)
		if guestLabPinned(v, hash, cmd, route) {
			t.Error("accepted invalid endpoint")
		}
	}
}

// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Pinned private IPSP listener in a dedicated single-peer guest.
// SPDX-AI-Date: 2026-12-21

//go:build linux && mapkit_sctp && mapsim_guest_lab

package sim

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
)

// The lab transport outside this guest must also enforce the SCTP tuple.
// Only inspect kernel state here. Never open a socket to test SCTP support.
func guestLabAllowed(f ipspFile, hash string) bool {
	cmd, e1 := os.ReadFile("/proc/cmdline")
	routes, e2 := os.ReadFile("/proc/net/route")
	_, e3 := os.Stat("/proc/net/sctp/assocs")
	if e1 != nil || e2 != nil || e3 != nil || !guestLabPinned(f, hash, string(cmd), string(routes)) {
		return false
	}
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 2 {
		return false
	}
	var loop, peer bool
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 {
			return false
		}
		if i.Name == "lo" && i.Flags&net.FlagLoopback != 0 {
			loop = true
			continue
		}
		addrs, err := i.Addrs()
		if err != nil || i.Name != "eth0" || len(addrs) != 1 || addrs[0].String() != f.Local.Addr().String()+"/32" {
			return false
		}
		peer = true
	}
	return loop && peer
}

func guestLabPinned(f ipspFile, hash, cmd, routes string) bool {
	l, r := f.Local.Addr(), f.Remote.Addr()
	if !l.Is4() || !r.Is4() || !l.IsPrivate() || !r.IsPrivate() || l == r ||
		f.Mode != "listen" || (f.Local.Port() != 2905 && f.Local.Port() != 8411) || f.Remote.Port() != 2905 ||
		f.Up != "local" || f.Active != "local" || f.Profile != "hlr-cs" || len(hash) != 64 {
		return false
	}
	var kernel, endpoint int
	for _, item := range strings.Fields(cmd) {
		if strings.HasPrefix(item, "mapsim.sctp_lab=") {
			if item != "mapsim.sctp_lab=1" {
				return false
			}
			kernel++
		}
		if strings.HasPrefix(item, "mapsim.ipsp_sha256=") {
			if item != "mapsim.ipsp_sha256="+hash {
				return false
			}
			endpoint++
		}
	}
	rows := strings.Split(strings.TrimSpace(routes), "\n")
	if kernel != 1 || endpoint != 1 || len(rows) != 2 || !strings.HasPrefix(rows[0], "Iface") {
		return false
	}
	// Linux /proc/net/route prints IPv4 words in native byte order.
	ip := r.As4()
	dst := fmt.Sprintf("%08X", binary.NativeEndian.Uint32(ip[:]))
	fields := strings.Fields(rows[1])
	return len(fields) >= 8 && fields[0] == "eth0" && fields[1] == dst && fields[2] == "00000000" && fields[3] == "0005" && fields[7] == "FFFFFFFF"
}

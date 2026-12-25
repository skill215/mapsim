// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Static single-peer lab configuration and offline route budget validation.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"errors"
	"io"
	"net/netip"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/sigtran"
	"github.com/skill215/mapsim/internal/strictjson"
)

var errEndpoint = errors.New("invalid SIGTRAN lab profile")

// Both directions share exactly one AS scope. Pointers distinguish
// explicit zero values from absent route parameters.
type endpointFile struct {
	Alias          string         `json:"alias"`
	LocalNode      string         `json:"localNode"`
	Role           string         `json:"role"`
	Mode           string         `json:"mode"`
	Local          netip.AddrPort `json:"local"`
	Remote         netip.AddrPort `json:"remote"`
	SetupTimeoutMS int            `json:"setupTimeoutMs"`
	RC             *uint32        `json:"routingContext"`
	NA             *uint32        `json:"networkAppearance"`
	Inbound        pathFile       `json:"inbound"`
	Outbound       pathFile       `json:"outbound"`
}

type pathFile struct {
	OPC     *uint16   `json:"opc"`
	DPC     *uint16   `json:"dpc"`
	NI      *uint8    `json:"ni"`
	Called  partyFile `json:"called"`
	Calling partyFile `json:"calling"`
}

type partyFile struct {
	SSN       *uint8               `json:"ssn"`
	PointCode *uint16              `json:"pointCode,omitempty"`
	RouteOnGT bool                 `json:"routeOnGT"`
	GT        *sigtran.GlobalTitle `json:"globalTitle,omitempty"`
}

func (p partyFile) address() sigtran.Address {
	a := sigtran.Address{SSN: *p.SSN, RouteOnGT: p.RouteOnGT}
	if p.PointCode != nil {
		a.PointCode = mapkit.Some(*p.PointCode)
	}
	if p.GT != nil {
		a.GlobalTitle = mapkit.Some(*p.GT)
	}
	return a
}

func (p pathFile) route(scope sigtran.Scope) (sigtran.Route, int, error) {
	if p.OPC == nil || p.DPC == nil || p.NI == nil || p.Called.SSN == nil || p.Calling.SSN == nil ||
		*p.OPC > 0x3fff || *p.DPC > 0x3fff || *p.OPC == *p.DPC || *p.NI > 3 {
		return sigtran.Route{}, 0, errEndpoint
	}
	r := sigtran.Route{Scope: scope, OPC: *p.OPC, DPC: *p.DPC, NI: *p.NI, Called: p.Called.address(), Calling: p.Calling.address()}
	n, err := sigtran.MaxPayload(r.Called, r.Calling)
	if err != nil {
		return sigtran.Route{}, 0, errEndpoint
	}
	return r, n, nil
}

type endpoint struct {
	alias, localID, peerID, role, mode string
	local, remote                      netip.AddrPort
	setupMS                            int
	in, out                            sigtran.Route
	inboundLimit, outboundLimit        int
}

func readEndpoint(p Profile, r io.Reader) (endpoint, error) {
	const maxBytes = 64 << 10
	var f endpointFile
	b, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil || len(b) > maxBytes || strictjson.Decode(b, &f) != nil ||
		!p.safeLabel(f.Alias) || f.RC == nil || f.SetupTimeoutMS < 1 || f.SetupTimeoutMS > maxDurationMS ||
		(f.Role != "asp" && f.Role != "sgp") || (f.Mode != "dial" && f.Mode != "listen") ||
		(f.Mode == "dial" && f.Remote.Port() == 0) || (f.Mode == "listen" && f.Local.Port() == 0) ||
		!f.Local.Addr().Is4() || !f.Local.Addr().IsLoopback() || !f.Remote.Addr().Is4() || !f.Remote.Addr().IsLoopback() ||
		f.Local == f.Remote {
		return endpoint{}, errEndpoint
	}
	ep := endpoint{alias: f.Alias, localID: f.LocalNode, role: f.Role, mode: f.Mode, local: f.Local, remote: f.Remote, setupMS: f.SetupTimeoutMS}
	switch f.LocalNode {
	case p.GMSC:
		ep.peerID = p.HLR
	case p.HLR:
		ep.peerID = p.GMSC
	default:
		return endpoint{}, errEndpoint
	}
	scope := sigtran.Scope{RoutingContext: mapkit.Some(*f.RC)}
	if f.NA != nil {
		scope.NetworkAppearance = mapkit.Some(*f.NA)
	}
	ep.in, ep.inboundLimit, err = f.Inbound.route(scope)
	if err != nil {
		return endpoint{}, err
	}
	ep.out, ep.outboundLimit, err = f.Outbound.route(scope)
	if err != nil {
		return endpoint{}, err
	}
	return ep, nil
}

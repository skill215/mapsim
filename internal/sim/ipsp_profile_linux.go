// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Explicit local IPSP roles, directional DATA scope, procedure permissions and reply profiles.
// SPDX-AI-Date: 2026-12-19

//go:build linux && mapkit_sctp

package sim

import (
	"net/netip"
	"time"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/sigtran"
	"github.com/skill215/mapsim/internal/strictjson"
)

type ipspFile struct {
	Alias      string         `json:"alias"`
	LocalNode  string         `json:"localNode"`
	Role       string         `json:"role"`
	Mode       string         `json:"mode"`
	Local      netip.AddrPort `json:"local"`
	Remote     netip.AddrPort `json:"remote"`
	SetupMS    int            `json:"setupTimeoutMs"`
	Up         string         `json:"aspUp"`
	Active     string         `json:"aspActive"`
	Profile    string         `json:"dataProfile"`
	Activation *uint32        `json:"activationRC"`
	In         *DataScope     `json:"inboundData"`
	Out        *DataScope     `json:"outboundData"`
	Bindings   []ipspBinding  `json:"bindings"`
}

type ipspBinding struct {
	Lookup             lookupPolicy `json:"lookup,omitempty"`
	Lab                bool         `json:"allowLabMOWithoutIMSI,omitempty"`
	SRIRequestProfile  string       `json:"sriRequestProfile,omitempty"`
	OriginateReady     bool         `json:"originateReady,omitempty"`
	ReceiveReady       bool         `json:"receiveReady,omitempty"`
	OriginateReport    bool         `json:"originateReport,omitempty"`
	ReceiveReport      bool         `json:"receiveReport,omitempty"`
	SMServingNodeLists bool         `json:"smServingNodeLists,omitempty"`
	OriginateAlert     bool         `json:"originateAlert,omitempty"`
	ReceiveAlert       bool         `json:"receiveAlert,omitempty"`
	ReceiveMO          bool         `json:"receiveMO,omitempty"`
	OriginateMO        bool         `json:"originateMO,omitempty"`
	OriginateMT        bool         `json:"originateMT,omitempty"`
	ReceiveMT          bool         `json:"receiveMT,omitempty"`
	ID                 string       `json:"id"`
	Role               string       `json:"role"`
	LocalService       string       `json:"localService"`
	RemotePeer         string       `json:"remotePeer"`
	Policy             string       `json:"sriPolicy"`
	In                 pathFile     `json:"inbound"`
	Out                pathFile     `json:"outbound"`
	Limit              int          `json:"limit"`
}

func optional(v *uint32) mapkit.Optional[uint32] {
	if v == nil {
		return mapkit.Optional[uint32]{}
	}
	return mapkit.Some(*v)
}

func (d DataScope) scope() sigtran.Scope {
	return sigtran.Scope{RoutingContext: optional(d.RC), NetworkAppearance: optional(d.NA)}
}

func (f ipspFile) scopesOK() bool {
	if f.Activation == nil || f.In == nil || f.Out == nil {
		return false
	}
	in, out := f.In.scope(), f.Out.scope()
	if f.Profile == "strict" {
		return in == out && in.RoutingContext == optional(f.Activation)
	}
	if *f.Activation != 0 || f.In.RC != nil || in.NetworkAppearance != mapkit.Some(uint32(8)) || in.NetworkAppearance != out.NetworkAppearance {
		return false
	}
	switch f.Profile {
	case "hlr-cs":
		return out.RoutingContext == mapkit.Some(uint32(0))
	case "smsc":
		return f.Out.RC == nil
	}
	return false
}

func readIPSP(p Profile, raw []byte) (*ipspStation, error) {
	var f ipspFile
	if !p.valid() || len(raw) > 64<<10 || strictjson.Decode(raw, &f) != nil ||
		f.Role != "ipsp" || !p.safeLabel(f.Alias) || !p.safeLabel(f.LocalNode) || !f.scopesOK() ||
		f.SetupMS < 1 || f.SetupMS > maxDurationMS || len(f.Bindings) < 1 || len(f.Bindings) > 256 ||
		!f.Local.Addr().Is4() || !f.Remote.Addr().Is4() || f.Local == f.Remote ||
		(!f.Local.Addr().IsLoopback() || !f.Remote.Addr().IsLoopback()) && !guestLabAllowed(f, digest(raw)) {
		return nil, errEndpoint
	}
	modes := map[string]mapkit.SIGTRANMode{"listen": mapkit.SIGTRANListen, "dial": mapkit.SIGTRANDial}
	directions := map[string]mapkit.Initiator{"local": mapkit.InitiateLocally, "remote": mapkit.InitiateRemotely}
	c := mapkit.AssociationConfig{Profile: mapkit.AssociationIPSPSingle, TrafficMode: mapkit.TrafficLoadshare,
		Local: f.Local, Remote: f.Remote, Mode: modes[f.Mode], Up: directions[f.Up], Active: directions[f.Active],
		SetupTimeout: time.Duration(f.SetupMS) * time.Millisecond}
	if c.Mode == 0 || c.Up == 0 || c.Active == 0 || f.Mode == "listen" && f.Local.Port() == 0 || f.Mode == "dial" && f.Remote.Port() == 0 {
		return nil, errEndpoint
	}
	s := &ipspStation{interop: make(map[string]mapkit.InteropPolicy), file: f, services: make(map[string]serviceBinding), policies: make(map[string]mapkit.SRISMProfile)}
	// Unset selects the strict constructor behavior. Explicit zero only
	// selects a directional profile after checking both local wire scopes.
	if f.Profile != "strict" {
		s.activation = optional(f.Activation)
	}
	for _, v := range f.Bindings {
		if !p.safeLabel(v.ID) || v.ID == f.LocalNode || !p.safeLabel(v.LocalService) || !p.safeLabel(v.RemotePeer) ||
			v.LocalService == v.RemotePeer || v.Limit < 1 || v.Limit > p.Limits.Pending {
			return nil, errEndpoint
		}
		if _, exists := s.services[v.ID]; exists {
			return nil, errEndpoint
		}
		in, _, ie := v.In.route(f.In.scope())
		out, budget, oe := v.Out.route(f.Out.scope())
		if ie != nil || oe != nil {
			return nil, errEndpoint
		}
		if v.ReceiveMT && v.Role != "msc" || v.OriginateMT && (v.Role != "smsc" || v.Policy != "legacy" || p.MT == nil) {
			return nil, errEndpoint
		}
		if v.OriginateMO && (v.Role != "msc" || p.MO == nil || v.ID != p.MO.BindingID ||
			v.LocalService != p.MO.MSC || v.RemotePeer != p.MO.SMSC) {
			return nil, errEndpoint
		}
		if (v.ReceiveMO || v.ReceiveAlert) != (v.Role == "iwmsc") || v.OriginateAlert && v.Role != "hlr" {
			return nil, errEndpoint
		}
		if v.OriginateAlert || v.ReceiveAlert {
			if p.Alert == nil || v.ID != p.Alert.BindingID ||
				v.OriginateAlert && (v.LocalService != p.HLR || v.RemotePeer != p.Alert.IWMSC) ||
				v.ReceiveAlert && (v.LocalService != p.Alert.IWMSC || v.RemotePeer != p.HLR) {
				return nil, errEndpoint
			}
		}
		// Nil would grant every procedure. Begin with explicit empty lists.
		b := mapkit.BindingConfig{ID: v.ID, LocalService: v.LocalService, RemotePeer: v.RemotePeer, Inbound: in, Outbound: out,
			Depth: v.Limit, MaxInbound: v.Limit, MaxPending: v.Limit, Originate: []mapkit.Procedure{}, Receive: []mapkit.Procedure{}}
		entry := serviceBinding{service: v.LocalService, peer: v.RemotePeer, role: v.Role, policy: v.Policy}
		l := v.Lookup
		if v.Lab && (!v.OriginateMO || len(p.MO.LabOrigins) == 0) {
			return nil, errEndpoint
		}
		pol := mapkit.InteropPolicy{AllowLabMOWithoutIMSI: v.Lab}
		entry.lab = v.Lab
		if l != (lookupPolicy{}) {
			// Each IPSP lookup has its own address pair. Only the two SRI versions may share it.
			if l.Shared != l.V3 || l.Shared && !l.Phase1 || l.SendIMSI && l.Phase1 ||
				v.ReceiveReady || v.ReceiveReport || v.OriginateReport || v.OriginateAlert || v.OriginateMT ||
				!l.Shared && (v.Policy != "legacy" || v.SRIRequestProfile != "") {
				return nil, errEndpoint
			}
			access := mapkit.LookupAccess{SendIMSIv2: l.SendIMSI, Phase1SRISM: l.Phase1}
			switch v.Role {
			case "hlr":
				pol.Receive = access
			case "smsc":
				pol.Originate = access
			default:
				return nil, errEndpoint
			}
			pol.AllowSharedSRISM = l.Shared
			entry.lookup = l
		}
		if pol != (mapkit.InteropPolicy{}) {
			s.interop[v.ID] = pol
		}
		if v.SRIRequestProfile != "" {
			if (v.SRIRequestProfile != gatewayDeliver && v.SRIRequestProfile != "gateway-deliver") || v.Role != "hlr" || v.ReceiveReady || v.ReceiveReport {
				return nil, errEndpoint
			}
			entry.sriRequestProfile = gatewayDeliver
		}
		if v.OriginateReady || v.ReceiveReady {
			r := p.Ready
			if r == nil || v.ID != r.BindingID || v.Policy != "legacy" || v.OriginateReady == v.ReceiveReady ||
				v.OriginateReport || v.ReceiveReport || v.OriginateAlert || v.ReceiveAlert ||
				v.OriginateReady && (r.IMSPeer != "" || v.Role != "vlr" || v.LocalService != r.VLR || v.RemotePeer != p.HLR) ||
				v.ReceiveReady && (v.Role != "hlr" || v.LocalService != p.HLR || v.RemotePeer != r.peer()) {
				return nil, errEndpoint
			}
			entry.originateReady, entry.receiveReady = v.OriginateReady, v.ReceiveReady
			entry.replyBudget = budget
		}
		if v.SMServingNodeLists && !v.OriginateReport && !v.ReceiveReport {
			return nil, errEndpoint
		}
		if v.OriginateReport || v.ReceiveReport {
			if p.Report == nil || v.ID != p.Report.BindingID || v.OriginateMT ||
				v.SMServingNodeLists != p.Report.SMServingNodeLists ||
				v.OriginateReport && (v.Role != "smsc" || v.LocalService != p.GMSC || v.RemotePeer != p.HLR) ||
				v.ReceiveReport && (v.Role != "hlr" || v.LocalService != p.HLR || v.RemotePeer != p.GMSC) {
				return nil, errEndpoint
			}
			entry.originateReport, entry.receiveReport = v.OriginateReport, v.ReceiveReport
			b.Capabilities.SMServingNodeLists = v.SMServingNodeLists
			entry.replyBudget = budget
			entry.reportOnly = !p.Report.ShareSRI
			if entry.reportOnly && (v.Policy != "legacy" || v.OriginateAlert) {
				return nil, errEndpoint
			}
		}
		switch v.Role {
		case "vlr":
			if !v.OriginateReady {
				return nil, errEndpoint
			}
			b.Originate = append(b.Originate, mapkit.MWDManagementV3)
		case "iwmsc":
			if v.Policy != "legacy" {
				return nil, errEndpoint
			}
			entry.rules = &RuleSet{Revision: 1, Rules: []Rule{}}
			if v.ReceiveMO {
				if p.MO == nil || v.LocalService != p.MO.SMSC {
					return nil, errEndpoint
				}
				receiver, ok := p.MO.Receivers[v.ID]
				if !ok || receiver.RemotePeer != v.RemotePeer {
					return nil, errEndpoint
				}
				entry.moIMSI = receiver.IMSI
				b.Receive = append(b.Receive, mapkit.MORelayV3)
			}
			if v.ReceiveAlert {
				entry.receiveAlert = true
				b.Receive = append(b.Receive, mapkit.AlertV2)
			}
		case "hlr":
			if entry.receiveReady {
				b.Receive = append(b.Receive, mapkit.MWDManagementV3)
			} else if !entry.reportOnly && l.gateway() {
				b.Receive = append(b.Receive, mapkit.GatewayV3SRISM)
			}
			if v.ReceiveReport {
				b.Receive = append(b.Receive, mapkit.GatewayV3ReportSMDeliveryStatus)
			}
			entry.rules = &RuleSet{Revision: 1, Rules: []Rule{}}
			if v.OriginateAlert {
				entry.originateAlert = true
				b.Originate = []mapkit.Procedure{mapkit.AlertV2}
			}
		case "smsc":
			if v.OriginateMT {
				b.Originate = []mapkit.Procedure{mapkit.MTRelayV3}
				entry.originateMT = true
			} else if !entry.reportOnly && l.gateway() {
				b.Originate = []mapkit.Procedure{mapkit.GatewayV3SRISM}
			}
			if v.OriginateReport {
				b.Originate = append(b.Originate, mapkit.GatewayV3ReportSMDeliveryStatus)
			}
		case "msc":
			if v.Policy != "legacy" {
				return nil, errEndpoint
			}
			if v.OriginateMO {
				b.Originate = []mapkit.Procedure{mapkit.MORelayV3}
				entry.originateMO = true
			}
			if v.ReceiveMT {
				if !p.serves(v.LocalService, "") {
					return nil, errEndpoint
				}
				b.Receive = []mapkit.Procedure{mapkit.MTRelayV3}
				entry.rules = &RuleSet{Revision: 1, Rules: []Rule{}}
			}
		default:
			return nil, errEndpoint
		}
		switch v.Policy {
		case "legacy":
		case "optional":
			s.policies[v.ID] = mapkit.SRISMWithAbsentSubscriberSM
		case "required":
			s.policies[v.ID] = mapkit.SRISMRequireAbsentIMSI
		default:
			return nil, errEndpoint
		}
		c.Bindings = append(c.Bindings, b)
		s.services[v.ID] = entry
	}
	s.config = c
	if p.Ready != nil {
		b := s.services[p.Ready.BindingID]
		if !b.originateReady && !b.receiveReady {
			return nil, errEndpoint
		}
	}
	if p.Report != nil {
		b := s.services[p.Report.BindingID]
		if !b.originateReport && !b.receiveReport {
			return nil, errEndpoint
		}
	}
	if p.Alert != nil {
		b := s.services[p.Alert.BindingID]
		if !b.originateAlert && !b.receiveAlert {
			return nil, errEndpoint
		}
	}
	if p.MO != nil {
		if p.MO.BindingID != "" && !s.services[p.MO.BindingID].originateMO {
			return nil, errEndpoint
		}
		for id := range p.MO.Receivers {
			if s.services[id].moIMSI == "" {
				return nil, errEndpoint
			}
		}
	}
	if p.MT != nil && !s.validOriginator(p) {
		return nil, errEndpoint
	}
	return s, nil
}

func (s *ipspStation) validOriginator(p Profile) bool {
	query := s.services[p.MT.LookupBinding]
	if !query.canOriginate(procedure) || query.service != p.GMSC || query.peer != p.HLR {
		return false
	}
	targets := make(map[string]ipspBinding)
	for _, b := range s.file.Bindings {
		if b.OriginateMT {
			targets[b.ID] = b
		}
	}
	used := make(map[string]bool)
	if h := p.MT.HomeRouting; h != nil {
		paths := h.destinations()
		if len(targets) != len(paths) {
			return false
		}
		for _, d := range paths {
			b, ok := targets[d.BindingID]
			if !ok || b.LocalService != p.GMSC || b.RemotePeer != d.VirtualMSC ||
				!b.Out.Called.RouteOnGT || b.Out.Called.GT == nil || b.Out.Called.GT.Digits != d.VirtualNumber {
				return false
			}
		}
		return true
	}
	for name, t := range p.MT.Targets {
		r := p.Routes[name]
		b, ok := targets[t.BindingID]
		// This first outbound profile provisions exact called GTs.
		// Never substitute digits on the path received from mapkit.
		if !ok || b.LocalService != p.GMSC || b.RemotePeer != r.ServingNode ||
			!b.Out.Called.RouteOnGT || b.Out.Called.GT == nil || b.Out.Called.GT.Digits != r.NetworkNodeNumber {
			return false
		}
		used[b.ID] = true
	}
	return len(used) == len(targets)
}

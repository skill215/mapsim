// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Public mapkit Memory bindings for SRI, MT and MSC-originated MO calls.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"context"
	"time"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

// Binding supplies ingress, shutdown and optional SRI origination. The engine owns the
// binding and is the only consumer of inbound handles and outcomes.
type Binding struct {
	Start   func(context.Context, mapkit.SRISMRequest) (mapkit.CallInfo, <-chan mapkit.SRISMOutcome, error)
	Receive func(context.Context) (mapkit.Inbound, error)
	Close   func()
}

func newNode(p Profile, id string) (*mapkit.Node, error) {
	const budget = maxDurationMS * time.Millisecond
	return mapkit.NewNode(mapkit.Config{ID: id, MaxPending: p.Limits.Pending, MaxInbound: p.Limits.Pending, RequestTimeout: budget, InboundTimeout: budget})
}

func startCall(ctx context.Context, peer *mapkit.Peer, q mapkit.SRISMRequest) (mapkit.CallInfo, <-chan mapkit.SRISMOutcome, error) {
	c, err := peer.StartSRISM(ctx, q)
	if err != nil {
		return mapkit.CallInfo{}, nil, err
	}
	return c.Info(), c.Done(), nil
}

func connect(p Profile) (Binding, error) {
	g, err := newNode(p, p.GMSC)
	if err != nil {
		return Binding{}, err
	}
	h, err := newNode(p, p.HLR)
	if err != nil {
		g.Close()
		return Binding{}, err
	}
	closeNodes := func() { g.Close(); h.Close() }
	peer, _, err := mapkit.ConnectMemory(g, h, p.Limits.Pending)
	if err != nil {
		closeNodes()
		return Binding{}, err
	}
	return Binding{
		Start: func(ctx context.Context, q mapkit.SRISMRequest) (mapkit.CallInfo, <-chan mapkit.SRISMOutcome, error) {
			return startCall(ctx, peer, q)
		},
		Receive: h.Receive, Close: closeNodes,
	}, nil
}

// MemoryGMSC is a controlled caller with one independently addressed
// Memory path per service. Neither path claims an SCTP instance.
type MemoryGMSC struct {
	HLR, MSC *mapkit.Peer
}

// NewMemoryResponders provisions two receiving Nodes and one caller.
// The engine owns all three and their link lifetimes. The caller chooses
// whether to start a separate MT dialogue after checking its SRI result.
func NewMemoryResponders(p Profile, serving string) (*Engine, MemoryGMSC, error) {
	if !p.valid() || p.MO != nil || p.Alert != nil || p.Report != nil || p.Ready != nil || !p.serves(serving, "") {
		return nil, MemoryGMSC{}, ErrProfile
	}
	return memoryLab(p, []string{serving}, false)
}

func newMemoryOriginator(p Profile) (*Engine, error) {
	services := []string{}
	seen := map[string]bool{}
	for name := range p.MT.Targets {
		id := p.Routes[name].ServingNode
		if !seen[id] {
			services = append(services, id)
			seen[id] = true
		}
	}
	if len(services) > 255 {
		return nil, ErrProfile
	}
	e, _, err := memoryLab(p, services, true)
	return e, err
}

func memoryLab(p Profile, services []string, originate bool) (*Engine, MemoryGMSC, error) {
	if p.MT != nil && p.MT.HomeRouting != nil {
		return nil, MemoryGMSC{}, ErrProfile
	}
	var nodes []*mapkit.Node
	closeNodes := func() {
		for _, n := range nodes {
			n.Close()
		}
	}
	for _, id := range append([]string{p.GMSC, p.HLR}, services...) {
		limits := p
		if id == p.GMSC {
			// Allow the independent client to fill both links. Admission
			// across HLR and MSC is enforced by the responder engine.
			limits.Limits.Pending *= 2
		}
		n, err := newNode(limits, id)
		if err != nil {
			closeNodes()
			return nil, MemoryGMSC{}, err
		}
		nodes = append(nodes, n)
	}
	g, h := nodes[0], nodes[1]
	caps := mapkit.PeerCapabilities{SMServingNodeLists: p.Report != nil && p.Report.SMServingNodeLists}
	home, _, err := mapkit.ConnectMemoryWithCapabilities(g, h, p.Limits.Pending, caps)
	if err != nil {
		closeNodes()
		return nil, MemoryGMSC{}, err
	}
	service := func(id, role string) serviceBinding {
		return serviceBinding{service: id, peer: p.GMSC, role: role, policy: "legacy",
			rules: &RuleSet{Revision: 1, Rules: []Rule{}}}
	}
	side := &networkSide{memory: true, bindings: map[string]serviceBinding{
		p.HLR: service(p.HLR, "hlr"),
	}}
	peers := map[string]*mapkit.Peer{}
	var readers []receiveFunc
	for i, id := range services {
		n := nodes[i+2]
		peer, _, err := mapkit.ConnectMemory(g, n, p.Limits.Pending)
		if err != nil {
			closeNodes()
			return nil, MemoryGMSC{}, err
		}
		peers[id] = peer
		side.bindings[id] = service(id, "msc")
		readers = append(readers, n.Receive)
	}
	if originate && !side.attachMemoryGMSC(p, home, peers) {
		closeNodes()
		return nil, MemoryGMSC{}, ErrProfile
	}
	side.owner = func(in mapkit.Inbound, _ mapkit.Procedure) (Ownership, bool) {
		info := in.Info()
		return Ownership{BindingID: info.LocalID, BindingGeneration: info.Generation,
			LocalService: info.LocalID, RemotePeer: info.PeerID}, info.Generation != 0 && info.PeerID == p.GMSC
	}
	e := startEngine(p, Binding{Receive: h.Receive, Close: closeNodes}, side, readers...)
	lab := MemoryGMSC{HLR: home}
	if len(services) > 0 {
		lab.MSC = peers[services[0]]
	}
	return e, lab, nil
}

// Each Memory peer is fixed until shutdown. The public generation is
// available only after a Call starts, so never synthesize one in advance.
func (s *networkSide) attachMemoryGMSC(p Profile, home *mapkit.Peer, peers map[string]*mapkit.Peer) bool {
	// The Memory topology has exactly one physical GMSC to HLR path.
	src := serviceBinding{service: p.GMSC, peer: p.HLR, role: "smsc"}
	var id string
	if p.MT != nil {
		id = p.MT.LookupBinding
	}
	if r := p.Report; r != nil {
		if p.MT != nil && (!r.ShareSRI || r.BindingID != id) {
			return false
		}
		id = r.BindingID
		src.originateReport, src.reportOnly = true, !r.ShareSRI
		dst := s.bindings[p.HLR]
		dst.receiveReport, dst.reportOnly = true, !r.ShareSRI
		s.bindings[p.HLR] = dst
		s.startReport = memoryStart(home.StartReportSMDeliveryStatus)
	}
	if _, exists := s.bindings[id]; exists || id == "" {
		return false
	}
	s.bindings[id] = src
	if !src.reportOnly {
		s.start = func(ctx context.Context, id string, q mapkit.SRISMRequest) (mapkit.CallInfo, <-chan mapkit.SRISMOutcome, Ownership, error) {
			info, done, err := startCall(ctx, home, q)
			return info, done, Ownership{BindingID: id, LocalService: info.LocalID, RemotePeer: info.PeerID, BindingGeneration: info.Generation}, err
		}
	}
	if p.MT == nil {
		return true
	}
	for name, target := range p.MT.Targets {
		remote := p.Routes[name].ServingNode
		if b, exists := s.bindings[target.BindingID]; exists && !b.originateMT {
			return false
		}
		s.bindings[target.BindingID] = serviceBinding{service: p.GMSC, peer: remote, role: "smsc", originateMT: true}
	}
	s.mtPath = func(id string) (Ownership, int, bool) {
		b := s.bindings[id]
		return Ownership{BindingID: id, LocalService: b.service, RemotePeer: b.peer}, 0, b.originateMT && peers[b.peer] != nil
	}
	s.startMT = func(ctx context.Context, id string, req mapkit.MTForwardSMRequest) (*mapkit.ForwardSMCall, Ownership, error) {
		owner, _, ok := s.mtPath(id)
		if !ok {
			return nil, Ownership{}, ErrRoute
		}
		c, err := peers[owner.RemotePeer].StartMTForwardSM(ctx, req)
		if err != nil {
			return nil, Ownership{}, err
		}
		owner.BindingGeneration = c.Info().Generation
		return c, owner, nil
	}
	return true
}

// Each dedicated pair has one authorized procedure and an initially
// empty rule table on the receiving service.
func newMemoryPair(p Profile) (*Engine, error) {
	var id string
	var src serviceBinding
	dst := serviceBinding{role: "iwmsc", rules: &RuleSet{Revision: 1, Rules: []Rule{}}}
	proc := mapkit.MORelayV3
	if p.Ready != nil {
		id, proc = p.Ready.BindingID, mapkit.MWDManagementV3
		src = serviceBinding{service: p.Ready.VLR, peer: p.HLR, role: "vlr", originateReady: true}
		dst.role, dst.receiveReady = "hlr", true
	} else if p.Alert != nil {
		id, proc = p.Alert.BindingID, mapkit.AlertV2
		src = serviceBinding{service: p.HLR, peer: p.Alert.IWMSC, role: "hlr", originateAlert: true}
		dst.receiveAlert = true
	} else {
		id = p.MO.BindingID
		src = serviceBinding{service: p.MO.MSC, peer: p.MO.SMSC, role: "msc", originateMO: true}
		dst.moIMSI = "required"
	}
	dst.service, dst.peer = src.peer, src.service
	caller, err := newNode(p, src.service)
	if err != nil {
		return nil, err
	}
	receiver, err := newNode(p, dst.service)
	if err != nil {
		caller.Close()
		return nil, err
	}
	closeNodes := func() { caller.Close(); receiver.Close() }
	left := mapkit.MemoryEndpoint{Originate: []mapkit.Procedure{proc}, Receive: []mapkit.Procedure{}}
	right := mapkit.MemoryEndpoint{Receive: left.Originate, Originate: left.Receive}
	queries := proc == mapkit.MORelayV3 && p.MO.MemoryLookups
	if proc == mapkit.MORelayV3 && len(p.MO.LabOrigins) > 0 {
		left.Interop.AllowLabMOWithoutIMSI = true
		src.lab = true
		dst.moIMSI = "optional"
	}
	if queries {
		if id == p.HLR || id == "queries" || dst.service == "queries" || p.HLR == "queries" {
			closeNodes()
			return nil, ErrProfile
		}
		left.Interop.Receive = mapkit.LookupAccess{SendIMSIv2: true, Phase1SRISM: true}
		right.Interop.Originate = left.Interop.Receive
	}
	peer, reverse, err := mapkit.ConnectMemoryWithInterop(caller, receiver, p.Limits.Pending, left, right)
	if err != nil {
		closeNodes()
		return nil, err
	}
	side := &networkSide{memory: true, bindings: map[string]serviceBinding{id: src, dst.service: dst}}
	if proc == mapkit.MWDManagementV3 {
		side.startReady = memoryStart(peer.StartReadyForSM)
	} else if proc == mapkit.AlertV2 {
		side.startAlert = memoryStart(peer.StartAlertServiceCentre)
	} else {
		side.startMO = memoryStart(peer.StartMOForwardSM)
		if src.lab {
			side.startLab = memoryStart(peer.StartLabMOWithoutIMSI)
		}
		if queries {
			l := lookupPolicy{SendIMSI: true, Phase1: true}
			side.bindings["queries"] = serviceBinding{role: "smsc", service: dst.service, peer: p.HLR, lookup: l}
			side.bindings[p.HLR] = serviceBinding{role: "hlr", service: p.HLR, peer: dst.service, lookup: l, rules: &RuleSet{Revision: 1, Rules: []Rule{}}}
			side.startSendIMSI = memoryLookup(reverse.StartSendIMSI, p.HLR)
			side.startPhase1 = memoryLookup(reverse.StartPhase1SRISM, p.HLR)
		}
	}
	side.owner = func(in mapkit.Inbound, want mapkit.Procedure) (Ownership, bool) {
		i := in.Info()
		if queries && (want == mapkit.IMSIRetrievalV2SendIMSI || want == mapkit.GatewayV1SRISM) {
			return Ownership{BindingID: p.HLR, LocalService: p.HLR, RemotePeer: dst.service, BindingGeneration: i.Generation}, i.LocalID == src.service && i.PeerID == dst.service && i.Generation != 0
		}
		return Ownership{BindingID: i.LocalID, LocalService: i.LocalID, RemotePeer: i.PeerID, BindingGeneration: i.Generation},
			want == proc && i.Generation != 0 && i.LocalID == dst.service && i.PeerID == src.service
	}
	return startEngine(p, Binding{Receive: receiver.Receive, Close: closeNodes}, side, caller.Receive), nil
}

// The MSC node also hosts the HLR. Keep its service alias distinct from the node ID.
func memoryLookup[Q, R any](start func(context.Context, Q) (*mapkit.Call[R], error), hlr string) func(context.Context, string, Q) (*mapkit.Call[R], Ownership, error) {
	return func(ctx context.Context, id string, q Q) (*mapkit.Call[R], Ownership, error) {
		c, o, err := memoryStart(start)(ctx, id, q)
		if err == nil {
			o.RemotePeer = hlr
		}
		return c, o, err
	}
}

func memoryStart[Q, R any](start func(context.Context, Q) (*mapkit.Call[R], error)) func(context.Context, string, Q) (*mapkit.Call[R], Ownership, error) {
	return func(ctx context.Context, id string, q Q) (*mapkit.Call[R], Ownership, error) {
		call, err := start(ctx, q)
		if err != nil {
			return nil, Ownership{}, err
		}
		i := call.Info()
		return call, Ownership{BindingID: id, LocalService: i.LocalID, RemotePeer: i.PeerID, BindingGeneration: i.Generation}, nil
	}
}

// This key is valid only for a shared memory pair. The OTID contains
// the original octets. Procedure and payload are checked after lookup.
type callKey struct {
	from, to   string
	generation uint64
	tid        codec.TransactionID
	invoke     int8
}

func outbound(i mapkit.CallInfo) callKey {
	return callKey{i.LocalID, i.PeerID, i.Generation, i.TransactionID, i.InvokeID}
}

func inbound(i mapkit.InboundInfo) callKey {
	return callKey{i.PeerID, i.LocalID, i.Generation, i.TransactionID, i.InvokeID}
}

// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: IPSP single association lifecycle, binding ownership and Gateway v3 absence handling.
// SPDX-AI-Date: 2026-12-20

//go:build linux && mapkit_sctp

package sim

import (
	"context"
	"errors"

	"github.com/skill215/mapkit"
)

// Engine.mu serializes publication, Start, status and reopen. The
// protocol workers and all TCAP state belong to mapkit.
type ipspStation struct {
	interop      map[string]mapkit.InteropPolicy
	endpointHash string
	file         ipspFile
	config       mapkit.AssociationConfig
	activation   mapkit.Optional[uint32]
	policies     map[string]mapkit.SRISMProfile
	services     map[string]serviceBinding
	node         *mapkit.Node
	current      *mapkit.Association
}

func newIPSPEngine(p Profile, data []byte, isolated bool) (*Engine, error) {
	s, err := readIPSP(p, data)
	if err != nil {
		return nil, err
	}
	s.endpointHash = digest(data)
	if !isolated || !s.allowedKernel() {
		return nil, errors.New("IPSP requires an isolated lab kernel")
	}
	s.node, err = newNode(p, s.file.LocalNode)
	if err != nil {
		return nil, err
	}
	if err = s.open(); err != nil {
		s.node.Close()
		return nil, err
	}
	side := &networkSide{separateInbound: len(s.interop) > 0, alias: s.file.Alias, endpointDigest: digest(data), local: s.file.LocalNode, bindings: s.services, status: s.status, reopen: s.open,
		startReady: s.startReady,
		startLab: func(c context.Context, id string, q mapkit.LabMOWithoutIMSIRequest) (*mapkit.ForwardSMCall, Ownership, error) {
			return startOnBinding(c, s.current, id, mapkit.MORelayV3, q, labBudget, (*mapkit.Peer).StartLabMOWithoutIMSI)
		},
		startSendIMSI: func(c context.Context, id string, q mapkit.SendIMSIRequest) (*mapkit.SendIMSICall, Ownership, error) {
			return startOnBinding(c, s.current, id, mapkit.IMSIRetrievalV2SendIMSI, q, sendIMSIBudget, (*mapkit.Peer).StartSendIMSI)
		},
		startPhase1: func(c context.Context, id string, q mapkit.Phase1SRISMRequest) (*mapkit.Phase1SRISMCall, Ownership, error) {
			return startOnBinding(c, s.current, id, mapkit.GatewayV1SRISM, q, phase1Budget, (*mapkit.Peer).StartPhase1SRISM)
		},
		mtPath: s.mtPath, startMT: s.startMT, startMO: s.startMO, startAlert: s.startAlert, startReport: s.startReport,
		start: s.start, owner: s.owner, classify: classifyAbsent, absent: sendAbsent}
	return startEngine(p, Binding{Receive: s.node.Receive, Close: func() { s.current.Close(); s.node.Close() }}, side), nil
}

func (s *ipspStation) joined() bool {
	select {
	case <-s.current.Done():
		return true
	default:
		return false
	}
}

func (s *ipspStation) allowedKernel() bool {
	if s.file.Local.Addr().IsLoopback() && s.file.Remote.Addr().IsLoopback() {
		return isolatedKernel()
	}
	return guestLabAllowed(s.file, s.endpointHash)
}

func (s *ipspStation) open() error {
	if s.current != nil && !s.joined() {
		return ErrLinkBusy
	}
	if !s.allowedKernel() {
		return errEndpoint
	}
	a, err := mapkit.OpenIPSPWithInterop(context.Background(), s.node, s.config, s.activation, s.policies, s.interop)
	if err != nil {
		return err
	}
	for id, want := range s.interop {
		got, err := a.BindingInterop(id)
		if err != nil || got != want {
			a.Close()
			return errEndpoint
		}
	}
	s.current = a
	return nil
}

func ownership(b mapkit.BindingInfo) Ownership {
	return Ownership{BindingID: b.ID, Instance: b.Instance, BindingGeneration: b.Generation,
		LocalService: b.LocalService, RemotePeer: b.RemotePeer}
}

func (s *ipspStation) start(ctx context.Context, id string, q mapkit.SRISMRequest) (mapkit.CallInfo, <-chan mapkit.SRISMOutcome, Ownership, error) {
	// Recheck the selected binding only. A full status walk is for GET /links.
	st, err := s.current.BindingStatus(id)
	if err != nil || !st.Eligible {
		return mapkit.CallInfo{}, nil, Ownership{}, mapkit.ErrNotReady
	}
	peer, err := s.current.Peer(id)
	if err != nil {
		return mapkit.CallInfo{}, nil, Ownership{}, err
	}
	call, err := peer.StartSRISM(ctx, q)
	if err != nil {
		return mapkit.CallInfo{}, nil, Ownership{}, err
	}
	b, ok := call.Binding()
	info := call.Info()
	if !ok || b.ID != id || b.Instance != st.Instance || b.Generation != st.Generation || b.Generation != info.Generation || b.Direction != mapkit.BindingOutbound || b.Procedure != mapkit.GatewayV3SRISM {
		// Never hand an unattributed result to another operation. The
		// admission caller cancels this context on error.
		return mapkit.CallInfo{}, nil, Ownership{}, ErrInactive
	}
	return info, call.Done(), ownership(b), nil
}

func (s *ipspStation) mtPath(id string) (Ownership, int, bool) {
	st, err := s.current.BindingStatus(id)
	return Ownership{BindingID: st.ID, BindingGeneration: st.Generation, Instance: st.Instance,
		LocalService: st.LocalService, RemotePeer: st.RemotePeer}, st.OutboundBudget, err == nil && st.Eligible
}

func (s *ipspStation) startMT(ctx context.Context, id string, req mapkit.MTForwardSMRequest) (*mapkit.ForwardSMCall, Ownership, error) {
	peer, err := s.current.Peer(id)
	if err != nil {
		return nil, Ownership{}, err
	}
	call, err := peer.StartMTForwardSM(ctx, req)
	if err != nil {
		return nil, Ownership{}, err
	}
	return ownedCall(call, id, mapkit.MTRelayV3)
}

func (s *ipspStation) startMO(ctx context.Context, id string, req mapkit.MOForwardSMRequest) (*mapkit.ForwardSMCall, Ownership, error) {
	return startOnBinding(ctx, s.current, id, mapkit.MORelayV3, req,
		func(q mapkit.MOForwardSMRequest, n int) error { return checkForwardBudget(q, n) }, (*mapkit.Peer).StartMOForwardSM)
}

func (s *ipspStation) startReady(ctx context.Context, id string, req mapkit.ReadyForSMRequest) (*mapkit.ReadyForSMCall, Ownership, error) {
	return startOnBinding(ctx, s.current, id, mapkit.MWDManagementV3, req, checkReadyBudget, (*mapkit.Peer).StartReadyForSM)
}

func (s *ipspStation) startAlert(ctx context.Context, id string, req mapkit.AlertServiceCentreRequest) (*mapkit.AlertServiceCentreCall, Ownership, error) {
	return startOnBinding(ctx, s.current, id, mapkit.AlertV2, req, checkAlertBudget, (*mapkit.Peer).StartAlertServiceCentre)
}

func (s *ipspStation) startReport(ctx context.Context, id string, req mapkit.ReportSMDeliveryStatusRequest) (*mapkit.ReportSMDeliveryStatusCall, Ownership, error) {
	return startOnBinding(ctx, s.current, id, mapkit.GatewayV3ReportSMDeliveryStatus, req, checkReportBudget, (*mapkit.Peer).StartReportSMDeliveryStatus)
}

func startOnBinding[Q, R any](ctx context.Context, a *mapkit.Association, id string, proc mapkit.Procedure, req Q,
	check func(Q, int) error, start func(*mapkit.Peer, context.Context, Q) (*mapkit.Call[R], error)) (*mapkit.Call[R], Ownership, error) {
	st, err := a.BindingStatus(id)
	if err != nil || !st.Eligible {
		return nil, Ownership{}, ErrInactive
	}
	if err := check(req, st.OutboundBudget); err != nil {
		return nil, Ownership{}, err
	}
	peer, err := a.Peer(id)
	if err != nil {
		return nil, Ownership{}, err
	}
	call, err := start(peer, ctx, req)
	if err != nil {
		return nil, Ownership{}, err
	}
	return checkedCall(call, id, proc, st)
}

func checkedCall[R any](call *mapkit.Call[R], id string, want mapkit.Procedure, st mapkit.BindingStatus) (*mapkit.Call[R], Ownership, error) {
	call, owner, err := ownedCall(call, id, want)
	if err != nil || owner.Instance != st.Instance || owner.BindingGeneration != st.Generation ||
		owner.LocalService != st.LocalService || owner.RemotePeer != st.RemotePeer {
		return call, Ownership{}, ErrInactive
	}
	return call, owner, nil
}

// Engine.mu keeps this association stable through Start. Preserve
// the captured owner even during loss.
func ownedCall[R any](call *mapkit.Call[R], id string, want mapkit.Procedure) (*mapkit.Call[R], Ownership, error) {
	b, ok := call.Binding()
	if !ok || b.ID != id || b.Direction != mapkit.BindingOutbound || b.Procedure != want ||
		b.Generation != call.Info().Generation {
		return call, Ownership{}, ErrInactive
	}
	return call, ownership(b), nil
}

func (s *ipspStation) owner(h mapkit.Inbound, want mapkit.Procedure) (Ownership, bool) {
	b, ok := mapkit.BindingOf(h)
	i := h.Info()
	if !ok || b.Direction != mapkit.BindingInbound || b.Procedure != want ||
		b.ID != i.PeerID || b.Generation != i.Generation || i.LocalID != s.file.LocalNode {
		return Ownership{}, false
	}
	st, err := s.current.BindingStatus(b.ID)
	return ownership(b), err == nil && st.Eligible && st.Instance == b.Instance && st.Generation == b.Generation &&
		st.Inbound == b.Inbound && st.Outbound == b.Outbound && st.LocalService == b.LocalService && st.RemotePeer == b.RemotePeer
}

func sendAbsent(ctx context.Context, h *mapkit.SRISMInbound, r Route) {
	reply := mapkit.SRISMAbsentSubscriberSM{}
	if r.IMSI != "" {
		reply.Parameter = mapkit.Some(mapkit.AbsentSubscriberSMParam{IMSI: r.IMSI})
	}
	_ = h.ReturnError(ctx, reply)
}

func classifyAbsent(op *operation, v mapkit.SRISMReply) {
	// mapkit has already enforced this binding's receive profile. Never
	// expose the received digits or turn an error into a route reference.
	if r, ok := v.(mapkit.SRISMAbsentSubscriberSM); ok {
		p, _ := r.Parameter.Get()
		op.Outcome, op.Layer, op.MapError = "map_error", "map", absentSubscriber
		op.LocalError, op.IMSIPresent = int(mapkit.AbsentSubscriberSM), p.IMSI != ""
	}
}

func (s *ipspStation) status() NetworkStatus {
	a := s.current
	st := a.Status()
	_, bound := a.LocalAddr()
	stats := s.node.Stats()
	f := s.file
	r := a.Rejections()
	v := &IPSPStatus{Profile: f.Profile, Up: f.Up, Active: f.Active, ActivationRC: *f.Activation,
		Inbound: scopeCopy(*f.In), Outbound: scopeCopy(*f.Out), DataReady: st.DataReady, InboundStreams: st.InboundStreams, OutboundStreams: st.OutboundStreams,
		Rejections: map[string]uint64{"endpoint": r.Endpoint, "stream": r.Stream, "scope": r.Scope,
			"label": r.Label, "party": r.Party, "malformed": r.Malformed}}
	state := NetworkStatus{IPSP: v, LocalNode: f.LocalNode, Role: f.Role, Mode: f.Mode, Generation: st.Instance,
		Bound: bound && !st.Retired, SCTP: st.SCTPEstablished, AS: st.ASActive, Destination: st.RouteEligible,
		Route: st.RouteEligible, Ready: st.Ready && st.RouteEligible, Retired: st.Retired, Reopenable: st.Retired && s.joined(),
		Notices: st.Notices, RejectedRoutes: st.RejectedRoutes, Pending: stats.Pending, Dialogues: stats.Dialogues, Inbound: stats.Inbound}
	if st.Retired {
		switch a.Err() {
		case nil:
			v.Cause = "closed"
		case context.Canceled:
			v.Cause = "canceled"
		case context.DeadlineExceeded, mapkit.ErrTimeout:
			v.Cause = "timeout"
		default:
			v.Cause = "transport"
		}
	}
	for _, entry := range f.Bindings {
		b, err := a.BindingStatus(entry.ID)
		if err != nil || !b.Eligible {
			state.Ready = false
		}
		d := b.Rejections
		peer, _ := a.Peer(entry.ID)
		pol, pe := a.BindingInterop(entry.ID)
		if pe != nil || pol != s.interop[entry.ID] {
			state.Ready = false
		}
		var look *lookupPolicy
		if pol.Receive != (mapkit.LookupAccess{}) || pol.Originate != (mapkit.LookupAccess{}) {
			look = &entry.Lookup
		}
		v.Bindings = append(v.Bindings, ServiceStatus{Lookup: look, Lab: pol.AllowLabMOWithoutIMSI, Ownership: Ownership{BindingID: b.ID, Instance: b.Instance,
			BindingGeneration: b.Generation, LocalService: b.LocalService, RemotePeer: b.RemotePeer},
			Discards:  discardCounts(peer, b.Generation),
			ReceiveMO: entry.ReceiveMO, MOIMSI: s.services[entry.ID].moIMSI,
			OriginateAlert: entry.OriginateAlert, ReceiveAlert: entry.ReceiveAlert,
			OriginateReady: entry.OriginateReady, ReceiveReady: entry.ReceiveReady,
			OriginateReport: entry.OriginateReport, ReceiveReport: entry.ReceiveReport, ReportOnly: s.services[entry.ID].reportOnly,
			SMServingNodeLists: entry.SMServingNodeLists,
			SRIRequestProfile:  entry.SRIRequestProfile,
			Role:               entry.Role, SRI: entry.Policy, ReceiveMT: entry.ReceiveMT, OriginateMT: entry.OriginateMT, OriginateMO: entry.OriginateMO, Eligible: b.Eligible,
			InboundLimit: b.InboundBudget, OutboundLimit: b.OutboundBudget, Pending: b.Pending, Dialogues: b.Dialogues,
			Depth: b.Depth, MaxInbound: b.MaxInbound, MaxPending: b.MaxPending, Queued: b.Queued, Inbound: b.InboundActive, Rejections: map[string]uint64{"owner": d.Owner, "procedure": d.Procedure,
				"duplicate": d.Duplicate, "capacity": d.Capacity, "oversized": d.Oversized, "queue": d.Queue}})
	}
	state.BlockedBy = blockingLayer(st.BlockedBy, state.Ready)
	return state
}

func scopeCopy(d DataScope) DataScope {
	if d.NA != nil {
		v := *d.NA
		d.NA = &v
	}
	if d.RC != nil {
		v := *d.RC
		d.RC = &v
	}
	return d
}

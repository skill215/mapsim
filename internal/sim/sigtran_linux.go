// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Isolated Linux SIGTRAN endpoint, readiness publication and explicit generation replacement.
// SPDX-AI-Date: 2026-12-20

//go:build linux && mapkit_sctp

package sim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/skill215/mapkit"
)

// Fail closed before opening any SCTP socket. A network namespace alone
// cannot opt a shared kernel into this test. No module loading is done here.
func isolatedKernel() bool {
	cmd, err := os.ReadFile("/proc/cmdline")
	if err != nil || !slices.Contains(strings.Fields(string(cmd)), "mapsim.sctp_lab=1") {
		return false
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 {
		return false
	}
	_, err = os.Stat("/proc/net/sctp/assocs")
	return err == nil
}

// NewSIGTRANEngine starts exactly one endpoint. Setup progresses while
// the control listener serves readiness and accepts local HLR rules.
func NewSIGTRANEngine(p Profile, r io.Reader, isolated bool) (*Engine, error) {
	const maxBytes = 64 << 10
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	var header struct {
		Role string `json:"role"`
	}
	if err != nil || len(data) > maxBytes || json.Unmarshal(data, &header) != nil {
		return nil, errEndpoint
	}
	if header.Role == "ipsp" {
		return newIPSPEngine(p, data, isolated)
	}
	if p.MT != nil || p.MO != nil || p.Alert != nil || p.Report != nil || p.Ready != nil {
		return nil, errEndpoint
	}
	s, err := openStation(p, bytes.NewReader(data), isolated)
	if err != nil {
		return nil, err
	}
	side := &networkSide{alias: s.ep.alias, endpointDigest: digest(data), local: s.ep.localID, status: s.status, reopen: s.open}
	return startEngine(p, Binding{Start: s.start, Receive: s.node.Receive, Close: s.close}, side), nil
}

func openStation(p Profile, r io.Reader, isolated bool) (*station, error) {
	if !p.valid() {
		return nil, ErrProfile
	}
	ep, err := readEndpoint(p, r)
	if err != nil {
		return nil, err
	}
	if !isolated || !isolatedKernel() {
		return nil, errors.New("SIGTRAN requires an explicitly enabled loopback-only lab kernel with SCTP already registered")
	}
	n, err := newNode(p, ep.localID)
	if err != nil {
		return nil, err
	}
	cfg := mapkit.SIGTRANConfig{PeerID: ep.peerID, Local: ep.local, Remote: ep.remote, Inbound: ep.in, Outbound: ep.out,
		Role: mapkit.SIGTRANASP, Mode: mapkit.SIGTRANDial, Depth: p.Limits.Pending, SetupTimeout: time.Duration(ep.setupMS) * time.Millisecond}
	if ep.role == "sgp" {
		cfg.Role = mapkit.SIGTRANSGP
	}
	if ep.mode == "listen" {
		cfg.Mode = mapkit.SIGTRANListen
	}
	s := &station{node: n, cfg: cfg, ep: ep}
	if err := s.open(); err != nil {
		n.Close()
		return nil, err
	}
	return s, nil
}

// Engine.mu serializes open, start and status. Once admission stops
// Close can join outside that lock. A waiter owns only its own attempt.
type station struct {
	node   *mapkit.Node
	cfg    mapkit.SIGTRANConfig
	ep     endpoint
	active *attempt
}

type attempt struct {
	link    *mapkit.SIGTRANLink
	peer    atomic.Pointer[mapkit.Peer]
	watched chan struct{}
}

func (a *attempt) joined() bool {
	select {
	case <-a.link.Done():
	default:
		return false
	}
	select {
	case <-a.watched:
		return true
	default:
		return false
	}
}

func (s *station) open() error {
	if s.active != nil && !s.active.joined() {
		return ErrLinkBusy
	}
	l, err := mapkit.OpenSIGTRAN(context.Background(), s.node, s.cfg)
	if err != nil {
		return ErrInactive
	}
	a := &attempt{link: l, watched: make(chan struct{})}
	s.active = a
	go func() {
		defer close(a.watched)
		if l.WaitReady(context.Background()) == nil {
			if peer, err := l.Peer(); err == nil {
				a.peer.Store(peer)
			}
		}
	}()
	return nil
}

func (s *station) start(ctx context.Context, q mapkit.SRISMRequest) (mapkit.CallInfo, <-chan mapkit.SRISMOutcome, error) {
	peer := s.active.peer.Load()
	if peer == nil {
		return mapkit.CallInfo{}, nil, mapkit.ErrNotReady
	}
	return startCall(ctx, peer, q)
}

func (s *station) close() {
	s.active.link.Close()
	<-s.active.watched
	s.node.Close()
}

func (s *station) status() NetworkStatus {
	a := s.active
	st := a.link.Status()
	_, bound := a.link.LocalAddr()
	counts := s.node.Stats()
	peer := a.peer.Load()
	v := NetworkStatus{LocalNode: s.ep.localID, Role: s.ep.role, Mode: s.ep.mode, Generation: st.Generation, Bound: bound && !st.Retired,
		SCTP: st.SCTPEstablished, AS: st.ASActive, Destination: st.DestinationAvailable, Route: st.RouteBound,
		Ready: st.Ready && peer != nil, Retired: st.Retired, Reopenable: st.Retired && a.joined(),
		Notices: st.Notices, RejectedRoutes: st.RejectedRoutes, InboundLimit: s.ep.inboundLimit, OutboundLimit: s.ep.outboundLimit,
		Pending: counts.Pending, Dialogues: counts.Dialogues, Inbound: counts.Inbound}
	v.BlockedBy = blockingLayer(st.BlockedBy, v.Ready)
	v.Discards = discardCounts(peer, st.Generation)
	return v
}

func discardCounts(peer *mapkit.Peer, generation uint64) *DiscardCounts {
	if peer == nil {
		return nil
	}
	d := peer.DiscardStats()
	if d.Generation != generation {
		return nil
	}
	return &DiscardCounts{Malformed: d.MalformedFrame, Context: d.UnsupportedContext,
		Operation: d.UnsupportedOperation, Multiple: d.MultipleComponents, Partial: d.PartialResult,
		Duplicate: d.DuplicateBegin, Capacity: d.InboundCapacity, Other: d.Other}
}

func blockingLayer(block mapkit.SIGTRANBlock, ready bool) string {
	switch block {
	case mapkit.SIGTRANBlockedSCTP:
		return "sctp"
	case mapkit.SIGTRANBlockedAS:
		return "as"
	case mapkit.SIGTRANBlockedDestination:
		return "destination"
	case mapkit.SIGTRANBlockedRoute:
		return "route"
	case mapkit.SIGTRANClosed:
		return "closed"
	default:
		if !ready {
			return "peer"
		}
	}
	return ""
}

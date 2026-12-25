// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Application-owned service permissions, redacted snapshots and local cancellation.
// SPDX-AI-Date: 2026-12-19

package sim

import "errors"

const absentSubscriber = "absentSubscriberSM"

var errCanceled = errors.New("local cancellation requested")

// Ownership is captured once at admission. The binding generation is
// separate from the association instance, even when both counters agree.
type Ownership struct {
	BindingID         string `json:"bindingId,omitempty"`
	Instance          uint64 `json:"instance,omitempty"`
	BindingGeneration uint64 `json:"bindingGeneration,omitempty"`
	LocalService      string `json:"localService,omitempty"`
	RemotePeer        string `json:"remotePeer,omitempty"`
}

type IPSPStatus struct {
	Profile         string            `json:"dataProfile"`
	Up              string            `json:"aspUp"`
	Active          string            `json:"aspActive"`
	ActivationRC    uint32            `json:"activationRC"`
	Inbound         DataScope         `json:"inboundData"`
	Outbound        DataScope         `json:"outboundData"`
	InboundStreams  uint16            `json:"inboundStreams"`
	OutboundStreams uint16            `json:"outboundStreams"`
	DataReady       bool              `json:"dataReady"`
	Cause           string            `json:"cause,omitempty"`
	Rejections      map[string]uint64 `json:"rejections"`
	Bindings        []ServiceStatus   `json:"bindings"`
}

type DataScope struct {
	RC *uint32 `json:"rc,omitempty"`
	NA *uint32 `json:"na,omitempty"`
}

type ServiceStatus struct {
	Lookup         *lookupPolicy `json:"lookup,omitempty"`
	Lab            bool          `json:"allowLabMOWithoutIMSI,omitempty"`
	OriginateReady bool          `json:"originateReady,omitempty"`
	ReceiveReady   bool          `json:"receiveReady,omitempty"`
	Ownership
	OriginateReport    bool              `json:"originateReport,omitempty"`
	ReceiveReport      bool              `json:"receiveReport,omitempty"`
	ReportOnly         bool              `json:"reportOnly,omitempty"`
	SMServingNodeLists bool              `json:"smServingNodeLists,omitempty"`
	Discards           *DiscardCounts    `json:"discards,omitempty"`
	Role               string            `json:"role"`
	ReceiveMT          bool              `json:"receiveMT,omitempty"`
	OriginateMT        bool              `json:"originateMT,omitempty"`
	OriginateMO        bool              `json:"originateMO,omitempty"`
	ReceiveMO          bool              `json:"receiveMO,omitempty"`
	OriginateAlert     bool              `json:"originateAlert,omitempty"`
	ReceiveAlert       bool              `json:"receiveAlert,omitempty"`
	MOIMSI             string            `json:"moImsiPolicy,omitempty"`
	SRI                string            `json:"sriPolicy"`
	SRIRequestProfile  string            `json:"sriRequestProfile,omitempty"`
	Eligible           bool              `json:"eligible"`
	InboundLimit       int               `json:"inboundMaxPayload"`
	OutboundLimit      int               `json:"outboundMaxPayload"`
	Depth              int               `json:"depth"`
	MaxInbound         int               `json:"maxInbound"`
	MaxPending         int               `json:"maxPending"`
	Queued             int               `json:"queued"`
	Pending            int               `json:"pending"`
	Inbound            int               `json:"inbound"`
	Dialogues          int               `json:"dialogues"`
	Rejections         map[string]uint64 `json:"rejections"`
}

// The table is immutable. Only the rule snapshots change, under Engine.mu.
type serviceBinding struct {
	lookup                                     lookupPolicy
	lab                                        bool
	sriRequestProfile                          string
	originateReady, receiveReady               bool
	originateReport, receiveReport, reportOnly bool
	replyBudget                                int
	originateAlert, receiveAlert               bool
	moIMSI                                     string
	originateMO                                bool
	originateMT                                bool
	service, peer, role, policy                string
	rules                                      *RuleSet
}

func (b serviceBinding) canOriginate(name string) bool {
	switch name {
	case sendIMSI, phase1:
		return b.role == "smsc" && b.lookup.allows(name)
	case readyProcedure:
		return b.role == "vlr" && b.originateReady
	case procedure:
		return b.lookup.gateway() && b.role == "smsc" && !b.originateMT && !b.reportOnly
	case reportProcedure:
		return b.role == "smsc" && b.originateReport
	case mtProcedure:
		return b.role == "smsc" && b.originateMT
	case moProcedure:
		return b.role == "msc" && b.originateMO
	case alertProcedure:
		return b.role == "hlr" && b.originateAlert
	}
	return false
}

func (e *Engine) shared() bool { return e.network != nil && e.network.bindings != nil }

// Cancel signals the original context only. The mapkit outcome remains
// authoritative if a reply, loss or expiry won the race.
func (e *Engine) Cancel(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	op := e.ops[id]
	if !e.shared() || op == nil {
		return ErrNotFound
	}
	if op.cancel != nil {
		op.cancel(errCanceled)
	}
	return nil
}

func (e *Engine) policy(node string) *RuleSet {
	if e.shared() {
		return e.network.bindings[node].rules
	}
	if node != e.profile.HLR || e.network != nil && e.network.local != node {
		return nil
	}
	return &e.rules
}

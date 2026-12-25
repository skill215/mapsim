// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Bounded event ring with process-scoped cursors and gap detection.
// SPDX-AI-Date: 2026-12-20

package sim

import (
	"strconv"
	"strings"
)

type Event struct {
	LookupFixture            string   `json:"lookupFixture,omitempty"`
	AlertReason              string   `json:"alertReason,omitempty"`
	NodeIndicator            string   `json:"nodeIndicator,omitempty"`
	ResultParameter          string   `json:"resultParameter,omitempty"`
	FailedSMServingNodes     NodeList `json:"failedSMServingNodes,omitzero"`
	RegisteredSMServingNodes NodeList `json:"registeredSMServingNodes,omitzero"`
	Ownership
	DeliveryOutcome string `json:"deliveryOutcome,omitempty"`
	StoredMSISDN    string `json:"storedMSISDN,omitempty"`
	LookupID        string `json:"lookupId,omitempty"`
	AddressForm     string `json:"addressForm,omitempty"`
	TPDU            string `json:"tpdu,omitempty"`
	IMSIState       string `json:"imsiState,omitempty"`
	MapError        string `json:"mapError,omitempty"`
	MapCause        string `json:"mapCause,omitempty"`
	LocalError      int    `json:"localError,omitempty"`
	OperationID     string `json:"operationId,omitempty"`
	InboundID       string `json:"inboundId,omitempty"`
	CorrelationID   string `json:"correlationId,omitempty"`
	Generation      uint64 `json:"generation,omitempty"`
	Link            string `json:"link"`
	Procedure       string `json:"procedure"`
	Direction       string `json:"direction"`
	Kind            string `json:"kind"`
	RuleRevision    uint64 `json:"ruleRevision,omitempty"`
	RuleID          string `json:"ruleId,omitempty"`
	Outcome         string `json:"outcome,omitempty"`
}

type Page struct {
	Events []Event `json:"events"`
	Next   string  `json:"next"`
}

// record runs under the engine lock. It only copies public metadata.
func (e *Engine) record(op *operation, kind string) {
	v := Event{OperationID: op.ID, Generation: op.generation, CorrelationID: op.CorrelationID, Link: e.profile.Link,
		Procedure: op.request.Procedure, Direction: "outbound", Kind: kind, RuleRevision: op.revision, RuleID: op.ruleID, LookupID: op.LookupID}
	switch kind {
	case "invoke":
	case "completed":
		v.Outcome = op.Outcome
		v.LookupFixture = op.LookupFixture
		if e.shared() {
			v.MapError, v.MapCause, v.LocalError = op.MapError, op.MapCause, op.LocalError
		}
	default:
		v.Direction = "inbound"
		v.InboundID = "in-" + strings.TrimPrefix(op.ID, "op-")
	}
	v.Ownership = op.Ownership
	if op.request.Procedure == readyProcedure {
		v.AlertReason, v.ResultParameter, v.AddressForm = op.AlertReason, op.ResultParameter, "imsi"
	}
	if op.request.Procedure == moProcedure {
		v.AddressForm, v.TPDU = "msisdn", "sms-submit"
		v.IMSIState = "present"
		if op.request.LabOrigin != "" {
			v.IMSIState = "omitted"
		}
	}
	if op.request.Procedure == reportProcedure {
		v.DeliveryOutcome, v.StoredMSISDN = op.DeliveryOutcome, op.StoredMSISDN
		v.FailedSMServingNodes, v.RegisteredSMServingNodes = op.FailedSMServingNodes, op.RegisteredSMServingNodes
	}
	if op.request.Procedure == alertProcedure || op.request.Procedure == reportProcedure {
		v.AddressForm = "msisdn"
	}
	e.appendEvent(v)
}

func (e *Engine) appendEvent(v Event) {
	e.events[e.written%uint64(len(e.events))] = v
	e.written++
}

func (e *Engine) Events(after string, limit int) (Page, error) {
	if limit < 1 || limit > 100 {
		return Page{}, ErrCursor
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.eventsLocked(after, limit)
}

func (e *Engine) eventsLocked(after string, limit int) (Page, error) {
	size := uint64(len(e.events))
	earliest := e.written - min(e.written, size)
	pos := earliest
	if after != "" {
		epoch, index, ok := strings.Cut(after, ".")
		n, err := strconv.ParseUint(index, 10, 64)
		if !ok || epoch == "" || err != nil {
			return Page{}, ErrCursor
		}
		if epoch != e.epoch || n < earliest {
			return Page{}, ErrGap
		}
		if n > e.written {
			return Page{}, ErrCursor
		}
		pos = n
	}
	count := min(uint64(limit), e.written-pos)
	events := make([]Event, count)
	for i := range events {
		events[i] = e.events[pos%size]
		pos++
	}
	return Page{Events: events, Next: e.epoch + "." + strconv.FormatUint(pos, 10)}, nil
}

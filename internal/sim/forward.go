// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Shared SMS relay encoding, UDT gate, typed replies and terminal outcomes.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"context"
	"encoding/hex"
	"time"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
	"github.com/skill215/mapkit/sms"
)

func encodeSingle(f sms.Fields, text, binaryHex string) (sms.TPDU, error) {
	if (text == "") == (binaryHex == "") || len(text) > 640 || len(binaryHex) > 280 {
		return sms.TPDU{}, ErrInvalid
	}
	var parts []sms.TPDU
	var err error
	if binaryHex != "" {
		raw, e := hex.DecodeString(binaryHex)
		if e != nil {
			return sms.TPDU{}, ErrInvalid
		}
		f.DCS = sms.Binary
		parts, err = f.EncodeBinary(raw)
	} else {
		f.DCS = sms.GSM7
		parts, err = f.EncodeText(text)
	}
	if err != nil || len(parts) != 1 {
		return sms.TPDU{}, ErrInvalid
	}
	return parts[0], nil
}

// mapkit v0.4.0 uses four OTID octets and Invoke 1. The placeholder
// measures the complete encoded Begin without starting a transaction.
func forwardSize(req codec.ForwardSMRequest) (int, error) {
	wire, err := (codec.ForwardSMBegin{OTID: "\x00\x00\x00\x01", InvokeID: 1, Request: req}).Marshal()
	return len(wire), err
}

func checkForwardBudget(req codec.ForwardSMRequest, budget int) error {
	size, err := forwardSize(req)
	if err != nil {
		return ErrInvalid
	}
	if size > budget {
		if req.Procedure() == mapkit.MORelayV3 {
			return ErrMOSize
		}
		return ErrMTSize
	}
	return nil
}

func forwardOutcome(op *operation, reply mapkit.ForwardSMReply) {
	switch v := reply.(type) {
	case mapkit.ForwardSMResult:
		op.Outcome = "result"
	case mapkit.ForwardSMError:
		op.Outcome, op.Layer, op.LocalError = "map_error", "map", int(v.Code)
		op.MapError = map[mapkit.ForwardSMErrorCode]string{
			mapkit.UnidentifiedSubscriber: "unidentifiedSubscriber", mapkit.AbsentSubscriberSM: absentSubscriber,
			mapkit.IllegalSubscriber: "illegalSubscriber", mapkit.IllegalEquipment: "illegalEquipment",
			mapkit.FacilityNotSupported: "facilityNotSupported", mapkit.SubscriberBusyForMTSMS: "subscriberBusyForMTSMS",
			mapkit.SMDeliveryFailure: "smDeliveryFailure", mapkit.SystemFailure: "systemFailure",
			mapkit.DataMissing: "dataMissing", mapkit.UnexpectedDataValue: "unexpectedDataValue",
		}[v.Code]
		if param, ok := v.Parameter.(mapkit.SMDeliveryFailureParam); ok {
			op.MapCause = map[mapkit.SMFailureCause]string{mapkit.MemoryCapacityExceeded: "memoryCapacityExceeded",
				mapkit.EquipmentProtocolError: "equipmentProtocolError", mapkit.EquipmentNotSMEquipped: "equipmentNotSMEquipped",
				mapkit.UnknownServiceCentre: "unknownServiceCentre", mapkit.ServiceCentreCongestion: "serviceCentreCongestion",
				mapkit.InvalidSMEAddress: "invalidSMEAddress", mapkit.SubscriberNotSCSubscriber: "subscriberNotSCSubscriber"}[param.Cause]
		}
	}
}

type forwardError func(Action) (mapkit.ForwardSMError, bool)

func validReplyAction[T any](a Action, reason func(Action) (T, bool)) bool {
	if a.Fixture != "" || a.Kind != "map_error" && a.Cause != "" {
		return false
	}
	switch a.Kind {
	case "result":
		return a.Error == ""
	case "map_error":
		_, ok := reason(a)
		return ok
	case "silence":
		return a.Error == "" && a.DelayMS == 0
	}
	return false
}

func matchForward(policy RuleSet, sub string, messages map[string]bool, ev *Event, reasonFor forwardError) (Rule, bool) {
	for _, r := range policy.Rules {
		m := r.Match
		if m.Procedure != ev.Procedure || m.Subscriber != "" && m.Subscriber != sub ||
			m.IMSI != "" && m.IMSI != ev.IMSIState || m.Message != "" && !messages[m.Message] {
			continue
		}
		if r.Action.Kind == "map_error" {
			reason, ok := reasonFor(r.Action)
			if !ok {
				return Rule{}, false
			}
			ev.LocalError, ev.MapCause = int(reason.Code), r.Action.Cause
		}
		return r, true
	}
	return Rule{}, false
}

type forwardInbound interface {
	mapkit.Inbound
	Respond(context.Context, mapkit.ForwardSMResult) error
	ReturnError(context.Context, mapkit.ForwardSMError) error
}

func (e *Engine) replyForward(ctx context.Context, h forwardInbound, a Action, ev Event, now time.Time, reasonFor forwardError) {
	e.replyDecision(ctx, h, a, ev, now, func(ctx context.Context) error {
		return h.Respond(ctx, mapkit.ForwardSMResult{})
	}, func(ctx context.Context) error {
		reason, ok := reasonFor(a)
		if !ok {
			return ErrInvalid
		}
		return h.ReturnError(ctx, reason)
	})
}

// Record the local send separately from the ingress decision. The remote
// caller is the only authority on receipt. Keep the original generation
// even when an association retires while the timer is running.
func (e *Engine) replyDecision(ctx context.Context, h mapkit.Inbound, a Action, ev Event, now time.Time, result, failure func(context.Context) error) {
	ev.Kind, ev.Direction, ev.Outcome = "reply", "outbound", "canceled"
	if e.replyDue(ctx, h, a, now, h.Info().Deadline) && h.Err() == nil {
		var err error
		switch a.Kind {
		case "result":
			err = result(ctx)
		case "map_error":
			err = failure(ctx)
		default:
			return
		}
		ev.Outcome = "accepted"
		if err != nil {
			ev.Outcome = "send_failed"
		}
	}
	e.mu.Lock()
	e.appendEvent(ev)
	e.mu.Unlock()
}

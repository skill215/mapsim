// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Stored MSISDN HLR alerts and confirmed SMS-IWMSC decisions.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"errors"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

var ErrAlertSize = errors.New("Alert Begin exceeds the target UDT budget")

type AlertProfile struct {
	BindingID string `json:"bindingId"`
	IWMSC     string `json:"iwmsc"`
}

func (p Profile) validAlert() bool {
	a := p.Alert
	if !p.safeLabel(a.BindingID) || !p.safeLabel(a.IWMSC) || a.IWMSC == p.HLR || a.BindingID == a.IWMSC {
		return false
	}
	for sub := range p.Subscribers {
		if _, err := alertSize(p.alertRequest(sub)); err != nil {
			return false
		}
	}
	return true
}

func (p Profile) alertRequest(sub string) mapkit.AlertServiceCentreRequest {
	return mapkit.AlertServiceCentreRequest{MSISDN: p.Subscribers[sub], ServiceCentreAddress: p.ServiceCentreAddress}
}

func alertSize(q mapkit.AlertServiceCentreRequest) (int, error) {
	wire, err := (codec.AlertServiceCentreBegin{OTID: "\x00\x00\x00\x01", InvokeID: 1, Request: q}).Marshal()
	return len(wire), err
}

func checkAlertBudget(q mapkit.AlertServiceCentreRequest, budget int) error {
	size, err := alertSize(q)
	if err != nil {
		return ErrInvalid
	}
	if size > budget {
		return ErrAlertSize
	}
	return nil
}

var alertErrors = map[string]mapkit.MAPErrorCode{
	"systemFailure":       mapkit.SystemFailure,
	"dataMissing":         mapkit.DataMissing,
	"unexpectedDataValue": mapkit.UnexpectedDataValue,
}

func alertError(a Action) (mapkit.AlertServiceCentreError, bool) {
	code, ok := alertErrors[a.Error]
	return mapkit.AlertServiceCentreError{Code: code}, ok && a.Cause == ""
}

func alertOutcome(op *operation, reply mapkit.AlertServiceCentreReply) {
	switch v := reply.(type) {
	case mapkit.AlertServiceCentreResult:
		op.Outcome = "result"
	case mapkit.AlertServiceCentreError:
		for name, code := range alertErrors {
			if code == v.Code {
				op.Outcome, op.Layer, op.MapError, op.LocalError = "map_error", "map", name, int(code)
				return
			}
		}
	}
}

// Even a wildcard is restricted to a provisioned MSISDN, the expected
// service centre and the stored-number form with no additional arguments.
func (p Profile) matchAlert(policy RuleSet, req mapkit.AlertServiceCentreRequest, ev *Event) (Rule, bool) {
	sub := p.subscriberByNumber(req.MSISDN)
	if sub == "" || req != p.alertRequest(sub) {
		ev.Outcome = "invalid_profile"
		return Rule{}, false
	}
	ev.AddressForm = "msisdn"
	for _, r := range policy.Rules {
		if r.Match.Procedure != alertProcedure || r.Match.Subscriber != "" && r.Match.Subscriber != sub {
			continue
		}
		if r.Action.Kind == "map_error" {
			ev.LocalError = int(alertErrors[r.Action.Error])
		}
		return r, true
	}
	return Rule{}, false
}

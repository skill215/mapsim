// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Ordered HLR, MSC and SMS-IWMSC policies, revisions and immutable decisions.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"slices"
	"strconv"

	"github.com/skill215/mapkit/codec"
)

type Rule struct {
	ID     string `json:"id"`
	Match  Match  `json:"match"`
	Action Action `json:"action"`
}

type Match struct {
	AlertReason          string   `json:"alertReason,omitempty"`
	FailedSMServingNodes NodeList `json:"failedSMServingNodes,omitzero"`
	DeliveryOutcome      string   `json:"deliveryOutcome,omitempty"`
	Procedure            string   `json:"procedure"`
	Subscriber           string   `json:"subscriber,omitempty"`
	Message              string   `json:"message,omitempty"`
	IMSI                 string   `json:"imsi,omitempty"`
}

type Action struct {
	ResultParameter          string   `json:"resultParameter,omitempty"`
	RegisteredSMServingNodes NodeList `json:"registeredSMServingNodes,omitzero"`
	StoredMSISDN             string   `json:"storedMSISDN,omitempty"`
	Kind                     string   `json:"kind"`
	Fixture                  string   `json:"fixture,omitempty"`
	Error                    string   `json:"error,omitempty"`
	Cause                    string   `json:"cause,omitempty"`
	DelayMS                  int      `json:"delayMs,omitempty"`
}

type RuleSet struct {
	Revision uint64 `json:"revision"`
	Rules    []Rule `json:"rules"`
}

func (e *Engine) Rules(node string) (RuleSet, string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.policy(node)
	if s == nil {
		return RuleSet{}, "", ErrNotFound
	}
	return RuleSet{Revision: s.Revision, Rules: slices.Clone(s.Rules)}, e.tag(node, s), nil
}

func (e *Engine) tag(node string, s *RuleSet) string {
	prefix := e.epoch
	if e.shared() {
		prefix += "-" + node
	}
	return strconv.Quote(prefix + "-" + strconv.FormatUint(s.Revision, 10))
}

func (e *Engine) ReplaceRules(node, expected string, rules []Rule) (uint64, string, error) {
	s := e.policy(node)
	if s == nil {
		return 0, "", ErrNotFound
	}
	if rules == nil || len(rules) > e.profile.Limits.Rules {
		return 0, "", ErrInvalid
	}
	next := slices.Clone(rules)
	seen := make(map[string]bool, len(next))
	for _, r := range next {
		if seen[r.ID] || !e.validDecision(node, r) {
			return 0, "", ErrInvalid
		}
		seen[r.ID] = true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stopping {
		return 0, "", ErrInactive
	}
	if expected != "" && expected != "*" && expected != e.tag(node, s) {
		return 0, "", ErrStale
	}
	*s = RuleSet{Revision: s.Revision + 1, Rules: next}
	return s.Revision, e.tag(node, s), nil
}

func (e *Engine) validDecision(node string, r Rule) bool {
	p := e.profile
	sub, a := r.Match.Subscriber, r.Action
	if !p.safeLabel(r.ID) || sub != "" && p.Subscribers[sub] == "" ||
		a.DelayMS < 0 || a.DelayMS > maxDurationMS {
		return false
	}
	if r.Match.Procedure == readyProcedure {
		if !e.shared() || p.Ready == nil {
			return false
		}
		b := e.network.bindings[node]
		return b.receiveReady && p.Ready.validRule(r, b.replyBudget)
	}
	if r.Match.AlertReason != "" || a.ResultParameter != "" || e.shared() && e.network.bindings[node].receiveReady {
		return false
	}
	if r.Match.Procedure == reportProcedure {
		if !e.shared() || p.Report == nil {
			return false
		}
		b := e.network.bindings[node]
		return b.receiveReport && p.validReportRule(r, b.replyBudget)
	}
	if r.Match.DeliveryOutcome != "" || a.StoredMSISDN != "" || r.Match.FailedSMServingNodes != (NodeList{}) ||
		a.RegisteredSMServingNodes != (NodeList{}) || e.shared() && e.network.bindings[node].reportOnly {
		return false
	}
	if e.shared() && e.network.bindings[node].role == "iwmsc" {
		b := e.network.bindings[node]
		if r.Match.Procedure == alertProcedure {
			return b.receiveAlert && r.Match.Message == "" && r.Match.IMSI == "" && validReplyAction(a, alertError)
		}
		if b.moIMSI == "" || p.MO == nil {
			return false
		}
		_, known := p.MO.Messages[r.Match.Message]
		imsi := r.Match.IMSI
		return r.Match.Procedure == moProcedure && (sub == "" || p.MO.knownOrigin(sub)) &&
			(r.Match.Message == "" || known) && (imsi == "" || imsi == "present" ||
			imsi == "omitted" && b.moIMSI == "optional") && validReplyAction(a, moError)
	}
	if r.Match.Message != "" || r.Match.IMSI != "" {
		return false
	}
	if e.shared() && e.network.bindings[node].role == "msc" {
		b := e.network.bindings[node]
		return r.Match.Procedure == mtProcedure && p.serves(b.service, sub) && validReplyAction(a, mtError)
	}
	if r.Match.Procedure == sendIMSI || r.Match.Procedure == phase1 {
		if !e.shared() || !e.network.bindings[node].lookup.allows(r.Match.Procedure) || a.Error == absentSubscriber {
			return false
		}
	} else if r.Match.Procedure != procedure || e.shared() && !e.network.bindings[node].lookup.gateway() {
		return false
	}
	if a.Cause != "" {
		return false
	}
	switch a.Kind {
	case "result":
		route, ok := p.Routes[a.Fixture]
		return ok && route.Subscriber == sub && a.Error == ""
	case "map_error":
		if a.Error == absentSubscriber && e.shared() {
			policy := e.network.bindings[node].policy
			if a.Fixture == "" {
				return policy == "optional"
			}
			route, ok := p.Routes[a.Fixture]
			return ok && route.Subscriber == sub && (policy == "optional" || policy == "required")
		}
		return a.Fixture == "" && a.Error == unknownSubscriber && slices.Contains(p.AllowedErrors, a.Error)
	case "silence":
		return a.Fixture == "" && a.Error == "" && a.DelayMS == 0
	default:
		return false
	}
}

// Select against decoded MAP fields. The returned rule is a value copy,
// so later replacements cannot change an already selected response.
func (p Profile) match(snapshot RuleSet, req codec.SRISMRequest) (Rule, bool) {
	for _, r := range snapshot.Rules {
		if r.Match.Procedure != procedure {
			continue
		}
		sub := r.Match.Subscriber
		if sub == "" || p.Subscribers[sub] == req.MSISDN {
			return r, true
		}
	}
	return Rule{}, false
}

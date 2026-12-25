// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Redacted discovery, conditional admission and read-only TA command reconciliation.
// SPDX-AI-Date: 2026-12-20

package sim

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const AutomationVersion = "mapsim.ta.v1"

var (
	ErrPreflight = errors.New("capability or baseline mismatch")
	ErrUncertain = errors.New("command acceptance cannot be established")
)

// Compute once at engine startup, never while holding the admission lock.
// Linux pins the running image even if a deployment replaces the pathname.
var executableDigest = sync.OnceValue(func() string {
	path, err := os.Executable()
	if runtime.GOOS == "linux" {
		path = "/proc/self/exe"
	} else if err != nil {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
})

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func jsonDigest(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return digest(data)
}

type Capabilities struct {
	Baseline
	Bindings []Grant `json:"bindings"`
}

// Baseline stays small even when discovery returns hundreds of bindings.
// The digest covers their sorted ownership, grants, policies and revisions.
type Baseline struct {
	Contract       string `json:"contract"`
	BootID         string `json:"bootId"`
	BuildID        string `json:"buildId"`
	ProfileDigest  string `json:"profileDigest"`
	EndpointDigest string `json:"endpointDigest,omitempty"`
	Transport      string `json:"transport"`
	Link           string `json:"link"`
	Generation     uint64 `json:"generation,omitempty"`
	Ready          bool   `json:"ready"`
	Cursor         string `json:"cursor"`
	BindingsDigest string `json:"bindingsDigest"`
}

type Grant struct {
	Lab bool `json:"allowLabMOWithoutIMSI,omitempty"`
	Ownership
	Role               string   `json:"role"`
	Originate          []string `json:"originate,omitempty"`
	Receive            []string `json:"receive,omitempty"`
	SRIPolicy          string   `json:"sriPolicy,omitempty"`
	MOIMSI             string   `json:"moImsiPolicy,omitempty"`
	SMServingNodeLists bool     `json:"smServingNodeLists,omitempty"`
	RuleRevision       uint64   `json:"ruleRevision,omitempty"`
}

func (e *Engine) Capabilities() Capabilities {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.capabilitiesLocked()
}

func (e *Engine) capabilitiesLocked() Capabilities {
	link := e.linkLocked()
	c := Capabilities{Baseline: Baseline{
		Contract: AutomationVersion, BootID: e.epoch, BuildID: e.buildID, ProfileDigest: e.profileDigest,
		Transport: link.Kind, Link: link.Alias, Ready: link.Ready, Cursor: e.epoch + "." + strconv.FormatUint(e.written, 10),
	}}
	if link.SIGTRAN != nil {
		c.Generation, c.EndpointDigest = link.SIGTRAN.Generation, e.network.endpointDigest
	}
	table := e.localBindings()
	for id, b := range table {
		g := Grant{Lab: b.lab, Ownership: Ownership{BindingID: id, LocalService: b.service, RemotePeer: b.peer}, Role: b.role, MOIMSI: b.moIMSI}
		if n := link.SIGTRAN; n != nil && n.IPSP != nil {
			for _, s := range n.IPSP.Bindings {
				if s.BindingID == id {
					g.Instance, g.BindingGeneration = s.Instance, s.BindingGeneration
					break
				}
			}
			if g.Instance == 0 || g.Instance != n.Generation || g.BindingGeneration == 0 {
				c.Ready = false
			}
		}
		for _, name := range []string{procedure, sendIMSI, phase1, mtProcedure, moProcedure, alertProcedure, reportProcedure, readyProcedure} {
			if b.canOriginate(name) {
				g.Originate = append(g.Originate, name)
			}
		}
		if b.rules != nil {
			g.RuleRevision = b.rules.Revision
			if b.role == "hlr" {
				for _, n := range []string{sendIMSI, phase1} {
					if b.lookup.allows(n) {
						g.Receive = append(g.Receive, n)
					}
				}
			}
			if b.lookup.gateway() && b.role == "hlr" && !b.receiveReady && !b.reportOnly {
				g.Receive = append(g.Receive, procedure)
			}
			if b.role == "msc" {
				g.Receive = append(g.Receive, mtProcedure)
			}
			if b.moIMSI != "" {
				g.Receive = append(g.Receive, moProcedure)
			}
			if b.receiveAlert {
				g.Receive = append(g.Receive, alertProcedure)
			}
			if b.receiveReport {
				g.Receive = append(g.Receive, reportProcedure)
			}
			if b.receiveReady {
				g.Receive = append(g.Receive, readyProcedure)
			}
		}
		if slices.Contains(g.Originate, procedure) || slices.Contains(g.Receive, procedure) {
			g.SRIPolicy = b.policy
			if g.SRIPolicy == "" {
				g.SRIPolicy = "legacy"
			}
		}
		if b.originateMO {
			g.MOIMSI = "required"
		}
		if r := e.profile.Report; r != nil && (b.originateReport || b.receiveReport) {
			g.SMServingNodeLists = r.SMServingNodeLists
		}
		c.Bindings = append(c.Bindings, g)
	}
	slices.SortFunc(c.Bindings, func(a, b Grant) int { return strings.Compare(a.BindingID, b.BindingID) })
	c.BindingsDigest = jsonDigest(c.Bindings)
	return c
}

// The original SRI-only API addresses nodes directly, with no bindingId
// in the operation body. Use their local service names for discovery.
func (e *Engine) localBindings() map[string]serviceBinding {
	if e.shared() {
		return e.network.bindings
	}
	p := e.profile
	table := make(map[string]serviceBinding)
	if e.network == nil || e.network.local == p.GMSC {
		table[p.GMSC] = serviceBinding{service: p.GMSC, peer: p.HLR, role: "smsc"}
	}
	if e.network == nil || e.network.local == p.HLR {
		table[p.HLR] = serviceBinding{service: p.HLR, peer: p.GMSC, role: "hlr", rules: &e.rules}
	}
	return table
}

type Requirement struct {
	BindingID string `json:"bindingId"`
	Role      string `json:"role"`
	Direction string `json:"direction"`
	Procedure string `json:"procedure"`
}

type Preflight struct {
	Expected Baseline    `json:"expected"`
	Require  Requirement `json:"require"`
}

// One guard covers one direction and procedure at one exact event boundary.
// It is an optimistic concurrency check, never a reservation or credential.
func (e *Engine) Preflight(p Preflight) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, err := e.eventsLocked(p.Expected.Cursor, 1); err != nil {
		return "", err
	}
	c := e.capabilitiesLocked()
	if c.Baseline != p.Expected {
		return "", ErrPreflight
	}
	return c.guard(p.Require)
}

func (c Capabilities) guard(want Requirement) (string, error) {
	if !c.Ready {
		return "", ErrInactive
	}
	if c.BuildID == "" || c.ProfileDigest == "" || c.BindingsDigest == "" || c.Transport == "sigtran" && c.EndpointDigest == "" {
		return "", ErrPreflight
	}
	for _, g := range c.Bindings {
		if want.BindingID != g.BindingID || want.Role != g.Role {
			continue
		}
		if want.Direction == "outbound" && slices.Contains(g.Originate, want.Procedure) ||
			want.Direction == "inbound" && slices.Contains(g.Receive, want.Procedure) {
			return strconv.Quote(jsonDigest(Preflight{c.Baseline, want})), nil
		}
	}
	return "", ErrPreflight
}

func (e *Engine) SubmitGuarded(key string, q Request, guard string) (Operation, error) {
	if guard == "" {
		return Operation{}, ErrPreflight
	}
	return e.submit(key, q, guard)
}

func (e *Engine) checkGuardLocked(q Request, guard string) error {
	id, role := e.profile.GMSC, "smsc"
	if e.shared() {
		id, role = q.BindingID, e.network.bindings[q.BindingID].role
	}
	current, err := e.capabilitiesLocked().guard(Requirement{id, role, "outbound", q.Procedure})
	if err != nil {
		return err
	}
	if current != guard {
		return ErrPreflight
	}
	return nil
}

type Resolution struct {
	Contract      string `json:"contract"`
	BootID        string `json:"bootId"`
	RequestDigest string `json:"requestDigest"`
}

// Digest the same typed value used for idempotency. Sorting the object
// keys lets an external caller compute the digest before submission.
func (q Request) Digest() string {
	b, err := json.Marshal(q)
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal(b, &fields) != nil {
		return ""
	}
	return jsonDigest(fields)
}

func (e *Engine) Resolve(key string, r Resolution) (Operation, error) {
	if r.Contract != AutomationVersion || key == "" || len(key) > 128 || r.BootID == "" ||
		len(r.RequestDigest) != 64 || strings.Trim(r.RequestDigest, "0123456789abcdef") != "" {
		return Operation{}, ErrInvalid
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	op := e.keys[key]
	if r.BootID != e.epoch || op == nil {
		return Operation{}, ErrUncertain
	}
	if op.request.Digest() != r.RequestDigest {
		return Operation{}, ErrConflict
	}
	return op.acceptance(), nil
}

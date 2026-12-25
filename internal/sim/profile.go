// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Synthetic application profile, alias validation and peer capabilities.
// SPDX-AI-Date: 2026-12-20

package sim

import (
	"bytes"
	_ "embed"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/skill215/mapkit/codec"
	"github.com/skill215/mapsim/internal/strictjson"
)

//go:embed default.json
var defaults []byte

var (
	ErrProfile  = errors.New("invalid memory profile")
	ErrNotFound = errors.New("unknown alias or operation")
	ErrInvalid  = errors.New("request incompatible with profile")
	ErrConflict = errors.New("idempotency key already used for another request")
	ErrStale    = errors.New("rule revision changed")
	ErrInactive = errors.New("memory link inactive")
	ErrLimit    = errors.New("pending operation limit reached")
	ErrCursor   = errors.New("invalid event cursor or page size")
	ErrGap      = errors.New("event history no longer available")
)

const (
	procedure         = "sri-sm"
	mtProcedure       = "mt-forward-sm"
	moProcedure       = "mo-forward-sm"
	alertProcedure    = "alert-sc"
	readyProcedure    = "ready-for-sm"
	reportProcedure   = "report-sm-delivery-status"
	unknownSubscriber = "unknownSubscriber"
	maxDurationMS     = 60000
)

// Profile provisions synthetic identities and authorized routing fixtures.
type Profile struct {
	inputDigest, decodedDigest string
	Ready                      *ReadyProfile     `json:"ready,omitempty"`
	Report                     *ReportProfile    `json:"report,omitempty"`
	Alert                      *AlertProfile     `json:"alert,omitempty"`
	MO                         *MOProfile        `json:"mo,omitempty"`
	MT                         *MTProfile        `json:"mt,omitempty"`
	Link                       string            `json:"link"`
	GMSC                       string            `json:"gmsc"`
	HLR                        string            `json:"hlr"`
	ServiceCentreAddress       string            `json:"serviceCentreAddress"`
	Priority                   bool              `json:"priority"`
	AllowedErrors              []string          `json:"allowedErrors"`
	Subscribers                map[string]string `json:"subscribers"`
	Routes                     map[string]Route  `json:"routes"`
	Limits                     Limits            `json:"limits"`
}

type Route struct {
	Subscriber        string `json:"subscriber"`
	IMSI              string `json:"imsi"`
	LMSI              string `json:"lmsi,omitempty"`
	NetworkNodeNumber string `json:"networkNodeNumber"`
	ServingNode       string `json:"servingNode"`
}

type Limits struct {
	Pending int `json:"pending"`
	Results int `json:"results"`
	Events  int `json:"events"`
	Rules   int `json:"rules"`
}

func DefaultProfile() (Profile, error) {
	return ReadProfile(bytes.NewReader(defaults))
}

func ReadProfile(r io.Reader) (Profile, error) {
	const maxBytes = 1 << 20
	var p Profile
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil || len(data) > maxBytes || strictjson.Decode(data, &p) != nil || !p.valid() {
		return Profile{}, ErrProfile
	}
	p.inputDigest, p.decodedDigest = digest(data), jsonDigest(p)
	return p, nil
}

func (p Profile) clone() Profile {
	if p.Ready != nil {
		v := *p.Ready
		v.IMSIs = maps.Clone(v.IMSIs)
		p.Ready = &v
	}
	if p.Report != nil {
		v := *p.Report
		v.StoredAliases = maps.Clone(v.StoredAliases)
		v.ServingNodes = maps.Clone(v.ServingNodes)
		p.Report = &v
	}
	if p.Alert != nil {
		v := *p.Alert
		p.Alert = &v
	}
	if p.MO != nil {
		v := *p.MO
		v.Receivers = maps.Clone(v.Receivers)
		v.LabOrigins = maps.Clone(v.LabOrigins)
		v.Origins = maps.Clone(v.Origins)
		v.Messages = maps.Clone(v.Messages)
		p.MO = &v
	}
	if p.MT != nil {
		v := *p.MT
		if v.HomeRouting != nil {
			h := *v.HomeRouting
			h.Instances = slices.Clone(h.Instances)
			v.HomeRouting = &h
		}
		v.Targets = maps.Clone(v.Targets)
		v.Messages = maps.Clone(v.Messages)
		p.MT = &v
	}
	p.Subscribers = maps.Clone(p.Subscribers)
	p.Routes = maps.Clone(p.Routes)
	p.AllowedErrors = slices.Clone(p.AllowedErrors)
	return p
}

var alias = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)

// Labels can appear in HTTP responses or events. Never reflect a configured
// fixture identity embedded in a caller-supplied label.
func (p Profile) safeLabel(s string) bool {
	if p.MT != nil && p.MT.HomeRouting != nil {
		h := p.MT.HomeRouting
		if h.OnwardServiceCentre != "" && strings.Contains(s, h.OnwardServiceCentre) {
			return false
		}
		for _, d := range h.destinations() {
			if strings.Contains(s, d.VirtualNumber) || strings.Contains(s, d.CorrelationPrefix) {
				return false
			}
		}
	}
	if !alias.MatchString(s) || strings.Contains(s, p.ServiceCentreAddress) {
		return false
	}
	if p.Report != nil {
		label := strings.ToLower(s)
		for _, n := range p.Report.ServingNodes {
			if n.Number != "" && strings.Contains(s, n.Number) ||
				n.DiameterName != "" && strings.Contains(label, strings.ToLower(n.DiameterName)) ||
				n.DiameterRealm != "" && strings.Contains(label, strings.ToLower(n.DiameterRealm)) {
				return false
			}
		}
	}
	for _, digits := range p.Subscribers {
		if strings.Contains(s, digits) {
			return false
		}
	}
	if p.Ready != nil {
		for _, imsi := range p.Ready.IMSIs {
			if strings.Contains(s, imsi) {
				return false
			}
		}
	}
	if p.MO != nil {
		for _, imsi := range p.MO.Origins {
			if strings.Contains(s, imsi) {
				return false
			}
		}
	}
	for _, r := range p.Routes {
		if strings.Contains(s, r.IMSI) || strings.Contains(s, r.NetworkNodeNumber) ||
			r.LMSI != "" && strings.Contains(strings.ToLower(s), strings.ToLower(r.LMSI)) {
			return false
		}
	}
	return true
}

func (p Profile) subscriberByNumber(number string) string {
	for name, digits := range p.Subscribers {
		if digits == number {
			return name
		}
	}
	return ""
}

func (p Profile) valid() bool {
	l := p.Limits
	if l.Pending < 1 || l.Pending > 1024 || l.Results < 1 || l.Results > 65536 ||
		l.Events < 1 || l.Events > 65536 || l.Rules < 1 || l.Rules > 1024 ||
		len(p.Subscribers) < 1 || len(p.Subscribers) > 1024 || len(p.Routes) > 1024 {
		return false
	}
	if !p.safeLabel(p.Link) || !p.safeLabel(p.GMSC) || !p.safeLabel(p.HLR) || p.GMSC == p.HLR ||
		len(p.AllowedErrors) > 1 || len(p.AllowedErrors) == 1 && p.AllowedErrors[0] != unknownSubscriber {
		return false
	}
	seen := make(map[string]bool)
	for name, digits := range p.Subscribers {
		if !p.safeLabel(name) || seen[digits] {
			return false
		}
		seen[digits] = true
		b := codec.SRISMBegin{OTID: "a", InvokeID: 1, Request: p.request(name)}
		if _, err := b.Marshal(); err != nil {
			return false
		}
	}
	for name, r := range p.Routes {
		if !p.safeLabel(name) || !p.safeLabel(r.ServingNode) || r.ServingNode == p.GMSC ||
			r.ServingNode == p.HLR || p.Subscribers[r.Subscriber] == "" {
			return false
		}
		if r.LMSI != "" {
			if _, ok := r.lmsi(); !ok {
				return false
			}
		}
		end := codec.SRISMEnd{DTID: "a", InvokeID: 1, Reply: r.result()}
		if _, err := end.Marshal(); err != nil {
			return false
		}
	}
	return (p.MT == nil || p.validMT()) && (p.MO == nil || p.validMO()) && (p.Alert == nil || p.validAlert()) &&
		(p.Report == nil || p.validReport()) && (p.Ready == nil || p.validReady())
}

func (p Profile) request(subscriber string) codec.SRISMRequest {
	return codec.SRISMRequest{MSISDN: p.Subscribers[subscriber], ServiceCentreAddress: p.ServiceCentreAddress, Priority: p.Priority}
}

func (r Route) lmsi() ([4]byte, bool) {
	var v [4]byte
	if len(r.LMSI) != 8 {
		return v, false
	}
	_, err := hex.Decode(v[:], []byte(r.LMSI))
	return v, err == nil
}

func (r Route) result() codec.SRISMResult {
	v := codec.SRISMResult{IMSI: r.IMSI, NetworkNodeNumber: r.NetworkNodeNumber}
	if lmsi, ok := r.lmsi(); ok {
		v.LMSI = codec.Some(lmsi)
	}
	return v
}

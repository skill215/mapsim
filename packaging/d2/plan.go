// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: D2 single-peer transport plan and typed TA control envelope.
// SPDX-AI-Date: 2026-12-25

//go:build linux && amd64

package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strings"

	"github.com/skill215/mapsim/internal/strictjson"
)

const (
	schema       = "mapsim.peer.v1"
	kernel       = "7.0.0-14-generic"
	controllerID = "4bd35e41d4cda3187c50d68d7fa176cb3b2944f37414d0437a774766b58c7fab"
	coreID       = "14149884d58f9972eadbf5d8f3042eef272720ac0cc78bb2c3aedd35731da15b"
	runtimeID    = "39b9bb58cc6a1a54340fe1c668ace9341c2e0a74d1f13df0f3b79a2c476373f4"
	executableID = "9d0cbb6dfa5c2dc8961e0b607237d33952c2e60be8302c3f0ee27905adde46f7"
	contract     = "mapsim.ta.v1"
	maxRequest   = 96 << 10
	maxResponse  = 4 << 20
)

type plan struct {
	Schema   string         `json:"schema"`
	Contract string         `json:"contract"`
	Local    netip.AddrPort `json:"local"`
	Remote   netip.AddrPort `json:"remote"`
	Endpoint string         `json:"endpointDigest"`
	Profile  string         `json:"profileDigest"`
	Build    string         `json:"buildId"`
	Runtime  string         `json:"runtimeManifest"`
	Channel  *medium        `json:"channel,omitempty"`
}
type addressScope struct {
	RC *uint32 `json:"rc,omitempty"`
	NA *uint32 `json:"na"`
}

// Only the transport envelope is checked here. The official executable
// owns parsing of the MAP profile, bindings, roles and direction grants.
type endpoint struct {
	Alias      string            `json:"alias"`
	Node       string            `json:"localNode"`
	Role       string            `json:"role"`
	Mode       string            `json:"mode"`
	Local      netip.AddrPort    `json:"local"`
	Remote     netip.AddrPort    `json:"remote"`
	Timeout    int               `json:"setupTimeoutMs"`
	Up         string            `json:"aspUp"`
	Active     string            `json:"aspActive"`
	Data       string            `json:"dataProfile"`
	Activation *uint32           `json:"activationRC"`
	In         addressScope      `json:"inboundData"`
	Out        addressScope      `json:"outboundData"`
	Bindings   []json.RawMessage `json:"bindings"`
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
func encode(v any) []byte       { b, err := json.Marshal(v); must(err); return b }
func must(err error) {
	if err != nil {
		panic(err)
	}
}
func need(ok bool, reason string) {
	if !ok {
		panic(errors.New(reason))
	}
}
func file(path string, max int64) []byte {
	st, err := os.Lstat(path)
	need(err == nil && st.Mode().IsRegular() && st.Size() <= max, "missing, linked or oversized input")
	f, err := os.Open(path)
	must(err)
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	must(err)
	need(int64(len(b)) <= max, "oversized input")
	return b
}
func inspect(raw, profile []byte) (plan, error) {
	var e endpoint
	var fields map[string]json.RawMessage
	if len(raw) > 64<<10 || len(profile) > 1<<20 || strictjson.Decode(raw, &e) != nil || strictjson.Decode(profile, &fields) != nil || len(fields) == 0 {
		return plan{}, errors.New("invalid input")
	}
	l, r := e.Local.Addr(), e.Remote.Addr()
	if !l.Is4() || !r.Is4() || !l.IsPrivate() || !r.IsPrivate() || l == r ||
		(e.Local.Port() != 2905 && e.Local.Port() != 8411) || e.Remote.Port() != 2905 ||
		e.Alias == "" || e.Node == "" || e.Role != "ipsp" || e.Mode != "listen" || e.Up != "local" || e.Active != "local" ||
		e.Timeout < 1 || e.Timeout > 60000 || e.Data != "hlr-cs" || e.Activation == nil || *e.Activation != 0 ||
		e.In.RC != nil || e.In.NA == nil || *e.In.NA != 8 || e.Out.NA == nil || *e.Out.NA != 8 || e.Out.RC == nil || *e.Out.RC != 0 ||
		len(e.Bindings) < 1 || len(e.Bindings) > 256 {
		return plan{}, errors.New("unsupported single-peer transport")
	}
	for _, binding := range e.Bindings {
		var b map[string]json.RawMessage
		if strictjson.Decode(binding, &b) != nil || len(b) == 0 {
			return plan{}, errors.New("invalid binding shape")
		}
	}
	return plan{schema, contract, e.Local, e.Remote, digest(raw), digest(profile), executableID, runtimeID, nil}, nil
}
func (p plan) approval() string { return digest(encode(p)) }

type command struct {
	ID         string          `json:"id"`
	Session    string          `json:"session"`
	Boot       string          `json:"bootId"`
	Method     string          `json:"method"`
	Path       string          `json:"path"`
	Match      string          `json:"ifMatch,omitempty"`
	Key        string          `json:"key,omitempty"`
	Generation *uint64         `json:"generation,omitempty"`
	Body       json.RawMessage `json:"body,omitempty"`
}

var idPattern = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")
var reopenPath = regexp.MustCompile("^links/[A-Za-z0-9_-]{1,64}/reopen$")
var rulesPath = regexp.MustCompile("^nodes/[A-Za-z0-9_-]{1,64}/rules$")
var readPath = regexp.MustCompile(`^(capabilities|links|operations/[A-Za-z0-9_-]+|events(\?((after=[A-Za-z0-9_.-]+(&limit=[0-9]+)?)|limit=[0-9]+))?)$`)

func headerValue(s string) bool {
	if strings.TrimSpace(s) != s {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 32 || s[i] == 127 {
			return false
		}
	}
	return true
}
func parse(raw []byte, session, boot string) (command, error) {
	var c command
	bad := errors.New("invalid or stale control request")
	if len(raw) > maxRequest || strictjson.Decode(raw, &c) != nil || !idPattern.MatchString(c.ID) ||
		session == "" || boot == "" || c.Session != session || c.Boot != boot || len(c.Path) > 256 ||
		!headerValue(c.Match) || !headerValue(c.Key) || len(c.Key) > 128 || len(c.Match) > 256 {
		return command{}, bad
	}
	key, match := c.Key != "", c.Match != ""
	hasBody := len(c.Body) > 0 && c.Body[0] == '{'
	if c.Generation != nil {
		var empty struct{}
		if c.Method == "POST" && !key && !match && *c.Generation > 0 && reopenPath.MatchString(c.Path) && strictjson.Decode(c.Body, &empty) == nil {
			return c, nil
		}
		return command{}, bad
	}
	switch c.Method {
	case "GET":
		if !key && !match && len(c.Body) == 0 && (c.Path == "channel" || readPath.MatchString(c.Path) || rulesPath.MatchString(c.Path)) {
			return c, nil
		}
	case "PUT":
		if !key && match && hasBody && rulesPath.MatchString(c.Path) {
			return c, nil
		}
	case "POST":
		if c.Path == "channel/open" && !match && !key && strictjson.Decode(c.Body, &struct{}{}) == nil {
			return c, nil
		}
		if hasBody && ((c.Path == "preflight" && !key && !match) || (c.Path == "commands/resolve" && key && !match) || (c.Path == "commands/submit" && key && match)) {
			return c, nil
		}
	case "STOP":
		if c.Path == "" && !key && !match && len(c.Body) == 0 {
			return c, nil
		}
	}
	return command{}, bad
}

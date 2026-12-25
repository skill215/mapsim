// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Guest-only HTTP acceptance using two independent race-enabled mapsim executables.
// SPDX-AI-Date: 2026-12-19

//go:build linux && mapkit_sctp

package sim

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The coordinator sends only REST requests. Each child owns its own
// SCTP endpoint and starts with an empty local operation history.
type labProcess struct {
	cmd    *exec.Cmd
	exited chan error
	base   string
	client http.Client
}

func process(t *testing.T, role string) *labProcess {
	t.Helper()
	dir := t.TempDir()
	p := requireProfile(t)
	p.Limits.Pending, p.Limits.Results, p.Limits.Events = 1, 2, 4
	config, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	profile, endpoint := filepath.Join(dir, "profile"), filepath.Join(dir, "endpoint")
	if err := os.WriteFile(profile, config, 0600); err != nil {
		t.Fatal(err)
	}
	// The GMSC listens as ASP. The HLR dials as SGP.
	reverse := strings.NewReplacer(`"dial"`, `"listen"`, `"listen"`, `"dial"`, "127.0.0.1:0", "127.0.0.1:2905", "127.0.0.1:2905", "127.0.0.1:0")
	if err := os.WriteFile(endpoint, []byte(reverse.Replace(exampleEndpoint(t, role))), 0600); err != nil {
		t.Fatal(err)
	}
	addr := "127.0.0.1:18080"
	if role == "hlr" {
		addr = "127.0.0.1:18081"
	}
	return launchLab(t, addr, profile, endpoint)
}

func launchLab(t *testing.T, addr, profile, endpoint string) *labProcess {
	t.Helper()
	cmd := exec.Command("/mapsim", "-listen", addr, "-profile", profile, "-sigtran", endpoint, "-isolated-sctp")
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	a := &labProcess{cmd: cmd, exited: make(chan error, 1), base: "http://" + addr, client: http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}}
	go func() { a.exited <- cmd.Wait() }()
	t.Cleanup(func() {
		if a.cmd != nil {
			a.stop(t)
		}
	})
	eventually(t, "HTTP startup", func() bool {
		select {
		case err := <-a.exited:
			a.cmd = nil
			t.Fatal("child exited", err)
		default:
		}
		return a.request("GET", "/sim/v1/links", "", nil, "").code == 200
	})
	return a
}

func (a *labProcess) stop(t *testing.T) {
	t.Helper()
	cmd := a.cmd
	a.cmd = nil
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-a.exited:
		if err != nil {
			t.Fatal("unclean child exit", err)
		}
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		<-a.exited
		t.Fatal("child did not drain")
	}
}

type httpResult struct {
	code                 int
	location, etag, body string
}

func (a *labProcess) request(method, path, key string, body any, tag string) httpResult {
	var data []byte
	if body != nil {
		var err error
		if data, err = json.Marshal(body); err != nil {
			return httpResult{}
		}
	}
	req, err := http.NewRequest(method, a.base+path, bytes.NewReader(data))
	if err != nil {
		return httpResult{}
	}
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	if tag != "" {
		req.Header.Set("If-Match", tag)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return httpResult{}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return httpResult{}
	}
	return httpResult{resp.StatusCode, resp.Header.Get("Location"), resp.Header.Get("ETag"), string(b)}
}

func (r httpResult) check(t *testing.T, code int, dst any) {
	t.Helper()
	if r.code != code || dst != nil && json.Unmarshal([]byte(r.body), dst) != nil {
		t.Fatalf("wanted HTTP %d, got %+v", code, r)
	}
	for _, secret := range []string{"9990000", "001010000000042", "001010000000043", "127.0.0.1", "private-key", "sub-a", "00a1b2c3", "private-delivery", "private-submit", "000102feff"} {
		if strings.Contains(r.body, secret) {
			t.Fatal("identity leaked")
		}
	}
}

const (
	queries  = "/sim/v1/operations"
	policies = "/sim/v1/nodes/hlr-a/rules"
	stream   = "/sim/v1/events"
	reopen   = "/sim/v1/links/lab-a/reopen"
)

func (a *labProcess) link(t *testing.T) LinkStatus {
	t.Helper()
	var body struct{ Links []LinkStatus }
	a.request("GET", "/sim/v1/links", "", nil, "").check(t, 200, &body)
	if len(body.Links) != 1 || body.Links[0].SIGTRAN == nil {
		t.Fatal("missing network status")
	}
	return body.Links[0]
}

func (a *labProcess) events(t *testing.T) []Event {
	t.Helper()
	var page Page
	a.request("GET", stream, "", nil, "").check(t, 200, &page)
	return page.Events
}

func (a *labProcess) outcome(t *testing.T, path, want string) Operation {
	t.Helper()
	var op Operation
	eventually(t, "HTTP terminal", func() bool {
		a.request("GET", path, "", nil, "").check(t, 200, &op)
		return op.State == "completed"
	})
	if op.Outcome != want {
		t.Fatalf("wanted %s, got %+v", want, op)
	}
	return op
}

func policyBody(rules ...Rule) map[string][]Rule {
	return map[string][]Rule{"rules": append([]Rule{}, rules...)}
}

func TestSIGTRANGuestProcesses(t *testing.T) {
	guestOnly(t)
	p := requireProfile(t)
	q := sriRequest(p)
	q.TimeoutMS = 60000
	g := process(t, "gmsc")
	eventually(t, "ASP listen", func() bool { return g.link(t).SIGTRAN.Bound })
	g.request("POST", queries, "before", q, "").check(t, 503, nil)
	g.request("GET", policies, "", nil, "").check(t, 404, nil)
	h := process(t, "hlr")
	eventually(t, "both ready", func() bool { return g.link(t).Ready && h.link(t).Ready })
	old := g.link(t).SIGTRAN.Generation
	g.request("POST", reopen, "", struct{}{}, "").check(t, 409, nil)
	h.request("POST", queries, "wrong", q, "").check(t, 422, nil)
	initial := h.request("GET", policies, "", nil, "")
	initial.check(t, 200, nil)
	if initial.etag == "" {
		t.Fatal("no rule ETag")
	}
	h.request("PUT", policies, "", policyBody(goodRule(-1)), initial.etag).check(t, 422, nil)
	update := h.request("PUT", policies, "", policyBody(goodRule(6000)), initial.etag)
	update.check(t, 200, nil)
	h.request("PUT", policies, "", policyBody(), initial.etag).check(t, 412, nil)
	var cursor Page
	g.request("GET", stream, "", nil, "").check(t, 200, &cursor)
	replies := make(chan httpResult, 32)
	for range 32 {
		go func() { replies <- g.request("POST", queries, "private-key", q, "") }()
	}
	first := <-replies
	var receipt Operation
	first.check(t, 202, &receipt)
	if receipt.State != "queued" || first.location != queries+"/"+receipt.ID {
		t.Fatal("invalid receipt")
	}
	for range 31 {
		if r := <-replies; r != first {
			t.Fatal("different original receipt", r)
		}
	}
	eventually(t, "remote decision", func() bool { return len(h.events(t)) == 1 })
	g.request("POST", queries, "over", q, "").check(t, 429, nil)
	change := q
	change.Subscriber = "sub-b"
	g.request("POST", queries, "private-key", change, "").check(t, 409, nil)
	failure := Rule{ID: "unknown", Match: Match{Procedure: procedure}, Action: Action{Kind: "map_error", Error: unknownSubscriber}}
	h.request("PUT", policies, "", policyBody(failure), update.etag).check(t, 200, nil)
	route := g.outcome(t, first.location, "result")
	if route.Result == nil || route.Result.RouteRef == "" || g.request("POST", queries, "private-key", q, "") != first {
		t.Fatal("lost result or replay")
	}
	incoming, local := h.events(t), g.events(t)
	if len(incoming) != 1 || incoming[0].Kind != "result" || incoming[0].RuleRevision != 2 || incoming[0].InboundID == "" || incoming[0].OperationID != "" || incoming[0].CorrelationID != "" || len(local) != 2 || local[0].Kind != "invoke" || local[1].Kind != "completed" || local[0].Generation != old {
		t.Fatal("incorrect event ownership", incoming, local)
	}
	second := g.request("POST", queries, "error", change, "")
	second.check(t, 202, nil)
	if op := g.outcome(t, second.location, "map_error"); op.MapError != unknownSubscriber {
		t.Fatal("lost MAP error")
	}
	h.request("PUT", policies, "", policyBody(), "").check(t, 200, nil)
	short := q
	short.TimeoutMS = 1200
	miss := g.request("POST", queries, "miss", short, "")
	miss.check(t, 202, nil)
	g.outcome(t, miss.location, "timeout")
	if events := h.events(t); len(events) != 3 || events[2].Kind != "unmatched" {
		t.Fatal("miss did not stay local", events)
	}
	g.request("GET", first.location, "", nil, "").check(t, 404, nil)
	g.request("GET", stream+"?after="+cursor.Next, "", nil, "").check(t, 410, nil)
	silence := Rule{ID: "silent", Match: Match{Procedure: procedure}, Action: Action{Kind: "silence"}}
	h.request("PUT", policies, "", policyBody(silence), "").check(t, 200, nil)
	held := g.request("POST", queries, "private-key", q, "")
	held.check(t, 202, nil)
	if held.location == first.location {
		t.Fatal("evicted key reused old result")
	}
	eventually(t, "ignored inbound", func() bool {
		events := h.events(t)
		return len(events) == 4 && events[3].Kind == "silence" && h.link(t).SIGTRAN.Inbound == 0
	})
	h.stop(t)
	g.outcome(t, held.location, "transport_error")
	eventually(t, "release alias", func() bool { return g.link(t).SIGTRAN.Reopenable })
	if g.request("POST", queries, "private-key", q, "") != held {
		t.Fatal("did not preserve 202")
	}
	g.request("POST", reopen, "", map[string]string{"peer": "other"}, "").check(t, 400, nil)
	g.request("POST", reopen, "", struct{}{}, "").check(t, 202, nil)
	eventually(t, "rebind", func() bool { return g.link(t).SIGTRAN.Bound })
	next := process(t, "hlr")
	eventually(t, "fresh pair", func() bool { return g.link(t).Ready && next.link(t).Ready })
	if g.link(t).SIGTRAN.Generation == old {
		t.Fatal("reused peer")
	}
	next.request("PUT", policies, "", policyBody(silence), "").check(t, 200, nil)
	g.request("POST", queries, "drain", q, "").check(t, 202, nil)
	eventually(t, "single inbound", func() bool { return len(next.events(t)) == 1 })
	start := time.Now()
	g.stop(t)
	if d := time.Since(start); d < 5*time.Second || d > 9*time.Second {
		t.Fatal("shared drain duration", d)
	}
	if ev := next.events(t); len(ev) != 1 || ev[0].Kind != "silence" {
		t.Fatal("unexpected replay", ev)
	}
	next.stop(t)
}

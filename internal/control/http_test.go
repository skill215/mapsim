// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: HTTP acceptance, concurrent retries, responder revisions and event history tests.
// SPDX-AI-Date: 2026-12-17

package control_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapsim/internal/control"
	"github.com/skill215/mapsim/internal/sim"
)

const (
	root    = "/sim/v1"
	ops     = root + "/operations"
	rules   = root + "/nodes/hlr-a/rules"
	events  = root + "/events"
	request = `{"correlationId":"case-01","source":"gmsc-a","target":"hlr-a","procedure":"sri-sm","subscriber":"sub-a","timeoutMs":3000}`
	success = `{"id":"known","match":{"procedure":"sri-sm","subscriber":"sub-a"},"action":{"kind":"result","fixture":"route-a"}}`
	unknown = `{"id":"other","match":{"procedure":"sri-sm"},"action":{"kind":"map_error","error":"unknownSubscriber"}}`
	silent  = `{"id":"silent","match":{"procedure":"sri-sm"},"action":{"kind":"silence"}}`
)

func policy(items ...string) string { return `{"rules":[` + strings.Join(items, ",") + `]}` }

func setup(t *testing.T, configure func(*sim.Profile)) (http.Handler, *sim.Engine) {
	t.Helper()
	p, err := sim.DefaultProfile()
	if err != nil {
		t.Fatal(err)
	}
	if configure != nil {
		configure(&p)
	}
	e, err := sim.NewEngine(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		e.Shutdown(ctx)
	})
	return control.New(e), e
}

func send(h http.Handler, method, path, body, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		header := "Idempotency-Key"
		if method == "PUT" {
			header = "If-Match"
		}
		r.Header.Set(header, key)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func check(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status || w.Header().Get("Content-Type") != "application/json" || !json.Valid(w.Body.Bytes()) {
		t.Fatalf("HTTP %d %s, want %d JSON", w.Code, w.Body, status)
	}
	for _, private := range []string{"99900001234", "99900001235", "99900002", "99900003", "001010000000042", "private-key"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatal("unredacted response")
		}
	}
	if status >= 400 {
		var body struct{ Code, Message string }
		read(t, w, &body)
		if body.Code == "" || body.Message == "" {
			t.Fatal("missing stable error")
		}
	}
}

func read(t *testing.T, w *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
		t.Fatal(err)
	}
}

func getOp(t *testing.T, h http.Handler, path string) sim.Operation {
	t.Helper()
	w := send(h, "GET", path, "", "")
	check(t, w, 200)
	var op sim.Operation
	read(t, w, &op)
	return op
}

func submit(t *testing.T, h http.Handler, key, body string) string {
	t.Helper()
	w := send(h, "POST", ops, body, key)
	check(t, w, 202)
	var op sim.Operation
	read(t, w, &op)
	path := w.Header().Get("Location")
	if op.ID == "" || op.State != "queued" || op.CorrelationID != "case-01" || path != ops+"/"+op.ID {
		t.Fatalf("bad acceptance %s %+v", path, op)
	}
	return path
}

func page(t *testing.T, h http.Handler, query string) sim.Page {
	t.Helper()
	w := send(h, "GET", events+query, "", "")
	check(t, w, 200)
	var p sim.Page
	read(t, w, &p)
	if p.Next == "" || p.Events == nil {
		t.Fatalf("bad page %s", w.Body)
	}
	return p
}

func TestRoutingWorkflow(t *testing.T) {
	exampleRules, err := os.ReadFile("../../examples/hlr-rules.json")
	if err != nil {
		t.Fatal(err)
	}
	exampleQuery, err := os.ReadFile("../../examples/sri-sm.json")
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		h, _ := setup(t, nil)
		w := send(h, "GET", root+"/links", "", "")
		check(t, w, 200)
		var links struct{ Links []sim.LinkStatus }
		read(t, w, &links)
		if len(links.Links) != 1 || !links.Links[0].Ready || links.Links[0].Kind != "memory" {
			t.Fatalf("links %+v", links)
		}
		check(t, send(h, "PUT", rules, string(exampleRules), ""), 200)
		path := submit(t, h, "private-key", string(exampleQuery))
		synctest.Wait()
		op := getOp(t, h, path)
		if op.State != "completed" || op.Outcome != "result" || op.Result == nil || op.Result.ServingNode != "msc-a" || op.Result.RouteRef == "" {
			t.Fatalf("result %+v", op)
		}
		// JSON member order and whitespace do not change the idempotency key.
		retry := `{ "timeoutMs": 3000, "subscriber":"sub-a","source":"gmsc-a","procedure":"sri-sm","target":"hlr-a","correlationId":"case-01" }`
		if path != submit(t, h, "private-key", retry) {
			t.Fatal("retry created another operation")
		}
		other := strings.Replace(request, "sub-a", "sub-b", 1)
		check(t, send(h, "POST", ops, other, "private-key"), 409)
		path2 := submit(t, h, "other", other)
		synctest.Wait()
		failed := getOp(t, h, path2)
		if failed.State != "completed" || failed.Outcome != "map_error" || failed.MapError != "unknownSubscriber" || failed.Result != nil {
			t.Fatalf("error %+v", failed)
		}
		p := page(t, h, "?limit=2")
		if len(p.Events) != 2 || p.Events[0].Kind != "invoke" || p.Events[1].RuleID != "known" || p.Events[1].RuleRevision != 2 ||
			p.Events[1].InboundID == "" || p.Events[1].InboundID == op.ID || p.Events[1].Direction != "inbound" {
			t.Fatalf("first events %+v", p)
		}
		p = page(t, h, "?after="+p.Next)
		if len(p.Events) != 4 || p.Events[0].Outcome != "result" || p.Events[3].Outcome != "map_error" {
			t.Fatalf("remaining events %+v", p)
		}
		if len(page(t, h, "?after="+p.Next).Events) != 0 {
			t.Fatal("replayed events")
		}
	})
}

func TestConcurrentIdempotency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _ := setup(t, func(p *sim.Profile) { p.Limits.Pending = 1 })
		check(t, send(h, "PUT", rules, policy(silent), ""), 200)
		var wg sync.WaitGroup
		responses := make(chan *httptest.ResponseRecorder, 32)
		for range cap(responses) {
			wg.Go(func() { responses <- send(h, "POST", ops, request, "same") })
		}
		wg.Wait()
		close(responses)
		var path string
		for w := range responses {
			check(t, w, 202)
			location := w.Header().Get("Location")
			if location == "" || path != "" && location != path {
				t.Fatal("inconsistent admission")
			}
			path = location
		}
		check(t, send(h, "POST", ops, request, "new"), 429)
		synctest.Wait()
		p := page(t, h, "")
		if len(p.Events) != 2 || p.Events[0].Kind != "invoke" || p.Events[1].Kind != "silence" {
			t.Fatalf("wrong invocation count %+v", p)
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if op := getOp(t, h, path); op.Outcome != "timeout" {
			t.Fatalf("outcome %+v", op)
		}
		check(t, send(h, "PUT", rules, policy(), ""), 200)
		path = submit(t, h, "new", request)
		synctest.Wait()
		if op := getOp(t, h, path); op.Outcome != "abort" || op.Reason != "unmatched" {
			t.Fatalf("unmatched %+v", op)
		}
		p = page(t, h, "?after="+p.Next)
		if len(p.Events) != 4 || p.Events[2].Kind != "unmatched" {
			t.Fatalf("missing abort evidence %+v", p)
		}
	})
}

func TestConcurrentDialogs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _ := setup(t, nil)
		delayed := strings.Replace(success, `"fixture"`, `"delayMs":100,"fixture"`, 1)
		check(t, send(h, "PUT", rules, policy(delayed, unknown), ""), 200)
		var responses [32]*httptest.ResponseRecorder
		var wg sync.WaitGroup
		for i := range responses {
			wg.Go(func() {
				id := fmt.Sprintf("case-%d", i)
				body := strings.Replace(request, "case-01", id, 1)
				if i%2 == 1 {
					body = strings.Replace(body, "sub-a", "sub-b", 1)
				}
				responses[i] = send(h, "POST", ops, body, id)
			})
		}
		wg.Wait()
		synctest.Wait()
		for i, w := range responses {
			check(t, w, 202)
			op := getOp(t, h, w.Header().Get("Location"))
			if op.CorrelationID != fmt.Sprintf("case-%d", i) ||
				i%2 == 0 && op.State != "pending" || i%2 == 1 && op.MapError != "unknownSubscriber" {
				t.Fatalf("unexpected operation %d: %+v", i, op)
			}
		}
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		for i, w := range responses {
			op := getOp(t, h, w.Header().Get("Location"))
			if op.State != "completed" || i%2 == 0 && op.Outcome != "result" || i%2 == 1 && op.Outcome != "map_error" {
				t.Fatalf("unexpected completion %d: %+v", i, op)
			}
		}
		if got := len(page(t, h, "?limit=100").Events); got != 3*len(responses) {
			t.Fatalf("unexpected event count %d", got)
		}
	})
}

func TestConcurrentRuleWriters(t *testing.T) {
	h, _ := setup(t, nil)
	tag := send(h, "GET", rules, "", "").Header().Get("ETag")
	var wg sync.WaitGroup
	responses := make(chan *httptest.ResponseRecorder, 2)
	for _, rule := range []string{success, silent} {
		wg.Go(func() { responses <- send(h, "PUT", rules, policy(rule), tag) })
	}
	wg.Wait()
	first, second := <-responses, <-responses
	if first.Code != 200 {
		first, second = second, first
	}
	check(t, first, 200)
	check(t, second, 412)
	if current := send(h, "GET", rules, "", ""); current.Header().Get("ETag") != first.Header().Get("ETag") {
		t.Fatal("winning write was overwritten")
	}
}

func TestRuleReplacementDuringDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _ := setup(t, nil)
		initial := send(h, "GET", rules, "", "")
		check(t, initial, 200)
		tag := initial.Header().Get("ETag")
		delayed := strings.Replace(success, `"fixture"`, `"delayMs":200,"fixture"`, 1)
		put := send(h, "PUT", rules, policy(delayed, unknown), tag)
		check(t, put, 200)
		next := put.Header().Get("ETag")
		if tag == "" || next == tag || next == "" {
			t.Fatal("stale tag")
		}
		old := submit(t, h, "old", request)
		check(t, send(h, "PUT", rules, policy(unknown), tag), 412)
		check(t, send(h, "PUT", rules, policy(success, success), next), 422)
		unchanged := send(h, "GET", rules, "", "")
		check(t, unchanged, 200)
		if unchanged.Header().Get("ETag") != next || !strings.Contains(unchanged.Body.String(), "delayMs") {
			t.Fatal("failed write changed policy")
		}
		check(t, send(h, "PUT", rules, policy(unknown), next), 200)
		current := submit(t, h, "current", request)
		synctest.Wait()
		time.Sleep(199 * time.Millisecond)
		synctest.Wait()
		if getOp(t, h, old).State != "pending" || getOp(t, h, current).Outcome != "map_error" {
			t.Fatal("delay or snapshot violated")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if getOp(t, h, old).Outcome != "result" {
			t.Fatal("in-flight decision changed")
		}
		p := page(t, h, "")
		kinds(t, h, old, "invoke,result,completed")
		kinds(t, h, current, "invoke,map_error,completed")
		for _, v := range p.Events {
			if v.Kind != "invoke" && v.RuleRevision != map[string]uint64{old: 2, current: 3}[ops+"/"+v.OperationID] {
				t.Fatalf("wrong revision %+v", v)
			}
		}
	})
}

func TestCursorAndResultEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _ := setup(t, func(p *sim.Profile) { p.Limits.Results = 1; p.Limits.Events = 3 })
		check(t, send(h, "PUT", rules, policy(success), ""), 200)
		start := page(t, h, "").Next
		first := submit(t, h, "first", request)
		synctest.Wait()
		original := getOp(t, h, first)
		if original.Result == nil || original.Result.RouteRef == "" {
			t.Fatal("expected a retained reference")
		}
		cursor := page(t, h, "?after="+start).Next
		submit(t, h, "second", request)
		synctest.Wait()
		check(t, send(h, "GET", first, "", ""), 404)
		check(t, send(h, "GET", events+"?after="+start, "", ""), 410)
		if got := page(t, h, "?after="+cursor); len(got.Events) != 3 {
			t.Fatal("lost available events")
		}
		again := submit(t, h, "first", request)
		if first == again {
			t.Fatal("evicted key survived")
		}
		synctest.Wait()
		if result := getOp(t, h, again).Result; result == nil || result.RouteRef == original.Result.RouteRef {
			t.Fatal("evicted route reference was reused")
		}
		other, _ := setup(t, nil)
		check(t, send(other, "GET", events+"?after="+cursor, "", ""), 410)
	})
}

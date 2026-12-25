// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: HTTP preconditions, concurrent admission and bounded command reconciliation.
// SPDX-AI-Date: 2026-12-20

package control_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapsim/internal/sim"
)

const (
	discovery     = root + "/capabilities"
	preflightPath = root + "/preflight"
	guarded       = root + "/commands/submit"
	reconcile     = root + "/commands/resolve"
)

func taBody(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func expected(t *testing.T, h http.Handler) sim.Preflight {
	t.Helper()
	w := send(h, "GET", discovery, "", "")
	check(t, w, 200)
	var c sim.Capabilities
	read(t, w, &c)
	if c.Contract != "mapsim.ta.v1" || c.BootID == "" || len(c.BuildID) != 64 || len(c.ProfileDigest) != 64 ||
		c.Cursor != page(t, h, "").Next || len(c.Bindings) != 2 || !c.Ready || strings.Contains(w.Body.String(), "sub-a") {
		t.Fatal("bad capabilities")
	}
	return sim.Preflight{Expected: c.Baseline, Require: sim.Requirement{BindingID: "gmsc-a", Role: "smsc", Direction: "outbound", Procedure: "sri-sm"}}
}

func guardFor(t *testing.T, h http.Handler, p sim.Preflight) string {
	t.Helper()
	w := send(h, "POST", preflightPath, taBody(t, p), "")
	check(t, w, 200)
	tag := w.Header().Get("ETag")
	if tag == "" {
		t.Fatal("no guard")
	}
	return tag
}

func guardedPost(h http.Handler, key string, tags ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", guarded, strings.NewReader(request))
	r.Header.Set("Idempotency-Key", key)
	for _, tag := range tags {
		r.Header.Add("If-Match", tag)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestAutomationPreflight(t *testing.T) {
	h, _ := setup(t, nil)
	p := expected(t, h)
	tag := guardFor(t, h, p)
	for _, mutate := range []func(*sim.Preflight){
		func(p *sim.Preflight) { p.Expected.Contract = "mapsim.ta.v2" },
		func(p *sim.Preflight) { p.Expected.BootID = "different" },
		func(p *sim.Preflight) { p.Expected.BuildID = "other" },
		func(p *sim.Preflight) { p.Expected.ProfileDigest = "other" },
		func(p *sim.Preflight) { p.Expected.BindingsDigest = "" },
		func(p *sim.Preflight) { p.Expected.BindingsDigest = "other" },
		func(p *sim.Preflight) { p.Expected.Generation++ },
		func(p *sim.Preflight) { p.Expected.Cursor = "" },
		func(p *sim.Preflight) { p.Require.Role = "msc" },
		func(p *sim.Preflight) { p.Require.Procedure = "mt-forward-sm" },
		func(p *sim.Preflight) { p.Require.Direction = "inbound" },
		func(p *sim.Preflight) { p.Require.BindingID = "missing" },
	} {
		copy := expected(t, h)
		mutate(&copy)
		check(t, send(h, "POST", preflightPath, taBody(t, copy), ""), 412)
	}
	inbound := p
	inbound.Require = sim.Requirement{BindingID: "hlr-a", Role: "hlr", Direction: "inbound", Procedure: "sri-sm"}
	check(t, guardedPost(h, "key", guardFor(t, h, inbound)), 412)
	check(t, guardedPost(h, "key"), 428)
	check(t, guardedPost(h, "key", tag, tag), 428)
	check(t, guardedPost(h, "key", "*"), 412)
	check(t, send(h, "POST", reconcile, "{}", ""), 400)
	check(t, send(h, "POST", reconcile, "{}", "key"), 422)
	check(t, send(h, "GET", preflightPath, "", ""), 405)
	check(t, send(h, "POST", discovery, "{}", ""), 405)
	check(t, send(h, "PUT", rules, policy(success), ""), 200)
	check(t, guardedPost(h, "key", tag), 412)
	check(t, send(h, "POST", preflightPath, taBody(t, p), ""), 412)
	p.Expected.Cursor = p.Expected.BootID + ".1000"
	check(t, send(h, "POST", preflightPath, taBody(t, p), ""), 400)
	if len(page(t, h, "").Events) != 0 {
		t.Fatal("precondition failure sent an invoke")
	}
}

func TestAutomationOneAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _ := setup(t, nil)
		check(t, send(h, "PUT", rules, policy(success), ""), 200)
		p := expected(t, h)
		tag := guardFor(t, h, p)
		codes := make(chan int, 2)
		for _, key := range []string{"first", "second"} {
			go func() { codes <- guardedPost(h, key, tag).Code }()
		}
		synctest.Wait()
		a, b := <-codes, <-codes
		if min(a, b) != 202 || max(a, b) != 412 || len(page(t, h, "").Events) != 3 {
			t.Fatal("admission not serialized", a, b)
		}
		check(t, send(h, "POST", preflightPath, taBody(t, p), ""), 412)
	})
}

func TestAutomationResolve(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		makeHandler := func() http.Handler {
			h, _ := setup(t, func(p *sim.Profile) { p.Limits.Results = 1; p.Limits.Events = 3 })
			check(t, send(h, "PUT", rules, policy(silent), ""), 200)
			return h
		}
		h := makeHandler()
		p := expected(t, h)
		var q sim.Request
		if err := json.Unmarshal([]byte(request), &q); err != nil {
			t.Fatal(err)
		}
		original := sim.Resolution{Contract: p.Expected.Contract, BootID: p.Expected.BootID, RequestDigest: q.Digest()}
		lookup := func(h http.Handler, r sim.Resolution, code int) *httptest.ResponseRecorder {
			w := send(h, "POST", reconcile, taBody(t, r), "private-key")
			check(t, w, code)
			if code == 410 && !strings.Contains(w.Body.String(), "command_uncertain") {
				t.Fatal("uncertainty lost")
			}
			return w
		}
		lookup(h, original, 410)
		receipt := guardedPost(h, "private-key", guardFor(t, h, p))
		check(t, receipt, 202)
		synctest.Wait()
		for _, state := range []string{"pending", "completed"} {
			resolved := lookup(h, original, 200)
			if receipt.Body.String() != resolved.Body.String() || resolved.Header().Get("Location") != receipt.Header().Get("Location") ||
				getOp(t, h, resolved.Header().Get("Location")).State != state {
				t.Fatal("wrong receipt or state")
			}
			if state == "pending" {
				time.Sleep(3 * time.Second)
				synctest.Wait()
			}
		}
		bad := original
		bad.RequestDigest = strings.Repeat("0", 64)
		lookup(h, bad, 409)
		bad.RequestDigest = "invalid"
		lookup(h, bad, 422)
		bad = original
		bad.Contract = "future"
		lookup(h, bad, 422)
		if len(page(t, h, "").Events) != 3 {
			t.Fatal("resolution generated traffic")
		}
		submit(t, h, "other", request)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		check(t, send(h, "POST", preflightPath, taBody(t, p), ""), 410)
		lookup(h, original, 410)
		other := makeHandler()
		fresh := expected(t, other)
		if fresh.Expected.BootID == p.Expected.BootID || fresh.Expected.BuildID != p.Expected.BuildID || fresh.Expected.ProfileDigest != p.Expected.ProfileDigest {
			t.Fatal("wrong restart scope")
		}
		submit(t, other, "private-key", request)
		lookup(other, original, 410)
		check(t, send(other, "POST", preflightPath, taBody(t, p), ""), 410)
		time.Sleep(3 * time.Second)
		synctest.Wait()
	})
}

// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Invalid requests, capability checks, redaction and shutdown behavior.
// SPDX-AI-Date: 2026-12-16

package control_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapsim/internal/sim"
)

func TestInputErrors(t *testing.T) {
	h, _ := setup(t, nil)
	for _, tc := range []struct {
		method, path, body, key string
		status                  int
	}{
		{"GET", ops, "", "", 405},
		{"POST", ops, request, "", 400},
		{"POST", ops, request, strings.Repeat("k", 129), 400},
		{"POST", ops, request + "{}", "a", 400},
		{"POST", ops, strings.Repeat("x", 65537), "a", 413},
		{"POST", ops, `{"msisdn":"99900001234"}`, "a", 400},
		{"POST", ops, `{"source":"a","Source":"b"}`, "a", 400},
		{"POST", ops, `{"subscriber":null}`, "a", 400},
		{"POST", ops, strings.Replace(request, "sub-a", "99900001234", 1), "a", 404},
		{"POST", ops, strings.Replace(request, "case-01", "case-001010000000042", 1), "a", 422},
		{"POST", ops, strings.Replace(request, "gmsc-a", "hlr-a", 1), "a", 422},
		{"POST", ops, strings.Replace(request, "sri-sm", "ready-for-sm", 1), "a", 422},
		{"POST", ops, strings.Replace(request, "3000", "0", 1), "a", 422},
		{"POST", ops, strings.Replace(request, "3000", "60001", 1), "a", 422},
		{"GET", ops + "/99900001234", "", "", 404},
		{"GET", root + "/nodes/other/rules", "", "", 404},
		{"GET", events + "?limit=101", "", "", 400},
		{"GET", events + "?after=bad", "", "", 400},
		{"GET", events + "?limit=1&limit=2", "", "", 400},
		{"GET", root + "/missing", "", "", 404},
		{"PUT", rules, `{}`, "", 422},
		{"PUT", rules, `{"rules":null}`, "", 400},
		{"PUT", rules, policy(strings.Replace(success, "known", "case-99900001234", 1)), "", 422},
		{"PUT", rules, policy(strings.Replace(success, "sub-a", "sub-b", 1)), "", 422},
		{"PUT", rules, policy(strings.Replace(success, "route-a", "missing", 1)), "", 422},
		{"PUT", rules, policy(strings.Replace(unknown, "unknownSubscriber", "otherError", 1)), "", 422},
		{"PUT", rules, policy(strings.Replace(silent, `"silence"`, `"silence","delayMs":5`, 1)), "", 422},
		{"PUT", rules, policy(strings.Replace(success, `"fixture"`, `"delayMs":-1,"fixture"`, 1)), "", 422},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			check(t, send(h, tc.method, tc.path, tc.body, tc.key), tc.status)
		})
	}
	r := httptest.NewRequest("POST", ops, strings.NewReader(request))
	r.Header.Set("Content-Type", "text/plain")
	r.Header.Set("Idempotency-Key", "a")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	check(t, w, 415)
	if len(page(t, h, "").Events) != 0 {
		t.Fatal("invalid request emitted an event")
	}
}

func TestDisabledErrorAndRuleLimit(t *testing.T) {
	h, _ := setup(t, func(p *sim.Profile) {
		p.AllowedErrors = nil
		p.Limits.Rules = 1
	})
	check(t, send(h, "PUT", rules, policy(unknown), ""), 422)
	check(t, send(h, "PUT", rules, policy(success, silent), ""), 422)
	check(t, send(h, "PUT", rules, policy(success), ""), 200)
}

func TestDelayedErrorOutlivesHTTPClient(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _ := setup(t, nil)
		slow := strings.Replace(unknown, `"error"`, `"delayMs":250,"error"`, 1)
		check(t, send(h, "PUT", rules, policy(slow), ""), 200)
		ctx, cancel := context.WithCancel(context.Background())
		r := httptest.NewRequestWithContext(ctx, "POST", ops, strings.NewReader(request))
		r.Header.Set("Idempotency-Key", "disconnected")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		cancel()
		check(t, w, 202)
		old := w.Header().Get("Location")
		short := submit(t, h, "short", strings.Replace(request, "3000", "50", 1))
		time.Sleep(50 * time.Millisecond)
		synctest.Wait()
		if getOp(t, h, short).Outcome != "timeout" || getOp(t, h, old).State != "pending" {
			t.Fatal("incorrect deadline")
		}
		time.Sleep(200 * time.Millisecond)
		synctest.Wait()
		if getOp(t, h, old).MapError != "unknownSubscriber" || len(page(t, h, "").Events) != 6 {
			t.Fatal("unexpected completion")
		}
	})
}

func TestShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, e := setup(t, nil)
		slow := strings.Replace(success, `"fixture"`, `"delayMs":100,"fixture"`, 1)
		check(t, send(h, "PUT", rules, policy(slow, silent), ""), 200)
		fast := submit(t, h, "fast", request)
		stuck := submit(t, h, "stuck", strings.Replace(request, "sub-a", "sub-b", 1))
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		go e.Shutdown(ctx)
		synctest.Wait()
		check(t, send(h, "POST", ops, request, "late"), 503)
		check(t, send(h, "PUT", rules, policy(unknown), ""), 503)
		if l := e.Link(); l.Ready || l.BlockingLayer != "engine" {
			t.Fatalf("link %+v", l)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if getOp(t, h, fast).Outcome != "result" || getOp(t, h, stuck).Outcome != "transport_error" {
			t.Fatal("incorrect drain")
		}
	})
}

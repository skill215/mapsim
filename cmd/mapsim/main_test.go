// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Loopback listener, startup restrictions and graceful HTTP server shutdown tests.
// SPDX-AI-Date: 2026-12-17

package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapsim/internal/sim"
)

func TestStartup(t *testing.T) {
	for _, addr := range []string{":8080", "0.0.0.0:8080", "[::]:0", "localhost:8080", "192.0.2.10:0"} {
		if err := run(t.Context(), addr, "", "", false); err == nil {
			t.Fatalf("accepted %s", addr)
		}
	}
	for _, tc := range []struct {
		path  string
		optIn bool
	}{{"", true}, {"../../examples/sigtran-gmsc.json", false}, {"missing.json", true}} {
		if err := run(t.Context(), "127.0.0.1:0", "", tc.path, tc.optIn); err == nil {
			t.Fatal("incomplete SIGTRAN activation")
		}
	}
	if _, err := loadProfile("missing.json"); err == nil {
		t.Fatal("missing file accepted")
	}
	if _, err := loadProfile("../../internal/sim/default.json"); err != nil {
		t.Fatal(err)
	}
}

func TestLoopbackService(t *testing.T) {
	p, err := loadProfile("")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := sim.NewEngine(p)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, l, engine) }()
	client := &http.Client{Timeout: 3 * time.Second}
	res, err := client.Get("http://" + l.Addr().String() + "/sim/v1/links")
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || res.StatusCode != 200 || !strings.Contains(string(data), `"ready":true`) {
		t.Fatalf("link status %s, %v", data, err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil || engine.Link().Ready {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("shutdown timed out")
	}
}

func TestSharedShutdownBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, err := sim.DefaultProfile()
		if err != nil {
			t.Fatal(err)
		}
		engine, err := sim.NewEngine(p)
		if err != nil {
			t.Fatal(err)
		}
		rules := []sim.Rule{{ID: "hold", Match: sim.Match{Procedure: "sri-sm"}, Action: sim.Action{Kind: "silence"}}}
		if _, _, err = engine.ReplaceRules(p.HLR, "", rules); err != nil {
			t.Fatal(err)
		}
		q := sim.Request{CorrelationID: "drain", Source: p.GMSC, Target: p.HLR, Procedure: "sri-sm", Subscriber: "sub-a", TimeoutMS: 60000}
		receipt, err := engine.Submit("first", q)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		srv := new(http.Server)
		stopped := make(chan error, 1)
		srv.RegisterOnShutdown(func() { _, err := engine.Submit("late", q); stopped <- err })
		at := time.Now()
		if err := shutdown(srv, engine); err != nil {
			t.Fatal(err)
		}
		if <-stopped != sim.ErrInactive || time.Since(at) != 5*time.Second {
			t.Fatal("incorrect admission gate or drain budget")
		}
		op, err := engine.Operation(receipt.ID)
		if err != nil || op.Outcome != "transport_error" {
			t.Fatal("missing final transport outcome")
		}
	})
}

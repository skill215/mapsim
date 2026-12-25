// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Consumer-level SRI-SM exchange, independent generation checks and transaction lifetime.
// SPDX-AI-Date: 2026-12-17

package sim

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapkit"
)

func TestOfflineSRISM(t *testing.T) {
	p, err := DefaultProfile()
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		link, err := connect(p)
		if err != nil {
			t.Fatal(err)
		}
		defer link.Close()
		q := p.request("sub-a")
		type request struct {
			info mapkit.CallInfo
			done <-chan mapkit.SRISMOutcome
			h    *mapkit.SRISMInbound
		}
		var calls [3]request
		for i := range calls {
			f, d, err := link.Start(t.Context(), q)
			if err != nil || !f.BeginEnqueued || f.Procedure != mapkit.GatewayV3SRISM {
				t.Fatalf("invalid admission %v", err)
			}
			v, err := link.Receive(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			h := v.(*mapkit.SRISMInbound)
			if inbound(h.Info()) != outbound(f) || h.Request() != q || f.TransactionID[0] != 0 {
				t.Fatal("lost identity")
			}
			calls[i] = request{f, d, h}
		}
		if calls[0].info.TransactionID == calls[1].info.TransactionID {
			t.Fatal("reused OTID")
		}
		if err := calls[2].h.Ignore(); err != nil {
			t.Fatal(err)
		}
		if err := calls[1].h.ReturnError(t.Context(), mapkit.UnknownSubscriber{}); err != nil {
			t.Fatal(err)
		}
		r := p.Routes["route-a"]
		reply := mapkit.SRISMResult{IMSI: r.IMSI, NetworkNodeNumber: r.NetworkNodeNumber}
		if err := calls[0].h.Respond(t.Context(), reply); err != nil {
			t.Fatal(err)
		}
		if out := <-calls[0].done; out.Reply != reply || out.Err != nil {
			t.Fatal("bad result")
		}
		if out := <-calls[1].done; out.Reply != (mapkit.UnknownSubscriber{}) || out.Err != nil {
			t.Fatal("bad MAP error")
		}
		time.Sleep(time.Minute)
		if out := <-calls[2].done; out.Err != mapkit.ErrTimeout {
			t.Fatal("bad silence")
		}
		for _, c := range calls {
			if _, ok := <-c.done; ok {
				t.Fatal("duplicate outcome")
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, done, err := link.Start(ctx, mapkit.SRISMRequest{}); err != context.Canceled || done != nil {
			t.Fatal("accepted canceled call")
		}
	})
}

// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Independent application roles over public Memory peers without sockets.
// SPDX-AI-Date: 2026-12-17

package sim

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skill215/mapkit"
)

func sriRequest(p Profile) Request {
	return Request{Source: p.GMSC, Target: p.HLR, Subscriber: "sub-a", Procedure: procedure, CorrelationID: "net-case", TimeoutMS: 10000}
}

func goodRule(ms int) Rule {
	return Rule{ID: "success", Match: Match{Procedure: procedure, Subscriber: "sub-a"}, Action: Action{Kind: "result", Fixture: "route-a", DelayMS: ms}}
}

func requireProfile(t *testing.T) Profile {
	t.Helper()
	p, err := DefaultProfile()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRemoteAuthorization(t *testing.T) {
	p := requireProfile(t)
	r := p.Routes["route-a"]
	if _, ok := p.resolveRemote("sub-b", r.result()); ok {
		t.Fatal("wrong subscriber")
	}
	bad := r.result()
	bad.Indicator = mapkit.SMSF3GPPNode
	if _, ok := p.resolveRemote("sub-a", bad); ok {
		t.Fatal("unexpected routing form")
	}
	r.ServingNode = "msc-b"
	p.Routes["duplicate"] = r
	if _, ok := p.resolveRemote("sub-a", r.result()); ok {
		t.Fatal("ambiguous route")
	}
	if _, err := NewSIGTRANEngine(p, strings.NewReader(exampleEndpoint(t, "gmsc")), false); err == nil {
		t.Fatal("missing opt-in")
	}
}

// Exercise two separate engines on the same clock. Sharing a Memory
// transport here permits scheduling faults. This is not SCTP evidence.
func TestIndependentRoles(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := requireProfile(t)
		g, err := newNode(p, p.GMSC)
		if err != nil {
			t.Fatal(err)
		}
		defer g.Close()
		h, err := newNode(p, p.HLR)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		gp, hp, err := mapkit.ConnectMemory(g, h, 4)
		if err != nil {
			t.Fatal(err)
		}
		end := func(n *mapkit.Node, peer *mapkit.Peer, local string) *Engine {
			state := func() NetworkStatus {
				return NetworkStatus{Generation: peer.DiscardStats().Generation, Route: true, Ready: true}
			}
			b := Binding{Receive: n.Receive, Close: n.Close, Start: func(ctx context.Context, q mapkit.SRISMRequest) (mapkit.CallInfo, <-chan mapkit.SRISMOutcome, error) {
				return startCall(ctx, peer, q)
			}}
			return startEngine(p, b, &networkSide{local: local, status: state})
		}
		client, server := end(g, gp, p.GMSC), end(h, hp, p.HLR)
		stop, cancel := context.WithCancel(context.Background())
		cancel()
		defer client.Shutdown(stop)
		defer server.Shutdown(stop)
		q := sriRequest(p)
		if _, err := server.Submit("bad", q); err != ErrInvalid {
			t.Fatal("HLR originated query")
		}
		if _, _, err := client.ReplaceRules(p.HLR, "", []Rule{}); err != ErrNotFound {
			t.Fatal("remote rules changed")
		}
		if _, _, err := server.ReplaceRules(p.HLR, "", []Rule{goodRule(6000)}); err != nil {
			t.Fatal(err)
		}
		first, err := client.Submit("first", q)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if _, _, err := server.ReplaceRules(p.HLR, "", []Rule{}); err != nil {
			t.Fatal(err)
		}
		q.TimeoutMS = 1
		second, err := client.Submit("second", q)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if op, _ := client.Operation(second.ID); op.Outcome != "timeout" {
			t.Fatal("remote miss canceled local caller", op)
		}
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if op, _ := client.Operation(first.ID); op.Outcome != "result" || op.Result == nil || op.Result.RouteRef == "" {
			t.Fatal("original rule lost", op)
		}
		inbound, _ := server.Events("", 10)
		outbound, _ := client.Events("", 10)
		if len(inbound.Events) != 2 || len(outbound.Events) != 4 || inbound.Events[0].RuleRevision != 2 || inbound.Events[1].Kind != "unmatched" || inbound.Events[1].RuleRevision != 3 {
			t.Fatal("local history", inbound, outbound)
		}
		for _, v := range inbound.Events {
			if v.OperationID != "" || v.CorrelationID != "" || v.InboundID == "" || v.Generation == 0 {
				t.Fatal("local evidence mixed", v)
			}
		}
		if _, _, err := server.ReplaceRules(p.HLR, "", []Rule{goodRule(5000)}); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Submit("third", sriRequest(p)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		drain, cancelDrain := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancelDrain()
		server.Shutdown(drain)
		synctest.Wait()
		if client.pending != 0 || server.pending != 0 || len(client.live) != 0 || g.Stats().Dialogues != 0 || h.Stats().Inbound != 0 {
			t.Fatal("incomplete drain")
		}
		if server.Reopen(p.Link) != ErrInactive {
			t.Fatal("reopened while draining")
		}
	})
}

// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: One fixed synthetic SRI-SM exchange on the second isolated VM using public codecs.
// SPDX-AI-Date: 2026-12-25

//go:build linux && amd64 && d1init

package main

import (
	"bufio"
	"context"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	m3ua "github.com/gomaja/go-m3ua"
	"github.com/gomaja/go-m3ua/messages"
	"github.com/gomaja/go-m3ua/messages/params"
	"github.com/gomaja/go-sctp"
	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
	"github.com/skill215/mapkit/sigtran"
)

func peer() {
	input := bufio.NewScanner(os.Stdin)
	check(input.Scan() && strings.TrimSpace(input.Text()) == "begin", "peer start refused")
	addr := func(ip string) *sctp.Addr { return &sctp.Addr{IPs: []netip.Addr{netip.MustParseAddr(ip)}, Port: 2905} }
	cfg := sctp.Config{}
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	c, e := cfg.Dial(ctx, "sctp4", addr("10.97.0.2"), addr("10.97.0.1"))
	must(e)
	defer c.Close()
	must(c.SetDeadline(time.Now().Add(20 * time.Second)))
	recv := func(stream uint16) messages.M3UA {
		for {
			b, i, e := c.ReadMsg(65536)
			must(e)
			check(i.PPID == m3ua.M3UAPPID, "wrong PPID")
			m, e := messages.Parse(b)
			must(e)
			if _, ok := m.(*messages.Notify); ok && i.Stream == 0 {
				continue
			}
			check(i.Stream == stream, "unexpected stream")
			return m
		}
	}
	send := func(stream uint16, b []byte) {
		n, e := c.SendMsg(b, sctp.SendOptions{Info: &sctp.SndInfo{Stream: stream, PPID: m3ua.M3UAPPID}})
		must(e)
		check(n == len(b), "short message")
	}
	ack := func(m messages.M3UA) { b, e := messages.MarshalBinary(m); must(e); send(0, b) }
	_, ok := recv(0).(*messages.AspUp)
	check(ok, "ASPUP expected")
	ack(messages.NewAspUpAck(nil, nil))
	a, ok := recv(0).(*messages.AspActive)
	check(ok && a.RoutingContext != nil && slices.Equal(a.RoutingContext.RoutingContexts(), []uint32{0}) && a.TrafficModeType != nil && a.TrafficModeType.TrafficModeType() == params.TrafficModeLoadshare, "wrong activation")
	ack(messages.NewAspActiveAck(params.NewTrafficModeType(params.TrafficModeLoadshare), params.NewRoutingContext(0), nil))
	party := func(ssn uint8, digits string) sigtran.Address {
		return sigtran.Address{SSN: ssn, RouteOnGT: true, GlobalTitle: mapkit.Some(sigtran.GlobalTitle{Digits: digits, NumberingPlan: 1, NatureOfAddress: 4})}
	}
	start := time.Now()
	q := codec.SRISMBegin{OTID: codec.TransactionID("d1"), InvokeID: 1, Request: codec.SRISMRequest{MSISDN: "99900001234", ServiceCentreAddress: "99900002", Priority: true}}
	payload, e := q.Marshal()
	must(e)
	scope := sigtran.Scope{NetworkAppearance: mapkit.Some(uint32(8))}
	src := party(8, "99910000")
	data, e := (sigtran.Data{Label: sigtran.Label{OPC: 11, DPC: 22, NI: 2}, Scope: scope, Message: sigtran.UDT{Called: party(6, "99910001"), Calling: src, Payload: payload}}).Marshal()
	must(e)
	send(1, data)
	reply, ok := recv(1).(*messages.Data)
	check(ok && reply.NetworkAppearance != nil && reply.NetworkAppearance.NetworkAppearance() == 8 && reply.RoutingContext != nil && slices.Equal(reply.RoutingContext.RoutingContexts(), []uint32{0}), "invalid response scope")
	raw, e := reply.MarshalBinary()
	must(e)
	scope.RoutingContext = mapkit.Some(uint32(0))
	route := sigtran.Route{Scope: scope, OPC: 22, DPC: 11, NI: 2, Called: src, Calling: party(6, "999100011")}
	udt, e := route.ParseUDT(raw)
	must(e)
	check(udt.ReturnOnError, "return option")
	env, e := codec.ParseEnvelope(udt.Payload)
	must(e)
	result, e := env.SRISMResponseWithProfile(mapkit.SRISMWithAbsentSubscriberSM)
	must(e)
	check(result.Kind == codec.End && result.Accept && result.DTID == q.OTID && result.InvokeID == q.InvokeID && result.Reply == (codec.SRISMResult{IMSI: "001010000000042", NetworkNodeNumber: "99900003"}), "wrong response")
	info("passed", object{"latencyMs": time.Since(start).Milliseconds(), "outcome": "result"})
	check(input.Scan() && strings.TrimSpace(input.Text()) == "stop", "peer end refused")
}

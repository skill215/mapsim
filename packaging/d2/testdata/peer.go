// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Isolated reverse-order SRI-SM, silence and association-loss fixture using public codecs.
// SPDX-AI-Date: 2026-12-25

//go:build linux && amd64 && d1init

package main

import (
	"slices"
	"strings"
	"time"

	"github.com/gomaja/go-m3ua/messages"
	"github.com/gomaja/go-m3ua/messages/params"
	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
	"github.com/skill215/mapkit/sigtran"
)

func peer() {
	input := peerInput()
	next := func(want string) {
		check(input.Scan() && strings.TrimSpace(input.Text()) == want, "unexpected fixture step")
	}
	next("begin")
	round(1, next)
	next("reconnect")
	round(2, next)
}
func round(generation int, next func(string)) {
	c := openPeer()
	defer c.close()
	recv := func(stream uint16) messages.M3UA {
		for {
			b, actual := c.read()
			m, e := messages.Parse(b)
			must(e)
			if _, ok := m.(*messages.Notify); ok && actual == 0 {
				continue
			}
			check(actual == stream, "unexpected stream")
			return m
		}
	}
	send := c.write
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
	q := codec.SRISMBegin{OTID: codec.TransactionID([]byte{22, byte(generation)}), InvokeID: 1, Request: codec.SRISMRequest{MSISDN: "99900001234", ServiceCentreAddress: "99900002", Priority: true}}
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
	info("linked", object{"generation": generation, "latencyMs": time.Since(start).Milliseconds(), "outcome": "result"})

	// One exact outgoing binding. Validate each request using the same
	// public profile as the independent IPSP conformance tests.
	route.Called, route.Calling = party(6, "99910000"), party(8, "999100014")
	query := func(stage, number string) codec.SRISMBegin {
		packet, valid := recv(1).(*messages.Data)
		check(valid && packet.NetworkAppearance != nil && packet.NetworkAppearance.NetworkAppearance() == 8 && packet.RoutingContext != nil && slices.Equal(packet.RoutingContext.RoutingContexts(), []uint32{0}), "wrong query scope")
		raw, err := packet.MarshalBinary()
		must(err)
		datagram, err := route.ParseUDT(raw)
		must(err)
		check(datagram.ReturnOnError, "missing return option")
		envelope, err := codec.ParseEnvelope(datagram.Payload)
		must(err)
		begin, err := envelope.SRISMBegin()
		must(err)
		check(begin.Request == (codec.SRISMRequest{MSISDN: number, ServiceCentreAddress: "99900002", Priority: true}), "unexpected query")
		info(stage, object{"generation": generation})
		return begin
	}
	respond := func(begin codec.SRISMBegin, reply mapkit.SRISMReply) {
		encoded, err := (codec.SRISMResponse{Kind: codec.End, Accept: true, DTID: begin.OTID, InvokeID: begin.InvokeID, Reply: reply}).Marshal()
		must(err)
		b, err := (sigtran.Data{Label: sigtran.Label{OPC: 11, DPC: 22, NI: 2}, Scope: sigtran.Scope{NetworkAppearance: mapkit.Some(uint32(8))},
			Message: sigtran.UDT{Called: party(8, "99910004"), Calling: party(6, "99910000"), Payload: encoded}}).Marshal()
		must(err)
		send(1, b)
	}
	success := mapkit.SRISMResult{IMSI: "001010000000042", NetworkNodeNumber: "99900003"}
	if generation == 1 {
		first := query("first", "99900001234")
		second := query("second", "99900001235")
		check(first.OTID != second.OTID, "two outstanding calls reused a transaction")
		next("respond")
		respond(second, mapkit.UnknownSubscriber{})
		respond(first, success)
		info("answered", object{"count": 2})
		query("silent", "99900001234")
		query("inflight", "99900001235")
		next("disconnect")
		c.abort()
		info("disconnected", object{"queries": 4})
		return
	}
	third := query("fresh", "99900001234")
	respond(third, success)
	info("answered", object{"count": 1})
	next("stop")
	info("complete", object{"queries": 1})
}

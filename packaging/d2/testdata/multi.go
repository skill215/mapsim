// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Test-only MAP peer, fixed synthetic messages and independent wire checks.
// SPDX-AI-Date: 2026-12-25

//go:build linux && amd64 && d1init

package main

import (
	"bufio"
	"bytes"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gomaja/go-m3ua/messages"
	"github.com/gomaja/go-m3ua/messages/params"
	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
	"github.com/skill215/mapkit/sigtran"
	"github.com/skill215/mapkit/sms"
)

const (
	imsi   = "001010000000042"
	msisdn = "99900001234"
	centre = "99900002"
	msc    = "99900003"
)

type wireMessage interface{ Marshal() ([]byte, error) }

func tpdu(fields sms.Fields, text string) sms.TPDU {
	fields.DCS = sms.GSM7
	parts, err := fields.EncodeText(text)
	must(err)
	check(len(parts) == 1, "expected one TPDU")
	return parts[0]
}

func wireBegin(name string, id codec.TransactionID) wireMessage {
	switch name {
	case "query":
		return codec.SRISMBegin{OTID: id, InvokeID: 1, Request: codec.SRISMRequest{MSISDN: msisdn, ServiceCentreAddress: centre, Priority: true}}
	case "deliver":
		q := mapkit.MTForwardSMRequest{TPDU: tpdu(sms.Fields{Direction: sms.MT, Address: sms.Address{TOA: 0xd0, Value: "Lab"},
			Timestamp: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}, "Synthetic MT")}
		q.SMRPDA.IMSI = mapkit.Some(imsi)
		q.SMRPOA.ServiceCentre = mapkit.Some(mapkit.Address{Digits: centre})
		return codec.ForwardSMBegin{OTID: id, InvokeID: 1, Request: q}
	case "submit":
		q := mapkit.MOForwardSMRequest{IMSI: imsi, TPDU: tpdu(sms.Fields{Direction: sms.MO, Reference: 7,
			Address: sms.Address{TOA: 0x91, Value: "99900001235"}}, "Synthetic MO")}
		q.SMRPDA.ServiceCentre = mapkit.Some(mapkit.Address{Digits: centre})
		q.SMRPOA.MSISDN = mapkit.Some(mapkit.Address{Digits: msisdn})
		return codec.ForwardSMBegin{OTID: id, InvokeID: 1, Request: q}
	case "lookup":
		return codec.SendIMSIBegin{OTID: id, InvokeID: 1, Request: mapkit.SendIMSIRequest{MSISDN: mapkit.Address{Digits: msisdn}}}
	case "report":
		return codec.ReportSMDeliveryStatusBegin{OTID: id, InvokeID: 1, Request: mapkit.ReportSMDeliveryStatusRequest{
			MSISDN: msisdn, ServiceCentreAddress: centre, DeliveryOutcome: mapkit.DeliveryAbsentSubscriber}}
	case "ready":
		return codec.ReadyForSMBegin{OTID: id, InvokeID: 1, Request: mapkit.ReadyForSMRequest{IMSI: imsi, AlertReason: mapkit.MSPresent}}
	case "alert":
		return codec.AlertServiceCentreBegin{OTID: id, InvokeID: 1, Request: mapkit.AlertServiceCentreRequest{MSISDN: msisdn, ServiceCentreAddress: centre}}
	}
	panic("unexpected request")
}

func answer(name string, id codec.TransactionID, negative bool) wireMessage {
	switch name {
	case "query":
		check(!negative, "unexpected lookup failure")
		return codec.SRISMResponse{Kind: codec.End, Accept: true, DTID: id, InvokeID: 1,
			Reply: codec.SRISMResult{IMSI: imsi, NetworkNodeNumber: msc}}
	case "deliver", "submit":
		v := codec.ForwardSMResponse{Kind: codec.End, Accept: true, DTID: id, InvokeID: 1, Procedure: mapkit.MTRelayV3,
			Reply: mapkit.ForwardSMResult{}}
		if name == "submit" {
			v.Procedure = mapkit.MORelayV3
		}
		if negative {
			v.Reply = mapkit.ForwardSMError{Code: mapkit.SystemFailure}
		}
		return v
	case "lookup":
		v := codec.SendIMSIEnd{DTID: id, InvokeID: 1, Reply: mapkit.SendIMSIResult{IMSI: imsi}}
		if negative {
			v.Reply = mapkit.SendIMSIUnknownSubscriber{}
		}
		return v
	case "report":
		v := codec.ReportSMDeliveryStatusResponse{Kind: codec.End, Accept: true, DTID: id, InvokeID: 1, Reply: mapkit.ReportSMDeliveryStatusResult{}}
		if negative {
			v.Reply = mapkit.ReportSMDeliveryStatusError{Code: mapkit.UnknownSubscriberCode}
		}
		return v
	case "ready":
		v := codec.ReadyForSMResponse{Kind: codec.End, Accept: true, DTID: id, InvokeID: 1, Reply: mapkit.ReadyForSMResult{}}
		if negative {
			v.Reply = mapkit.ReadyForSMError{Code: mapkit.UnknownSubscriberCode}
		}
		return v
	case "alert":
		v := codec.AlertServiceCentreResponse{Kind: codec.End, Accept: true, DTID: id, InvokeID: 1, Reply: mapkit.AlertServiceCentreResult{}}
		if negative {
			v.Reply = mapkit.AlertServiceCentreError{Code: mapkit.SystemFailure}
		}
		return v
	}
	panic("unexpected answer")
}

func peer() {
	input := peerInput()
	approval := param("mapsim.multi")
	outbound := approval == "61d249b305727cc37a230df7ca5aeeeca766b01a7adf313d59bf4d5928b8b770"
	check(outbound || approval == "52d639e735ad81042ecbdb9e5529ffc7e6207b8d5e1765cc6fa34c93968092da", "unexpected plan")
	for n := 1; n <= 2; n++ {
		check(input.Scan() && strings.TrimSpace(input.Text()) == "connect", "expected connect")
		if association(n, outbound, input) {
			return
		}
	}
	panic("too many restarts")
}

func association(n int, outbound bool, input *bufio.Scanner) bool {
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
	type path struct {
		index            int
		caller, receiver uint8
	}
	paths := map[string]path{
		"query": {1, 8, 6}, "deliver": {2, 8, 8}, "submit": {3, 8, 8}, "lookup": {4, 8, 6},
		"report": {5, 8, 6}, "ready": {6, 7, 6}, "alert": {7, 6, 8},
	}
	// Both directions are provisioned in advance. Never learn a route
	// from a packet, a command or a previous association.
	endpoints := func(name string) (sigtran.Address, sigtran.Address) {
		p, ok := paths[name]
		check(ok, "unknown binding")
		digits := fmt.Sprintf("99922%03d", p.index)
		if name == "deliver" {
			digits = msc
		}
		from, to := party(p.caller, fmt.Sprintf("99921%03d", p.index)), party(p.receiver, digits)
		if outbound {
			return from, to
		}
		return to, from
	}
	write := func(name string, v wireMessage) {
		local, remote := endpoints(name)
		payload, err := v.Marshal()
		must(err)
		data, err := (sigtran.Data{Label: sigtran.Label{OPC: 11, DPC: 22, NI: 2}, Scope: sigtran.Scope{NetworkAppearance: mapkit.Some(uint32(8))},
			Message: sigtran.UDT{Called: local, Calling: remote, Payload: payload}}).Marshal()
		must(err)
		send(1, data)
	}
	readFrame := func(name string) []byte {
		local, remote := endpoints(name)
		packet, valid := recv(1).(*messages.Data)
		check(valid && packet.NetworkAppearance != nil && packet.NetworkAppearance.NetworkAppearance() == 8 && packet.RoutingContext != nil && slices.Equal(packet.RoutingContext.RoutingContexts(), []uint32{0}), "wrong scope")
		data, err := packet.MarshalBinary()
		must(err)
		route := sigtran.Route{Scope: sigtran.Scope{NetworkAppearance: mapkit.Some(uint32(8)), RoutingContext: mapkit.Some(uint32(0))},
			OPC: 22, DPC: 11, NI: 2, Called: remote, Calling: local}
		unit, err := route.ParseUDT(data)
		must(err)
		check(unit.ReturnOnError, "missing return option")
		return unit.Payload
	}
	held := map[string]codec.TransactionID{}
	serial := byte(0)
	info("connected", object{"round": n})
	for input.Scan() {
		step := strings.TrimSpace(input.Text())
		switch step {
		case "stop":
			check(len(held) == 0, "unfinished calls")
			return true
		case "disconnect":
			check(outbound && n == 1 && len(held) == 6, "expected six in flight")
			c.abort()
			info("disconnected", object{"inflight": len(held)})
			return false
		}
		action, name, ok := strings.Cut(step, " ")
		check(ok, "invalid step")
		switch action {
		case "take":
			check(outbound && held[name] == "", "unexpected outbound call")
			raw := readFrame(name)
			env, err := codec.ParseEnvelope(raw)
			must(err)
			id := env.OTID()
			check(len(id) > 0, "missing transaction")
			for _, existing := range held {
				check(id != existing, "reused transaction")
			}
			// Compare all bytes to an independently constructed mapkit Begin.
			// The comparison includes invoke ID, application context and TPDU.
			expected, err := wireBegin(name, id).Marshal()
			must(err)
			check(bytes.Equal(raw, expected), "wrong Begin: "+name)
			held[name] = id
		case "result", "error", "silence":
			id, ok := held[name]
			check(outbound && ok, "no matching transaction")
			if action != "silence" {
				write(name, answer(name, id, action == "error"))
			}
			delete(held, name)
		case "expect-result", "expect-error":
			check(!outbound, "unexpected inbound call")
			serial++
			id := codec.TransactionID([]byte{23, byte(n), serial})
			write(name, wireBegin(name, id))
			expected, err := answer(name, id, action == "expect-error").Marshal()
			must(err)
			check(bytes.Equal(readFrame(name), expected), "wrong End: "+name)
		default:
			panic("unexpected action")
		}
		info("checked", object{"step": step, "inflight": len(held)})
	}
	panic("fixture control closed")
}

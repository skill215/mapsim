// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Offline IPSP verification using configuration, canceled Open, policy and type contracts.
// SPDX-AI-Date: 2026-12-23

//go:build linux && mapkit_sctp

package sim

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapsim/internal/strictjson"
)

func sampleIPSP(t *testing.T, profile string) ipspFile {
	return labIPSP(t, profile, "ipsp-hlr-cs.json")
}

func TestSRIRequestProfileBinding(t *testing.T) {
	p, err := DefaultProfile()
	if err != nil {
		t.Fatal(err)
	}
	f := sampleIPSP(t, "hlr-cs")
	f.Bindings[0].SRIRequestProfile = gatewayDeliver
	s, err := readIPSP(p, asJSON(t, f))
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range f.Bindings {
		if (s.services[v.ID].sriRequestProfile == gatewayDeliver) != (i == 0) {
			t.Fatal("profile crossed bindings")
		}
	}
	f.Bindings[0].SRIRequestProfile = "gateway-deliver"
	s, err = readIPSP(p, asJSON(t, f))
	if err != nil || s.services[f.Bindings[0].ID].sriRequestProfile != gatewayDeliver {
		t.Fatal("gateway alias did not select the strict HLR profile", err)
	}
	f.Bindings[0].SRIRequestProfile = "auto"
	if _, err := readIPSP(p, asJSON(t, f)); err == nil {
		t.Fatal("unknown profile accepted")
	}
	f.Bindings[0].SRIRequestProfile = ""
	for i, v := range f.Bindings {
		if v.Role == "hlr" {
			continue
		}
		f.Bindings[i].SRIRequestProfile = gatewayDeliver
		if _, err := readIPSP(p, asJSON(t, f)); err == nil {
			t.Fatal("non-HLR accepted", v.Role)
		}
		f.Bindings[i].SRIRequestProfile = ""
	}
}

func TestIPSPReport(t *testing.T) {
	p := reportProfile(t)
	for _, role := range []string{"gmsc", "hlr"} {
		for _, share := range []bool{true, false} {
			p.Report.ShareSRI = share
			f := labIPSP(t, "strict", "ipsp-report-"+role+".json")
			raw := asJSON(t, f)
			s, err := readIPSP(p, raw)
			if err != nil {
				t.Fatal(err)
			}
			b := s.config.Bindings[0]
			path := s.services["query"]
			procs, other := b.Originate, b.Receive
			if role == "hlr" {
				procs, other = other, procs
			}
			if other == nil || len(other) != 0 || len(procs) == 0 || procs[len(procs)-1] != mapkit.GatewayV3ReportSMDeliveryStatus ||
				share && (len(procs) != 2 || procs[0] != mapkit.GatewayV3SRISM) || !share && len(procs) != 1 ||
				path.reportOnly == share || path.canOriginate(reportProcedure) != (role == "gmsc") || path.canOriginate(procedure) != (role == "gmsc" && share) ||
				path.receiveReport != (role == "hlr") || s.services["alternate"].receiveReport || s.services["alternate"].originateReport {
				t.Fatal("wrong report grants", role, share)
			}
			if role == "hlr" {
				e := Engine{profile: p, network: &networkSide{bindings: s.services}}
				if _, _, err = e.ReplaceRules("alternate", "", []Rule{reportRule(Action{Kind: "result"})}); err != ErrInvalid {
					t.Fatal("unprovisioned report rule")
				}
				if _, _, err = e.ReplaceRules("query", "", []Rule{goodRule(0)}); (err == nil) != share {
					t.Fatal("SRI policy", err)
				}
			}
			old := p.clone()
			old.Report = nil
			if _, err = readIPSP(old, raw); err == nil {
				t.Fatal("missing application grant")
			}
			for _, mutate := range []func(*ipspBinding){
				func(b *ipspBinding) { b.ID = "other" },
				func(b *ipspBinding) { b.Role = "msc" },
				func(b *ipspBinding) { b.LocalService = "other" },
				func(b *ipspBinding) { b.RemotePeer = "other" },
				func(b *ipspBinding) { b.ReceiveReport = false; b.OriginateReport = false },
				func(b *ipspBinding) { b.ReceiveReport = true; b.OriginateReport = true },
				func(b *ipspBinding) { b.ReceiveMO = true },
				func(b *ipspBinding) { b.OriginateMT = true },
			} {
				old := f.Bindings[0]
				mutate(&f.Bindings[0])
				if _, err = readIPSP(p, asJSON(t, f)); err == nil {
					t.Fatal("bad role admitted", role, f.Bindings[0])
				}
				f.Bindings[0] = old
			}
			if !share {
				f.Bindings[0].Policy = "required"
				if _, err = readIPSP(p, asJSON(t, f)); err == nil {
					t.Fatal("SRI policy on dedicated path")
				}
			}
		}
	}
}

func TestIPSPAlert(t *testing.T) {
	p := alertProfile(t)
	for _, role := range []string{"hlr", "iwmsc"} {
		f := labIPSP(t, "strict", "ipsp-alert-"+role+".json")
		raw := asJSON(t, f)
		s, err := readIPSP(p, raw)
		if err != nil {
			t.Fatal(err)
		}
		b := s.config.Bindings[0]
		entry := s.services["home"]
		if b.Originate == nil || b.Receive == nil || entry.rules == nil || entry.canOriginate(moProcedure) ||
			entry.canOriginate(procedure) || entry.canOriginate(alertProcedure) != (role == "hlr") {
			t.Fatal("wrong permissions", role)
		}
		if role == "hlr" {
			if len(b.Originate) != 1 || b.Originate[0] != mapkit.AlertV2 || len(b.Receive) != 1 || b.Receive[0] != mapkit.GatewayV3SRISM {
				t.Fatal("HLR privileges")
			}
		} else if len(b.Originate) != 0 || len(b.Receive) != 1 || b.Receive[0] != mapkit.AlertV2 || entry.moIMSI != "" {
			t.Fatal("IWMSC privileges")
		}
		if _, err = readIPSP(moProfile(t), raw); err == nil {
			t.Fatal("implicit alert profile")
		}
		for _, mutate := range []func(*ipspBinding){
			func(b *ipspBinding) { b.ID = "wrong" },
			func(b *ipspBinding) { b.LocalService = "other" },
			func(b *ipspBinding) { b.RemotePeer = "other" },
			func(b *ipspBinding) { b.ReceiveAlert = false; b.OriginateAlert = false },
			func(b *ipspBinding) { b.ReceiveAlert = true; b.OriginateAlert = true },
			func(b *ipspBinding) { b.ReceiveMO = true },
			func(b *ipspBinding) { b.Role = "msc" },
			func(b *ipspBinding) { b.Role = "smsc" },
		} {
			old := f.Bindings[0]
			mutate(&f.Bindings[0])
			if _, err := readIPSP(p, asJSON(t, f)); err == nil {
				t.Fatal("unsafe alert binding", f.Bindings[0])
			}
			f.Bindings[0] = old
		}
	}
	// Same physical peer, both procedures explicitly provisioned.
	p.MO = iwmscProfile(t).MO
	p.MO.Receivers = map[string]MOReceiver{"home": {RemotePeer: p.HLR, IMSI: "required"}}
	f := labIPSP(t, "strict", "ipsp-alert-iwmsc.json")
	if _, err := readIPSP(p, asJSON(t, f)); err == nil {
		t.Fatal("omitted MO permission")
	}
	f.Bindings[0].ReceiveMO = true
	s, err := readIPSP(p, asJSON(t, f))
	if err != nil || len(s.config.Bindings[0].Receive) != 2 {
		t.Fatal("explicit dual receiver", err)
	}
	e := Engine{profile: p, network: &networkSide{bindings: s.services}}
	if _, _, err = e.ReplaceRules("home", "", []Rule{moRule(Action{Kind: "silence"}), alertRule(Action{Kind: "result"})}); err != nil {
		t.Fatal(err)
	}
}

func TestIPSPIWMSC(t *testing.T) {
	p := iwmscProfile(t)
	raw, err := os.ReadFile("../../examples/ipsp-iwmsc.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := readIPSP(p, raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range s.config.Bindings {
		entry := s.services[b.ID]
		if len(b.Receive) != 1 || b.Receive[0] != mapkit.MORelayV3 || b.Originate == nil || len(b.Originate) != 0 ||
			entry.moIMSI != p.MO.Receivers[b.ID].IMSI || entry.rules == nil || entry.canOriginate(procedure) || entry.canOriginate(moProcedure) {
			t.Fatal("wrong IWMSC permissions")
		}
	}
	if _, err = readIPSP(moProfile(t), raw); err == nil {
		t.Fatal("sender became receiver")
	}
	for _, mutate := range []func(*ipspFile){
		func(f *ipspFile) { f.Bindings = f.Bindings[:1] },
		func(f *ipspFile) { f.Bindings[0].ReceiveMO = false },
		func(f *ipspFile) { f.Bindings[0].ReceiveMT = true },
		func(f *ipspFile) { f.Bindings[0].OriginateMO = true },
		func(f *ipspFile) { f.Bindings[0].OriginateMT = true },
		func(f *ipspFile) { f.Bindings[0].Role = "smsc" },
		func(f *ipspFile) { f.Bindings[0].LocalService = "other" },
		func(f *ipspFile) { f.Bindings[0].RemotePeer = "other" },
		func(f *ipspFile) { f.Bindings[0].Policy = "optional" },
		func(f *ipspFile) { f.Bindings[0].ID = "other" },
	} {
		f := labIPSP(t, "smsc", "ipsp-iwmsc.json")
		mutate(&f)
		if _, err = readIPSP(p, asJSON(t, f)); err != errEndpoint {
			t.Fatal("invalid IWMSC accepted")
		}
	}
}

func TestIPSPMO(t *testing.T) {
	p := moProfile(t)
	raw, err := os.ReadFile("../../examples/ipsp-mo.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = readIPSP(p, raw); err != nil {
		t.Fatal(err)
	}
	if _, err = readIPSP(requireProfile(t), raw); err == nil {
		t.Fatal("unprovisioned MO")
	}
	for _, profile := range []string{"strict", "hlr-cs", "smsc"} {
		f := labIPSP(t, profile, "ipsp-mo.json")
		s, err := readIPSP(p, asJSON(t, f))
		if err != nil {
			t.Fatal(err)
		}
		hlr, msc := s.config.Bindings[0], s.config.Bindings[1]
		if hlr.Originate == nil || len(hlr.Originate) != 0 || len(msc.Originate) != 1 || msc.Originate[0] != mapkit.MORelayV3 ||
			len(msc.Receive) != 1 || msc.Receive[0] != mapkit.MTRelayV3 {
			t.Fatal("wrong procedures")
		}
		f.Bindings[1].ReceiveMT = false
		f.Bindings = f.Bindings[1:]
		s, err = readIPSP(p, asJSON(t, f))
		if err != nil || s.services["serving"].rules != nil || s.config.Bindings[0].Receive == nil || len(s.config.Bindings[0].Receive) != 0 {
			t.Fatal("MO-only path", err)
		}
	}
	for _, mutate := range []func(*ipspFile){
		func(f *ipspFile) { f.Bindings[1].OriginateMO = false },
		func(f *ipspFile) { f.Bindings[0].OriginateMO = true },
		func(f *ipspFile) { f.Bindings[1].ID = "other" },
		func(f *ipspFile) { f.Bindings[1].Role = "smsc" },
		func(f *ipspFile) { f.Bindings[1].LocalService = "other" },
		func(f *ipspFile) { f.Bindings[1].RemotePeer = "other" },
		func(f *ipspFile) { f.Bindings[1].Policy = "required" },
		func(f *ipspFile) { f.Bindings[1].OriginateMT = true },
	} {
		f := labIPSP(t, "strict", "ipsp-mo.json")
		mutate(&f)
		if _, err := readIPSP(p, asJSON(t, f)); err == nil {
			t.Fatal("misconfigured MO path")
		}
	}
	f := labIPSP(t, "strict", "ipsp-mo.json")
	_, budget, err := f.Bindings[1].Out.route(f.Out.scope())
	if err != nil {
		t.Fatal(err)
	}
	longMO(&p)
	tpdu, err := p.submitTPDU(p.MO.Messages["large"])
	if err != nil {
		t.Fatal(err)
	}
	req := p.moRequest("long-origin", tpdu)
	n, err := forwardSize(req)
	if err != nil || !p.valid() || n != 242 || budget != 241 || checkForwardBudget(req, budget) != ErrMOSize {
		t.Fatal("large MO", n, "budget", budget, err)
	}
	t.Log("large MO", n, "budget", budget)
}

func longMO(p *Profile) {
	p.Subscribers["long-origin"] = "999000012345678"
	p.Subscribers["long-recipient"] = "999000012345679"
	p.MO.Origins["long-origin"] = "001010000000099"
	p.MO.Messages["large"] = Submission{Recipient: "long-recipient", Text: strings.Repeat("A", 160)}
}

func labIPSP(t *testing.T, profile, filename string) ipspFile {
	t.Helper()
	raw, err := os.ReadFile("../../examples/" + filename)
	var f ipspFile
	if err != nil || strictjson.Decode(raw, &f) != nil {
		t.Fatal("IPSP example", err)
	}
	f.Profile = profile
	switch profile {
	case "strict":
		f.Activation = new(uint32(37))
		f.In.RC = f.Activation
		f.Out.RC = f.Activation
	case "hlr-cs", "smsc":
		f.Activation = new(uint32)
		f.In.RC, f.Out.RC = nil, nil
		if profile == "hlr-cs" {
			f.Out.RC = new(uint32)
		}
	}
	return f
}

func asJSON(t *testing.T, f ipspFile) []byte {
	t.Helper()
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestIPSPAdmission(t *testing.T) {
	p := requireProfile(t)
	n, err := newNode(p, "station-a")
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, profile := range []string{"strict", "hlr-cs", "smsc"} {
		for _, up := range []string{"local", "remote"} {
			for _, active := range []string{"local", "remote"} {
				for _, mode := range []string{"dial", "listen"} {
					f := sampleIPSP(t, profile)
					f.Up, f.Active, f.Mode = up, active, mode
					if mode == "dial" {
						f.Local, f.Remote = f.Remote, f.Local
					}
					s, err := readIPSP(p, asJSON(t, f))
					if err != nil {
						t.Fatal(profile, err)
					}
					if a, err := mapkit.OpenIPSPWithDataRC(ctx, n, s.config, s.activation, s.policies); a != nil || err != context.Canceled {
						t.Fatal(profile, up, active, mode, err)
					}
				}
			}
		}
	}
	for name, mutate := range map[string]func(*ipspFile){
		"unset":             func(f *ipspFile) { f.Activation = nil },
		"wrong-activation":  func(f *ipspFile) { f.Activation = new(uint32(1)) },
		"wrong-na":          func(f *ipspFile) { f.In.NA = new(uint32(0)) },
		"no-inbound":        func(f *ipspFile) { f.In = nil },
		"implicit-fallback": func(f *ipspFile) { f.In.RC = new(uint32(0)) },
		"no-out-rc":         func(f *ipspFile) { f.Out.RC = nil },
		"mixed":             func(f *ipspFile) { f.Profile = "smsc" },
		"strict-absent":     func(f *ipspFile) { f.Profile = "strict" },
		"missing-up":        func(f *ipspFile) { f.Up = "" },
		"missing-active":    func(f *ipspFile) { f.Active = "" },
		"external":          func(f *ipspFile) { f.Remote = netip.MustParseAddrPort("192.0.2.1:2906") },
		"alias":             func(f *ipspFile) { f.Bindings[0].ID = f.Bindings[1].ID },
		"policy":            func(f *ipspFile) { f.Bindings[0].Policy = "" },
		"msc":               func(f *ipspFile) { f.Bindings[2].Policy = "required" },
	} {
		t.Run(name, func(t *testing.T) {
			f := sampleIPSP(t, "hlr-cs")
			mutate(&f)
			if _, err := readIPSP(p, asJSON(t, f)); err != errEndpoint {
				t.Fatal(err)
			}
		})
	}
	f := sampleIPSP(t, "strict")
	f.Bindings[1].In = f.Bindings[0].In
	s, err := readIPSP(p, asJSON(t, f))
	if err != nil {
		t.Fatal(err)
	}
	if a, err := mapkit.OpenIPSPWithDataRC(ctx, n, s.config, s.activation, s.policies); a != nil || err != mapkit.ErrConfig {
		t.Fatal("ambiguous route", err)
	}
	if _, err := newIPSPEngine(p, asJSON(t, f), false); err == nil {
		t.Fatal("unapproved kernel")
	}
}

func TestIPSPHomeRoutingExample(t *testing.T) {
	file, err := os.Open("../../examples/home-routing-profile.json")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	p, err := ReadProfile(file)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../examples/ipsp-home-routing.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := readIPSP(p, raw)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]mapkit.Procedure{
		"query": mapkit.GatewayV3SRISM, "lookup": mapkit.GatewayV3SRISM,
		"transfer": mapkit.MTRelayV3, "serving": mapkit.MTRelayV3,
	}
	if len(s.config.Bindings) != len(want) || s.services["lookup"].sriRequestProfile != gatewayDeliver {
		t.Fatal("expected four separate paths and an explicit forwarded SRI profile")
	}
	// SSNs in the H1/H2 captures, in local then remote order.
	parties := map[string][2]uint8{
		"query": {8, 7}, "lookup": {6, 8}, "transfer": {8, 7}, "serving": {8, 8},
	}
	for _, b := range s.file.Bindings {
		pair := parties[b.ID]
		if b.In.Called.SSN == nil || b.In.Calling.SSN == nil || b.Out.Called.SSN == nil || b.Out.Calling.SSN == nil ||
			[2]uint8{*b.In.Called.SSN, *b.In.Calling.SSN} != pair ||
			[2]uint8{*b.Out.Calling.SSN, *b.Out.Called.SSN} != pair {
			t.Fatal("unexpected home routing SSNs", b.ID)
		}
	}
	for _, b := range s.config.Bindings {
		proc, ok := want[b.ID]
		allowed, forbidden := b.Receive, b.Originate
		if b.ID == "query" || b.ID == "transfer" {
			allowed, forbidden = b.Originate, b.Receive
		}
		if !ok || len(allowed) != 1 || allowed[0] != proc || forbidden == nil || len(forbidden) != 0 {
			t.Fatal("unexpected home routing permission", b.ID)
		}
	}
}

func TestIPSPHomeRoutingTarget(t *testing.T) {
	p := homeProfile(t)
	f := labIPSP(t, "hlr-cs", "ipsp-gmsc.json")
	f.Bindings = f.Bindings[:2]
	b := &f.Bindings[1]
	h := p.MT.HomeRouting
	b.RemotePeer = h.VirtualMSC
	b.Out.Called.GT.Digits = h.VirtualNumber
	if _, err := readIPSP(p, asJSON(t, f)); err != nil {
		t.Fatal("pinned virtual destination refused", err)
	}
	b.Out.Called.GT.Digits = p.Routes[h.RealRoute].NetworkNodeNumber
	if _, err := readIPSP(p, asJSON(t, f)); err == nil {
		t.Fatal("real MSC cannot replace the virtual target")
	}
}

func TestIPSPOriginator(t *testing.T) {
	p := gmscProfile(t)
	raw, err := os.ReadFile("../../examples/ipsp-gmsc.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = readIPSP(p, raw); err != nil {
		t.Fatal("raw GMSC profile", err)
	}
	for _, profile := range []string{"strict", "hlr-cs", "smsc"} {
		f := labIPSP(t, profile, "ipsp-gmsc.json")
		s, err := readIPSP(p, asJSON(t, f))
		if err != nil {
			t.Fatal(profile, err)
		}
		for i, b := range s.config.Bindings {
			want := mapkit.MTRelayV3
			if i == 0 {
				want = mapkit.GatewayV3SRISM
			}
			if len(b.Originate) != 1 || b.Originate[0] != want || b.Receive == nil || len(b.Receive) != 0 {
				t.Fatal("excess permissions", i)
			}
		}
	}
	for _, mutate := range []func(*ipspFile){
		func(f *ipspFile) { f.Bindings[1].Role = "msc" },
		func(f *ipspFile) { f.Bindings[1].OriginateMT = false },
		func(f *ipspFile) { f.Bindings[1].Out.Called.GT.Digits = "99900005" },
		func(f *ipspFile) { f.Bindings[2].RemotePeer = "other" },
		func(f *ipspFile) { f.Bindings[0].LocalService = "wrong" },
	} {
		f := labIPSP(t, "hlr-cs", "ipsp-gmsc.json")
		mutate(&f)
		if _, err := readIPSP(p, asJSON(t, f)); err == nil {
			t.Fatal("unapproved MT path")
		}
	}
}

func TestIPSPMT(t *testing.T) {
	p := mtProfile(t)
	f := labIPSP(t, "hlr-cs", "ipsp-mt.json")
	s, err := readIPSP(p, asJSON(t, f))
	if err != nil {
		t.Fatal(err)
	}
	m := s.config.Bindings[1]
	if m.Originate == nil || len(m.Originate) != 0 || len(m.Receive) != 1 || m.Receive[0] != mapkit.MTRelayV3 || s.services[m.ID].rules == nil {
		t.Fatal("MSC permissions")
	}
	f.Bindings[1].ReceiveMT = false
	s, err = readIPSP(p, asJSON(t, f))
	if err != nil || s.services[m.ID].rules != nil || s.config.Bindings[1].Receive == nil || len(s.config.Bindings[1].Receive) != 0 {
		t.Fatal("disabled MSC permissions")
	}
	for _, i := range []int{0, 2, 3} {
		cfg := sampleIPSP(t, "strict")
		cfg.Bindings[i].ReceiveMT = true
		cfg.Bindings[i].LocalService = "unserved"
		if _, err = readIPSP(p, asJSON(t, cfg)); err == nil {
			t.Fatal("granted MT to wrong service", i)
		}
	}
}

func TestIPSPRules(t *testing.T) {
	p := requireProfile(t)
	s, err := readIPSP(p, asJSON(t, sampleIPSP(t, "hlr-cs")))
	if err != nil {
		t.Fatal(err)
	}
	e := Engine{profile: p, network: &networkSide{bindings: s.services}}
	rule := Rule{ID: "absent", Match: Match{Procedure: procedure, Subscriber: "sub-a"}, Action: Action{Kind: "map_error", Error: absentSubscriber}}
	_, tag, err := e.ReplaceRules("home", "", []Rule{rule})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"alternate", "legacy", "query", "serving"} {
		if _, _, err = e.ReplaceRules(id, "", []Rule{rule}); err == nil {
			t.Fatal("missing policy", id)
		}
	}
	rule.Action.Fixture = "route-a"
	if _, _, err = e.ReplaceRules("alternate", "", []Rule{rule}); err != nil {
		t.Fatal(err)
	}
	if _, _, err = e.ReplaceRules("alternate", tag, []Rule{}); err != ErrStale {
		t.Fatal("cross-binding ETag", err)
	}
	rule.Match.Subscriber = "sub-b"
	if _, _, err = e.ReplaceRules("alternate", "", []Rule{rule}); err != ErrInvalid {
		t.Fatal(err)
	}
}

func TestIPSPReportNodes(t *testing.T) {
	p := nodeProfile(t)
	for _, role := range []string{"gmsc", "hlr"} {
		f := labIPSP(t, "strict", "ipsp-report-nodes-"+role+".json")
		s, err := readIPSP(p, asJSON(t, f))
		if err != nil {
			t.Fatal(err)
		}
		paths := s.config.Bindings
		_, budget, _ := f.Bindings[0].Out.route(f.Out.scope())
		if !paths[0].Capabilities.SMServingNodeLists || paths[1].Capabilities.SMServingNodeLists || s.services["query"].replyBudget != budget || budget == 0 || s.services["alternate"].replyBudget != 0 {
			t.Fatal("report permissions or budget")
		}
		if _, err = readIPSP(reportProfile(t), asJSON(t, f)); err == nil {
			t.Fatal("endpoint-only permission")
		}
		f.Bindings[1].SMServingNodeLists = true
		if _, err = readIPSP(p, asJSON(t, f)); err == nil {
			t.Fatal("other binding permission")
		}
		f.Bindings[1].SMServingNodeLists = false
		f.Bindings[0].SMServingNodeLists = false
		if _, err = readIPSP(p, asJSON(t, f)); err == nil {
			t.Fatal("application-only permission")
		}
		if role == "hlr" {
			e := Engine{profile: p, network: &networkSide{bindings: s.services}}
			r := nodeReportRule()
			if _, _, err = e.ReplaceRules("query", "", []Rule{r, goodRule(0)}); err != nil {
				t.Fatal(err)
			}
			p.Report.ServingNodes["long"] = ServingNode{DiameterName: strings.Repeat("example.", 25) + "lab.invalid", DiameterRealm: "lab.invalid"}
			r.Action.RegisteredSMServingNodes = NodeList{"long"}
			if _, _, err = e.ReplaceRules("query", "", []Rule{r}); err != ErrInvalid {
				t.Fatal("oversize response", err)
			}
			rules, _, _ := e.Rules("query")
			if rules.Revision != 2 || len(rules.Rules) != 2 || rules.Rules[0] != nodeReportRule() {
				t.Fatal("non-atomic policy")
			}
		}
	}
}

func TestIPSPReadyIMS(t *testing.T) {
	p := readinessProfile(t, "ready-ims")
	f := labIPSP(t, "hlr-cs", "ipsp-ready-ims-hlr.json")
	s, err := readIPSP(p, asJSON(t, f))
	if err != nil {
		t.Fatal(err)
	}
	b := s.config.Bindings[0]
	if b.Originate == nil || len(b.Originate) != 0 || len(b.Receive) != 1 || b.Receive[0] != mapkit.MWDManagementV3 {
		t.Fatal("IMS readiness must be receive-only")
	}
	original := f.Bindings[0]
	for _, edit := range []func(*ipspBinding){
		func(b *ipspBinding) { b.RemotePeer = "vlr-a" },
		func(b *ipspBinding) { b.ReceiveReady = false },
		func(b *ipspBinding) { b.SRIRequestProfile = "ims-gateway-deliver" },
		func(b *ipspBinding) { b.ReceiveReport = true },
		func(b *ipspBinding) {
			b.Role, b.LocalService, b.RemotePeer = "vlr", "ims-a", p.HLR
			b.OriginateReady, b.ReceiveReady = true, false
		},
	} {
		f.Bindings[0] = original
		edit(&f.Bindings[0])
		if _, err := readIPSP(p, asJSON(t, f)); err == nil {
			t.Fatal("invalid readiness binding admitted")
		}
	}
}

func TestIPSPReady(t *testing.T) {
	p := readinessProfile(t, "waiting")
	for _, side := range []string{"hlr", "services"} {
		f := labIPSP(t, "strict", "ipsp-waiting-"+side+".json")
		s, err := readIPSP(p, asJSON(t, f))
		if err != nil {
			t.Fatal(err)
		}
		entry := s.services["availability"]
		caller := side == "services"
		proc, other := s.config.Bindings[0].Originate, s.config.Bindings[0].Receive
		if !caller {
			proc, other = other, proc
		}
		if len(proc) != 1 || proc[0] != mapkit.MWDManagementV3 || other == nil || len(other) != 0 ||
			entry.canOriginate(readyProcedure) != caller || entry.canOriginate(procedure) || entry.receiveReady == caller || entry.replyBudget == 0 {
			t.Fatal("ready path", side)
		}
		e := Engine{profile: p, network: &networkSide{bindings: s.services}}
		good := readinessRule(Action{Kind: "result"})
		if _, _, err = e.ReplaceRules("availability", "", []Rule{good}); (err == nil) == caller {
			t.Fatal("ready role", err)
		}
		for _, r := range []Rule{goodRule(0), reportRule(Action{Kind: "result"}), {ID: "a", Match: Match{Procedure: alertProcedure}, Action: Action{Kind: "silence"}}} {
			if _, _, err = e.ReplaceRules("availability", "", []Rule{r}); err == nil {
				t.Fatal("cross procedure")
			}
		}
		for _, id := range []string{"home", "query"} {
			if _, _, err = e.ReplaceRules(id, "", []Rule{good}); err == nil {
				t.Fatal("implicit VLR grant")
			}
		}
		old := f.Bindings[0]
		for i, edit := range []func(*ipspBinding){
			func(b *ipspBinding) { b.Role = "msc" },
			func(b *ipspBinding) { b.ID = "other" },
			func(b *ipspBinding) { b.LocalService = "foreign" },
			func(b *ipspBinding) { b.RemotePeer = "foreign" },
			func(b *ipspBinding) { b.Policy = "optional" },
			func(b *ipspBinding) { b.OriginateReady = true; b.ReceiveReady = true },
			func(b *ipspBinding) { b.OriginateReady = false; b.ReceiveReady = false },
			func(b *ipspBinding) { b.OriginateAlert = true },
			func(b *ipspBinding) { b.ReceiveMT = true },
			func(b *ipspBinding) { b.ReceiveReport = true },
			func(b *ipspBinding) { b.OriginateMO = true },
			func(b *ipspBinding) { b.SMServingNodeLists = true },
		} {
			f.Bindings[0] = old
			edit(&f.Bindings[0])
			if _, err = readIPSP(p, asJSON(t, f)); err == nil {
				t.Fatal("bad grant", side, i)
			}
		}
		f.Bindings[0] = old
		off := p.clone()
		off.Ready = nil
		if _, err = readIPSP(off, asJSON(t, f)); err == nil {
			t.Fatal("missing app permission")
		}
		f.Bindings = f.Bindings[1:]
		if _, err = readIPSP(p, asJSON(t, f)); err == nil {
			t.Fatal("missing path")
		}
	}
}

func TestIPSPHomeRoutingInstances(t *testing.T) {
	f, err := os.Open("../../examples/home-routing-instances-profile.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := ReadProfile(f)
	if err != nil {
		t.Fatal(err)
	}
	link := labIPSP(t, "hlr-cs", "ipsp-home-routing-instances.json")
	if _, err := readIPSP(p, asJSON(t, link)); err != nil {
		t.Fatal(err)
	}
	paths := p.MT.HomeRouting.Instances
	if len(paths) != 2 {
		t.Fatal("missing instances")
	}
	for _, change := range []func(*HomeRouting){
		func(h *HomeRouting) { h.Instances = h.Instances[:1] },
		func(h *HomeRouting) { h.Instances[1].BindingID = "unknown" },
		func(h *HomeRouting) { h.Instances[1].VirtualMSC = "virtual-c" },
		func(h *HomeRouting) { h.Instances[1].VirtualNumber = "99900009" },
	} {
		q := p.clone()
		change(q.MT.HomeRouting)
		if !q.valid() {
			t.Fatal("invalid test profile")
		}
		if _, err := readIPSP(q, asJSON(t, link)); err == nil {
			t.Fatal("unpaired MT binding accepted")
		}
	}
}

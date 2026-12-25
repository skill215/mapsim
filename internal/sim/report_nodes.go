// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Ordered serving-node aliases, address authorization and report response budgets.
// SPDX-AI-Date: 2026-12-19

package sim

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/skill215/mapkit"
	"github.com/skill215/mapkit/codec"
)

// ServingNode is a local report fixture, never a route or a binding.
type ServingNode struct {
	Number        string `json:"number,omitempty"`
	DiameterName  string `json:"diameterName,omitempty"`
	DiameterRealm string `json:"diameterRealm,omitempty"`
}

func (n ServingNode) address() mapkit.SMServingNodeAddress {
	var v mapkit.SMServingNodeAddress
	if n.Number != "" {
		v.Number = mapkit.Some(mapkit.Address{Digits: n.Number})
	}
	if n.DiameterName != "" || n.DiameterRealm != "" {
		v.Diameter = mapkit.Some(mapkit.DiameterAddress{Name: n.DiameterName, Realm: n.DiameterRealm})
	}
	return v
}

func (p Profile) validServingNodes() bool {
	r := p.Report
	if r.SMServingNodeLists != (len(r.ServingNodes) > 0) {
		return false
	}
	seen := make(map[ServingNode]bool)
	for name, n := range r.ServingNodes {
		if _, err := mapkit.NewSMServingNodeList(n.address()); err != nil || !p.safeLabel(name) {
			return false
		}
		// Two aliases for the same Diameter identity could defeat the
		// untried-node check. Incoming addresses still match exactly.
		n.DiameterName = strings.ToLower(n.DiameterName)
		n.DiameterRealm = strings.ToLower(n.DiameterRealm)
		if seen[n] {
			return false
		}
		seen[n] = true
	}
	return true
}

// NodeList has value semantics for rule snapshots and idempotency keys.
// The zero value represents an omitted member, never an explicit [].
type NodeList [5]string

func (l NodeList) MarshalJSON() ([]byte, error) {
	n := len(l)
	for n > 0 && l[n-1] == "" {
		n--
	}
	return json.Marshal(l[:n])
}

func (l *NodeList) UnmarshalJSON(b []byte) error {
	var names []string
	if json.Unmarshal(b, &names) != nil || len(names) == 0 || len(names) > len(l) || slices.Contains(names, "") {
		return ErrInvalid
	}
	*l = NodeList{}
	copy(l[:], names)
	return nil
}

func (failed NodeList) allows(registered NodeList) bool {
	if registered == (NodeList{}) {
		return true
	}
	if failed == (NodeList{}) {
		return false
	}
	for _, name := range registered {
		if name != "" && slices.Contains(failed[:], name) {
			return false
		}
	}
	return true
}

func (r ReportProfile) resolve(names NodeList) (mapkit.SMServingNodeList, error) {
	var none mapkit.SMServingNodeList
	if names == (NodeList{}) {
		return none, nil
	}
	if !r.SMServingNodeLists {
		return none, ErrInvalid
	}
	var nodes []mapkit.SMServingNodeAddress
	for i, name := range names {
		if name == "" {
			continue
		}
		n, ok := r.ServingNodes[name]
		if !ok || i != len(nodes) || slices.Contains(names[:i], name) {
			return none, ErrInvalid
		}
		nodes = append(nodes, n.address())
	}
	return mapkit.NewSMServingNodeList(nodes...)
}

func (r ReportProfile) aliases(nodes mapkit.SMServingNodeList) (NodeList, bool) {
	var names NodeList
	if !nodes.Present() {
		return names, true
	}
	if !r.SMServingNodeLists {
		return names, false
	}
	for i, v := range nodes.Addresses() {
		for name, n := range r.ServingNodes {
			if n.address() == v {
				names[i] = name
				break
			}
		}
		if names[i] == "" || slices.Contains(names[:i], names[i]) {
			return NodeList{}, false
		}
	}
	return names, true
}

// Reserve the largest DTID and the dialogue acceptance. A Memory
// peer has no SCCP budget, but still needs a valid encodable response.
func fitsReportResult(result mapkit.ReportSMDeliveryStatusResult, failed bool, budget int) bool {
	end := codec.ReportSMDeliveryStatusResponse{Kind: codec.End, DTID: "\x00\x00\x00\x01", InvokeID: 1, Accept: true, Reply: result}
	if end.CheckServingNodes(failed) != nil {
		return false
	}
	b, err := end.Marshal()
	return err == nil && (budget == 0 || len(b) <= budget)
}

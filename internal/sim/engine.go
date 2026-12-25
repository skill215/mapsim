// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Memory and single-ended network admission, deadline handling and bounded operation history.
// SPDX-AI-Date: 2026-12-20

package sim

import (
	"context"
	"crypto/rand"
	"slices"
	"sync"
	"time"

	"github.com/skill215/mapkit"
)

type Request struct {
	LabOrigin            string   `json:"labOrigin,omitempty"`
	AlertReason          string   `json:"alertReason,omitempty"`
	FailedSMServingNodes NodeList `json:"failedSMServingNodes,omitzero"`
	ServiceCentre        string   `json:"serviceCentre,omitempty"`
	DeliveryOutcome      string   `json:"deliveryOutcome,omitempty"`
	RouteRef             string   `json:"routeRef,omitempty"`
	Message              string   `json:"message,omitempty"`
	BindingID            string   `json:"bindingId,omitempty"`
	CorrelationID        string   `json:"correlationId"`
	Source               string   `json:"source"`
	Target               string   `json:"target"`
	Procedure            string   `json:"procedure"`
	Subscriber           string   `json:"subscriber"`
	TimeoutMS            int      `json:"timeoutMs"`
}

type Operation struct {
	BeginEnqueued            bool     `json:"beginEnqueued,omitempty"`
	LookupFixture            string   `json:"lookupFixture,omitempty"`
	AlertReason              string   `json:"alertReason,omitempty"`
	ResultParameter          string   `json:"resultParameter,omitempty"`
	FailedSMServingNodes     NodeList `json:"failedSMServingNodes,omitzero"`
	RegisteredSMServingNodes NodeList `json:"registeredSMServingNodes,omitzero"`
	Ownership
	DeliveryOutcome string         `json:"deliveryOutcome,omitempty"`
	StoredMSISDN    string         `json:"storedMSISDN,omitempty"`
	LookupID        string         `json:"lookupId,omitempty"`
	MapCause        string         `json:"mapCause,omitempty"`
	LocalError      int            `json:"localError,omitempty"`
	IMSIPresent     bool           `json:"imsiPresent,omitempty"`
	ID              string         `json:"id"`
	CorrelationID   string         `json:"correlationId"`
	State           string         `json:"state"`
	Outcome         string         `json:"outcome,omitempty"`
	Result          *RoutingResult `json:"result,omitempty"`
	MapError        string         `json:"mapError,omitempty"`
	Layer           string         `json:"layer,omitempty"`
	Reason          string         `json:"reason,omitempty"`
}

type RoutingResult struct {
	MTBindingID string `json:"mtBindingId,omitempty"`
	ExpiresAt   string `json:"expiresAt,omitempty"`
	RouteRef    string `json:"routeRef"`
	ServingNode string `json:"servingNode"`
}

type operation struct {
	Operation
	cancel     context.CancelCauseFunc
	request    Request
	key        string
	revision   uint64
	ruleID     string
	route      string
	generation uint64
}

type LinkStatus struct {
	SIGTRAN       *NetworkStatus `json:"sigtran,omitempty"`
	Alias         string         `json:"alias"`
	Kind          string         `json:"kind"`
	Source        string         `json:"source,omitempty"`
	Target        string         `json:"target,omitempty"`
	Ready         bool           `json:"ready"`
	BlockingLayer string         `json:"blockingLayer,omitempty"`
}

// Engine owns application admission, policy, active memory correlations
// and bounded history. Workers never wait for protocol progress under mu.
type Engine struct {
	buildID, profileDigest string
	mu                     sync.Mutex
	grants                 map[string]mtGrant
	mo                     moIndex
	profile                Profile
	binding                Binding
	network                *networkSide
	live                   map[callKey]*exchange
	workers                sync.WaitGroup
	stopReceiver           context.CancelFunc
	closeOnce              sync.Once
	epoch                  string
	rules                  RuleSet
	ops                    map[string]*operation
	keys                   map[string]*operation
	completed              []string
	pending                int
	localInbound           int // Duplex responders have an independent admission budget.
	events                 []Event
	written                uint64
	stopping               bool
	drainUntil             time.Time
	drained                chan struct{}
}

func NewEngine(p Profile) (*Engine, error) {
	if !p.valid() {
		return nil, ErrProfile
	}
	if p.Ready != nil {
		if p.Ready.IMSPeer != "" || p.MT != nil || p.MO != nil || p.Alert != nil || p.Report != nil {
			return nil, ErrProfile
		}
		return newMemoryPair(p)
	}
	if p.Report != nil && (p.MO != nil || p.Alert != nil) {
		return nil, ErrProfile
	}
	if p.Alert != nil {
		if p.MT != nil || p.MO != nil {
			return nil, ErrProfile
		}
		return newMemoryPair(p)
	}
	if p.MO != nil {
		if p.MT != nil || len(p.MO.Receivers) != 0 {
			return nil, ErrProfile
		}
		return newMemoryPair(p)
	}
	if p.MT != nil {
		return newMemoryOriginator(p)
	}
	if p.Report != nil {
		e, _, err := memoryLab(p, nil, true)
		return e, err
	}
	link, err := connect(p)
	if err != nil {
		return nil, err
	}
	return startEngine(p, link, nil), nil
}

// NewEngineWithMemory accepts a pre-provisioned pair for controlled
// scheduling and fault injection. Ownership transfers on success.
func NewEngineWithMemory(p Profile, link Binding) (*Engine, error) {
	if !p.valid() || p.MT != nil || p.MO != nil || p.Alert != nil || p.Report != nil || p.Ready != nil || link.Start == nil || link.Receive == nil || link.Close == nil {
		return nil, ErrProfile
	}
	return startEngine(p, link, nil), nil
}

type receiveFunc func(context.Context) (mapkit.Inbound, error)

func startEngine(p Profile, link Binding, network *networkSide, additional ...receiveFunc) *Engine {
	profileDigest := jsonDigest(p)
	if profileDigest == p.decodedDigest {
		profileDigest = p.inputDigest
	}
	if network != nil && network.alias != "" {
		p.Link = network.alias
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{
		buildID: executableDigest(), profileDigest: profileDigest,
		profile: p.clone(), binding: link, network: network, stopReceiver: cancel, live: make(map[callKey]*exchange),
		epoch: rand.Text(), grants: make(map[string]mtGrant), rules: RuleSet{Revision: 1, Rules: []Rule{}},
		ops: make(map[string]*operation), keys: make(map[string]*operation),
		events: make([]Event, p.Limits.Events), drained: make(chan struct{}),
	}
	e.mo = indexMO(e.profile)
	e.workers.Go(func() { e.receive(ctx, link.Receive) })
	for _, receive := range additional {
		e.workers.Go(func() { e.receive(ctx, receive) })
	}
	return e
}

func (e *Engine) Link() LinkStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.linkLocked()
}

func (e *Engine) linkLocked() LinkStatus {
	l := LinkStatus{Alias: e.profile.Link, Kind: "memory", Source: e.profile.GMSC, Target: e.profile.HLR, Ready: !e.stopping}
	if e.shared() {
		l.Source, l.Target = "", ""
	}
	if e.network != nil && !e.network.memory {
		state := e.network.status()
		l.Kind, l.Ready, l.BlockingLayer, l.SIGTRAN = "sigtran", state.Ready, state.BlockedBy, &state
	}
	if e.stopping {
		l.Ready = false
		if l.SIGTRAN != nil {
			l.SIGTRAN.Reopenable = false
		}
		l.BlockingLayer = "engine"
	}
	return l
}

// Submit returns the original acceptance on a retry. Keys are engine-wide.
// A different binding or request cannot reuse a retained key.
func (e *Engine) Submit(key string, q Request) (Operation, error) {
	return e.submit(key, q, "")
}

func (e *Engine) submit(key string, q Request, guard string) (Operation, error) {
	p := e.profile
	lookup := q.Procedure == sendIMSI || q.Procedure == phase1
	if q.LabOrigin != "" && (q.Procedure != moProcedure || q.Subscriber != "" || p.MO == nil || p.MO.LabOrigins[q.LabOrigin] == "") {
		return Operation{}, ErrInvalid
	}
	mt, mo := q.Procedure == mtProcedure, q.Procedure == moProcedure
	alert := q.Procedure == alertProcedure
	report := q.Procedure == reportProcedure
	ready := q.Procedure == readyProcedure
	reason, knownReason := alertReasons[q.AlertReason]
	delivery, knownDelivery := deliveryOutcomes[q.DeliveryOutcome]
	var failed mapkit.SMServingNodeList
	switch {
	case !ready && q.AlertReason != "":
		return Operation{}, ErrInvalid
	case report:
		if p.Report == nil || !e.shared() || e.network.startReport == nil || q.BindingID != p.Report.BindingID ||
			!knownDelivery || q.ServiceCentre != p.Report.ServiceCentre || q.Message != "" || q.RouteRef != "" {
			return Operation{}, ErrInvalid
		}
		var err error
		failed, err = p.Report.resolve(q.FailedSMServingNodes)
		if err != nil || failed.Present() && delivery == mapkit.DeliverySuccessfulTransfer {
			return Operation{}, ErrInvalid
		}
	case q.DeliveryOutcome != "" || q.ServiceCentre != "" || q.FailedSMServingNodes != (NodeList{}):
		return Operation{}, ErrInvalid
	case ready:
		if p.Ready == nil || !e.shared() || e.network.startReady == nil || q.BindingID != p.Ready.BindingID ||
			!knownReason || q.RouteRef != "" || q.Message != "" {
			return Operation{}, ErrInvalid
		}
	case alert:
		if p.Alert == nil || !e.shared() || e.network.startAlert == nil || q.BindingID != p.Alert.BindingID ||
			q.RouteRef != "" || q.Message != "" {
			return Operation{}, ErrInvalid
		}
	case lookup:
		if !e.shared() || q.RouteRef != "" || q.Message != "" {
			return Operation{}, ErrInvalid
		}
	case mo:
		if p.MO == nil || !e.shared() || e.network.startMO == nil || q.RouteRef != "" || q.Message == "" {
			return Operation{}, ErrInvalid
		}
	case mt:
		if p.MT == nil || !e.shared() || e.network.startMT == nil || q.RouteRef == "" || q.Message == "" {
			return Operation{}, ErrInvalid
		}
	case q.Procedure != procedure || q.RouteRef != "" || q.Message != "":
		return Operation{}, ErrInvalid
	}
	if e.shared() {
		b, ok := e.network.bindings[q.BindingID]
		if !ok {
			return Operation{}, ErrNotFound
		}
		if !b.canOriginate(q.Procedure) || q.Source != b.service || q.Target != b.peer {
			return Operation{}, ErrInvalid
		}
	} else if q.BindingID != "" || e.network != nil && e.network.local != p.GMSC {
		return Operation{}, ErrInvalid
	} else if q.Source != p.GMSC || q.Target != p.HLR {
		if q.Source == p.HLR || q.Target == p.GMSC {
			return Operation{}, ErrInvalid
		}
		return Operation{}, ErrNotFound
	}
	if key == "" || len(key) > 128 || !p.safeLabel(q.CorrelationID) ||
		q.TimeoutMS < 1 || q.TimeoutMS > maxDurationMS {
		return Operation{}, ErrInvalid
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if guard != "" {
		if err := e.checkGuardLocked(q, guard); err != nil {
			return Operation{}, err
		}
	}
	if old := e.keys[key]; old != nil {
		if old.request != q {
			return Operation{}, ErrConflict
		}
		return old.acceptance(), nil
	}
	if q.LabOrigin == "" && p.Subscribers[q.Subscriber] == "" || ready && p.Ready.IMSIs[q.Subscriber] == "" {
		return Operation{}, ErrNotFound
	}
	if e.stopping || e.network != nil && !e.shared() && !e.network.status().Ready {
		return Operation{}, ErrInactive
	}
	if e.pending-e.localInbound >= p.Limits.Pending {
		return Operation{}, ErrLimit
	}

	// No HTTP context is retained. The mutex reserves this slot and
	// prevents early ingress from observing a half-published operation.
	ctx, stop := context.WithTimeout(context.Background(), time.Duration(q.TimeoutMS)*time.Millisecond)
	ctx, cancel := context.WithCancelCause(ctx)
	snapshot := e.rules
	var info mapkit.CallInfo
	var done <-chan mapkit.SRISMOutcome
	var owner Ownership
	var err error
	var transfer *mapkit.ForwardSMCall
	var notification *mapkit.AlertServiceCentreCall
	var readiness *mapkit.ReadyForSMCall
	var submitted *mapkit.ReportSMDeliveryStatusCall
	var lookupID string
	var imsiCall *mapkit.SendIMSICall
	var phaseCall *mapkit.Phase1SRISMCall
	if q.Procedure == sendIMSI {
		imsiCall, owner, err = e.network.startSendIMSI(ctx, q.BindingID, p.sendIMSIRequest(q.Subscriber))
		if err == nil {
			info = imsiCall.Info()
		}
	} else if q.Procedure == phase1 {
		phaseCall, owner, err = e.network.startPhase1(ctx, q.BindingID, p.phase1Request(q.Subscriber))
		if err == nil {
			info = phaseCall.Info()
		}
	} else if ready {
		readiness, owner, err = e.network.startReady(ctx, q.BindingID, p.Ready.request(q.Subscriber, reason))
		if err == nil {
			info = readiness.Info()
		}
	} else if report {
		req := p.reportRequest(q.Subscriber, delivery)
		req.FailedSMServingNodes = failed
		submitted, owner, err = e.network.startReport(ctx, q.BindingID, req)
		if err == nil {
			info = submitted.Info()
		}
	} else if alert {
		notification, owner, err = e.network.startAlert(ctx, q.BindingID, p.alertRequest(q.Subscriber))
		if err == nil {
			info = notification.Info()
		}
	} else if mt || mo {
		if mo {
			transfer, owner, err = e.beginMO(ctx, q)
		} else {
			transfer, owner, lookupID, err = e.beginMT(ctx, q)
		}
		if err == nil {
			info = transfer.Info()
		}
	} else if e.shared() {
		info, done, owner, err = e.network.start(ctx, q.BindingID, p.request(q.Subscriber))
	} else {
		info, done, err = e.binding.Start(ctx, p.request(q.Subscriber))
	}
	if err != nil {
		cancel(nil)
		stop()
		switch err {
		case ErrRoute, ErrMTSize, ErrMOSize, ErrAlertSize, ErrReportSize, ErrReadySize, ErrInvalid:
			return Operation{}, err
		case mapkit.ErrCapacity:
			return Operation{}, ErrLimit
		case mapkit.ErrParameter:
			return Operation{}, ErrInvalid
		default:
			return Operation{}, ErrInactive
		}
	}
	op := &operation{Operation: Operation{ID: "op-" + rand.Text(), CorrelationID: q.CorrelationID, State: "pending"}, key: key, request: q}
	op.BeginEnqueued = info.BeginEnqueued
	op.LookupID = lookupID
	op.AlertReason = q.AlertReason
	op.DeliveryOutcome = q.DeliveryOutcome
	op.FailedSMServingNodes = q.FailedSMServingNodes
	if e.network != nil {
		op.generation = info.Generation
	}
	if e.shared() {
		op.Ownership, op.cancel = owner, cancel
	}
	x := &exchange{op: op, info: info, done: done}
	e.pending++
	e.ops[op.ID], e.keys[key] = op, op
	if info.BeginEnqueued {
		if e.network == nil {
			x.policy, x.in = snapshot, make(chan *mapkit.SRISMInbound, 1)
			e.live[outbound(info)] = x
		}
		e.record(op, "invoke")
	}
	receipt := op.acceptance()
	e.workers.Go(func() {
		defer stop()
		defer cancel(nil)
		switch {
		case imsiCall != nil:
			awaitOutcome(ctx, e, op, imsiCall, func(o *operation, r mapkit.SendIMSIReply) { p.lookupOutcome(o, r) })
		case phaseCall != nil:
			awaitOutcome(ctx, e, op, phaseCall, func(o *operation, r mapkit.Phase1SRISMReply) { p.lookupOutcome(o, r) })
		case readiness != nil:
			awaitOutcome(ctx, e, op, readiness, readyOutcome)
		case submitted != nil:
			awaitOutcome(ctx, e, op, submitted, e.reportOutcome)
		case notification != nil:
			awaitOutcome(ctx, e, op, notification, alertOutcome)
		case transfer != nil:
			awaitOutcome(ctx, e, op, transfer, forwardOutcome)
		default:
			e.run(ctx, cancel, x)
		}
	})
	return receipt, nil
}

func awaitOutcome[R any](ctx context.Context, e *Engine, op *operation, call *mapkit.Call[R], classify func(*operation, R)) {
	out := <-call.Done()
	e.mu.Lock()
	defer e.mu.Unlock()
	if out.Err == nil {
		classify(op, out.Reply)
	}
	e.finish(op, out.Err, context.Cause(ctx))
}

func (op *operation) acceptance() Operation {
	return Operation{BeginEnqueued: op.BeginEnqueued, ID: op.ID, CorrelationID: op.CorrelationID, State: "queued", Ownership: op.Ownership, LookupID: op.LookupID,
		DeliveryOutcome: op.DeliveryOutcome, FailedSMServingNodes: op.FailedSMServingNodes, AlertReason: op.AlertReason}
}

// complete runs under mu exactly once, even for a refused local enqueue.
func (e *Engine) complete(op *operation, out mapkit.SRISMOutcome, cause error) {
	if out.Err == nil {
		e.sriOutcome(op, out.Reply)
	}
	e.finish(op, out.Err, cause)
}

func (e *Engine) sriOutcome(op *operation, reply mapkit.SRISMReply) {
	switch v := reply.(type) {
	case mapkit.SRISMResult:
		r, ok := e.profile.Routes[op.route]
		if e.network != nil {
			r, ok = e.profile.resolveRemote(op.request.Subscriber, v)
		}
		if ok && r.Subscriber == op.request.Subscriber && v.RoutingForm() == mapkit.RoutingUnqualified && v == r.result() {
			op.Outcome = "result"
			op.Result = &RoutingResult{RouteRef: "route-" + rand.Text(), ServingNode: r.ServingNode}
			e.authorizeMT(op, r, v)
		}
	case mapkit.UnknownSubscriber:
		if slices.Contains(e.profile.AllowedErrors, unknownSubscriber) {
			op.Outcome, op.Layer, op.MapError = "map_error", "map", unknownSubscriber
		}
	default:
		if e.shared() && e.network.classify != nil {
			e.network.classify(op, v)
		}
	}
}

// All procedures share terminal states and bounded retention.
func (e *Engine) finish(op *operation, failure, cause error) {
	op.cancel = nil
	op.State = "completed"
	switch failure {
	case mapkit.ErrTimeout, context.DeadlineExceeded:
		op.Outcome, op.Layer, op.Reason = "timeout", "dialogue", "deadline_expired"
	case mapkit.ErrTransport, mapkit.ErrClosed:
		op.Outcome, op.Layer, op.Reason = "transport_error", "link", "link_failed"
	case context.Canceled:
		if cause == errCanceled {
			op.Outcome, op.Layer, op.Reason = "canceled", "sim", "caller_canceled"
		} else if cause == errUnmatched {
			e.record(op, "unmatched")
			op.Outcome, op.Layer, op.Reason = "abort", "sim", "unmatched"
		} else {
			op.Outcome, op.Layer, op.Reason = "local_error", "sim", "invalid_exchange"
		}
	case nil:
		if op.Outcome == "" {
			op.Outcome, op.Layer, op.Reason = "local_error", "sim", "invalid_reply"
		}
	default:
		op.Outcome, op.Layer, op.Reason = "local_error", "sim", "invalid_exchange"
		switch failure.(type) {
		case mapkit.UserAbort:
			op.Outcome, op.Layer, op.Reason = "abort", "tcap", "user_abort"
		case mapkit.ProviderAbort:
			op.Outcome, op.Layer, op.Reason = "abort", "tcap", "provider_abort"
		case mapkit.DialogueRefusal:
			op.Outcome, op.Layer, op.Reason = "abort", "tcap", "dialogue_refusal"
		case mapkit.ComponentReject:
			op.Outcome, op.Layer, op.Reason = "reject", "tcap", "component_reject"
		}
	}
	e.record(op, "completed")
	e.release()
	if len(e.completed) == e.profile.Limits.Results {
		oldest := e.ops[e.completed[0]]
		if oldest.Result != nil {
			delete(e.grants, oldest.Result.RouteRef)
		}
		delete(e.ops, oldest.ID)
		delete(e.keys, oldest.key)
		e.completed = e.completed[1:]
	}
	e.completed = append(e.completed, op.ID)
}

func (e *Engine) release() {
	e.pending--
	if e.stopping && e.pending == 0 {
		close(e.drained)
	}
}

func (e *Engine) Operation(id string) (Operation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	op := e.ops[id]
	if op == nil {
		return Operation{}, ErrNotFound
	}
	view := op.Operation
	if view.Result != nil {
		result := *view.Result
		view.Result = &result
	}
	return view, nil
}

// StopAdmission closes both write gates and publishes the shared deadline
// before either drain starts. A later shutdown cannot extend the budget.
func (e *Engine) StopAdmission(ctx context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()
	until, ok := ctx.Deadline()
	if ctx.Err() != nil {
		until, ok = time.Now(), true
	}
	if ok && (e.drainUntil.IsZero() || until.Before(e.drainUntil)) {
		e.drainUntil = until
	}
	if !e.stopping {
		e.stopping = true
		if e.pending == 0 {
			close(e.drained)
		}
	}
}

// Shutdown keeps Receive alive while draining. Disconnect first on
// forced shutdown so the library arbitrates transport versus expiry.
func (e *Engine) Shutdown(ctx context.Context) {
	e.StopAdmission(ctx)
	select {
	case <-e.drained:
	case <-ctx.Done():
	}
	e.closeOnce.Do(func() {
		e.stopReceiver()
		e.binding.Close()
	})
	e.workers.Wait()
}

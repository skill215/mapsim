// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Loopback MAP JSON resources, request limits and stable redacted errors.
// SPDX-AI-Date: 2026-12-20

// Package control exposes the simulator's HTTP control plane.
package control

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/skill215/mapsim/internal/sim"
	"github.com/skill215/mapsim/internal/strictjson"
)

const base = "/sim/v1"

type api struct{ engine *sim.Engine }

func New(engine *sim.Engine) http.Handler {
	a := api{engine}
	mux := http.NewServeMux()
	mux.HandleFunc(base+"/links", a.links)
	mux.HandleFunc(base+"/capabilities", a.capabilities)
	mux.HandleFunc(base+"/preflight", a.preflight)
	mux.HandleFunc(base+"/commands/submit", a.submit)
	mux.HandleFunc(base+"/commands/resolve", a.resolve)
	mux.HandleFunc(base+"/links/{alias}/reopen", a.reopen)
	mux.HandleFunc(base+"/nodes/{node}/rules", a.rules)
	mux.HandleFunc(base+"/operations", a.submit)
	mux.HandleFunc(base+"/operations/{id}", a.operation)
	mux.HandleFunc(base+"/operations/{id}/cancel", a.cancel)
	mux.HandleFunc(base+"/events", a.events)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fail(w, http.StatusNotFound, "not_found", "Unknown resource")
	})
	return mux
}

func write(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func fail(w http.ResponseWriter, status int, code, message string) {
	write(w, status, map[string]string{"code": code, "message": message})
}

// Only fixed, public errors may cross this boundary.
func (a api) problem(w http.ResponseWriter, err error) {
	switch err {
	case sim.ErrInvalid:
		fail(w, 422, "invalid_request", err.Error())
	case sim.ErrRoute:
		fail(w, 422, "invalid_route", err.Error())
	case sim.ErrMTSize:
		fail(w, 422, "mt_too_large", err.Error())
	case sim.ErrMOSize:
		fail(w, 422, "mo_too_large", err.Error())
	case sim.ErrAlertSize:
		fail(w, 422, "alert_too_large", err.Error())
	case sim.ErrReportSize:
		fail(w, 422, "report_too_large", err.Error())
	case sim.ErrReadySize:
		fail(w, 422, "ready_too_large", err.Error())
	case sim.ErrNotFound:
		fail(w, 404, "not_found", err.Error())
	case sim.ErrConflict:
		fail(w, 409, "idempotency_conflict", err.Error())
	case sim.ErrStale:
		fail(w, 412, "stale_revision", err.Error())
	case sim.ErrPreflight:
		fail(w, 412, "preflight_failed", err.Error())
	case sim.ErrUncertain:
		fail(w, 410, "command_uncertain", err.Error())
	case sim.ErrInactive:
		message := err.Error()
		if a.engine.Link().SIGTRAN != nil {
			message = "SIGTRAN link inactive"
		}
		fail(w, 503, "link_inactive", message)
	case sim.ErrLinkBusy:
		fail(w, 409, "link_busy", err.Error())
	case sim.ErrLimit:
		fail(w, 429, "capacity", err.Error())
	case sim.ErrCursor:
		fail(w, 400, "invalid_cursor", err.Error())
	case sim.ErrGap:
		fail(w, 410, "event_gap", err.Error())
	default:
		fail(w, 500, "internal_error", "Operation unavailable")
	}
}

func method(w http.ResponseWriter, allowed string) {
	w.Header().Set("Allow", allowed)
	fail(w, 405, "method_not_allowed", "Unsupported method")
}

func decode(w http.ResponseWriter, r *http.Request, target any) bool {
	if kind := r.Header.Get("Content-Type"); kind != "" {
		media, _, err := mime.ParseMediaType(kind)
		if err != nil || media != "application/json" {
			fail(w, 415, "unsupported_media_type", "Expected application/json")
			return false
		}
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		fail(w, 413, "body_too_large", "Request body exceeds 64 KiB")
		return false
	}
	if err != nil || strictjson.Decode(data, target) != nil {
		fail(w, 400, "invalid_json", "Expected one JSON object with supported fields")
		return false
	}
	return true
}

func (a api) links(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		method(w, "GET")
		return
	}
	write(w, 200, map[string][]sim.LinkStatus{"links": {a.engine.Link()}})
}

func (a api) reopen(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		method(w, "POST")
		return
	}
	var empty struct{}
	if !decode(w, r, &empty) {
		return
	}
	if err := a.engine.Reopen(r.PathValue("alias")); err != nil {
		a.problem(w, err)
		return
	}
	write(w, 202, map[string]string{"state": "starting"})
}

func (a api) rules(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	switch r.Method {
	case "GET":
		view, tag, err := a.engine.Rules(node)
		if err != nil {
			a.problem(w, err)
			return
		}
		w.Header().Set("ETag", tag)
		write(w, 200, view)
	case "PUT":
		var body struct {
			Rules []sim.Rule `json:"rules"`
		}
		if !decode(w, r, &body) {
			return
		}
		tags := r.Header.Values("If-Match")
		if len(tags) > 1 || len(tags) == 1 && strings.TrimSpace(tags[0]) == "" {
			fail(w, 400, "invalid_precondition", "Expected one If-Match value")
			return
		}
		revision, tag, err := a.engine.ReplaceRules(node, r.Header.Get("If-Match"), body.Rules)
		if err != nil {
			a.problem(w, err)
			return
		}
		w.Header().Set("ETag", tag)
		write(w, 200, map[string]uint64{"revision": revision})
	default:
		method(w, "GET, PUT")
	}
}

func (a api) capabilities(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		method(w, "GET")
		return
	}
	write(w, 200, a.engine.Capabilities())
}

func (a api) preflight(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		method(w, "POST")
		return
	}
	var body sim.Preflight
	if !decode(w, r, &body) {
		return
	}
	tag, err := a.engine.Preflight(body)
	if err != nil {
		a.problem(w, err)
		return
	}
	w.Header().Set("ETag", tag)
	write(w, 200, map[string]string{"contract": body.Expected.Contract, "bootId": body.Expected.BootID, "cursor": body.Expected.Cursor})
}

func commandKey(w http.ResponseWriter, r *http.Request) string {
	if r.Method != "POST" {
		method(w, "POST")
		return ""
	}
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 || strings.TrimSpace(keys[0]) == "" || len(keys[0]) > 128 {
		fail(w, 400, "invalid_idempotency_key", "Expected one Idempotency-Key of up to 128 bytes")
		return ""
	}
	return keys[0]
}

func (a api) resolve(w http.ResponseWriter, r *http.Request) {
	key := commandKey(w, r)
	if key == "" {
		return
	}
	var body sim.Resolution
	if !decode(w, r, &body) {
		return
	}
	op, err := a.engine.Resolve(key, body)
	if err != nil {
		a.problem(w, err)
		return
	}
	w.Header().Set("Location", base+"/operations/"+op.ID)
	write(w, 200, op)
}

func (a api) submit(w http.ResponseWriter, r *http.Request) {
	key := commandKey(w, r)
	if key == "" {
		return
	}
	// Keep alertReason outside the JSON schema for every other
	// procedure, including AlertServiceCentre. Check even an empty value.
	var body struct {
		sim.Request
		AlertReason *string `json:"alertReason"`
	}
	if !decode(w, r, &body) {
		return
	}
	q := body.Request
	if body.AlertReason != nil {
		if q.Procedure != "ready-for-sm" {
			fail(w, 400, "invalid_json", "Expected one JSON object with supported fields")
			return
		}
		q.AlertReason = *body.AlertReason
	}
	var op sim.Operation
	var err error
	if r.URL.Path == base+"/commands/submit" {
		tags := r.Header.Values("If-Match")
		if len(tags) != 1 || strings.TrimSpace(tags[0]) == "" {
			fail(w, 428, "precondition_required", "Expected one preflight ETag")
			return
		}
		op, err = a.engine.SubmitGuarded(key, q, tags[0])
	} else {
		op, err = a.engine.Submit(key, q)
	}
	if err != nil {
		a.problem(w, err)
		return
	}
	w.Header().Set("Location", base+"/operations/"+op.ID)
	write(w, 202, op)
}

func (a api) cancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		method(w, "POST")
		return
	}
	var empty struct{}
	if !decode(w, r, &empty) {
		return
	}
	if err := a.engine.Cancel(r.PathValue("id")); err != nil {
		a.problem(w, err)
		return
	}
	write(w, 202, map[string]string{"state": "cancel_requested"})
}

func (a api) operation(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		method(w, "GET")
		return
	}
	op, err := a.engine.Operation(r.PathValue("id"))
	if err != nil {
		a.problem(w, err)
		return
	}
	write(w, 200, op)
}

func (a api) events(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		method(w, "GET")
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		a.problem(w, sim.ErrCursor)
		return
	}
	for key, values := range query {
		if (key != "limit" && key != "after") || len(values) != 1 || values[0] == "" {
			a.problem(w, sim.ErrCursor)
			return
		}
	}
	limit := 50
	if query.Has("limit") {
		limit, err = strconv.Atoi(query.Get("limit"))
		if err != nil {
			a.problem(w, sim.ErrCursor)
			return
		}
	}
	page, err := a.engine.Events(query.Get("after"), limit)
	if err != nil {
		a.problem(w, err)
		return
	}
	write(w, 200, page)
}

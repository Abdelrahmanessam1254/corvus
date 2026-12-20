package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"corvus/control/internal/detections"
	"corvus/control/internal/exceptions"
	"corvus/control/internal/history"
	"corvus/control/internal/ipset"
	"corvus/control/internal/store"
	"corvus/control/internal/traffic"
	"corvus/control/internal/validate"
)

// ------------------------------------------------------------------ explain, suggest, preview
//
// ADR-010 M2. POST /api/security-exceptions/suggest turns a refused request (found by its
// reference) into the narrowest exception that would have let it through; POST
// /api/security-exceptions/preview replays the stored request log of the last 7 days
// against an exception before it is saved. Both need the operator role, like creating
// an exception, and are audited as traffic.logs_viewed (they show logged requests).

// errLookupTimeout: the search of the stored request log ran out of time.
var errLookupTimeout = errors.New("request log search took too long")

// lookupRequest finds a request by its id ($request_id): the recent log buffer, then the
// stored request log of the day of at and the days around it (one search at a time,
// refLookupBudget). The address is masked when the setting asks for it.
func (s *Server) lookupRequest(ctx context.Context, rid string, at time.Time) (traffic.LogLine, string, error) {
	if l, ok := s.Traffic.FindRequest(rid); ok {
		return l, "recent", nil
	}
	if s.History == nil {
		return traffic.LogLine{}, "", history.ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, refLookupBudget)
	defer cancel()
	rec, err := s.History.FindRequest(ctx, rid, at)
	switch {
	case err == nil && rec != nil:
		l := rec.Line()
		if s.Traffic.MaskIPs != nil && s.Traffic.MaskIPs() {
			l.IP = traffic.MaskIP(l.IP)
		}
		return l, "history", nil
	case errors.Is(err, context.DeadlineExceeded):
		return traffic.LogLine{}, "", errLookupTimeout
	}
	return traffic.LogLine{}, "", history.ErrNotFound
}

func (s *Server) masking() bool { return s.Traffic.MaskIPs != nil && s.Traffic.MaskIPs() }

// suggestException: {"rid": "<32 hex digits>", "t": <unix seconds, optional>}. 200 with
// the request, the suggestion and the exception input for the default choices; 404 when
// the request is not found, 504 when the search ran out of time, 422 not_suggestable
// (with "reason", and "detection" when one decided) for a request no exception is
// suggested for.
func (s *Server) suggestException(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RID string `json:"rid"`
		T   int64  `json:"t"`
	}
	if !decodeLimit(w, r, &in, 4<<10) {
		return
	}
	rid := strings.ToLower(strings.TrimSpace(in.RID))
	if !traffic.IsRequestID(rid) {
		writeErr(w, 400, "invalid", "a request reference is 32 hexadecimal digits")
		return
	}
	if in.T < 0 {
		writeErr(w, 400, "invalid", "t: unix time in seconds")
		return
	}
	at := time.Now()
	if in.T > 0 {
		at = time.Unix(in.T, 0)
	}
	s.audit(r, "traffic.logs_viewed", "", map[string]string{"ref": rid, "purpose": "suggest"})
	l, source, err := s.lookupRequest(r.Context(), rid, at)
	switch {
	case errors.Is(err, errLookupTimeout):
		writeErr(w, 504, "timeout", "the request log search took too long; give the time of the request")
		return
	case err != nil:
		writeErr(w, 404, "not_found", "no request with this reference in the recent or stored request log")
		return
	}
	hosts, err := s.Store.ListProxyHosts(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	sg, err := exceptions.Suggest(&l, hosts, s.signatureCategories(), time.Now())
	if ns, ok := exceptions.IsNotSuggestable(err); ok {
		writeJSON(w, 422, map[string]any{"error": "not_suggestable", "reason": ns.Reason, "detection": ns.ID, "where": ns.Where,
			"message": "no exception is suggested for this request (" + ns.Reason + ")", "item": l})
		return
	} else if err != nil {
		fail(w, err)
		return
	}
	if s.masking() {
		sg.Client = "" // the address is hidden: only its network can be offered
	}
	e := sg.Exception(exceptions.Choices{})
	writeJSON(w, 200, map[string]any{"item": l, "source": source, "suggestion": sg, "input": exceptionInputOf(e)})
}

// exceptionInputOf is the body of POST /api/security-exceptions for an exception.
func exceptionInputOf(e store.SecurityException) map[string]any {
	return map[string]any{"name": e.Name, "reason": e.Reason, "enabled": e.Enabled, "scope": e.Scope, "host_ids": e.HostIDs,
		"match": e.Match, "skips": e.Skips, "review_at": e.ReviewAt, "expires_at": e.ExpiresAt, "origin": e.Origin}
}

// previewException: the body of POST /api/security-exceptions (name, reason and
// confirmations may be left out). 200 with the counts (exceptions.PreviewResult and the
// log mode); 422 when the exception is not valid; 409 history_off when no request log
// is stored; 429 busy while another preview runs; 499-like aborts end silently when the
// client went away (the console's Cancel).
func (s *Server) previewException(w http.ResponseWriter, r *http.Request) {
	var in exceptionInput
	if !decode(w, r, &in) {
		return
	}
	if s.History == nil {
		writeErr(w, 409, "history_off", "no request log is stored: the impact preview needs the stored request log (Settings → Retention)")
		return
	}
	mode := history.Load(r.Context(), s.Store).LogMode
	if mode == "off" {
		writeErr(w, 409, "history_off", "the request log is not stored (log mode off): the impact preview needs it")
		return
	}
	e := &store.SecurityException{Name: in.Name, Reason: in.Reason, Scope: in.Scope, HostIDs: in.HostIDs, Match: in.Match, Skips: in.Skips,
		ReviewAt: in.ReviewAt, ExpiresAt: in.ExpiresAt}
	if strings.TrimSpace(e.Name) == "" {
		e.Name = "preview"
	}
	if strings.TrimSpace(e.Reason) == "" {
		e.Reason = "preview"
	}
	lists, err := s.Store.ListIPLists(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	byID := map[int64]store.IPList{}
	for _, l := range lists {
		byID[l.ID] = l
	}
	hosts, err := s.Store.ListProxyHosts(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	hostIDs := map[int64]bool{}
	for _, h := range hosts {
		hostIDs[h.ID] = true
	}
	// the checks of saving it; the confirmations are asked for when it is saved
	if err := validate.SecurityException(e, validate.ConfirmClasses, time.Time{},
		func(id int64) string { return byID[id].Kind }, func(id int64) bool { return hostIDs[id] }); err != nil {
		fail(w, err)
		return
	}
	// IP lists by id: the entries stored in the database, or the range file a feed
	// downloaded (named by the hash the store keeps, never by the client)
	dir := &ipset.Dir{Path: s.Paths.ListDir()}
	listSet := func(id int64) (*ipset.Set, error) {
		l, ok := byID[id]
		if !ok {
			return nil, errors.New("no such list")
		}
		if l.DataHash != "" {
			if !ipset.ValidHash(l.DataHash) {
				return nil, errors.New("invalid list file")
			}
			return dir.Load(l.DataHash)
		}
		return ipset.FromEntries(l.Items)
	}
	m, err := exceptions.Compile(e, hosts, listSet)
	if err != nil {
		fail(w, validate.Errors{{Field: "match", Code: "invalid", Message: err.Error()}})
		return
	}
	opts := exceptions.PreviewOpts{Dir: s.History.LogDir(), Now: time.Now(), Skips: detections.Expand(e.Skips, s.signatureCategories())}
	if s.masking() {
		opts.Mask = traffic.MaskIP
	}
	res, err := exceptions.Preview(r.Context(), opts, m)
	switch {
	case errors.Is(err, exceptions.ErrBusy):
		writeErr(w, 429, "busy", "another impact preview is running; try again when it is done")
		return
	case err != nil:
		if r.Context().Err() == nil {
			fail(w, err)
		}
		return // the client went away (Cancel): nothing to answer
	}
	if s.firstLogView(r) {
		s.audit(r, "traffic.logs_viewed", "", map[string]string{"purpose": "preview"})
	}
	writeJSON(w, 200, map[string]any{"preview": res, "log_mode": mode, "warnings": validate.ExceptionWarnings(e)})
}

// signatureCategories: signature id → category of the active rule bundle, else of the
// built-in signatures (as the compiler expands cat:<category>).
func (s *Server) signatureCategories() map[string]string {
	out := map[string]string{}
	if s.Rules != nil {
		if b := s.Rules.Bundle(); b != nil {
			for _, sg := range b.Signatures {
				out[sg.ID] = detections.SignatureCategory(sg.ID, sg.Category)
			}
		}
	}
	if len(out) == 0 {
		for _, id := range detections.BuiltinSignatures() {
			out[id] = detections.SignatureCategory(id, "")
		}
	}
	return out
}

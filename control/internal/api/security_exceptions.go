package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"corvus/control/internal/store"
	"corvus/control/internal/validate"
)

// ------------------------------------------------------------------ security exceptions
//
// Exceptions (ADR-010) let matching requests skip named checks; see
// validate.SecurityException and internal/detections. Every change is deployed in one
// transaction (ADR-005) and audited as exception.<create|update|enable|disable|delete>
// on exception:<uid>, with the state before and after, the reason and the origin.

type exceptionInput struct {
	Name      string           `json:"name"`
	Reason    string           `json:"reason"`
	Enabled   *bool            `json:"enabled"`
	Scope     string           `json:"scope"`
	HostIDs   []int64          `json:"host_ids"`
	Match     store.Expression `json:"match"`
	Skips     []string         `json:"skips"`
	ReviewAt  *time.Time       `json:"review_at"`
	ExpiresAt *time.Time       `json:"expires_at"`
	Origin    json.RawMessage  `json:"origin"`
	// Warning classes the operator confirmed (validate.ConfirmClasses).
	Confirm []string `json:"confirm"`
}

// exceptionView is an exception as the API returns it, with read-only fields.
type exceptionView struct {
	store.SecurityException
	Sentence exceptionSentence `json:"sentence"`
	Warnings []string          `json:"warnings"`
	Expired  bool              `json:"expired"`
	// A "hosts" exception whose hosts were all deleted: it applies nowhere.
	Orphaned bool `json:"orphaned"`
	// Requests that used the exception in the last 24 hours and the time of the last
	// one (security_exceptions_hits.go). Hits24h is null when hits are not counted
	// (the history database is not available).
	Hits24h   *int64     `json:"hits_24h"`
	LastHitAt *time.Time `json:"last_hit_at"`
	// Enabled, unchanged and unused for 30 days. Informational: nothing is switched off.
	Stale bool `json:"stale"`
}

// exceptionSentence is the one-line summary the console shows ("On 2 hosts, for
// requests under /search, skip: …"), as a message key and its arguments so it can be
// translated.
type exceptionSentence struct {
	Key  string         `json:"key"`
	Args map[string]any `json:"args"`
}

func viewException(e store.SecurityException, now time.Time) exceptionView {
	key := "exceptions.sentence.hosts"
	if e.Scope == "all" {
		key = "exceptions.sentence.all"
	}
	var where []map[string]any
	for _, g := range e.Match.Groups {
		for _, c := range g {
			where = append(where, map[string]any{"field": c.Field, "op": c.Operator, "value": c.Value, "name": c.Name})
		}
	}
	return exceptionView{
		SecurityException: e,
		Sentence:          exceptionSentence{Key: key, Args: map[string]any{"hosts": len(e.HostIDs), "where": where, "groups": len(e.Match.Groups), "skips": e.Skips}},
		Warnings:          validate.ExceptionWarnings(&e),
		Expired:           e.Expired(now),
		Orphaned:          e.Scope == "hosts" && len(e.HostIDs) == 0,
	}
}

// origin accepts a small JSON object with a "kind" (default {"kind":"manual"}).
func exceptionOrigin(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return store.DefaultOrigin, nil
	}
	var o struct {
		Kind string `json:"kind"`
	}
	if len(raw) > 512 || json.Unmarshal(raw, &o) != nil || o.Kind == "" || len(o.Kind) > 32 {
		return nil, validate.Errors{{Field: "origin", Code: "invalid", Message: `origin must be a small object with a "kind"`}}
	}
	return raw, nil
}

// build applies the input to e and validates it. expiryChanged: an expiry must lie in
// the future only when it is set or changed (an expired exception can still be edited).
func (in exceptionInput) build(ctx context.Context, tx *store.Store, e *store.SecurityException, by *int64) error {
	expiryChanged := in.ExpiresAt != nil && (e.ExpiresAt == nil || !e.ExpiresAt.Equal(*in.ExpiresAt))
	e.Name, e.Reason, e.Scope, e.HostIDs, e.Match, e.Skips = in.Name, in.Reason, in.Scope, in.HostIDs, in.Match, in.Skips
	e.ReviewAt, e.ExpiresAt = in.ReviewAt, in.ExpiresAt
	if in.Enabled != nil {
		e.Enabled = *in.Enabled
	} else if e.ID == 0 {
		e.Enabled = true
	}
	origin, err := exceptionOrigin(in.Origin)
	if err != nil {
		return err
	}
	if e.ID == 0 || len(in.Origin) > 0 {
		e.Origin = origin
	}
	if e.ID == 0 {
		e.CreatedBy = by
	}
	e.UpdatedBy = by
	lists, err := tx.ListIPLists(ctx)
	if err != nil {
		return err
	}
	listKind := map[int64]string{}
	for _, l := range lists {
		listKind[l.ID] = l.Kind
	}
	hosts, err := tx.ListProxyHosts(ctx)
	if err != nil {
		return err
	}
	hostIDs := map[int64]bool{}
	for _, h := range hosts {
		hostIDs[h.ID] = true
	}
	now := time.Time{}
	if expiryChanged {
		now = time.Now()
	}
	if err := validate.SecurityException(e, in.Confirm, now, func(id int64) string { return listKind[id] }, func(id int64) bool { return hostIDs[id] }); err != nil {
		return err
	}
	return exceptionLimits(ctx, tx, e, hosts)
}

// exceptionLimits: at most validate.MaxExceptions in all, and MaxExceptionsPerHost that
// apply to one proxy host (exceptions for all hosts count for every host).
func exceptionLimits(ctx context.Context, tx *store.Store, e *store.SecurityException, hosts []store.ProxyHost) error {
	list, err := tx.ListSecurityExceptions(ctx)
	if err != nil {
		return err
	}
	perHost := map[int64]int{}
	others, all := 0, 0
	for _, x := range list {
		if x.ID == e.ID {
			continue
		}
		others++
		if x.Scope == "all" {
			all++
		}
		for _, h := range x.HostIDs {
			perHost[h]++
		}
	}
	if e.ID == 0 && others >= validate.MaxExceptions {
		return conflictError{fmt.Sprintf("at most %d security exceptions", validate.MaxExceptions)}
	}
	targets := e.HostIDs
	if e.Scope == "all" {
		targets = nil
		for _, h := range hosts {
			targets = append(targets, h.ID)
		}
	}
	for _, h := range targets {
		if perHost[h]+all+1 > validate.MaxExceptionsPerHost {
			return conflictError{fmt.Sprintf("at most %d security exceptions apply to one proxy host (host %d)", validate.MaxExceptionsPerHost, h)}
		}
	}
	return nil
}

func (s *Server) auditException(r *http.Request, action string, before, after *store.SecurityException) {
	cur := after
	if cur == nil {
		cur = before
	}
	s.audit(r, "exception."+action, "exception:"+cur.UID, map[string]any{"before": before, "after": after, "reason": cur.Reason, "origin": cur.Origin})
}

func (s *Server) listSecurityExceptions(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListSecurityExceptions(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	now := time.Now()
	hits := s.exceptionHits(now)
	out := make([]exceptionView, 0, len(list))
	for _, e := range list {
		v := viewException(e, now)
		hits.fill(&v, now)
		out = append(out, v)
	}
	writeJSON(w, 200, out)
}

func (s *Server) getSecurityException(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	e, err := s.Store.SecurityExceptionByID(r.Context(), id)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, 200, s.exceptionView(*e))
}

func (s *Server) createSecurityException(w http.ResponseWriter, r *http.Request) {
	var in exceptionInput
	if !decode(w, r, &in) {
		return
	}
	e := &store.SecurityException{}
	v, err := s.Deployer.Apply(r.Context(), userID(r), "create security exception "+in.Name, func(tx *store.Store) error {
		if err := in.build(r.Context(), tx, e, userID(r)); err != nil {
			return err
		}
		return tx.SaveSecurityException(r.Context(), e)
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.auditException(r, "create", nil, e)
	writeJSON(w, 201, map[string]any{"exception": s.exceptionView(*e), "version": v})
}

func (s *Server) updateSecurityException(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in exceptionInput
	if !decode(w, r, &in) {
		return
	}
	var before, e *store.SecurityException
	v, err := s.Deployer.Apply(r.Context(), userID(r), fmt.Sprintf("update security exception #%d", id), func(tx *store.Store) error {
		var err error
		if before, err = tx.SecurityExceptionByID(r.Context(), id); err != nil {
			return err
		}
		cp := *before
		e = &cp
		if err := in.build(r.Context(), tx, e, userID(r)); err != nil {
			return err
		}
		return tx.SaveSecurityException(r.Context(), e)
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.auditException(r, "update", before, e)
	writeJSON(w, 200, map[string]any{"exception": s.exceptionView(*e), "version": v})
}

// patchSecurityException switches an exception on or off ({"enabled": bool}; turning one
// on needs its confirmations again: {"enabled": true, "confirm": [...]}).
func (s *Server) patchSecurityException(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in struct {
		Enabled *bool    `json:"enabled"`
		Confirm []string `json:"confirm"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Enabled == nil {
		fail(w, validate.Errors{{Field: "enabled", Code: "required", Message: "enabled is required"}})
		return
	}
	on := *in.Enabled
	var before, e *store.SecurityException
	v, err := s.Deployer.Apply(r.Context(), userID(r), fmt.Sprintf("%s security exception #%d", onOff(on), id), func(tx *store.Store) error {
		var err error
		if before, err = tx.SecurityExceptionByID(r.Context(), id); err != nil {
			return err
		}
		cp := *before
		e = &cp
		if on && !before.Enabled {
			// the same checks as saving it, the expiry aside (shown as expired)
			if err := validate.SecurityException(e, in.Confirm, time.Time{}, nil, nil); err != nil {
				return err
			}
			if err := exceptionLimits(r.Context(), tx, e, nil); err != nil {
				return err
			}
		}
		if err := tx.SetSecurityExceptionEnabled(r.Context(), id, on, userID(r)); err != nil {
			return err
		}
		e, err = tx.SecurityExceptionByID(r.Context(), id)
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.auditException(r, onOff(on), before, e)
	writeJSON(w, 200, map[string]any{"exception": s.exceptionView(*e), "version": v})
}

func (s *Server) deleteSecurityException(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var before *store.SecurityException
	v, err := s.Deployer.Apply(r.Context(), userID(r), fmt.Sprintf("delete security exception #%d", id), func(tx *store.Store) error {
		var err error
		if before, err = tx.SecurityExceptionByID(r.Context(), id); err != nil {
			return err
		}
		return tx.DeleteSecurityException(r.Context(), id)
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.forgetExceptionHits(id)
	s.auditException(r, "delete", before, nil)
	writeJSON(w, 200, map[string]any{"version": v})
}

// ExceptionExpiryLoop redeploys when an enabled exception expires, so it leaves the
// rendered configuration (the gateway stops applying it at its expiry by itself, also
// while corvus-control is stopped). Checked every 30 seconds.
func (s *Server) ExceptionExpiryLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	since := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		since = s.redeployExpired(ctx, since, time.Now())
	}
}

// redeployExpired redeploys when an exception expired after since and by now; it returns
// the time to look from next.
func (s *Server) redeployExpired(ctx context.Context, since, now time.Time) time.Time {
	next, err := s.Store.NextSecurityExceptionExpiry(ctx, since)
	if err != nil || next == nil || next.After(now) {
		return since
	}
	if err := s.Deployer.Refresh(ctx, "security exception expired"); err != nil && ctx.Err() == nil {
		slog.Warn("redeploy after a security exception expired failed", "err", err)
	}
	return now
}

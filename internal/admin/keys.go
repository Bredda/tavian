package admin

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/bredda/tavian/internal/config"
	"github.com/bredda/tavian/internal/ids"
	"github.com/bredda/tavian/internal/store"
)

// ActionRevokeKey is recorded when an API key is revoked.
const ActionRevokeKey = "apikey.revoke"

// revocation is the answer to a revocation.
type revocation struct {
	ID        string    `json:"id"`
	RevokedAt time.Time `json:"revoked_at"`
	// AlreadyRevoked says that the key had been revoked before this call.
	AlreadyRevoked bool `json:"already_revoked"`
}

// revokeKey puts an API key, of the configuration file or of the database, on
// the revocation list. The record and the revocation are one transaction, and
// this gateway refuses the key before it answers.
func (a *api) revokeKey(w http.ResponseWriter, r *http.Request, c call) {
	if a.Store == nil || a.Keys == nil {
		writeError(w, http.StatusNotImplemented, "not_implemented", "this gateway has no database to keep revocations in")
		return
	}
	id := r.PathValue("id")
	if !config.ValidID(id) {
		writeError(w, http.StatusBadRequest, "invalid_request", "this is not an API key id")
		return
	}
	inFile := false
	for _, k := range a.Snap.Load().Keys {
		if k.ID == id {
			inFile = true
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	res, err := a.Store.RevokeAPIKey(ctx, id, inFile, store.AdminChange{
		EventID: ids.New(), OccurredAt: a.now(), Actor: c.actor, Action: ActionRevokeKey, Target: id,
		Outcome: store.OutcomeApplied, RequestID: c.requestID, RemoteAddr: c.remote,
	})
	switch {
	case errors.Is(err, store.ErrNotFound):
		if rerr := a.recordChange(r.Context(), c, ActionRevokeKey, id, store.OutcomeRejected, map[string]string{"code": "not_found"}); rerr != nil {
			a.Log.ErrorContext(r.Context(), "the rejection of an admin change could not be recorded", "error", rerr, "request_id", c.requestID)
		}
		a.observe(ActionRevokeKey, "rejected")
		writeError(w, http.StatusNotFound, "not_found", "no API key "+id+" in the running configuration or in the database")
	case err != nil:
		// the revocation and its record are one transaction: neither happened
		a.observe(ActionRevokeKey, "failed")
		a.Log.ErrorContext(r.Context(), "revoking an API key failed", "actor", c.actor, "key_id", id, "error", err, "request_id", c.requestID)
		writeError(w, http.StatusServiceUnavailable, "unavailable", "the key could not be revoked")
	default:
		a.Keys.Revoke(id)
		a.observe(ActionRevokeKey, "applied")
		a.Log.InfoContext(r.Context(), "admin change", "action", ActionRevokeKey, "actor", c.actor, "key_id", id, "request_id", c.requestID)
		writeJSON(w, http.StatusOK, revocation{ID: id, RevokedAt: res.RevokedAt, AlreadyRevoked: res.Already})
	}
}

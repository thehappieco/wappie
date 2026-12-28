package authapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/membership"
	"whatserver2/internal/store"
)

// POST /v1/devices/{id}/purge: an owner's "delete for good now" of a
// deleted number, the console's purge-number act (decision 0045's
// conditions: a cannot-undo confirmation, which is the page's, a step-up,
// the fresh-membership gate in a team, and item.purged with actor_kind app,
// which the janitor's purge writes). It moves the number's purge date to
// now (store.Devices.PurgeNow) and deletes nothing itself: the next hourly
// maintenance pass purges it, so it ends within about an hour, later if a
// client or a logout still holds the number, and never while
// WS_DELETED_NUMBER_PURGE=hold (docs/devices.md, "Purging at once").
//
// In this order, as a deletion's on the socket:
//
//  1. A person's session (never an API key), a UUID, and a body that is
//     empty or a purgeNowRequest.
//  2. An owner, by the session's role, as the fast path: anyone else gets
//     owner_only before any step-up prompt and learns nothing of the
//     number. The store checks the live role again under the workspace's
//     lock.
//  3. A recent step-up (internal/stepup), step_up_required otherwise.
//  4. The freshness hook, RequireFresh, before the store's transaction:
//     gated in a recorded team, never in a personal workspace (README 7.1).
//     Below enforce it only logs its verdict, as for a deletion and a
//     recovery ("at observe nothing is refused", the owner's decision of
//     2026-10-14): 0045's refusal of a stale owner's purge binds at enforce,
//     the contract's mode in the database, which answers 503
//     memberships_unconfirmed. Nothing here enforces it on its own, so the
//     purge, which cannot be undone, is not the one act refused at observe.
//  5. The store: a number the workspace does not have is not_found, a live
//     one not_deleted, one of an account that is closing account_closing,
//     one that is not what the request saw state_changed, and one already due, whose purge is under way, or
//     already purged here (its purged event kept), answers as the first
//     call did, with already true.
func (h *Handler) purgeNow(w http.ResponseWriter, r *http.Request) {
	session, user, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	device, err := uuid.Parse(r.PathValue("id"))
	if err != nil || device == uuid.Nil {
		fail(w, http.StatusBadRequest, "bad_request", "the device id must be a UUID")
		return
	}
	seen, ok := decodePurgeSeen(w, r)
	if !ok {
		return
	}
	if user.Role != "owner" {
		fail(w, http.StatusForbidden, "owner_only", purgeOwnerOnly)
		return
	}
	if h.Devices == nil {
		fail(w, http.StatusServiceUnavailable, "unavailable", "deleted numbers are not managed by this server")
		return
	}
	if !h.stepUpFresh(w, r, session) {
		return
	}
	if h.Freshness != nil {
		_, err := h.Freshness.RequireFresh(r.Context(), actDevicePurge, user.TenantID,
			membership.Party{User: user.ID, How: membership.IfStale})
		if !freshAnswer(w, err) || !h.stillIn(w, r, user) {
			return
		}
	}
	purged, err := h.Devices.PurgeNow(r.Context(), user.TenantID, user.ID, device, seen)
	switch {
	case errors.Is(err, store.ErrOwnerOnly):
		fail(w, http.StatusForbidden, "owner_only", purgeOwnerOnly)
		return
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, "not_found", "no such number in this workspace")
		return
	case errors.Is(err, store.ErrNotDeleted):
		fail(w, http.StatusConflict, "not_deleted", "this number is not deleted; only a deleted number can be deleted for good")
		return
	case errors.Is(err, store.ErrClosingWaits):
		fail(w, http.StatusConflict, "account_closing", "this account is closing; its numbers go with it")
		return
	case errors.Is(err, store.ErrDeletedChanged):
		fail(w, http.StatusConflict, "state_changed", "this number changed since it was read; nothing was deleted, read it again")
		return
	case err != nil:
		h.log().Error("purging a deleted number now failed", "device", device, "error", err)
		fail(w, http.StatusInternalServerError, "internal", "could not delete the number for good; nothing changed")
		return
	}
	if !purged.Already {
		// Loud on purpose, as the deletion's: what an operator reads
		// afterwards, beside the janitor's purge.
		h.log().Warn("a deleted number's purge was brought forward by an owner", "device", device, "by", user.ID,
			"deleted_at", purged.DeletedAt, "purge_after", purged.PurgeAfter)
	}
	send(w, http.StatusOK, purgeNowReply{DeviceID: device.String(), DeletedAt: purged.DeletedAt.UTC(),
		PurgeAfter: purged.PurgeAfter.UTC(), Already: purged.Already})
}

// purgeNowRequest is a purge now's body, which may be left out. Seen is the
// number as the page showed it when the person confirmed, both members as
// devices.deleted gave them: a purge cannot be undone, so one asked of a
// number that changed meanwhile is refused, state_changed. Without it nothing
// is compared.
type purgeNowRequest struct {
	Seen *struct {
		DeletedAt   *time.Time `json:"deleted_at"`
		Recoverable *bool      `json:"recoverable"`
	} `json:"seen"`
}

// decodePurgeSeen reads the body; nil for none, or for one with no seen.
func decodePurgeSeen(w http.ResponseWriter, r *http.Request) (*store.DeletedSeen, bool) {
	var req purgeNowRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	switch err := dec.Decode(&req); {
	case errors.Is(err, io.EOF):
		return nil, true
	case err != nil:
		fail(w, http.StatusBadRequest, "bad_request", "malformed request: "+err.Error())
		return nil, false
	case req.Seen == nil:
		return nil, true
	case req.Seen.DeletedAt == nil || req.Seen.Recoverable == nil:
		fail(w, http.StatusBadRequest, "bad_request", "seen needs deleted_at and recoverable")
		return nil, false
	}
	return &store.DeletedSeen{DeletedAt: *req.Seen.DeletedAt, Recoverable: *req.Seen.Recoverable}, true
}

// purgeNowReply is a purge now's answer: the number's dates as they stand
// (purge_after now at or before the answer, on the database's clock), and
// already when nothing was written because the purge was already due.
type purgeNowReply struct {
	DeviceID   string    `json:"device_id"`
	DeletedAt  time.Time `json:"deleted_at"`
	PurgeAfter time.Time `json:"purge_after"`
	Already    bool      `json:"already"`
}

// actDevicePurge is a purge now's name in the freshness hook's logs, beside
// the socket's device.delete and device.recover.
const actDevicePurge = "device.purge"

const purgeOwnerOnly = "only an owner of this workspace may delete a number for good"

package authapi

import (
	"context"
	"net/http"

	"github.com/google/uuid"

	"whatserver2/internal/membership"
	"whatserver2/internal/store"
)

// The contract's freshness hook at the routes' gated acts (README 7.1;
// design 2.6; the plan's 4.12), each before the act's store transaction:
// raising someone's flags (the actor and the recipient IfStale), withholding
// Read (the minute rule for the number's remaining key holders), and a
// standing service account, at its invitation and at its registration (the
// issuer IfStale). Each widens access, so it is gated in a personal
// workspace too (RequireWidening). Below enforce the verdicts are only
// logged; at enforce a refusal is 503 memberships_unconfirmed and nothing
// changes. A read the hook needs that fails answers 500 and changes
// nothing: the act is never let through unchecked. An act let through whose
// store transaction does not ask for the session itself reads it again
// (stillIn).

// fresh asks the hook for an act in tenant; false when it is refused,
// which is answered.
func (h *Handler) fresh(ctx context.Context, w http.ResponseWriter, act string, tenant uuid.UUID, parties ...membership.Party) bool {
	if h.Freshness == nil {
		return true
	}
	_, err := h.Freshness.RequireWidening(ctx, act, tenant, parties...)
	return freshAnswer(w, err)
}

// freshAnswer answers a hook's refusal, which only enforce makes.
func freshAnswer(w http.ResponseWriter, err error) bool {
	if err == nil {
		return true
	}
	membershipsUnconfirmed(w)
	return false
}

// stillIn reads the session and its person again once a hook let their act
// go on. At enforce the hook applies the document its GET brings before the
// verdict (DS61), and that may have ended the very session that asks (a
// recovery, a sign out everywhere) or changed the role the act was let in
// with. False when it did, which is answered.
func (h *Handler) stillIn(w http.ResponseWriter, r *http.Request, was store.User) bool {
	if h.Freshness == nil || !h.Freshness.Binding(r.Context()) {
		return true
	}
	_, now, ok := h.authenticate(w, r)
	if ok && now.Role != was.Role {
		fail(w, http.StatusForbidden, "not_authorized", "your role in this workspace has changed; this was not done")
		return false
	}
	return ok
}

// membershipsUnconfirmed answers what the platform must confirm first and
// has not.
func membershipsUnconfirmed(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "60")
	fail(w, http.StatusServiceUnavailable, "memberships_unconfirmed",
		"could not confirm your memberships with The Happie Co; try again in a minute")
}

// The acts' names in the hook's logs.
const (
	actPermissionRaise = "permission.raise"
	actPermissionRead  = "permission.withhold_read"
	actServiceInvite   = "service.invite"
	actServiceSignup   = "service.signup"
)

// freshPermission is the hook of a permission change by actor, read
// against the row as stored: a flag raised gates the actor and the
// recipient, Read withheld from someone who has it or holds the key is the
// minute rule. A change that does neither, or a caller who manages
// nothing (the store refuses them), asks nothing.
func (h *Handler) freshPermission(ctx context.Context, w http.ResponseWriter, user store.User, p store.DevicePermission) bool {
	if h.Freshness == nil || (user.Role != "owner" && user.Role != "admin") {
		return true
	}
	was, err := h.Users.StoredDevicePermission(ctx, user.TenantID, p.UserID, p.DeviceID)
	if err != nil {
		// Without the row the hook cannot tell what the change does, so it
		// is not made unchecked.
		h.log().Error("freshness: could not read a permission before its change", "tenant", user.TenantID, "error", err)
		fail(w, http.StatusInternalServerError, "internal", "could not check the permission; nothing changed")
		return false
	}
	if (p.Read && !was.Read) || (p.Send && !was.Send) || (p.Manage && !was.Manage) {
		parties := []membership.Party{{User: user.ID, How: membership.IfStale}}
		if p.UserID != user.ID {
			parties = append(parties, membership.Party{User: p.UserID, How: membership.IfStale})
		}
		if !h.fresh(ctx, w, actPermissionRaise, user.TenantID, parties...) {
			return false
		}
	}
	if !p.Read && (was.Read || was.HasKey) {
		_, err := h.Freshness.RequireBackups(ctx, actPermissionRead, user.TenantID, p.DeviceID, p.UserID)
		return freshAnswer(w, err)
	}
	return true
}

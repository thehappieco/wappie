package authapi

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/google/uuid"
	"whatserver2/internal/membership"
	"whatserver2/internal/store"
)

// serviceKeptMessage answers a change of a service account kept only for
// its keys, which the server's operator alone ends.
const serviceKeptMessage = "this service account is kept only for the keys of its numbers; ask the server's operator to end it"

func (h *Handler) memberError(w http.ResponseWriter, err error) {
	var deleted *store.ErrLastReaderOfDeleted
	switch {
	case errors.As(err, &deleted):
		// The numbers only for an owner: the store leaves the list empty for
		// anyone else, who learns neither a label nor a date.
		send(w, http.StatusConflict, struct {
			wireError
			Numbers []store.DeletedNumberRef `json:"numbers,omitempty"`
		}{wireError{Code: "last_reader_of_deleted", Message: "this person holds the last key of a deleted number that is not purged yet; " +
			"wait for its purge, or recover it and share its key with someone else first"}, deleted.Numbers})
	case errors.Is(err, store.ErrNoSession):
		// Ended between authenticate and the write.
		fail(w, http.StatusUnauthorized, "unauthorized", "that session has expired")
	case errors.Is(err, store.ErrPersonalWorkspace):
		fail(w, http.StatusConflict, "personal_workspace", "create a team workspace to invite people")
	case errors.Is(err, store.ErrInvitationsPaused), errors.Is(err, store.ErrMembershipHeld):
		invitationsPaused(w)
	case errors.Is(err, store.ErrTokensAreThePlatforms):
		tokensAreThePlatforms(w)
	case errors.Is(err, store.ErrManagedElsewhere):
		managedElsewhere(w)
	case errors.Is(err, store.ErrInviteInvalid):
		fail(w, http.StatusConflict, "invite_invalid", "the invitation is expired, revoked or already accepted")
	case errors.Is(err, store.ErrInviteNotRecoverable):
		fail(w, http.StatusConflict, "invite_not_recoverable", "the original code cannot be recovered; generate a new invitation")
	case errors.Is(err, store.ErrOwnerOnly):
		fail(w, http.StatusForbidden, "owner_only", "only an owner of this workspace may remove or disable the last key holder of a deleted number")
	case errors.Is(err, store.ErrWorkspaceBusy):
		w.Header().Set("Retry-After", "2")
		fail(w, http.StatusServiceUnavailable, "workspace_busy", "another change to this workspace is still running; try again in a few seconds")
	case errors.Is(err, store.ErrMembershipForbidden):
		fail(w, http.StatusForbidden, "not_authorized", "this action requires a workspace owner or an authorized administrator")
	case errors.Is(err, store.ErrConnectionAccountGrant):
		// An assistant connection's own account holds what it was
		// consented to (DS48).
		fail(w, http.StatusForbidden, "not_authorized",
			"an assistant connection's account takes only a number its key names and its person reads")
	case errors.Is(err, store.ErrLastOwner):
		fail(w, http.StatusConflict, "last_owner", "the workspace must retain an active owner")
	case errors.Is(err, store.ErrLastDeviceReader):
		fail(w, http.StatusConflict, "last_device_reader", "give another active member read access to this number before removing its last reader")
	case errors.Is(err, store.ErrServiceKept):
		fail(w, http.StatusConflict, "service_kept", serviceKeptMessage)
	case errors.Is(err, store.ErrInvalidMembership):
		fail(w, http.StatusBadRequest, "bad_request", "invalid role, status or invitation address")
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, "not_found", "no such member in this workspace")
	default:
		h.log().Error("workspace membership operation failed", "error", err)
		fail(w, http.StatusInternalServerError, "internal", "could not manage workspace members")
	}
}

// invitationsPaused answers a person invitation into a team The Happie Co
// names, issued or redeemed (the plan's DB6): 409, and no link to the
// platform's Members page, whose invitations reach Wappie only at enforce. A
// person whose removal is held gets it too, in every mode: no way in but the
// hold's end works for them.
func invitationsPaused(w http.ResponseWriter) {
	fail(w, http.StatusConflict, "invitations_paused", "people join this team through The Happie Co; "+
		"person invitations are paused here until Wappie applies the platform's members")
}

// tokensAreThePlatforms answers a standing service account's invitation,
// issued or redeemed, while the platform's tokens are on or the keys were
// retired (step 7's plan, 7.3): 409, as invitationsPaused. Such an
// account is what a general key acts as; a provisional one, a content
// consent's, still works.
func tokensAreThePlatforms(w http.ResponseWriter) {
	fail(w, http.StatusConflict, "tokens_are_the_platforms", "API tokens are made in The Happie Co's console here; "+
		"a standing service account's invitation is not issued")
}

func (h *Handler) members(w http.ResponseWriter, r *http.Request) {
	_, user, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	members, err := h.Users.Members(r.Context(), user.TenantID, user.ID)
	if err != nil {
		h.memberError(w, err)
		return
	}
	send(w, http.StatusOK, struct {
		Members []store.Member `json:"members"`
	}{members})
}

func (h *Handler) updateMember(w http.ResponseWriter, r *http.Request) {
	session, user, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	target, err := uuid.Parse(r.PathValue("userID"))
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", "user id must be a UUID")
		return
	}
	var req struct {
		Role   string `json:"role"`
		Status string `json:"status"`
		// StrandDeleted is the owner's strand override (decision 0040):
		// a disable goes on although the person holds the last key of
		// deleted numbers (strandOverride).
		StrandDeleted bool `json:"strand_deleted"`
	}
	if !decode(w, r, &req) {
		return
	}
	update := h.Users.UpdateMember
	if req.StrandDeleted {
		// On the sign-in budget, as a removal is: a flagged act may hold
		// the contract's state, which every contract write waits for.
		if !h.allow(w, r, user.Email) {
			return
		}
		if !h.strandOverride(w, r, session, user) {
			return
		}
		update = h.Users.UpdateMemberStrandDeleted
	}
	if err := update(r.Context(), user.TenantID, user.ID, target, req.Role, req.Status); err != nil {
		h.memberError(w, err)
		return
	}
	h.accessChanged()
	w.WriteHeader(http.StatusNoContent)
}

// strandOverride admits a member change that asks to strand deleted
// numbers (strand_deleted, on the disable and remove routes only): an
// owner, by the session's role as the fast path (owner_only for anyone
// else, before any step-up prompt, as a deletion's), with a recent
// step-up. The store checks the live role again under the workspace's
// lock, and lets the override through only where the platform will mail
// the other owners; elsewhere it answers last_reader_of_deleted, as
// without the flag. Where the platform manages the members nobody is asked
// for a step-up: managed_elsewhere comes first, and the store decides that
// again under the lock too.
func (h *Handler) strandOverride(w http.ResponseWriter, r *http.Request, session store.Session, user store.User) bool {
	managed, err := h.Users.MembersManaged(r.Context(), user.TenantID)
	if err != nil {
		h.memberError(w, err)
		return false
	}
	if managed {
		managedElsewhere(w)
		return false
	}
	if user.Role != "owner" {
		h.memberError(w, store.ErrOwnerOnly)
		return false
	}
	return h.stepUpFresh(w, r, session)
}

func (h *Handler) removeMember(w http.ResponseWriter, r *http.Request) {
	session, user, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	target, err := uuid.Parse(r.PathValue("userID"))
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", "user id must be a UUID")
		return
	}
	strand := false
	if v := r.URL.Query().Get("strand_deleted"); v != "" {
		if strand, err = strconv.ParseBool(v); err != nil {
			fail(w, http.StatusBadRequest, "bad_request", "strand_deleted must be true or false")
			return
		}
	}
	if !h.allow(w, r, user.Email) {
		return
	}
	remove := h.Users.RemoveMember
	if strand {
		if !h.strandOverride(w, r, session, user) {
			return
		}
		remove = h.Users.RemoveMemberStrandDeleted
	}
	if err := remove(r.Context(), user.TenantID, user.ID, target); err != nil {
		h.memberError(w, err)
		return
	}
	h.accessChanged()
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) inviteMember(w http.ResponseWriter, r *http.Request) {
	session, user, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	var req struct {
		Role  string `json:"role"`
		Email string `json:"email"`
		// Provisional asks for a content consent's service invitation:
		// thirty minutes, and an account that lives only as long as the
		// consent unless a connection takes it.
		Provisional bool `json:"provisional"`
	}
	if !decode(w, r, &req) {
		return
	}
	// A provisional invitation is a step of an assistant setup, and spends
	// the setups' budget rather than the sign-in one.
	if req.Provisional {
		if !h.allowSetup(w, r, user) {
			return
		}
	} else if !h.allow(w, r, user.Email) {
		return
	}
	if req.Provisional && (req.Role != store.RoleService || req.Email != "") {
		fail(w, http.StatusBadRequest, "bad_request", "a provisional invitation is for a service account, with no email")
		return
	}
	if req.Provisional {
		// A content consent's service account is the reader's way into the
		// archive: it waits for the person's fresh step-up, as the grants
		// sealed to it and the connection itself do (internal/stepup).
		if !h.stepUpFresh(w, r, session) {
			return
		}
		invite, invitation, err := h.Users.NewProvisionalServiceInvitationInSession(r.Context(), user.TenantID, user.ID, session.ID)
		if err != nil {
			h.memberError(w, err)
			return
		}
		send(w, http.StatusCreated, map[string]any{"invite": invite, "invitation": invitation, "email_sent": false})
		return
	}
	// A platform account invites no person here: the platform's console
	// does (DS53). A service invitation is not a person's, and stays.
	if req.Role != store.RoleService && h.platformManaged(user) {
		managedElsewhere(w)
		return
	}
	// A standing service account's invitation creates it as soon as it is
	// redeemed: the freshness hook asks for the inviting person's, before
	// anything is written (README 7.1, "creating ... a service account").
	if req.Role == store.RoleService && !h.fresh(r.Context(), w, actServiceInvite, user.TenantID,
		membership.Party{User: user.ID, How: membership.IfStale}) {
		return
	}
	invite, invitation, err := h.Users.NewMemberInvitationInSession(r.Context(), user.TenantID, user.ID, session.ID, req.Role, req.Email)
	if err != nil {
		h.memberError(w, err)
		return
	}
	send(w, http.StatusCreated, map[string]any{"invite": invite, "invitation": invitation, "email_sent": h.deliverWorkspaceInvite(r, user, invite, invitation.Email)})
}

func (h *Handler) accessChanged() {
	if h.AccessChanged != nil {
		h.AccessChanged()
	}
}

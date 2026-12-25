package authapi

import (
	"net/http"

	"whatserver2/internal/store"
)

// Stopping growth (DS53): in the hosted build, an account of The Happie Co
// platform creates no workspace here and invites no person, as the
// platform's console manages both (decision 0040). Nothing stored changes:
// its workspaces, members and pending invitations stay, a pending code is
// still revealed, revoked and redeemed, and service invitations, the
// provisional ones included, stay open. Self-hosted builds and local
// accounts are unchanged. With the contract at enforce the store refuses
// more, for every account (store.ErrManagedElsewhere).

// platformManaged reports whether an account is the platform's on this
// server: one that signs in through the identity provider (auth_source
// platform, as DS52's name rule reads it), while the provider is
// configured, which only the hosted build is (WS_PLATFORM_ISSUER). With the
// provider unset (self-hosted, or a rollback) no account is.
func (h *Handler) platformManaged(user store.User) bool {
	return h.Platform != nil && authSource(user) == store.PlatformAuthSource
}

// managedElsewhereMessage is the 409's message: where these acts went.
const managedElsewhereMessage = "The Happie Co's console manages this workspace's name, people and invitations; make this change there"

// managedElsewhere answers an act the platform's console owns: a platform
// account's in every mode (DS53), and at enforce anyone's that
// store.ErrManagedElsewhere refuses. 409, and nothing is written or spent.
func managedElsewhere(w http.ResponseWriter) {
	fail(w, http.StatusConflict, "managed_elsewhere", managedElsewhereMessage)
}

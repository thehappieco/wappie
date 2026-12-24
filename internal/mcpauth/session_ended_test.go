package mcpauth_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/membership"
	"whatserver2/internal/store"
)

// endingHook is a freshness hook whose GET ends the asking person's
// sessions, as an applied recovery does, and lets the act go on.
type endingHook struct {
	membership.Freshness
	pool *pgxpool.Pool
}

func (e endingHook) RequireWidening(ctx context.Context, _ string, tenant uuid.UUID, parties ...membership.Party) (membership.Verdict, error) {
	_, err := e.pool.Exec(ctx, `UPDATE sessions SET revoked_at = now() WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL`, tenant, parties[0].User)
	return membership.Verdict{}, err
}

// TestSessionEndedBeforeTheConsent: a session that ends between the hook
// and the store's transaction records no connection of any kind and no
// token, and is answered as an ended session is.
func TestSessionEndedBeforeTheConsent(t *testing.T) {
	refused := func(t *testing.T, h *attestedHarness, user store.User, path string, body any) {
		t.Helper()
		token, before := h.session(t, user), h.connections(t)
		h.handler.Membership = endingHook{pool: h.pool}
		expect(t, h.call(t, http.MethodPost, path, body, bearer(token)), http.StatusUnauthorized, "unauthorized")
		if after := h.connections(t); after != before {
			t.Errorf("%d connections, then %d", before, after)
		}
		// The same body from a live session is taken: only the session was
		// refused, and nothing of the consent was spent.
		h.handler.Membership = nil
		expect(t, h.call(t, http.MethodPost, path, body, bearer(h.session(t, user))), http.StatusCreated, "")
	}
	t.Run("an assistant", func(t *testing.T) {
		h := newSendHarness(t)
		requestID, service, _, prefix := h.prepareContent(t, h.owner.ID)
		refused(t, h.attestedHarness, h.owner, "/v1/mcp/connections", sendBody(t, requestID, prefix, service, true))
	})
	t.Run("an AI authorization", func(t *testing.T) {
		h := newAIHarness(t)
		refused(t, h.attestedHarness, h.owner, "/v1/mcp/connections", h.prepareAI(t, h.owner, nil).body)
	})
	t.Run("a token", func(t *testing.T) {
		h := newClientsHarness(t)
		h.verify(t, h.owner)
		h.activateTokens(t)
		requestID := h.tokenRequest(t, h.ownerToken)
		_, prefix := h.provisionalKey(t, "token")
		refused(t, h.attestedHarness, h.owner, "/v1/mcp/token-requests/"+requestID+"/bundle", tokenBody(t, prefix))
	})
}

package authapi_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"whatserver2/internal/store"
)

// TestSessionEndedBeforeTheInvitation: a session that ends once its request
// was let in issues no invitation, a service account's (standing or a
// consent's), a person's or a regenerated one, and is answered as an ended
// session is; the old code of the last still works.
func TestSessionEndedBeforeTheInvitation(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	owner, _ := memberAccount(t, h, "owner@example.com", "owner")
	_, pending, err := h.users.NewMemberInvitation(ctx, h.tenant, owner.ID, store.RoleService, "")
	if err != nil {
		t.Fatal(err)
	}
	live := func() (n int) {
		t.Helper()
		if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM invites WHERE revoked_at IS NULL`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const invites = "/v1/auth/workspaces/invites"
	for _, act := range []struct {
		name, path string
		body       any
	}{
		{"a service's", invites, map[string]any{"role": store.RoleService}},
		{"a consent's service's", invites, map[string]any{"role": store.RoleService, "provisional": true}},
		{"a person's", invites, map[string]any{"role": "member"}},
		{"a regenerated one", invites + "/" + pending.ID.String() + "/regenerate", nil},
	} {
		t.Run(act.name, func(t *testing.T) {
			token, _, err := h.users.StartSession(ctx, owner, "test")
			if err != nil {
				t.Fatal(err)
			}
			before := live()
			// The workspace's row holds the act at the start of its
			// transaction.
			hold, err := h.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer hold.Rollback(ctx)
			if _, err := hold.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, h.tenant); err != nil {
				t.Fatal(err)
			}
			var body map[string]any
			done := make(chan int, 1)
			go func() { done <- h.post(t, act.path, act.body, &body, token) }()
			waitBrowserBlocked(t, ctx, h.pool, int(hold.Conn().PgConn().PID()), 1)
			if _, err := hold.Exec(ctx, `UPDATE sessions SET revoked_at = now() WHERE user_id = $1`, owner.ID); err != nil {
				t.Fatal(err)
			}
			if err := hold.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if code := <-done; code != http.StatusUnauthorized || body["code"] != "unauthorized" {
				t.Errorf("answered %d %v", code, body)
			}
			if after := live(); after != before {
				t.Errorf("%d live invitations, then %d", before, after)
			}
			// A live session's own is issued.
			token, _, err = h.users.StartSession(ctx, owner, "test")
			if err != nil {
				t.Fatal(err)
			}
			if code := h.post(t, act.path, act.body, nil, token); code != http.StatusCreated {
				t.Errorf("a live session: %d", code)
			}
		})
	}
}

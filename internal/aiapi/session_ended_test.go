package aiapi_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
)

// TestSessionEndedBeforeTheSavedKey: a session that ends once its request
// was let in saves no AI key, and is answered as an ended session is.
func TestSessionEndedBeforeTheSavedKey(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	token := h.session(t, h.owner)
	item := map[string]any{"id": uuid.NewString(), "provider": "openai", "label": "Wappie", "suffix": "x9Z!",
		"envelope": base64.RawURLEncoding.EncodeToString(append([]byte("WKC1"), random(t, 60)...))}

	// The workspace's row holds the save at the start of its transaction.
	hold, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback(ctx)
	if _, err := hold.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, h.tenant); err != nil {
		t.Fatal(err)
	}
	done := make(chan reply, 1)
	go func() { done <- h.call(t, http.MethodPost, "/v1/ai/keychain", token, item) }()
	deadline := time.Now().Add(20 * time.Second)
	for waiting := false; !waiting; {
		if err := h.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`,
			int32(hold.Conn().PgConn().PID())).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if !waiting && time.Now().After(deadline) {
			t.Fatal("the save never waited for the workspace")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := hold.Exec(ctx, `UPDATE sessions SET revoked_at = now() WHERE user_id = $1`, h.owner.ID); err != nil {
		t.Fatal(err)
	}
	if err := hold.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	expect(t, <-done, http.StatusUnauthorized, "unauthorized")

	// Nothing was saved: a live session saves the same item.
	expect(t, h.call(t, http.MethodPost, "/v1/ai/keychain", h.session(t, h.owner), item), http.StatusCreated, "")
}

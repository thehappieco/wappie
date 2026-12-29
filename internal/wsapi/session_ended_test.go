package wsapi_test

import (
	"context"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"

	"whatserver2/internal/membership"
	"whatserver2/internal/wsapi"
)

// endingHook is a freshness hook whose GET ends the asking person's
// sessions, as an applied recovery does, and lets the act go on.
type endingHook struct {
	membership.Freshness
	end func(ctx context.Context, user uuid.UUID) error
}

func (e *endingHook) RequireWidening(ctx context.Context, _ string, _ uuid.UUID, parties ...membership.Party) (membership.Verdict, error) {
	return membership.Verdict{}, e.end(ctx, parties[0].User)
}

// Binding is false, so the act does not look at its session again (stillIn)
// and only the store's transaction sees that it ended.
func (e *endingHook) Binding(context.Context) bool { return false }

// TestSessionEndedBeforeTheKey: a session that ends between the hook and
// the store's transaction issues no API key, and its socket closes as an
// ended session's does: nothing is written to one, the refusal included.
func TestSessionEndedBeforeTheKey(t *testing.T) {
	hook := &endingHook{end: func(context.Context, uuid.UUID) error { return nil }}
	c := newDeletionConsoleWith(t, deletionOptions{fresh: hook, registry: true})
	ctx := context.Background()
	count := func() int {
		t.Helper()
		keys, err := c.keys.List(ctx, c.tenant.String())
		if err != nil {
			t.Fatal(err)
		}
		return len(keys)
	}
	owner, request := wsapi.Hello{Session: c.token}, wsapi.APIKeyRequest{Name: "erp", Scope: "read"}
	before := count()
	if f := ask(t, c.console, owner, wsapi.TypeKeyCreate, request); f.Type == wsapi.TypeError || count() != before+1 {
		t.Fatalf("a live session: %s %s", f.Type, f.Payload)
	}
	hook.end = func(ctx context.Context, user uuid.UUID) error {
		_, err := c.pool.Exec(ctx, `UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, user)
		return err
	}
	conn := connect(t, c.console, owner)
	send(t, conn, wsapi.TypeKeyCreate, request)
	readCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, answer, err := conn.Read(readCtx)
	if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Errorf("the ended session read %s, %v", answer, err)
	}
	if after := count(); after != before+1 {
		t.Errorf("%d keys, then %d", before+1, after)
	}
}

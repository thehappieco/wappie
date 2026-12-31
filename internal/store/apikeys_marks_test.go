package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/store"
)

// retain is one pass of the ended keys' deletion.
func retain(t *testing.T, w *applyWorld) store.APIKeyRetention {
	t.Helper()
	got, err := store.RetainAPIKeys(context.Background(), w.pool, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// TestAnOldTokensKeyWaitsForItsAccount: 14 months after an old local MCP
// token's revoke, its key stays while its standing account does, because
// no person holds the number's key: the janitor finds the account by that
// key alone. It is not counted as held. Once a person has the key, the next
// pass removes the account, and then the key. Another ended key, of an
// account that waits for nothing, goes at its 13 months.
func TestAnOldTokensKeyWaitsForItsAccount(t *testing.T) {
	ctx := context.Background()
	w := newOwnWorld(t)
	lonely := w.number(t, "Lonely")
	standing := w.standingAccount(t)
	w.reads(t, standing, lonely)
	token := w.legacyToken(t, w.owner, standing, lonely)
	bot := w.standingAccount(t)
	w.reads(t, bot, w.shared)
	other, err := w.apiKeys.IssueActingAsForDevices(ctx, w.tenant.String(), "deploy bot", store.ScopeRead, &w.owner, &bot, []uuid.UUID{w.shared}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.pool.Exec(ctx, `UPDATE api_keys SET revoked_at = clock_timestamp() - interval '14 months' WHERE id = ANY ($1)`,
		[]uuid.UUID{token, w.keyID(ctx, t, other)}); err != nil {
		t.Fatal(err)
	}
	// One hourly pass, as maintainOnce orders it.
	pass := func(what string, accounts, keys int64) {
		t.Helper()
		n, err := store.RemoveKeptLegacyAccounts(ctx, w.pool)
		if err != nil || n != accounts {
			t.Fatalf("%s: %d accounts removed, %v; want %d", what, n, err, accounts)
		}
		got, err := store.RetainAPIKeys(ctx, w.pool, time.Now())
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		var deleted int64
		for _, n := range got.Deleted {
			deleted += n
		}
		if deleted != keys || got.Held != 0 {
			t.Fatalf("%s: %+v, want %d keys deleted and none held", what, got, keys)
		}
	}
	pass("the first pass", 0, 1)
	pass("the second", 0, 0)
	if !w.member(t, standing) || !w.keyRevoked(t, token) {
		t.Fatal("the account or its key went while no person held the number's key")
	}
	w.grantAt(t, lonely, w.owner, 1)
	w.set(t, lonely, w.owner, true, false, false)
	pass("a person holds the key", 1, 1)
	if w.member(t, standing) {
		t.Fatal("the account stayed")
	}
}

// TestAnOrphansKeyWaitsForItsEnvelopes: a service account with no
// membership keeps its envelopes of the numbers no person reads, a deleted
// one too, and the sweep finds it by its ended key, or its ended
// connection, once Housekeeping has deleted its invitation. So the key
// stays past its 13 months until a person reads the numbers and the sweep
// deletes the envelopes.
func TestAnOrphansKeyWaitsForItsEnvelopes(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	p := w.person(t)
	at := w.at(t, "-1 hour")
	team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
	alone, deleted := w.number(t, team), w.number(t, team)
	svc := w.service(t, team, p.user, at)
	byKey := w.key(t, team, p.user, svc, at)
	// Only the connection names the second account.
	conn := w.aiConnection(t, team, p.user, w.keychain(t, team, p.user, at), at)
	byConnection := w.connectionKey(t, conn)
	w.exec(t, `UPDATE api_keys SET acts_as = NULL WHERE id = $1`, byConnection)
	var linked uuid.UUID
	if err := w.pool.QueryRow(ctx, `UPDATE mcp_connections SET status = 'revoked', revoked_at = now() WHERE id = $1 RETURNING service_user_id`, conn).
		Scan(&linked); err != nil {
		t.Fatal(err)
	}
	w.reads(t, team, deleted, svc)
	w.reads(t, team, alone, linked)
	w.deleteNumber(t, team, deleted)
	w.in(t, team, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM workspace_memberships WHERE tenant_id = $1 AND user_id = ANY ($2)`, team, []uuid.UUID{svc, linked})
		return err
	})
	w.exec(t, `DELETE FROM invites`)
	w.exec(t, `UPDATE api_keys SET revoked_at = clock_timestamp() - interval '14 months' WHERE id = ANY ($1)`, []uuid.UUID{byKey, byConnection})

	left := func() int { return w.count(t, team, `SELECT count(*) FROM api_keys`) }
	held := func(what string, want int) {
		t.Helper()
		r, err := w.c.SweepOrphanServices(ctx)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, a := range r.Actions {
			if a.Kind == store.ApplyHeld && a.Reason == store.HeldOrphanLastKey {
				n++
			}
		}
		if n != want {
			t.Fatalf("%s: %d accounts held, want %d: %+v", what, n, want, r.Actions)
		}
	}
	held("before the pass", 2)
	if got := retain(t, w); left() != 2 || got.Held != 0 {
		t.Fatalf("the pass: %+v, %d keys left, want both and none held", got, left())
	}
	held("after it", 2)
	w.reads(t, team, alone, p.user)
	w.reads(t, team, deleted, p.user)
	held("a person reads both", 0)
	if n := w.count(t, team, `SELECT count(*) FROM device_key_grants WHERE user_id = ANY ($1)`, []uuid.UUID{svc, linked}); n != 0 {
		t.Fatalf("%d envelopes left", n)
	}
	if got := retain(t, w); left() != 0 {
		t.Fatalf("the last pass: %+v, %d keys left", got, left())
	}
}

package store_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/store"
)

// The console's AI kinds (R4) and the integrations section's read model:
// one gone rule (the platform's P7), the roles of Wappie's own AI tab, the
// same writes as the tab, and the section due after each act.

// aiCommand takes a command of an AI kind by sub in the team, with no
// result yet.
func (w *actWorld) aiCommand(ctx context.Context, t *testing.T, kind string, user, sub uuid.UUID) store.ContractRun {
	t.Helper()
	w.cseq++
	id := uuid.New()
	inTenantTx(ctx, t, w.pool, w.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO contract_commands (id, generation, cseq, workspace_id, wseq, kind, section, actor, issued_at,
			body, body_key, signed_at) VALUES ($1, $2, $3, $4, $5, $6, 'integrations', $7, clock_timestamp(), '{}', $8, clock_timestamp())`,
			id, w.gen, w.cseq, w.tenant, w.cseq, kind, sub, make([]byte, 32))
		return err
	})
	return store.ContractRun{ID: id, Workspace: w.tenant, Sub: sub, User: user}
}

// ownerSub links the team's owner to a sub whose document names the team
// owner.
func (w *actWorld) ownerSub(t *testing.T) uuid.UUID {
	t.Helper()
	sub := linkSub(t, w.pool, w.owner)
	w.docRole(t, sub, "owner", "active")
	return sub
}

// aiLater makes the team's numbers and integrations sections and its
// snapshot due in an hour, so an act's due shows.
func (w *actWorld) aiLater(ctx context.Context, t *testing.T) {
	t.Helper()
	inTenantTx(ctx, t, w.pool, w.tenant, func(tx pgx.Tx) error {
		for _, q := range []string{
			`UPDATE contract_sections SET due_at = clock_timestamp() + interval '1 hour' WHERE workspace_id = $1 AND section IN ('numbers', 'integrations')`,
			`UPDATE contract_workspaces SET snapshot_due_at = clock_timestamp() + interval '1 hour' WHERE workspace_id = $1`,
		} {
			if tag, err := tx.Exec(ctx, q, w.tenant); err != nil {
				return err
			} else if tag.RowsAffected() == 0 {
				return errors.New("the statement changed no row")
			}
		}
		return nil
	})
}

// integrationsDueNow reports whether the team's integrations section is
// due now.
func (w *actWorld) integrationsDueNow(ctx context.Context, t *testing.T) bool {
	t.Helper()
	var due bool
	if err := w.pool.QueryRow(ctx, `SELECT due_at <= clock_timestamp() FROM contract_sections
		WHERE workspace_id = $1 AND section = 'integrations'`, w.tenant).Scan(&due); err != nil {
		t.Fatal(err)
	}
	return due
}

// aiState is what an AI act writes of a connection.
type aiState struct {
	status  string
	reason  string
	paused  *time.Time
	off     []string
	capTo   *int64
	revoked *time.Time
}

func (w *actWorld) aiState(ctx context.Context, t *testing.T, id uuid.UUID) aiState {
	t.Helper()
	var s aiState
	if err := w.pool.QueryRow(ctx, `SELECT status, coalesce(revoke_reason, ''), ai_paused_at, ai_off, ai_cap_tokens, revoked_at
		FROM mcp_connections WHERE id = $1`, id).Scan(&s.status, &s.reason, &s.paused, &s.off, &s.capTo, &s.revoked); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestAIActs: every refusal of the three AI kinds, in their order.
func TestAIActs(t *testing.T) {
	ctx := context.Background()
	w := newOwnWorld(t)
	ownerSub := w.ownerSub(t)
	idText, _ := w.connect(t, w.owner, store.KindAI, w.shared)
	conn := uuid.MustParse(idText)
	metaText, _ := w.connect(t, w.owner, store.KindMetadata, w.shared)
	meta := uuid.MustParse(metaText)
	member, memberSub := w.actor(t, "member", "member")
	admin, adminSub := w.actor(t, "admin", "admin")
	// An admin here whose document says member: neither a manager by
	// both sides nor the creator.
	halfAdmin, halfSub := w.actor(t, "admin", "member")
	gone := uuid.New()
	// The provider keys' world, made here on the world's own context: a
	// second AI integration naming the owner's keys, and a person whose
	// key the document does not name.
	live, _ := w.connect(t, w.owner, store.KindAI, w.shared)
	keys := w.aiKeysOf(t, w.owner)
	other, otherSub := w.actor(t, "member", "")
	theirs := w.aiKeysOf(t, other)

	narrow := func(user, sub, id uuid.UUID, n store.AINarrow) store.ContractAct {
		t.Helper()
		w.aiLater(ctx, t)
		act, err := w.c.RunAIIntegrationNarrow(ctx, w.aiCommand(ctx, t, kc.OpAIIntegrationNarrow, user, sub), id, n)
		if err != nil {
			t.Fatal(err)
		}
		if !w.integrationsDueNow(ctx, t) {
			t.Fatal("the integrations section is not due after a narrowing")
		}
		return act
	}
	capOf := func(m int64) store.AINarrow { return store.AINarrow{CapSet: true, Cap: m} }

	t.Run("params the kit refused", func(t *testing.T) {
		for _, n := range []store.AINarrow{{}, {CapSet: true}, {Pause: true, Function: "audio"}, {Function: "fax"}, {CapSet: true, Cap: -1}} {
			if _, err := w.c.RunAIIntegrationNarrow(ctx, w.aiCommand(ctx, t, kc.OpAIIntegrationNarrow, w.owner, ownerSub), conn, n); !errors.Is(err, store.ErrInvalidNarrow) {
				t.Errorf("%+v: %v", n, err)
			}
		}
	})
	t.Run("gone is done", func(t *testing.T) {
		ranAct(t, "narrow of no row", narrow(member, memberSub, gone, store.AINarrow{Pause: true}), nil)
		act, _, err := w.c.RunAIIntegrationRevoke(ctx, w.aiCommand(ctx, t, kc.OpAIIntegrationRevoke, member, memberSub), gone, true)
		ranAct(t, "revoke of no row", act, err)
		act, ended, err := w.c.RunAIProviderKeyDelete(ctx, w.aiCommand(ctx, t, kc.OpAIProviderKeyDelete, member, memberSub), gone)
		ranAct(t, "key delete of no key", act, err)
		if len(ended) != 0 {
			t.Fatalf("ended %v", ended)
		}
	})
	t.Run("another kind is not found", func(t *testing.T) {
		refusedWith(t, "narrow of a metadata connection", narrow(w.owner, ownerSub, meta, store.AINarrow{Pause: true}), nil, kc.CodeNotFound)
		act, _, err := w.c.RunAIIntegrationRevoke(ctx, w.aiCommand(ctx, t, kc.OpAIIntegrationRevoke, w.owner, ownerSub), meta, false)
		refusedWith(t, "revoke of a metadata connection", act, err, kc.CodeNotFound)
		if s := w.aiState(ctx, t, meta); s.status != "active" {
			t.Fatalf("the metadata connection: %+v", s)
		}
	})
	t.Run("roles", func(t *testing.T) {
		refusedWith(t, "a member who did not create it", narrow(member, memberSub, conn, store.AINarrow{Pause: true}), nil, kc.CodeNotAuthorized)
		refusedWith(t, "an admin the document calls member", narrow(halfAdmin, halfSub, conn, store.AINarrow{Pause: true}), nil, kc.CodeNotAuthorized)
		act, _, err := w.c.RunAIIntegrationRevoke(ctx, w.aiCommand(ctx, t, kc.OpAIIntegrationRevoke, member, memberSub), conn, false)
		refusedWith(t, "a member's revoke", act, err, kc.CodeNotAuthorized)
		if s := w.aiState(ctx, t, conn); s.paused != nil || s.status != "active" {
			t.Fatalf("a refusal wrote: %+v", s)
		}
	})
	t.Run("the cap is the least of both", func(t *testing.T) {
		// The sealed budget is 5,000,000: a cap at or above it changes
		// nothing.
		ranAct(t, "a cap above the budget", narrow(admin, adminSub, conn, capOf(6_000_000)), nil)
		ranAct(t, "a cap at the budget", narrow(admin, adminSub, conn, capOf(5_000_000)), nil)
		if s := w.aiState(ctx, t, conn); s.capTo != nil {
			t.Fatalf("a cap at or above the budget was written: %d", *s.capTo)
		}
		ranAct(t, "a cap below it", narrow(admin, adminSub, conn, capOf(1000)), nil)
		ranAct(t, "a higher cap after", narrow(admin, adminSub, conn, capOf(2000)), nil)
		if s := w.aiState(ctx, t, conn); s.capTo == nil || *s.capTo != 1000 {
			t.Fatalf("the cap: %v", s.capTo)
		}
		ranAct(t, "the least cap", narrow(w.owner, ownerSub, conn, capOf(1)), nil)
		if s := w.aiState(ctx, t, conn); s.capTo == nil || *s.capTo != 1 {
			t.Fatalf("the cap: %v", s.capTo)
		}
	})
	t.Run("functions and the pause", func(t *testing.T) {
		ranAct(t, "document off", narrow(w.owner, ownerSub, conn, store.AINarrow{Function: "document"}), nil)
		ranAct(t, "audio off", narrow(w.owner, ownerSub, conn, store.AINarrow{Function: "audio"}), nil)
		ranAct(t, "audio off again", narrow(w.owner, ownerSub, conn, store.AINarrow{Function: "audio"}), nil)
		if s := w.aiState(ctx, t, conn); !slices.Equal(s.off, []string{"audio", "document"}) {
			t.Fatalf("off: %v", s.off)
		}
		ranAct(t, "the pause", narrow(w.owner, ownerSub, conn, store.AINarrow{Pause: true}), nil)
		first := w.aiState(ctx, t, conn).paused
		ranAct(t, "the pause again", narrow(admin, adminSub, conn, store.AINarrow{Pause: true}), nil)
		if again := w.aiState(ctx, t, conn).paused; first == nil || again == nil || !again.Equal(*first) {
			t.Fatalf("the pause's time: %v then %v", first, again)
		}
	})
	t.Run("revoke, then ended is done", func(t *testing.T) {
		w.aiLater(ctx, t)
		act, ended, err := w.c.RunAIIntegrationRevoke(ctx, w.aiCommand(ctx, t, kc.OpAIIntegrationRevoke, admin, adminSub), conn, true)
		ranAct(t, "revoke", act, err)
		if len(ended) != 1 || ended[0].ID != conn.String() || ended[0].Reader != "enclave" || !w.integrationsDueNow(ctx, t) {
			t.Fatalf("ended %v", ended)
		}
		if s := w.aiState(ctx, t, conn); s.status != "revoked" || s.reason != store.ReasonConsole || s.revoked == nil {
			t.Fatalf("after the revoke: %+v", s)
		}
		act, ended, err = w.c.RunAIIntegrationRevoke(ctx, w.aiCommand(ctx, t, kc.OpAIIntegrationRevoke, admin, adminSub), conn, true)
		ranAct(t, "revoke again", act, err)
		if len(ended) != 0 {
			t.Fatalf("ended again: %v", ended)
		}
		// The role is judged before "ended counts as done".
		refusedWith(t, "a member on an ended one", narrow(member, memberSub, conn, capOf(10)), nil, kc.CodeNotAuthorized)
		ranAct(t, "a narrowing of an ended one", narrow(w.owner, ownerSub, conn, capOf(10)), nil)
		if s := w.aiState(ctx, t, conn); s.capTo == nil || *s.capTo != 1 {
			t.Fatalf("an ended one's cap was written: %v", s.capTo)
		}
	})
	t.Run("provider keys", func(t *testing.T) {
		// Another person's key: not_authorized, deleted or not (P7).
		act, _, err := w.c.RunAIProviderKeyDelete(ctx, w.aiCommand(ctx, t, kc.OpAIProviderKeyDelete, admin, adminSub), keys["google"])
		refusedWith(t, "an admin on the owner's key", act, err, kc.CodeNotAuthorized)
		w.aiLater(ctx, t)
		act, ended, err := w.c.RunAIProviderKeyDelete(ctx, w.aiCommand(ctx, t, kc.OpAIProviderKeyDelete, w.owner, ownerSub), keys["google"])
		ranAct(t, "the owner's delete", act, err)
		if len(ended) != 1 || ended[0].ID != live || !w.integrationsDueNow(ctx, t) {
			t.Fatalf("ended %v", ended)
		}
		if s := w.aiState(ctx, t, uuid.MustParse(live)); s.status != "revoked" || s.reason != store.ReasonAIKeyDeleted {
			t.Fatalf("the integration naming it: %+v", s)
		}
		act, ended, err = w.c.RunAIProviderKeyDelete(ctx, w.aiCommand(ctx, t, kc.OpAIProviderKeyDelete, w.owner, ownerSub), keys["google"])
		ranAct(t, "the owner's delete again", act, err)
		if len(ended) != 0 {
			t.Fatalf("ended again: %v", ended)
		}
		act, _, err = w.c.RunAIProviderKeyDelete(ctx, w.aiCommand(ctx, t, kc.OpAIProviderKeyDelete, admin, adminSub), keys["google"])
		refusedWith(t, "an admin on the owner's deleted key", act, err, kc.CodeNotAuthorized)
		// Its owner with no role in the document may not.
		act, _, err = w.c.RunAIProviderKeyDelete(ctx, w.aiCommand(ctx, t, kc.OpAIProviderKeyDelete, other, otherSub), theirs["anthropic"])
		refusedWith(t, "an owner of the key the document does not name", act, err, kc.CodeNotAuthorized)
		// ai_keychain is under the tenant's row security: read it in the
		// team.
		var deleted bool
		inTenantTx(ctx, t, w.pool, w.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT deleted_at IS NOT NULL FROM ai_keychain WHERE id = $1`, theirs["anthropic"]).Scan(&deleted)
		})
		if deleted {
			t.Fatal("a refused delete deleted it")
		}
	})
	// Every result was written in its act's transaction, at a seq; the
	// kit's refused params wrote nothing, and their rows stay open.
	var open, noSeq int
	if err := w.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE outcome IS NULL),
			count(*) FILTER (WHERE outcome IS NOT NULL AND state_seq IS NULL) FROM contract_commands`).Scan(&open, &noSeq); err != nil ||
		open != 5 || noSeq != 0 {
		t.Fatalf("%d rows open, %d results with no seq: %v", open, noSeq, err)
	}
}

// TestIntegrationsOf: the integrations section's read model: every live
// key of the workspace with its owner's sub, the AI rows live or ended
// within the window, newest first, with their month's charged tokens; no
// other kind; true zeros with no local workspace.
func TestIntegrationsOf(t *testing.T) {
	ctx := context.Background()
	w := newOwnWorld(t)
	ownerSub := w.ownerSub(t)
	first, _ := w.connect(t, w.owner, store.KindAI, w.shared)
	ended, _ := w.connect(t, w.owner, store.KindAI, w.shared)
	old, _ := w.connect(t, w.owner, store.KindAI, w.shared)
	w.connect(t, w.owner, store.KindMetadata, w.shared)
	for _, id := range []string{ended, old} {
		if _, _, err := w.conns.RevokeAI(ctx, w.tenant, w.owner, id, false); err != nil {
			t.Fatal(err)
		}
	}
	w.execOne(t, `UPDATE mcp_connections SET revoked_at = clock_timestamp() - interval '91 days' WHERE id = $1`, old)
	keys := w.aiKeysOf(t, w.owner)
	w.execOne(t, `INSERT INTO ai_usage_daily (tenant_id, day, authorization_id, device_id, feature, provider, model, keychain_id, origin,
		requester_id, charged_tokens) VALUES ($1, (clock_timestamp() AT TIME ZONE 'UTC')::date, $2, $3, 'audio', 'google', 'gemini-x', $4,
		'console', $5, 1234)`, w.tenant, first, w.shared, keys["google"], w.owner)
	w.execOne(t, `INSERT INTO ai_usage_daily (tenant_id, day, authorization_id, device_id, feature, provider, model, keychain_id, origin,
		requester_id, charged_tokens) VALUES ($1, (clock_timestamp() AT TIME ZONE 'UTC')::date - 40, $2, $3, 'audio', 'google', 'gemini-x', $4,
		'console', $5, 99999)`, w.tenant, first, w.shared, keys["google"], w.owner)

	read, ok, err := w.c.IntegrationsOf(ctx, w.tenant)
	if err != nil || !ok || !read.Local || read.Seq <= 0 || read.SnapshotSeq <= 0 || read.KeysOver || read.IntegrationsOver {
		t.Fatalf("the read: %+v %v %v", read, ok, err)
	}
	if len(read.Keys) != 2 {
		t.Fatalf("keys: %+v", read.Keys)
	}
	for _, k := range read.Keys {
		if k.OwnerSub == nil || *k.OwnerSub != ownerSub || k.ID != keys[k.Provider] || k.Label != k.Provider+" key" {
			t.Errorf("a key: %+v", k)
		}
	}
	if len(read.Integrations) != 2 || read.Integrations[0].ID.String() != ended || read.Integrations[1].ID.String() != first {
		t.Fatalf("integrations, newest first: %+v", read.Integrations)
	}
	live, gone := read.Integrations[1], read.Integrations[0]
	if live.Status != "active" || live.CreatedBySub == nil || *live.CreatedBySub != ownerSub || live.UsedTokens != 1234 ||
		len(live.Config) == 0 || live.AlertsUnreadable || live.Off == nil || live.CapTokens != nil {
		t.Errorf("the live one: %+v", live)
	}
	if _, err := store.ParseAIConfig(live.Config); err != nil {
		t.Errorf("its configuration: %v", err)
	}
	if gone.Status != "revoked" || gone.RevokeReason != store.ReasonConsole || gone.RevokedAt == nil {
		t.Errorf("the ended one: %+v", gone)
	}
	var stateSeq int64
	if err := w.pool.QueryRow(ctx, `SELECT state_seq FROM contract_sections WHERE workspace_id = $1 AND section = 'integrations'`,
		w.tenant).Scan(&stateSeq); err != nil || stateSeq != read.Seq {
		t.Fatalf("the section's state_seq: %d %v", stateSeq, err)
	}

	// A deleted key goes.
	if _, err := w.ai.DeleteKeychainItem(ctx, w.tenant, w.owner, keys["anthropic"]); err != nil {
		t.Fatal(err)
	}
	if read, _, err = w.c.IntegrationsOf(ctx, w.tenant); err != nil || len(read.Keys) != 1 || read.Keys[0].Provider != "google" {
		t.Fatalf("after a delete: %+v %v", read.Keys, err)
	}

	// No tenants row of that id: nothing but the seq.
	none := uuid.New()
	if _, err := w.pool.Exec(ctx, `INSERT INTO contract_workspaces (workspace_id, kind) VALUES ($1, 'team')`, none); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := w.c.SnapshotSeqForTest(ctx, none, time.Now()); err != nil || !ok {
		t.Fatalf("the snapshot's seq: %v %v", ok, err)
	}
	read, ok, err = w.c.IntegrationsOf(ctx, none)
	if err != nil || !ok || read.Local || len(read.Keys) != 0 || len(read.Integrations) != 0 || read.Keys == nil || read.Integrations == nil ||
		read.Switches.Set() {
		t.Fatalf("no local workspace: %+v %v %v", read, ok, err)
	}
}

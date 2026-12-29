package store_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/store"
)

// TestMCPOf: the mcp section's read model (R5) reads the workspace's
// switches and who changed them, its assistants' connections live or
// ended within 90 days, never an AI one, newest first, each with its
// numbers, its limits' hits (never the activation) and its seers (one
// with no sub only marked), the renewals waiting by consenter, the old
// local tokens by the console's own rule, and the outbound ledger's last
// 30 days by day; with no tenants row only the seq.
func TestMCPOf(t *testing.T) {
	ctx := context.Background()
	w := newOwnWorld(t)
	ownerSub := w.ownerSub(t)
	content, service := w.connect(t, w.owner, store.KindContent, w.shared)
	meta, _ := w.connect(t, w.owner, store.KindMetadata, w.shared)
	ended, _ := w.connect(t, w.owner, store.KindMetadata, w.shared)
	old, _ := w.connect(t, w.owner, store.KindMetadata, w.shared)
	w.connect(t, w.owner, store.KindAI, w.shared)
	renew, _ := w.connect(t, w.owner, store.KindContent, w.shared)
	for _, id := range []string{ended, old} {
		if _, err := w.conns.Revoke(ctx, w.tenant, w.owner, id); err != nil {
			t.Fatal(err)
		}
	}
	w.execOne(t, `UPDATE mcp_connections SET revoked_at = clock_timestamp() - interval '91 days' WHERE id = $1`, old)
	w.execOne(t, `UPDATE mcp_connections SET status = 'reseal', resealed_at = clock_timestamp() WHERE id = $1`, renew)
	w.execOne(t, `INSERT INTO mcp_connection_notices (connection_id, tenant_id, event) VALUES ($1, $2, 'daily_messages')`, content, w.tenant)
	w.execOne(t, `INSERT INTO mcp_connection_seen (connection_id, tenant_id, user_id) VALUES ($1, $2, $3)`, content, w.tenant, w.owner)
	w.execOne(t, `INSERT INTO mcp_connection_seen (connection_id, tenant_id, user_id, seen_at) VALUES ($1, $2, $3, now() + interval '1 second')`,
		content, w.tenant, service)
	w.execOne(t, `UPDATE tenants SET mcp_text = false, mcp_switched_at = clock_timestamp(), mcp_switched_by = $2 WHERE id = $1`,
		w.tenant, w.owner)

	// The ledger: a draft waiting, a refused one, a send that left, one
	// whose outcome is not known, one still sending, and one too old.
	w.draft(t, content, w.shared)
	for _, row := range []struct {
		kind, status, code string
		age                int
	}{
		{"draft", "refused", "blocked", 0}, {"send", "sent", "", 0}, {"send", "uncertain", "", 0},
		{"send", "sending", "", 0}, {"send", "sent", "", 31},
	} {
		w.execOne(t, `INSERT INTO mcp_outbound (id, tenant_id, connection_id, device_id, chat_key, kind, status, code, created_at)
			VALUES ($1, $2, $3, $4, 'chat', $5, $6, nullif($7, ''), now() - make_interval(days => $8::int))`,
			uuid.New(), w.tenant, content, w.shared, row.kind, row.status, row.code, row.age)
	}

	// Old local tokens: only the console's shape counts.
	legacyKey, err := w.apiKeys.IssueActingAsForDevices(ctx, w.tenant.String(), store.LegacyTokenPrefix+"Claude Desktop", store.ScopeRead,
		&w.owner, nil, []uuid.UUID{w.shared}, nil)
	if err != nil {
		t.Fatal(err)
	}
	legacy := w.keyID(ctx, t, legacyKey)
	in20 := time.Now().Add(20 * time.Minute)
	for _, k := range []struct {
		name    string
		devices []uuid.UUID
		expires *time.Time
	}{
		{store.LegacyTokenPrefix + "with a deadline", []uuid.UUID{w.shared}, &in20},
		{store.LegacyTokenPrefix + "unrestricted", nil, nil},
		{"Outra chave", []uuid.UUID{w.shared}, nil},
	} {
		if _, err := w.apiKeys.IssueActingAsForDevices(ctx, w.tenant.String(), k.name, store.ScopeRead, &w.owner, nil, k.devices, k.expires); err != nil {
			t.Fatal(err)
		}
	}

	read, ok, err := w.c.MCPOf(ctx, w.tenant)
	if err != nil || !ok || !read.Local || read.Seq <= 0 || read.SnapshotSeq <= 0 || read.ConnectionsOver || read.RenewalsOver ||
		read.LegacyTokensOver || read.ActivityOver {
		t.Fatalf("the read: %+v %v %v", read, ok, err)
	}
	if s := read.Switches; s.Text == nil || *s.Text || s.Media != nil || s.SwitchedAt == nil || s.SwitchedBy == nil || *s.SwitchedBy != w.owner ||
		read.SwitchedBySub == nil || *read.SwitchedBySub != ownerSub {
		t.Errorf("the switches: %+v %v", s, read.SwitchedBySub)
	}
	var ids []string
	for i, c := range read.Connections {
		ids = append(ids, c.ID.String())
		if i > 0 && c.CreatedAt.After(read.Connections[i-1].CreatedAt) {
			t.Errorf("connections not newest first: %+v", read.Connections)
		}
	}
	if !slices.Equal(ids, []string{renew, ended, meta, content}) {
		t.Fatalf("connections: %v, want %v", ids, []string{renew, ended, meta, content})
	}
	for _, c := range read.Connections {
		if c.ConsenterSub == nil || *c.ConsenterSub != ownerSub || !c.Restricted || !slices.Equal(c.Items, []uuid.UUID{w.shared}) || c.ItemsOver ||
			c.BudgetHits == nil || c.SeenBy == nil {
			t.Errorf("connection %s: %+v", c.ID, c)
		}
	}
	got := read.Connections[3]
	if got.Kind != store.KindContent || got.Status != "active" || len(got.BudgetHits) != 1 || got.BudgetHits[0].Code != "daily_messages" ||
		got.BudgetHits[0].At.IsZero() || !slices.Equal(got.SeenBy, []uuid.UUID{ownerSub}) || !got.SeenNoSub || got.SeenByOver {
		t.Errorf("the content connection: %+v", got)
	}
	if gone := read.Connections[1]; gone.Status != "revoked" || gone.RevokeReason != store.ReasonConsole || gone.RevokedAt == nil ||
		len(gone.BudgetHits) != 0 || len(gone.SeenBy) != 0 || gone.SeenNoSub {
		t.Errorf("the ended one: %+v", gone)
	}
	if len(read.Renewals) != 1 || read.Renewals[0].ConsenterSub == nil || *read.Renewals[0].ConsenterSub != ownerSub || read.Renewals[0].Count != 1 {
		t.Errorf("renewals: %+v", read.Renewals)
	}
	if len(read.LegacyTokens) != 1 || read.LegacyTokens[0].ID != legacy || read.LegacyTokens[0].Name != "Claude Desktop" ||
		read.LegacyTokens[0].CreatedBySub == nil || *read.LegacyTokens[0].CreatedBySub != ownerSub {
		t.Errorf("legacy tokens: %+v", read.LegacyTokens)
	}
	if len(read.Activity) != 1 || read.Activity[0].Connection.String() != content || read.Activity[0].Drafts != 1 ||
		read.Activity[0].Sends != 2 || !kc.ValidDay(read.Activity[0].Day) {
		t.Errorf("activity: %+v", read.Activity)
	}
	var stateSeq int64
	if err := w.pool.QueryRow(ctx, `SELECT state_seq FROM contract_sections WHERE workspace_id = $1 AND section = 'mcp'`,
		w.tenant).Scan(&stateSeq); err != nil || stateSeq != read.Seq {
		t.Fatalf("the section's state_seq: %d %v", stateSeq, err)
	}

	// A revoked old token goes.
	w.execOne(t, `UPDATE api_keys SET revoked_at = clock_timestamp() WHERE id = $1`, legacy)
	if read, _, err = w.c.MCPOf(ctx, w.tenant); err != nil || len(read.LegacyTokens) != 0 {
		t.Fatalf("after a revoke: %+v %v", read.LegacyTokens, err)
	}

	// No tenants row of that id: nothing but the seq.
	none := uuid.New()
	if _, err := w.pool.Exec(ctx, `INSERT INTO contract_workspaces (workspace_id, kind) VALUES ($1, 'team')`, none); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := w.c.SnapshotSeqForTest(ctx, none, time.Now()); err != nil || !ok {
		t.Fatalf("the snapshot's seq: %v %v", ok, err)
	}
	read, ok, err = w.c.MCPOf(ctx, none)
	if err != nil || !ok || read.Local || read.Connections == nil || len(read.Connections) != 0 || read.Renewals == nil ||
		read.LegacyTokens == nil || read.Activity == nil || len(read.Activity) != 0 || read.Switches.Set() || read.SwitchedBySub != nil {
		t.Fatalf("no local workspace: %+v %v %v", read, ok, err)
	}
}

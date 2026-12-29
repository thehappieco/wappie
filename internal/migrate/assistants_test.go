package migrate

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/pgtest"
)

// Migration 0056, the assistants' share of the settings part (R4/R5): the
// switch, the two sections' rows, the notify-only triggers and the
// down-step.

// assistantsRow inserts a decoded wappie ledger row of kind in section of
// workspace, open, delivered again or not: its id.
func assistantsRow(t *testing.T, pool execer, workspace uuid.UUID, kind, section string, again bool) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := pool.Exec(context.Background(), `INSERT INTO contract_commands (id, producer, generation, cseq, workspace_id, wseq,
		kind, section, actor, issued_at, body, body_key, signed_at, again)
		VALUES ($1, 'wappie', $2, 1, $3, 1, $4, $5, $6, clock_timestamp(), '{}', $7, clock_timestamp(), $8)`,
		id, uuid.New(), workspace, kind, section, uuid.New(), make([]byte, 32), again); err != nil {
		t.Fatal(err)
	}
	return id
}

// sectionsOf are the names of a workspace's contract_sections rows, sorted.
func sectionsOf(t *testing.T, pool *pgxpool.Pool, workspace uuid.UUID) []string {
	t.Helper()
	var out []string
	if err := pool.QueryRow(context.Background(), `SELECT coalesce(array_agg(section ORDER BY section), '{}') FROM contract_sections
		WHERE workspace_id = $1`, workspace).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestMigration0056: 0056 applies at 55 and the database is then this
// binary's; the switch starts off and refuses a value it does not know;
// every recorded workspace has its integrations and mcp rows, and one
// recorded after gets all three of Wappie's own; and each table a section
// shows notifies its tag and workspace once per transaction, while what no
// section shows (a key's last use, its access version, a provider key's
// envelope, a workspace's byte counters, a switch set to what it was)
// notifies nothing.
func TestMigration0056(t *testing.T) {
	ctx := context.Background()
	lg := quietLogger(t)
	pool := pgtest.Empty(t)
	if err := run(ctx, pool, lg, migrationsThrough(t, 55)); err != nil {
		t.Fatal(err)
	}
	w := newContractWorld(t, pool)
	if _, err := pool.Exec(ctx, `INSERT INTO contract_workspaces(workspace_id,kind,wversion,status) VALUES ($1,'team',2,'open')`, w.tenant); err != nil {
		t.Fatal(err)
	}
	if got := sectionsOf(t, pool, w.tenant); !slices.Equal(got, []string{"numbers"}) {
		t.Fatalf("at 55: sections %v", got)
	}
	through56 := migrationsThrough(t, 56)
	if err := run(ctx, pool, lg, through56); err != nil {
		t.Fatal(err)
	}
	if err := requireCurrent(ctx, pool, through56); err != nil {
		t.Fatalf("at 56: %v", err)
	}
	var assistants string
	if err := pool.QueryRow(ctx, `SELECT assistants FROM contract_settings_state`).Scan(&assistants); err != nil || assistants != "off" {
		t.Fatalf("after 0056: assistants %q, %v", assistants, err)
	}
	if got := sectionsOf(t, pool, w.tenant); !slices.Equal(got, []string{"integrations", "mcp", "numbers"}) {
		t.Fatalf("after 0056: a recorded workspace's sections %v", got)
	}
	var personal uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT id FROM tenants WHERE personal_owner_id = $1`, w.owner).Scan(&personal); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO contract_workspaces(workspace_id,kind) VALUES ($1,'personal')`, personal); err != nil {
		t.Fatal(err)
	}
	if got := sectionsOf(t, pool, personal); !slices.Equal(got, []string{"integrations", "mcp", "numbers"}) {
		t.Fatalf("a workspace recorded after 0056: sections %v", got)
	}
	if _, err := pool.Exec(ctx, `UPDATE contract_settings_state SET assistants = 'read'`); sqlState(err) != "23514" {
		t.Fatalf("a switch value 0056 does not know: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE contract_settings_state SET assistants = 'on'`); err != nil {
		t.Fatalf("the switch on: %v", err)
	}

	s := newSettingsWatch(t, pool)
	ws := w.tenant.String()
	key, item := uuid.New(), uuid.New()
	for _, step := range []struct {
		name, sql string
		args      []any
		want      []string
	}{
		{"a switch", `UPDATE tenants SET mcp_text = true WHERE id = $1`, []any{w.tenant}, []string{"mcp:" + ws, "ai:" + ws}},
		{"the same switch", `UPDATE tenants SET mcp_text = true WHERE id = $1`, []any{w.tenant}, nil},
		{"who switched", `UPDATE tenants SET mcp_switched_at = now(), mcp_switched_by = $2 WHERE id = $1`, []any{w.tenant, w.owner},
			[]string{"mcp:" + ws, "ai:" + ws}},
		{"the byte counters", `UPDATE tenants SET storage_archive_bytes = 10 WHERE id = $1`, []any{w.tenant}, nil},
		{"a provider key", `INSERT INTO ai_keychain(id, tenant_id, user_id, provider, label, suffix, envelope)
			VALUES ($1, $2, $3, 'openai', 'Chave', 'abcd', decode('00', 'hex'))`, []any{item, w.tenant, w.owner}, []string{"ai:" + ws}},
		{"its label", `UPDATE ai_keychain SET label = 'Outra' WHERE id = $1`, []any{item}, []string{"ai:" + ws}},
		{"its envelope", `UPDATE ai_keychain SET envelope = decode('01', 'hex') WHERE id = $1`, []any{item}, nil},
		{"its deletion", `UPDATE ai_keychain SET deleted_at = now(), envelope = decode('', 'hex') WHERE id = $1`, []any{item}, []string{"ai:" + ws}},
		{"a key", `INSERT INTO api_keys(id, tenant_id, prefix, key_hash, name, created_by) VALUES ($1, $2, 'ab12cd34', 'hash', 'Token', $3)`,
			[]any{key, w.tenant, w.owner}, []string{"mcp:" + ws}},
		{"its last use", `UPDATE api_keys SET last_used_at = now() WHERE id = $1`, []any{key}, nil},
		{"its access version", `UPDATE api_keys SET access_version = access_version + 1 WHERE id = $1`, []any{key}, nil},
		{"a number of it", `INSERT INTO api_key_devices(api_key_id, device_id) VALUES ($1, $2)`, []any{key, w.device}, []string{"mcp:" + ws}},
		{"its revocation", `UPDATE api_keys SET revoked_at = now() WHERE id = $1`, []any{key}, []string{"mcp:" + ws}},
		{"the key gone", `DELETE FROM api_keys WHERE id = $1`, []any{key}, []string{"mcp:" + ws}},
		{"the provider key gone", `DELETE FROM ai_keychain WHERE id = $1`, []any{item}, []string{"ai:" + ws}},
	} {
		if got := s.change(t, w.tenant, step.sql, step.args...); !heardOnly(got, step.want...) {
			t.Errorf("%s: heard %v, want %v", step.name, got, step.want)
		}
	}
}

// TestMigration0056DownStep: 0056's down-step refuses while a later
// migration is applied, the assistants switch is on, or an ai.* or mcp.*
// row delivered again is open, and changes nothing then (a wappie row of
// another kind delivered again, or one answered, holds nothing back); else
// it says what it drops, deletes the integrations and mcp sections, and
// leaves exactly 55's schema, on which a binary that knows 55 starts, 0056
// applies again, and 0055's down-step runs after 0056's.
func TestMigration0056DownStep(t *testing.T) {
	ctx := context.Background()
	lg := quietLogger(t)
	through55 := migrationsThrough(t, 55)
	base := pgtest.Empty(t)
	if err := run(ctx, base, lg, through55); err != nil {
		t.Fatal(err)
	}
	through56 := migrationsThrough(t, 56)
	pool := pgtest.Empty(t)
	if err := run(ctx, pool, lg, through56); err != nil {
		t.Fatal(err)
	}
	w := newContractWorld(t, pool)
	if _, err := pool.Exec(ctx, `INSERT INTO contract_workspaces(workspace_id,kind,wversion,status) VALUES ($1,'team',2,'open')`, w.tenant); err != nil {
		t.Fatal(err)
	}
	assistantsRow(t, pool, w.tenant, "item.rename", "numbers", true)
	answered := assistantsRow(t, pool, w.tenant, "mcp.connection_revoke", "mcp", true)
	if _, err := pool.Exec(ctx, `UPDATE contract_commands SET outcome = 'ran', result_at = now(), state_seq = 1 WHERE id = $1`, answered); err != nil {
		t.Fatal(err)
	}
	again := assistantsRow(t, pool, w.tenant, "ai.integration_revoke", "integrations", true)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE contract_settings_state SET assistants = 'on'`)

	counts := func() (rows int, has56 bool, sections int) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM schema_migrations),
			EXISTS(SELECT 1 FROM schema_migrations WHERE version = 56), (SELECT count(*) FROM contract_sections)`).
			Scan(&rows, &has56, &sections); err != nil {
			t.Fatal(err)
		}
		return rows, has56, sections
	}
	refused := func(want string) {
		t.Helper()
		before, _, sections := counts()
		if _, err := pool.Exec(ctx, downStepSQL(t, 56)); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("the down-step with %s: %v", want, err)
		}
		if rows, has56, after := counts(); rows != before || !has56 || after != sections {
			t.Fatalf("a refused down-step changed something: %d ledger rows (was %d), version 56 %v, %d sections (was %d)",
				rows, before, has56, after, sections)
		}
	}
	exec(`INSERT INTO schema_migrations(version,name,checksum,duration_ms) VALUES (57,'later','x',0)`)
	refused("a migration after 0056 is applied")
	exec(`DELETE FROM schema_migrations WHERE version = 57`)
	refused("the assistants switch is on: run whatserverd contract assistants off first")
	exec(`UPDATE contract_settings_state SET assistants = 'off'`)
	refused("an ai.* or mcp.* command delivered again is still open")
	exec(`UPDATE contract_commands SET outcome = 'ran', result_at = now(), state_seq = 1 WHERE id = $1`, again)
	// 0055's guard holds while 56 is applied.
	if _, err := pool.Exec(ctx, downStepSQL(t, 55)); err == nil || !strings.Contains(err.Error(), "a migration after 0055 is applied") {
		t.Fatalf("0055's down-step while 56 is applied: %v", err)
	}

	cfg := pool.Config()
	var mu sync.Mutex
	var notices []string
	cfg.ConnConfig.OnNotice = func(_ *pgconn.PgConn, n *pgconn.Notice) {
		mu.Lock()
		defer mu.Unlock()
		notices = append(notices, n.Message)
	}
	operator, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer operator.Close()
	if _, err := operator.Exec(ctx, downStepSQL(t, 56)); err != nil {
		t.Fatalf("the down-step: %v", err)
	}
	mu.Lock()
	want := "dropping 1 integrations sections, 1 mcp sections"
	if !slices.Contains(notices, want) {
		t.Errorf("the down-step's notices: %q, want %q", notices, want)
	}
	mu.Unlock()
	if got := sectionsOf(t, pool, w.tenant); !slices.Equal(got, []string{"numbers"}) {
		t.Fatalf("after the down-step: sections %v", got)
	}

	got, want55 := schemaShape(t, pool), schemaShape(t, base)
	if !slices.Equal(got, want55) {
		for _, f := range got {
			if !slices.Contains(want55, f) {
				t.Errorf("after the down-step: %q is not 55's", f)
			}
		}
		for _, f := range want55 {
			if !slices.Contains(got, f) {
				t.Errorf("after the down-step: 55's %q is missing", f)
			}
		}
	}
	if err := requireCurrent(ctx, pool, through55); err != nil {
		t.Fatalf("a binary that knows 55 after the down-step: %v", err)
	}
	// A workspace recorded now gets its numbers row alone, as at 55.
	var personal uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT id FROM tenants WHERE personal_owner_id = $1`, w.owner).Scan(&personal); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO contract_workspaces(workspace_id,kind) VALUES ($1,'personal')`, personal)
	if got := sectionsOf(t, pool, personal); !slices.Equal(got, []string{"numbers"}) {
		t.Fatalf("a workspace recorded after the down-step: sections %v", got)
	}
	if err := run(ctx, pool, lg, through56); err != nil {
		t.Fatalf("0056 again: %v", err)
	}
	if got := sectionsOf(t, pool, w.tenant); !slices.Equal(got, []string{"integrations", "mcp", "numbers"}) {
		t.Fatalf("0056 again: sections %v", got)
	}
	if _, err := pool.Exec(ctx, downStepSQL(t, 56)); err != nil {
		t.Fatalf("0056's down-step again: %v", err)
	}
	if _, err := pool.Exec(ctx, downStepSQL(t, 55)); err != nil {
		t.Fatalf("0055's down-step after 0056's: %v", err)
	}
}

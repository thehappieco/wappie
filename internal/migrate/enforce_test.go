package migrate

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/pg"
	"whatserver2/internal/pgtest"
	"whatserver2/internal/store"
)

// Migration 0057, the contract at enforce for memberships: what the up-step
// leaves alone and what it fills, each CHECK and trigger, the row security
// of what a hold keeps, and the down-step.

// enforceWorld is an installation in use before 0057: a team that observes
// the contract, its people, services, numbers, keys, assistants, notices and
// commands.
type enforceWorld struct {
	contractWorld
	admin, suspended              uuid.UUID
	byOwner, byOperator, noInvite uuid.UUID // standing services
	provisional                   uuid.UUID // a consent's service
	deleted, moved                uuid.UUID // numbers
	connection                    uuid.UUID
	invitedAt                     map[uuid.UUID]time.Time
}

func newEnforceWorld(t *testing.T, pool *pgxpool.Pool) enforceWorld {
	t.Helper()
	ctx := context.Background()
	w := enforceWorld{contractWorld: newContractWorld(t, pool), invitedAt: map[uuid.UUID]time.Time{}}
	w.admin = person(t, pool, w.tenant, "admin@example.test", "admin")
	w.suspended = person(t, pool, w.tenant, "suspended@example.test", "member")

	users := store.NewUsers(pool)
	// invited is a service invitation by the owner, written as a release
	// from before 0061 wrote it: the store's own now reads first whether
	// keys are narrowed, in tables this schema has not.
	invited := func(provisional bool) (id uuid.UUID) {
		t.Helper()
		if err := pool.QueryRow(ctx, `INSERT INTO invites (invite_id, tenant_id, role, created_by, expires_at, provisional)
			VALUES (sha256(convert_to(uuidv7()::text, 'UTF8')), $1, 'service', $2, now() + interval '7 days', $3) RETURNING id`,
			w.tenant, w.owner, provisional).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	service := func(name string, provisional bool) uuid.UUID {
		t.Helper()
		inv := invited(provisional)
		// As the release before 0057 signed a service up: SignupService now
		// writes the inviter's own table too, which this schema has not.
		u, err := users.CreateService(ctx, w.tenant, name, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		var at time.Time
		if err := pool.QueryRow(ctx, `UPDATE invites SET completed_at = now(), claimed_by = $2 WHERE id = $1 RETURNING created_at`,
			inv, u.ID).Scan(&at); err != nil {
			t.Fatal(err)
		}
		w.invitedAt[u.ID] = at
		return u.ID
	}
	w.byOwner, w.byOperator = service("integration", false), service("operator", false)
	w.noInvite, w.provisional = service("ancient", false), service("consent", true)
	for _, sql := range []string{
		`UPDATE invites SET created_by = NULL WHERE claimed_by = '` + w.byOperator.String() + `'`,
		// Housekeeping deleted this one 30 days after it was used.
		`DELETE FROM invites WHERE claimed_by = '` + w.noInvite.String() + `'`,
	} {
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	// An invitation nobody has used.
	invited(false)

	key, live := uuid.New(), uuid.New()
	w.connection, w.deleted, w.moved = uuid.New(), uuid.New(), uuid.New()
	w.exec(ctx, t, func(tx pgx.Tx) error {
		for _, s := range []struct {
			sql  string
			args []any
		}{
			{`UPDATE users SET status = 'disabled' WHERE id = $1`, []any{w.suspended}},
			{`INSERT INTO devices(id, tenant_id, label) VALUES ($1, $3, 'Antigo'), ($2, $3, 'Movido')`, []any{w.deleted, w.moved, w.tenant}},
			{`UPDATE devices SET deleted_at = now(), purge_after = now() + interval '30 days', paused = true WHERE id = $1`, []any{w.deleted}},
			{`UPDATE devices SET paused = true, pause_cause = 'move' WHERE id = $1`, []any{w.moved}},
			{`INSERT INTO device_archive_keys(tenant_id, device_id, epoch, public_key) VALUES ($1, $2, 1, $3), ($1, $2, 2, $3)`,
				[]any{w.tenant, w.device, make([]byte, 32)}},
			{`INSERT INTO device_key_grants(tenant_id, device_id, user_id, epoch, sealed_dsk, granted_by)
				VALUES ($1, $2, $3, 1, 'one', $3), ($1, $2, $3, 2, 'two', $3), ($1, $2, $4, 2, 'service', $3)`,
				[]any{w.tenant, w.device, w.owner, w.byOwner}},
			{`INSERT INTO device_transfers(device_id, source_workspace_id, target_workspace_id, actor_id) VALUES ($1, $2, uuidv7(), $3)`,
				[]any{w.moved, w.tenant, w.admin}},
			{`INSERT INTO device_notices(tenant_id, device_id, user_id, kind, raised_by, raised_by_kind) VALUES ($1, $2, $3, 'number_deleted', $4, 'person')`,
				[]any{w.tenant, w.deleted, w.owner, w.admin}},
			{`INSERT INTO api_keys(id, tenant_id, prefix, key_hash, name, created_by, acts_as, revoked_at)
				VALUES ($1, $3, 'live0001', 'hash', 'Integration', $4, $5, NULL), ($2, $3, 'gone0001', 'hash', 'Assistant', $4, NULL, now())`,
				[]any{live, key, w.tenant, w.owner, w.byOwner}},
			{`INSERT INTO mcp_connections(id, tenant_id, request_id, api_key_id, created_by, client_name, redirect_host, device_count,
				reader_kid, status, expires_at, revoked_at, revoke_reason)
				VALUES ($1, $2, 'request', $3, $4, 'Claude', 'claude.ai', 1, 'kid', 'revoked', now(), now(), 'console')`,
				[]any{w.connection, w.tenant, key, w.owner}},
			{`INSERT INTO mcp_outbound(id, tenant_id, connection_id, device_id, kind, status, decided_by, decided_at)
				VALUES (uuidv7(), $1, $2, $3, 'self', 'sent', $4, now())`, []any{w.tenant, w.connection, w.device, w.admin}},
			{`UPDATE contract_state SET mode = 'observe', events_from = clock_timestamp(), generation = uuidv7(), generation_confirmed = true`, nil},
			{`INSERT INTO contract_accounts(sub, generation, version, status, doc, fresh_at)
				VALUES (uuidv7(), uuidv7(), 3, 'active', '{"v":1}', clock_timestamp())`, nil},
			{`INSERT INTO contract_workspaces(workspace_id, kind, wversion, status) VALUES ($1, 'team', 2, 'open')`, []any{w.tenant}},
		} {
			if _, err := tx.Exec(ctx, s.sql, s.args...); err != nil {
				return fmt.Errorf("%s: %w", s.sql, err)
			}
		}
		return nil
	})
	assistantsRow(t, pool, w.tenant, "item.rename", "numbers", false)
	return w
}

// contents is every row of every table but the ledger, as the table owner
// reads them with row security off: the table, then the rows in order.
func contents(t *testing.T, pool *pgxpool.Pool) map[string][]map[string]any {
	t.Helper()
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) // the policies come back
	rows, err := tx.Query(ctx, `SELECT relname::text FROM pg_class
		WHERE relnamespace = current_schema()::regnamespace AND relkind = 'r' AND relname <> 'schema_migrations' ORDER BY relname`)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]map[string]any{}
	for _, table := range tables {
		// table is a name out of pg_class, never input.
		if _, err := tx.Exec(ctx, `ALTER TABLE `+table+` DISABLE ROW LEVEL SECURITY`); err != nil {
			t.Fatal(err)
		}
		rows, err := tx.Query(ctx, `SELECT to_jsonb(r)::text FROM `+table+` r`)
		if err != nil {
			t.Fatal(err)
		}
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(lines)
		out[table] = []map[string]any{}
		for _, line := range lines {
			var row map[string]any
			if err := json.Unmarshal([]byte(line), &row); err != nil {
				t.Fatal(err)
			}
			out[table] = append(out[table], row)
		}
	}
	return out
}

// text is a table's rows as one string, less the named columns.
func text(t *testing.T, rows []map[string]any, less ...string) string {
	t.Helper()
	lines := make([]string, 0, len(rows))
	for _, row := range rows {
		row = maps.Clone(row)
		for _, c := range less {
			delete(row, c)
		}
		b, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(b))
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

// sameContents fails for each table of want whose rows changed.
func sameContents(t *testing.T, when string, got, want map[string][]map[string]any) {
	t.Helper()
	for table := range want {
		if g, w := text(t, got[table]), text(t, want[table]); g != w {
			t.Errorf("%s: %s\n%s\nwas\n%s", when, table, g, w)
		}
	}
}

// sameShape fails for each schema fact one has and the other lacks.
func sameShape(t *testing.T, when string, got, want []string) {
	t.Helper()
	for _, f := range got {
		if !slices.Contains(want, f) {
			t.Errorf("%s: %q is new", when, f)
		}
	}
	for _, f := range want {
		if !slices.Contains(got, f) {
			t.Errorf("%s: %q is missing", when, f)
		}
	}
}

// at57 is a database in use that then took 0057.
func at57(t *testing.T) (*pgxpool.Pool, enforceWorld) {
	t.Helper()
	ctx := context.Background()
	pool := pgtest.Empty(t)
	if err := run(ctx, pool, quietLogger(t), migrationsThrough(t, 56)); err != nil {
		t.Fatal(err)
	}
	w := newEnforceWorld(t, pool)
	if err := run(ctx, pool, quietLogger(t), migrationsThrough(t, 57)); err != nil {
		t.Fatal(err)
	}
	return pool, w
}

// TestMigration0057: on a database in use, 0057 changes no row there was.
// Every column it adds is NULL but users.disabled_by, the operator's on
// each account already disabled, and every table it adds is empty but the
// services' inviters, filled from the invitations that are left. The schema
// of 56 stays whole, row security included, but for what 0057 replaces.
func TestMigration0057(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.Empty(t)
	if err := run(ctx, pool, quietLogger(t), migrationsThrough(t, 56)); err != nil {
		t.Fatal(err)
	}
	w := newEnforceWorld(t, pool)
	before, shape56 := contents(t, pool), schemaShape(t, pool)
	through57 := migrationsThrough(t, 57)
	if err := run(ctx, pool, quietLogger(t), through57); err != nil {
		t.Fatal(err)
	}
	if err := requireCurrent(ctx, pool, through57); err != nil {
		t.Fatalf("at 57: %v", err)
	}
	replaced(t, shape56, schemaShape(t, pool))
	after := contents(t, pool)
	for table, rows := range after {
		old, had := before[table]
		if !had {
			if table != "contract_service_inviters" && len(rows) != 0 {
				t.Errorf("%s starts with %d rows", table, len(rows))
			}
			continue
		}
		var added []string
		if len(rows) > 0 && len(old) > 0 {
			for c := range rows[0] {
				if _, ok := old[0][c]; !ok {
					added = append(added, c)
				}
			}
		}
		if got, want := text(t, rows, added...), text(t, old); got != want {
			t.Errorf("0057 changed %s:\n%s\nwas\n%s", table, got, want)
		}
		for _, row := range rows {
			for _, c := range added {
				want := any(nil)
				if table == "users" && c == "disabled_by" && row["status"] == "disabled" {
					want = "operator"
				}
				if row[c] != want {
					t.Errorf("%s.%s starts as %v, want %v", table, c, row[c], want)
				}
			}
		}
	}
	for table := range before {
		if len(before[table]) == 0 && slices.Contains([]string{"users", "devices", "device_transfers", "mcp_outbound", "device_notices",
			"mcp_connections", "api_keys", "contract_commands", "contract_accounts", "contract_workspaces", "device_key_grants"}, table) {
			t.Errorf("the world has no row in %s: this test proves nothing about it", table)
		}
	}

	type inviter struct {
		by    any
		known string
	}
	got := map[uuid.UUID]inviter{}
	for _, row := range after["contract_service_inviters"] {
		id := uuid.MustParse(row["user_id"].(string))
		got[id] = inviter{row["invited_by"], row["known_by"].(string)}
		at, err := time.Parse(time.RFC3339Nano, row["invited_at"].(string))
		if err != nil || !at.Equal(w.invitedAt[id]) {
			t.Errorf("%s was invited at %v, want the invitation's %v (%v)", id, at, w.invitedAt[id], err)
		}
	}
	// Not the one whose invitation is gone, nor the consent's.
	if want := map[uuid.UUID]inviter{w.byOwner: {w.owner.String(), "backfill"}, w.byOperator: {nil, "backfill"}}; !maps.Equal(got, want) {
		t.Errorf("the inviters: %v, want %v", got, want)
	}
}

// replaced fails unless the facts of 56's schema that 57 lacks are exactly
// the ones 0057 replaces. Row security switched off and not back on would be
// one more.
func replaced(t *testing.T, shape56, shape57 []string) {
	t.Helper()
	want := []string{
		"contract_state contract_state_mode_check ",
		"contract_state contract_state_check", // the pause times' CHECK, whose name 0051 left to the database
		"mcp_connections mcp_connections_revoke_reason_check ",
		"device_notices device_notices_raised_by_kind_check ",
		"devices devices_pause_cause_check ",
		"device_transfers device_transfers_actor_id_fkey ",
		"mcp_outbound mcp_outbound_decided_by_fkey ",
		"device_transfers.actor_id uuid null=NO ",
		"devices_pause_times ", // the function's body
	}
	found := map[string]int{}
	for _, f := range shape56 {
		// Postgres 18 also lists the column's NOT NULL as a constraint.
		if slices.Contains(shape57, f) || strings.HasPrefix(f, "device_transfers device_transfers_actor_id_not_null ") {
			continue
		}
		i := slices.IndexFunc(want, func(prefix string) bool { return strings.HasPrefix(f, prefix) })
		if i < 0 {
			t.Errorf("0057 lost %q", f)
			continue
		}
		found[want[i]]++
	}
	for _, prefix := range want {
		if found[prefix] != 1 {
			t.Errorf("0057 replaced %q %d times, want once", prefix, found[prefix])
		}
	}
}

// The columns, one state each: refused shapes beside accepted ones.
func TestMigration0057Checks(t *testing.T) {
	ctx := context.Background()
	pool, w := at57(t)
	gen, other := uuid.New(), person(t, pool, w.tenant, "other@example.test", "owner")
	hold := `INSERT INTO contract_holds(id, workspace_id, user_id, sub, role, opened_by, operator, opened_generation, opened_version,
		strands, last_owner, closed_at, closed_as, closed_by, repeat_generation, repeat_version, repeat_at)
		VALUES (uuidv7(), $1, $2, uuidv7(), `
	try := func(sql string, args ...any) error {
		_, err := pool.Exec(ctx, sql, args...)
		return err
	}
	const closedHold = `INSERT INTO contract_holds(id, workspace_id, user_id, sub, role, opened_by, operator, last_owner, closed_at, closed_as, told_at, told_by)
		VALUES (uuidv7(), $1, $2, uuidv7(), 'owner', 'operator', 'op', true, now(), 'gone', `
	held := func(values string) error { return try(hold+values, w.tenant, other) }
	const doc = `'member', 'document', NULL, uuidv7(), 3, `

	for _, c := range []struct {
		name string
		err  error
		ok   bool
	}{
		{"a hold with no reason", held(doc + `0, false, NULL, NULL, NULL, NULL, NULL, NULL)`), false},
		{"a service's hold", held(`'service', 'document', NULL, uuidv7(), 3, 1, false, NULL, NULL, NULL, NULL, NULL, NULL)`), false},
		{"a document's hold with no document", held(`'member', 'document', NULL, NULL, NULL, 1, false, NULL, NULL, NULL, NULL, NULL, NULL)`), false},
		{"an operator's hold with no name", held(`'member', 'operator', NULL, NULL, NULL, 1, false, NULL, NULL, NULL, NULL, NULL, NULL)`), false},
		{"a hold closed as covered", held(doc + `1, false, now(), 'covered', NULL, NULL, NULL, NULL)`), false},
		{"a hold closed with no end", held(doc + `1, false, now(), NULL, NULL, NULL, NULL, NULL)`), false},
		{"a release with no answer", held(doc + `1, false, now(), 'released', 'op', NULL, NULL, NULL)`), false},
		{"a release nobody made", held(doc + `1, false, now(), 'released', NULL, uuidv7(), 4, now())`), false},
		{"a return with an answer", held(doc + `1, false, now(), 'returned', 'op', uuidv7(), 4, now())`), false},
		{"a release", held(doc + `1, false, now(), 'released', 'op', uuidv7(), 4, now())`), true},
		{"a return", held(doc + `1, false, now(), 'returned', NULL, NULL, NULL, NULL)`), true},
		{"a hold that keeps no key any more", held(doc + `1, false, now(), 'gone', NULL, NULL, NULL, NULL)`), true},
		{"a hold told by nobody", try(closedHold+`now(), NULL)`, w.tenant, other), false},
		{"a hold told at no time", try(closedHold+`NULL, 'op')`, w.tenant, other), false},
		{"a hold told", try(closedHold+`now(), 'op')`, w.tenant, other), true},
		{"an operator's hold", held(`'owner', 'operator', 'op', NULL, NULL, 0, true, NULL, NULL, NULL, NULL, NULL, NULL)`), true},

		{"a dry run read by nobody", try(`UPDATE contract_state SET apply_read_generation = $1, apply_read_at = now(), apply_read_digest = sha256('')`, gen), false},
		{"a dry run with half a digest", try(`UPDATE contract_state SET apply_read_generation = $1, apply_read_at = now(), apply_read_by = 'op', apply_read_digest = 'x'`, gen), false},
		{"enforce with no dry run read", try(`UPDATE contract_state SET mode = 'enforce'`), false},
		{"a dry run read", try(`UPDATE contract_state SET apply_read_generation = $1, apply_read_at = now(), apply_read_by = 'op', apply_read_digest = sha256('')`, gen), true},
		{"enforce while the events are paused", try(`UPDATE contract_state SET mode = 'enforce', events_paused_at = now()`), false},
		{"enforce", try(`UPDATE contract_state SET mode = 'enforce'`), true},
		{"enforce with its dry run taken away", try(`UPDATE contract_state SET apply_read_generation = NULL, apply_read_at = NULL, apply_read_by = NULL, apply_read_digest = NULL`), false},
		{"back to observe", try(`UPDATE contract_state SET mode = 'observe'`), true},

		{"an answer's time alone", try(`UPDATE contract_accounts SET answer_at = now()`), false},
		{"an answer that does not say whether it agrees", try(`UPDATE contract_accounts SET answer_at = now(), answer_version = 3`), false},
		{"whether an answer agrees, alone", try(`UPDATE contract_accounts SET answer_agrees = true`), false},
		{"an answer", try(`UPDATE contract_accounts SET answer_at = now(), answer_version = 3, answer_agrees = false`), true},
		{"no answer again", try(`UPDATE contract_accounts SET answer_at = NULL, answer_version = NULL, answer_agrees = NULL`), true},
		{"a part left since no time", try(`UPDATE contract_accounts SET apply_held = 'workspace_moving'`), false},
		{"a part left for no known reason", try(`UPDATE contract_accounts SET apply_held = 'strands_unconfirmed', apply_held_since = now()`), false},
		{"a part left for later", try(`UPDATE contract_accounts SET apply_held = 'return_unsettled', apply_held_since = now()`), true},
		{"a team applied as archived", try(`UPDATE contract_workspaces SET applied_status = 'archived'`), false},

		{"a command's act with no time", try(`UPDATE contract_commands SET act = '{}'`), false},
		{"a command's act that is no object", try(`UPDATE contract_commands SET act = '[]', act_at = now()`), false},
		{"a command's act", try(`UPDATE contract_commands SET act = '{}', act_at = now()`), true},

		{"a live key's reason", try(`UPDATE api_keys SET revoke_reason = 'contract' WHERE revoked_at IS NULL`), false},
		{"a revoked key's unknown reason", try(`UPDATE api_keys SET revoke_reason = 'platform' WHERE revoked_at IS NOT NULL`), false},
		{"a revoked key's reason", try(`UPDATE api_keys SET revoke_reason = 'orphan_service' WHERE revoked_at IS NOT NULL`), true},
		{"a connection a recovery ended", try(`UPDATE mcp_connections SET revoke_reason = 'credentials_revoked'`), true},

		{"a closing confirmed with no purge date", try(`INSERT INTO contract_closings(sub, confirmed_at) VALUES (uuidv7(), now())`), false},
		{"a closing approved before it was confirmed", try(`INSERT INTO contract_closings(sub, approved_at, approved_by) VALUES (uuidv7(), now(), 'op')`), false},
		{"a closing seen", try(`INSERT INTO contract_closings(sub) VALUES (uuidv7())`), true},
		{"an unknown operator act", try(`INSERT INTO contract_operator_acts(operator, act, mode) VALUES ('op', 'hold_forget', 'observe')`), false},
		{"an operator act by nobody", try(`INSERT INTO contract_operator_acts(operator, act, mode) VALUES ('', 'hold_told', 'observe')`), false},
		{"an operator act", try(`INSERT INTO contract_operator_acts(operator, act, mode) VALUES ('op', 'hold_told', 'observe')`), true},
	} {
		if c.ok && c.err != nil {
			t.Errorf("%s: %v", c.name, c.err)
		}
		if !c.ok && sqlState(c.err) != "23514" {
			t.Errorf("%s: %v, want 23514", c.name, c.err)
		}
	}

	// One transfer a command.
	transfer := `INSERT INTO device_transfers(device_id, source_workspace_id, target_workspace_id, command_id) VALUES ($1, $2, uuidv7(), $3)`
	command := uuid.New()
	if err := w.try(transfer, w.device, w.tenant, command); err != nil {
		t.Errorf("a command's transfer: %v", err)
	}
	if err := w.try(transfer, w.device, w.tenant, command); sqlState(err) != "23505" {
		t.Errorf("a command's second transfer: %v, want 23505", err)
	}

	// A number stopped because nobody could read it is the app's pause.
	var cause, kind string
	w.exec(ctx, t, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE devices SET paused = true, pause_cause = 'no_reader', pause_seq = pause_seq + 1 WHERE id = $1`, w.device); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT pause_cause, paused_by_kind FROM devices WHERE id = $1 AND paused_at IS NOT NULL`, w.device).Scan(&cause, &kind)
	})
	if cause != "no_reader" || kind != "app" {
		t.Errorf("a pause for no reader: %q by %q", cause, kind)
	}
}

// disabledBy is an account's status and who disabled it, "" for nobody.
func (w enforceWorld) disabledBy(t *testing.T, user uuid.UUID) (status, by string) {
	t.Helper()
	ctx := context.Background()
	w.exec(ctx, t, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT status, coalesce(disabled_by, '') FROM users WHERE id = $1`, user).Scan(&status, &by)
	})
	return status, by
}

// setStatus writes an account's status, inside the apply or as any other
// writer does.
func (w enforceWorld) setStatus(t *testing.T, user uuid.UUID, status string, apply bool) {
	t.Helper()
	ctx := context.Background()
	w.exec(ctx, t, func(tx pgx.Tx) error {
		if apply {
			if _, err := tx.Exec(ctx, `SELECT set_config('app.contract_apply', 'on', true)`); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `UPDATE users SET status = $2 WHERE id = $1`, user, status)
		return err
	})
}

// An account is the contract's to enable again only when the apply disabled
// it: never over the operator's, and the operator's own write takes it.
func TestMigration0057DisabledBy(t *testing.T) {
	pool, w := at57(t)
	for _, step := range []struct {
		name, status string
		apply        bool
		want         string
	}{
		{"the apply disables", "disabled", true, "contract"},
		{"the apply disables again", "disabled", true, "contract"},
		{"the operator adopts it", "disabled", false, "operator"},
		{"the apply over the operator's", "disabled", true, "operator"},
		{"the operator enables", "active", false, ""},
		{"the operator disables", "disabled", false, "operator"},
		{"the apply enables", "active", true, ""},
	} {
		w.setStatus(t, w.admin, step.status, step.apply)
		if status, by := w.disabledBy(t, w.admin); status != step.status || by != step.want {
			t.Errorf("%s: %s by %q, want by %q", step.name, status, by, step.want)
		}
	}
	// The mark lives with its transaction: the pool's next write is nobody's
	// apply.
	var left string
	if err := pool.QueryRow(context.Background(), `SELECT coalesce(current_setting('app.contract_apply', true), '')`).Scan(&left); err != nil || left != "" {
		t.Errorf("app.contract_apply after the apply: %q %v", left, err)
	}
	if err := w.try(`UPDATE users SET disabled_by = 'contract' WHERE id = $1`, w.admin); sqlState(err) != "23514" {
		t.Errorf("an active account disabled by the contract: %v, want 23514", err)
	}
	if err := w.try(`UPDATE users SET disabled_by = NULL WHERE id = $1`, w.suspended); sqlState(err) != "23514" {
		t.Errorf("an account disabled by nobody: %v, want 23514", err)
	}
}

// holdMember removes user from the team as a held removal does: the hold,
// its envelopes and flags, then the membership.
func (w enforceWorld) holdMember(ctx context.Context, tx pgx.Tx, user uuid.UUID) (uuid.UUID, error) {
	hold := uuid.New()
	for _, sql := range []string{
		`INSERT INTO contract_holds(id, workspace_id, user_id, sub, role, opened_by, opened_generation, opened_version, strands, numbers, grants)
			SELECT $1, $2, $3, uuidv7(), role, 'document', uuidv7(), 3, 1, 1, 2 FROM workspace_memberships WHERE tenant_id = $2 AND user_id = $3`,
		`INSERT INTO contract_held_permissions(hold_id, tenant_id, device_id, can_read, can_send, can_manage)
			SELECT $1, tenant_id, device_id, can_read, can_send, can_manage FROM device_permissions WHERE tenant_id = $2 AND user_id = $3`,
		`INSERT INTO contract_held_grants(hold_id, tenant_id, device_id, epoch, sealed_dsk, granted_by, created_at)
			SELECT $1, tenant_id, device_id, epoch, sealed_dsk, granted_by, created_at FROM device_key_grants WHERE tenant_id = $2 AND user_id = $3`,
	} {
		if _, err := tx.Exec(ctx, sql, hold, w.tenant, user); err != nil {
			return hold, err
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM device_key_grants WHERE tenant_id = $1 AND user_id = $2`, w.tenant, user); err != nil {
		return hold, err
	}
	_, err := tx.Exec(ctx, `DELETE FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, w.tenant, user)
	return hold, err
}

// heldRows is what a hold keeps now: envelopes and flags.
func (w enforceWorld) heldRows(t *testing.T, hold uuid.UUID) (grants, flags int) {
	t.Helper()
	ctx := context.Background()
	w.exec(ctx, t, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM contract_held_grants WHERE hold_id = $1),
			(SELECT count(*) FROM contract_held_permissions WHERE hold_id = $1)`, hold).Scan(&grants, &flags)
	})
	return grants, flags
}

// While a hold is open nobody brings the person back beside it, a second
// one cannot open and the account cannot be deleted; closed, all three can,
// and the hold stays without the account.
func TestMigration0057HoldGuards(t *testing.T) {
	ctx := context.Background()
	pool, w := at57(t)
	person(t, pool, w.tenant, "second-owner@example.test", "owner")
	var hold uuid.UUID
	w.exec(ctx, t, func(tx pgx.Tx) (err error) {
		hold, err = w.holdMember(ctx, tx, w.owner)
		return err
	})
	if grants, flags := w.heldRows(t, hold); grants != 2 || flags != 1 {
		t.Fatalf("the hold keeps %d envelopes and %d flags, want 2 and 1", grants, flags)
	}
	join := `INSERT INTO workspace_memberships(tenant_id, user_id, role) VALUES ($1, $2, 'member')`
	if err := w.try(join, w.tenant, w.owner); sqlState(err) != "WS003" {
		t.Errorf("a membership beside an open hold: %v, want WS003", err)
	}
	if err := w.try(join+` ON CONFLICT DO NOTHING`, w.tenant, w.owner); sqlState(err) != "WS003" {
		t.Errorf("a sign-up's membership beside an open hold: %v, want WS003", err)
	}
	// Another person, and the same one in another workspace, are not held.
	outsider := person(t, pool, uuid.New(), "outsider@example.test", "owner")
	if err := w.try(join, w.tenant, outsider); err != nil {
		t.Errorf("another person's membership: %v", err)
	}
	elsewhere := newContractWorld(t, pool)
	if err := elsewhere.try(join, elsewhere.tenant, w.owner); err != nil {
		t.Errorf("the held person in another workspace: %v", err)
	}
	second := `INSERT INTO contract_holds(id, workspace_id, user_id, sub, role, opened_by, operator, last_owner)
		VALUES (uuidv7(), $1, $2, uuidv7(), 'owner', 'operator', 'op', true)`
	if _, err := pool.Exec(ctx, second, w.tenant, w.owner); sqlState(err) != "23505" {
		t.Errorf("a second open hold: %v, want 23505", err)
	}
	if _, err := pool.Exec(ctx, second, elsewhere.tenant, w.owner); err != nil {
		t.Errorf("a hold in another workspace: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM contract_holds WHERE workspace_id = $1`, elsewhere.tenant); err != nil {
		t.Fatal(err)
	}
	remove := func() error { return w.try(`DELETE FROM users WHERE id = $1`, w.owner) }
	if err := remove(); sqlState(err) != "23514" {
		t.Errorf("an account with an open hold deleted: %v, want 23514", err)
	}

	if _, err := pool.Exec(ctx, `UPDATE contract_holds SET closed_at = now(), closed_as = 'returned' WHERE id = $1`, hold); err != nil {
		t.Fatal(err)
	}
	if err := w.try(join, w.tenant, w.owner); err != nil {
		t.Errorf("a membership after the hold's end: %v", err)
	}
	if _, err := pool.Exec(ctx, second, w.tenant, w.owner); err != nil {
		t.Errorf("a new hold after the first one's end: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE contract_holds SET closed_at = now(), closed_as = 'gone' WHERE closed_at IS NULL`); err != nil {
		t.Fatal(err)
	}
	// Its user is gone from every table that named it, and the records stay.
	w.exec(ctx, t, func(tx pgx.Tx) error {
		for _, sql := range []string{`UPDATE device_transfers SET actor_id = $1`, `UPDATE mcp_outbound SET decided_by = $1`} {
			if _, err := tx.Exec(ctx, sql, w.admin); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `DELETE FROM users WHERE id = $1`, w.admin)
		return err
	})
	if err := remove(); err != nil {
		t.Fatalf("an account whose holds are closed: %v", err)
	}
	var holds, transfers int
	w.exec(ctx, t, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM contract_holds WHERE user_id IS NULL),
			(SELECT count(*) FROM device_transfers WHERE actor_id IS NULL)`).Scan(&holds, &transfers)
	})
	if holds != 2 || transfers != 1 {
		t.Errorf("after the accounts were deleted: %d holds and %d transfers with no account, want 2 and 1", holds, transfers)
	}
}

// A message somebody decided to send stays when their account goes.
func TestMigration0057DecidedByForgotten(t *testing.T) {
	ctx := context.Background()
	_, w := at57(t)
	var left, unnamed int
	w.exec(ctx, t, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM users WHERE id = $1`, w.admin); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE decided_by IS NULL) FROM mcp_outbound`).Scan(&left, &unnamed)
	})
	if left != 1 || unnamed != 1 {
		t.Errorf("%d outbound messages, %d with nobody, want 1 and 1", left, unnamed)
	}
}

// waitFor waits until a session waits for tx's.
func waitFor(t *testing.T, pool *pgxpool.Pool, tx pgx.Tx, done <-chan error) {
	t.Helper()
	for blocked := false; !blocked; {
		if err := pool.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`,
			tx.Conn().PgConn().PID()).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("it never waited: %v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// An invitation accepted while the removal is still being written waits for
// it, and then sees its hold.
func TestMigration0057GuardWaitsForTheRemoval(t *testing.T) {
	ctx := context.Background()
	pool, w := at57(t)
	removal, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer removal.Rollback(ctx)
	if _, err := removal.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, w.tenant.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := removal.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, w.tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := w.holdMember(ctx, removal, w.owner); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- w.try(`INSERT INTO workspace_memberships(tenant_id, user_id, role) VALUES ($1, $2, 'member') ON CONFLICT DO NOTHING`, w.tenant, w.owner)
	}()
	waitFor(t, pool, removal, done)
	if err := removal.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; sqlState(err) != "WS003" {
		t.Errorf("an acceptance beside a removal: %v, want WS003", err)
	}
}

// leaves runs sql on id and checks what the hold still keeps.
func (w enforceWorld) leaves(t *testing.T, hold uuid.UUID, name, sql string, id uuid.UUID, wantGrants, wantFlags int) {
	t.Helper()
	ctx := context.Background()
	w.exec(ctx, t, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, id); return err })
	if grants, flags := w.heldRows(t, hold); grants != wantGrants || flags != wantFlags {
		t.Errorf("%s: %d envelopes and %d flags, want %d and %d", name, grants, flags, wantGrants, wantFlags)
	}
}

// What a hold keeps goes with the number's archive key, with the number and
// with the workspace, and with nothing else.
func TestMigration0057HeldRowsGo(t *testing.T) {
	ctx := context.Background()
	pool, w := at57(t)
	var hold uuid.UUID
	w.exec(ctx, t, func(tx pgx.Tx) (err error) {
		hold, err = w.holdMember(ctx, tx, w.owner)
		return err
	})
	w.leaves(t, hold, "whoever granted them deleted", `DELETE FROM users WHERE id = $1`, w.admin, 2, 1)
	w.leaves(t, hold, "an epoch's key deleted", `DELETE FROM device_archive_keys WHERE device_id = $1 AND epoch = 1`, w.device, 1, 1)
	w.leaves(t, hold, "the number deleted", `DELETE FROM devices WHERE id = $1`, w.device, 0, 0)
	if _, err := pool.Exec(ctx, `DELETE FROM tenants WHERE id = $1`, w.tenant); err != nil {
		t.Fatalf("a workspace with an open hold: %v", err)
	}
	var left int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM contract_holds`).Scan(&left); err != nil || left != 0 {
		t.Errorf("holds of a deleted workspace: %d %v", left, err)
	}
}

// A service kept only for its keys gets no working API key: a new one, a
// revoked one made valid, or another's turned to it. Its row and its
// inviter's go with its membership.
func TestMigration0057KeptService(t *testing.T) {
	ctx := context.Background()
	pool, w := at57(t)
	exec := func(sql string, args ...any) error {
		_, err := pool.Exec(ctx, sql, args...)
		return err
	}
	add := `INSERT INTO api_keys(tenant_id, prefix, key_hash, name, acts_as, revoked_at) VALUES ($1, $2, 'hash', 'Token', $3, $4)`
	if err := exec(add, w.tenant, "before01", w.byOwner, nil); err != nil {
		t.Fatalf("a service's key before it is kept: %v", err)
	}
	if err := exec(`UPDATE api_keys SET revoked_at = now(), revoke_reason = 'contract' WHERE acts_as = $1`, w.byOwner); err != nil {
		t.Fatal(err)
	}
	if err := exec(`INSERT INTO contract_kept_services(tenant_id, user_id, sub) VALUES ($1, $2, uuidv7())`, w.tenant, w.byOwner); err != nil {
		t.Fatal(err)
	}
	if err := exec(add, w.tenant, "other001", w.byOperator, nil); err != nil {
		t.Errorf("another service's key: %v", err)
	}
	if err := exec(add, w.tenant, "dead0001", w.byOwner, time.Now()); err != nil {
		t.Errorf("a key already revoked: %v", err)
	}
	// The service is kept in this workspace only.
	elsewhere := newContractWorld(t, pool)
	if err := exec(add, elsewhere.tenant, "away0001", w.byOwner, nil); err != nil {
		t.Errorf("the service's key in another workspace: %v", err)
	}
	for name, err := range map[string]error{
		"a new key":                  exec(add, w.tenant, "new00001", w.byOwner, nil),
		"a revoked key made valid":   exec(`UPDATE api_keys SET revoked_at = NULL, revoke_reason = NULL WHERE prefix = 'before01'`),
		"another's key turned to it": exec(`UPDATE api_keys SET acts_as = $1 WHERE prefix = 'other001'`, w.byOwner),
		"a key moved to it":          exec(`UPDATE api_keys SET tenant_id = $1 WHERE prefix = 'away0001'`, w.tenant),
	} {
		if sqlState(err) != "WS004" {
			t.Errorf("%s: %v, want WS004", name, err)
		}
	}
	// Its last use, written on every call, asks nothing.
	if err := exec(`UPDATE api_keys SET last_used_at = now() WHERE acts_as = $1`, w.byOwner); err != nil {
		t.Errorf("a key's last use: %v", err)
	}
	if err := w.try(`DELETE FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, w.tenant, w.byOwner); err != nil {
		t.Fatal(err)
	}
	var kept, inviters int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM contract_kept_services),
		(SELECT count(*) FROM contract_service_inviters WHERE user_id = $1)`, w.byOwner).Scan(&kept, &inviters); err != nil || kept != 0 || inviters != 0 {
		t.Errorf("a removed service left %d kept rows and %d inviters (%v)", kept, inviters, err)
	}
}

// A key made while the recovery is still being written waits for it, and
// then sees that its service is kept.
func TestMigration0057KeyWaitsForTheRecovery(t *testing.T) {
	ctx := context.Background()
	pool, w := at57(t)
	recovery, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer recovery.Rollback(ctx)
	for _, s := range []struct {
		sql  string
		args []any
	}{
		{`SELECT set_config('app.tenant_id', $1, true)`, []any{w.tenant.String()}},
		{`SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, []any{w.tenant}},
		{`UPDATE api_keys SET revoked_at = now(), revoke_reason = 'contract' WHERE acts_as = $1`, []any{w.byOwner}},
		{`INSERT INTO contract_kept_services(tenant_id, user_id, sub) VALUES ($1, $2, uuidv7())`, []any{w.tenant, w.byOwner}},
	} {
		if _, err := recovery.Exec(ctx, s.sql, s.args...); err != nil {
			t.Fatalf("%s: %v", s.sql, err)
		}
	}
	done := make(chan error, 1)
	go func() {
		done <- w.try(`INSERT INTO api_keys(tenant_id, prefix, key_hash, name, acts_as) VALUES ($1, 'race0001', 'hash', 'Token', $2)`, w.tenant, w.byOwner)
	}()
	waitFor(t, pool, recovery, done)
	if err := recovery.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; sqlState(err) != "WS004" {
		t.Errorf("a key made beside a recovery: %v, want WS004", err)
	}
}

// A person's notice wakes that person's document, takes its id from the
// numbers' notices, and folds: one unseen of a kind.
func TestMigration0057PersonNotice(t *testing.T) {
	pool, w := at57(t)
	s := newSettingsWatch(t, pool)
	who := "u:" + w.owner.String()
	add := `INSERT INTO contract_person_notices(user_id, kind, at, counts) VALUES ($1, 'credentials_revoked', now(), '{"sessions": 1}')`
	for _, step := range []struct{ name, sql string }{
		{"raised", add},
		{"seen", `UPDATE contract_person_notices SET seen_at = now() WHERE user_id = $1`},
		{"raised again", add},
		{"deleted", `DELETE FROM contract_person_notices WHERE user_id = $1 AND seen_at IS NULL`},
	} {
		if got := s.change(t, w.tenant, step.sql, w.owner); !heardOnly(got, who) {
			t.Errorf("%s: heard %v, want %s", step.name, got, who)
		}
	}
	if err := w.try(add, w.owner); err != nil {
		t.Fatal(err)
	}
	if err := w.try(add, w.owner); sqlState(err) != "23505" {
		t.Errorf("a second unseen notice: %v, want 23505", err)
	}
	if err := w.try(`INSERT INTO device_notices(tenant_id, device_id, user_id, kind, raised_by_kind) VALUES ($1, $2, $3, 'number_stranded', 'app')`,
		w.tenant, w.device, w.owner); err != nil {
		t.Fatal(err)
	}
	var ids, distinct int
	w.exec(context.Background(), t, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT count(*), count(DISTINCT id) FROM
			(SELECT id FROM contract_person_notices UNION ALL SELECT id FROM device_notices) n`).Scan(&ids, &distinct)
	})
	if ids != 4 || distinct != ids {
		t.Errorf("%d notices with %d ids, want 4 of each", ids, distinct)
	}
}

// The envelopes a hold keeps are key material: the server's role, which no
// policy exempts, sees none with no workspace set, only its workspace's with
// one, and writes none in another's name.
func TestHeldTablesRLS(t *testing.T) {
	ctx := context.Background()
	pool, w := at57(t)
	var exempt bool
	if err := pool.QueryRow(ctx, `SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&exempt); err != nil || exempt {
		t.Fatalf("this test's role is exempt from every policy (%v): it proves nothing", err)
	}
	var hold uuid.UUID
	w.exec(ctx, t, func(tx pgx.Tx) (err error) {
		hold, err = w.holdMember(ctx, tx, w.owner)
		return err
	})
	elsewhere := newContractWorld(t, pool)
	for table, want := range map[string]int{"contract_held_grants": 2, "contract_held_permissions": 1} {
		var enabled, forced bool
		if err := pool.QueryRow(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class
			WHERE relname = $1 AND relnamespace = current_schema()::regnamespace`, table).Scan(&enabled, &forced); err != nil || !enabled || !forced {
			t.Errorf("%s: row-level security %v, forced %v (%v)", table, enabled, forced, err)
		}
		// table is one of two literals above, never input.
		count := func(q interface {
			QueryRow(context.Context, string, ...any) pgx.Row
		}) (n int) {
			t.Helper()
			if err := q.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		if n := count(pool); n != 0 {
			t.Errorf("%s: %d rows with no workspace set", table, n)
		}
		for _, c := range []struct {
			tenant uuid.UUID
			want   int
		}{{w.tenant, want}, {elsewhere.tenant, 0}} {
			if err := pg.InTenantTx(ctx, pool, c.tenant.String(), func(tx pgx.Tx) error {
				if n := count(tx); n != c.want {
					t.Errorf("%s: %s sees %d rows, want %d", table, c.tenant, n, c.want)
				}
				_, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE tenant_id <> $1`, c.tenant)
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	// WITH CHECK, and the keys, which no policy can bypass: a hold's rows
	// are of its own workspace.
	flags := `INSERT INTO contract_held_permissions(hold_id, tenant_id, device_id, can_read, can_send, can_manage) VALUES ($1, $2, $3, true, false, false)`
	if err := elsewhere.try(flags, hold, w.tenant, elsewhere.device); sqlState(err) != "42501" {
		t.Errorf("held flags in another workspace's name: %v, want 42501", err)
	}
	if err := elsewhere.try(flags, hold, elsewhere.tenant, elsewhere.device); sqlState(err) != "23503" {
		t.Errorf("held flags of another workspace's hold: %v, want 23503", err)
	}
	if grants, kept := w.heldRows(t, hold); grants != 2 || kept != 1 {
		t.Errorf("another workspace's statements left %d envelopes and %d flags", grants, kept)
	}
}

// refusesDown runs 0057's down-step, which must refuse with want and leave
// the schema (shape), the ledger and every row as they were.
func refusesDown(t *testing.T, pool *pgxpool.Pool, shape []string, want string) {
	t.Helper()
	ctx := context.Background()
	ledger := func() (n int) {
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	versions, before := ledger(), contents(t, pool)
	if _, err := pool.Exec(ctx, downStepSQL(t, 57)); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("the down-step, to refuse with %q: %v", want, err)
	}
	if n := ledger(); n != versions {
		t.Fatalf("a refused down-step left %d ledger rows, was %d", n, versions)
	}
	sameShape(t, "a refused down-step", schemaShape(t, pool), shape)
	sameContents(t, "a refused down-step", contents(t, pool), before)
}

// The down-step leaves 56's schema and every row there was, and 0057 applies
// again on it. It refuses, and changes nothing, while something it would
// lose or an older binary could not lift is there; then it says what it
// drops.
func TestMigration0057DownStep(t *testing.T) {
	ctx := context.Background()
	lg := quietLogger(t)
	through56, through57 := migrationsThrough(t, 56), migrationsThrough(t, 57)
	pool := pgtest.Empty(t)
	if err := run(ctx, pool, lg, through56); err != nil {
		t.Fatal(err)
	}
	w := newEnforceWorld(t, pool)
	shape56, rows56 := schemaShape(t, pool), contents(t, pool)

	// Up, down, up, with nothing written in between.
	if err := run(ctx, pool, lg, through57); err != nil {
		t.Fatal(err)
	}
	shape57, rows57 := schemaShape(t, pool), contents(t, pool)
	if _, err := pool.Exec(ctx, downStepSQL(t, 57)); err != nil {
		t.Fatalf("the down-step: %v", err)
	}
	sameShape(t, "after the down-step", schemaShape(t, pool), shape56)
	sameContents(t, "after the down-step", contents(t, pool), rows56)
	if err := requireCurrent(ctx, pool, through56); err != nil {
		t.Fatalf("a binary that knows 56 after the down-step: %v", err)
	}
	if err := run(ctx, pool, lg, through57); err != nil {
		t.Fatalf("0057 again: %v", err)
	}
	sameShape(t, "0057 again", schemaShape(t, pool), shape57)
	sameContents(t, "0057 again", contents(t, pool), rows57)

	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO schema_migrations(version, name, checksum, duration_ms) VALUES (58, 'later', 'x', 0)`)
	refusesDown(t, pool, shape57, "a migration after 0057 is applied")
	exec(`DELETE FROM schema_migrations WHERE version = 58`)
	exec(`UPDATE contract_state SET mode = 'enforce', apply_read_generation = uuidv7(), apply_read_at = now(), apply_read_by = 'op', apply_read_digest = sha256('')`)
	refusesDown(t, pool, shape57, "the contract is at enforce: run whatserverd contract mode observe first")
	exec(`UPDATE contract_state SET mode = 'observe'`)

	w.exec(ctx, t, func(tx pgx.Tx) error { _, err := w.holdMember(ctx, tx, w.owner); return err })
	refusesDown(t, pool, shape57, "a removal is held: release or lift every hold first")
	w.exec(ctx, t, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE contract_holds SET closed_at = now(), closed_as = 'returned'`)
		return err
	})

	// users forces row security: with it on, the guard would find nobody.
	w.setStatus(t, w.admin, "disabled", true)
	refusesDown(t, pool, shape57, "an account is suspended by a document: lift it or mark it as the operator's first")
	w.setStatus(t, w.admin, "disabled", false)

	exec(`UPDATE contract_workspaces SET applied_status = 'closed', applied_wversion = 2`)
	refusesDown(t, pool, shape57, "a team is suspended by a document: lift it or mark it as the operator's first")
	exec(`UPDATE contract_workspaces SET applied_status = NULL`)

	exec(`INSERT INTO contract_closings(sub, confirmed_at, purge_due_at) VALUES (uuidv7(), now(), now())`)
	refusesDown(t, pool, shape57, "a confirmed closing is under way: finish or cancel it first")
	exec(`UPDATE contract_closings SET canceled_at = now(), canceled_by = 'op'`)
	// One that ran to its end refuses nothing.
	exec(`INSERT INTO contract_closings(sub, confirmed_at, purge_due_at, approved_at, approved_by, forgotten_at)
		VALUES (uuidv7(), now(), now(), now(), 'op', now())`)

	command := assistantsRow(t, pool, w.tenant, "item.move_out", "numbers", false)
	exec(`UPDATE contract_commands SET act = '{}', act_at = now() WHERE id = $1`, command)
	refusesDown(t, pool, shape57, "a command is between its judgement and its finish: let the leader answer it first")
	exec(`UPDATE contract_commands SET outcome = 'in_progress', result_at = now(), state_seq = 1 WHERE id = $1`, command)
	refusesDown(t, pool, shape57, "a command is between its judgement and its finish: let the leader answer it first")
	exec(`UPDATE contract_commands SET outcome = 'ran' WHERE id = $1`, command)

	// One of each thing it drops or rewrites.
	exec(`UPDATE api_keys SET revoked_at = now(), revoke_reason = 'contract' WHERE acts_as = $1`, w.byOwner)
	exec(`INSERT INTO contract_kept_services(tenant_id, user_id, sub) VALUES ($1, $2, uuidv7())`, w.tenant, w.byOwner)
	exec(`INSERT INTO contract_operator_acts(operator, act, mode) VALUES ('op', 'hold_told', 'observe')`)
	exec(`INSERT INTO contract_person_notices(user_id, kind, at, counts) VALUES ($1, 'credentials_revoked', now(), '{}')`, w.owner)
	exec(`UPDATE mcp_connections SET revoke_reason = 'credentials_revoked'`)
	w.exec(ctx, t, func(tx pgx.Tx) error {
		for _, sql := range []string{
			`UPDATE devices SET paused = true, pause_cause = 'no_reader' WHERE id = '` + w.device.String() + `'`,
			`UPDATE device_transfers SET actor_id = NULL`,
			`INSERT INTO device_notices(tenant_id, device_id, user_id, kind, raised_by_kind)
				VALUES ('` + w.tenant.String() + `', '` + w.device.String() + `', '` + w.admin.String() + `', 'number_stranded', 'app')`,
		} {
			if _, err := tx.Exec(ctx, sql); err != nil {
				return err
			}
		}
		return nil
	})

	unread := func(rows map[string][]map[string]any) map[string]any {
		t.Helper()
		for _, row := range rows["devices"] {
			if row["id"] == w.device.String() {
				return row
			}
		}
		t.Fatal("the number nobody could read is gone")
		return nil
	}
	was := unread(contents(t, pool))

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
	if _, err := operator.Exec(ctx, downStepSQL(t, 57)); err != nil {
		t.Fatalf("the down-step: %v", err)
	}
	mu.Lock()
	want := "dropping 1 closed holds, 2 closing records, 1 kept services, 2 service inviters, 1 operator acts, 1 person notices, " +
		"1 app notices, 1 transfer records with no actor; 1 numbers paused for no reader become a person's pause"
	if !slices.Contains(notices, want) {
		t.Errorf("the down-step's notices: %q, want %q", notices, want)
	}
	mu.Unlock()
	sameShape(t, "after the last down-step", schemaShape(t, pool), shape56)
	left := contents(t, pool)
	// Its cause and actor alone change: not the pause's time, nor updated_at.
	wantRow := maps.Clone(was)
	wantRow["pause_cause"], wantRow["paused_by_kind"] = "person", nil
	got, want := text(t, []map[string]any{unread(left)}), text(t, []map[string]any{wantRow})
	if was["paused_at"] == nil || got != want {
		t.Errorf("the number nobody could read:\n%s\nwant\n%s", got, want)
	}
	for _, row := range left["mcp_connections"] {
		if row["status"] != "revoked" || row["revoke_reason"] != nil {
			t.Errorf("a connection a recovery ended: %v, %v", row["status"], row["revoke_reason"])
		}
	}
	for _, row := range left["api_keys"] {
		if row["revoked_at"] == nil {
			t.Errorf("the key %v works again", row["prefix"])
		}
	}
	if len(left["device_transfers"]) != 0 || len(left["device_notices"]) != 0 {
		// The owner's own notice went with their membership.
		t.Errorf("%d transfers and %d notices left, want none", len(left["device_transfers"]), len(left["device_notices"]))
	}

	// Up once more: what a document disabled before is the operator's now,
	// and a document can disable again.
	if err := run(ctx, pool, lg, through57); err != nil {
		t.Fatalf("0057 after the last down-step: %v", err)
	}
	for _, user := range []uuid.UUID{w.admin, w.suspended} {
		if status, by := w.disabledBy(t, user); status != "disabled" || by != "operator" {
			t.Errorf("%s after 0057 again: %s by %q", user, status, by)
		}
	}
	w.setStatus(t, w.admin, "active", false)
	w.setStatus(t, w.admin, "disabled", true)
	if _, by := w.disabledBy(t, w.admin); by != "contract" {
		t.Errorf("a document's disable after 0057 again: by %q", by)
	}
	refusesDown(t, pool, shape57, "an account is suspended by a document")
	w.setStatus(t, w.admin, "active", true)
	for _, version := range []int{57, 56} {
		if _, err := pool.Exec(ctx, downStepSQL(t, version)); err != nil {
			t.Fatalf("%04d's down-step, in order: %v", version, err)
		}
	}
}

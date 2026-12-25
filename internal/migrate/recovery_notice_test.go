package migrate

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/pgtest"
)

// Migration 0058, the switch of the recovery's notice and when a session's
// sign-in was verified: the switch starts off, no session there was says a
// moment, and no row changes; its CHECKs; and its down-step, which refuses while the
// switch is on, says how many marks it drops, and leaves 57's schema with
// the notices in it.
func TestMigration0058(t *testing.T) {
	ctx := context.Background()
	lg := quietLogger(t)
	through57, through58 := migrationsThrough(t, 57), migrationsThrough(t, 58)
	pool, w := at57(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO contract_person_notices(user_id, kind, at, counts) VALUES ($1, 'credentials_revoked', now(), '{"sessions": 1}')`, w.owner)
	exec(`INSERT INTO sessions(user_id, tenant_id, token_hash, expires_at) VALUES ($1, $2, decode(repeat('01', 32), 'hex'), now() + interval '1 day')`, w.owner, w.tenant)
	shape57, rows57 := schemaShape(t, pool), contents(t, pool)
	if len(rows57["contract_persons"]) == 0 || len(rows57["sessions"]) == 0 {
		t.Fatal("the world has no person or no session: this test proves nothing about their rows")
	}
	if err := run(ctx, pool, lg, through58); err != nil {
		t.Fatal(err)
	}
	if err := requireCurrent(ctx, pool, through58); err != nil {
		t.Fatalf("at 58: %v", err)
	}
	shape58, rows58 := schemaShape(t, pool), contents(t, pool)
	for _, f := range shape57 {
		if !slices.Contains(shape58, f) {
			t.Errorf("0058 lost %q", f)
		}
	}
	added := map[string]map[string]any{
		"contract_settings_state": {"recovery_notice": "off", "recovery_notice_at": nil},
		"contract_persons":        {"recovery_notice_seq": nil},
		"sessions":                {"verified_at": nil},
	}
	for table, rows := range rows58 {
		var less []string
		for c, want := range added[table] {
			less = append(less, c)
			for _, row := range rows {
				if got, ok := row[c]; !ok || got != want {
					t.Errorf("%s.%s starts as %v, want %v", table, c, got, want)
				}
			}
		}
		if got, want := text(t, rows, less...), text(t, rows57[table]); got != want {
			t.Errorf("0058 changed %s:\n%s\nwas\n%s", table, got, want)
		}
	}
	for _, sql := range []string{`UPDATE contract_settings_state SET recovery_notice = 'read'`, `UPDATE contract_settings_state SET recovery_notice = NULL`,
		`UPDATE contract_persons SET recovery_notice_seq = 0`} {
		if err := w.try(sql); sqlState(err) != "23514" && sqlState(err) != "23502" {
			t.Errorf("%s: %v, want it refused", sql, err)
		}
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
	refused := func(version int, want string) {
		t.Helper()
		before := contents(t, pool)
		if _, err := pool.Exec(context.Background(), downStepSQL(t, version)); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%04d's down-step, to refuse with %q: %v", version, want, err)
		}
		sameShape(t, "a refused down-step", schemaShape(t, pool), shape58)
		sameContents(t, "a refused down-step", contents(t, pool), before)
	}
	refused(57, "a migration after 0057 is applied; run its down-step first")
	exec(`INSERT INTO schema_migrations(version, name, checksum, duration_ms) VALUES (59, 'later', 'x', 0)`)
	refused(58, "a migration after 0058 is applied; run its down-step first")
	exec(`DELETE FROM schema_migrations WHERE version = 59`)
	exec(`UPDATE contract_settings_state SET recovery_notice = 'on', recovery_notice_at = now()`)
	refused(58, "the recovery notice is on: run whatserverd contract recovery-notice off first")
	exec(`UPDATE contract_settings_state SET recovery_notice = 'off'`)
	exec(`UPDATE contract_persons SET recovery_notice_seq = 7`)
	exec(`UPDATE sessions SET verified_at = now()`)
	if _, err := operator.Exec(ctx, downStepSQL(t, 58)); err != nil {
		t.Fatalf("the down-step: %v", err)
	}
	mu.Lock()
	if want := "dropping the mark of 1 documents not yet sent again without the recovery notice"; !slices.Contains(notices, want) {
		t.Errorf("the down-step's notices: %q, want %q", notices, want)
	}
	mu.Unlock()
	sameShape(t, "after the down-step", schemaShape(t, pool), shape57)
	sameContents(t, "after the down-step", contents(t, pool), rows57)
	if err := requireCurrent(ctx, pool, through57); err != nil {
		t.Fatalf("a binary that knows 57 after the down-step: %v", err)
	}
	if err := run(ctx, pool, lg, through58); err != nil {
		t.Fatalf("0058 again: %v", err)
	}
	sameShape(t, "0058 again", schemaShape(t, pool), shape58)
	sameContents(t, "0058 again", contents(t, pool), rows58)
	for _, version := range []int{58, 57} {
		if _, err := pool.Exec(ctx, downStepSQL(t, version)); err != nil {
			t.Fatalf("%04d's down-step, in order: %v", version, err)
		}
	}
}

// Between the two down-steps no `contract` command works, so what stops 0057's is
// cleared before 0058's, or after 0058 is applied again, as
// docs/deployment.md says.
func TestRollbackStoppedAt57(t *testing.T) {
	ctx := context.Background()
	through58 := migrationsThrough(t, 58)
	pool, _ := at57(t)
	exec := func(sql string) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	lg := quietLogger(t)
	if err := run(ctx, pool, lg, through58); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO contract_closings(sub, confirmed_at, purge_due_at) VALUES (uuidv7(), now(), now())`)
	exec(downStepSQL(t, 58))
	if _, err := pool.Exec(ctx, downStepSQL(t, 57)); err == nil || !strings.Contains(err.Error(), "a confirmed closing is under way") {
		t.Fatalf("0057's down-step: %v", err)
	}
	if err := requireCurrent(ctx, pool, through58); err == nil {
		t.Fatal("a contract command of the release works at 57: the docs say none does")
	}
	if err := run(ctx, pool, lg, through58); err != nil {
		t.Fatalf("a command that migrates, at 57: %v", err)
	}
	if err := requireCurrent(ctx, pool, through58); err != nil {
		t.Fatalf("a command after it: %v", err)
	}
	exec(`DELETE FROM contract_closings`)
	exec(downStepSQL(t, 58))
	exec(downStepSQL(t, 57))
}

// Every table of the newest schema is still at 58 what the tests above say:
// a database migrated from nothing has the switch off.
func TestRecoveryNoticeStartsOff(t *testing.T) {
	pool := pgtest.Fresh(t, Run)
	var mode string
	if err := pool.QueryRow(context.Background(), `SELECT recovery_notice FROM contract_settings_state`).Scan(&mode); err != nil || mode != "off" {
		t.Fatalf("the switch starts %q: %v", mode, err)
	}
}

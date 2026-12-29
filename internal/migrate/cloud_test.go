package migrate

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/pgtest"
)

// Migration 0055, Wappie Cloud's share of the settings part (R7): its
// CHECKs, its notice and its down-step.

// execer is a pool or one connection of it.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// cloudRow inserts a decoded ledger row of producer in workspace, open,
// delivered again or not: its id.
func cloudRow(t *testing.T, pool execer, workspace uuid.UUID, producer string, again bool) uuid.UUID {
	t.Helper()
	id := uuid.New()
	kind, section := "installation.add", "installations"
	if producer == "wappie" {
		kind, section = "item.rename", "numbers"
	}
	if _, err := pool.Exec(context.Background(), `INSERT INTO contract_commands (id, producer, generation, cseq, workspace_id, wseq,
		kind, section, actor, issued_at, body, body_key, signed_at, again)
		VALUES ($1, $2, $3, 1, $4, 1, $5, $6, $7, clock_timestamp(), '{}', $8, clock_timestamp(), $9)`,
		id, producer, uuid.New(), workspace, kind, section, uuid.New(), make([]byte, 32), again); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestMigration0055: 0055 applies at 54 and the database is then this
// binary's; Cloud starts off; its CHECKs refuse a claim on a Wappie row, a
// second state row, a mode or a section it does not know, a seq of 0 and a
// document over 1 MiB; an open wappie-cloud row, taken or delivered again,
// notifies Cloud's runner, and a Wappie row or an answer does not.
func TestMigration0055(t *testing.T) {
	ctx := context.Background()
	lg := quietLogger(t)
	pool := pgtest.Empty(t)
	if err := run(ctx, pool, lg, migrationsThrough(t, 54)); err != nil {
		t.Fatal(err)
	}
	w := newContractWorld(t, pool)
	if _, err := pool.Exec(ctx, `INSERT INTO contract_workspaces(workspace_id,kind,wversion,status) VALUES ($1,'team',2,'open')`, w.tenant); err != nil {
		t.Fatal(err)
	}
	older := cloudRow(t, pool, w.tenant, "wappie-cloud", false)
	if err := run(ctx, pool, lg, migrationsThrough(t, 55)); err != nil {
		t.Fatal(err)
	}
	if err := requireCurrent(ctx, pool, migrationsThrough(t, 55)); err != nil {
		t.Fatalf("at 55: %v", err)
	}
	var mode string
	var beat *time.Time
	var claimed *string
	if err := pool.QueryRow(ctx, `SELECT mode, beat_at, (SELECT claimed_by FROM contract_commands WHERE id = $1) FROM contract_cloud_state`,
		older).Scan(&mode, &beat, &claimed); err != nil || mode != "off" || beat != nil || claimed != nil {
		t.Fatalf("after 0055: mode %q, beat %v, a row taken before claimed by %v, %v", mode, beat, claimed, err)
	}
	ours := cloudRow(t, pool, w.tenant, "wappie", false)
	for name, sql := range map[string]string{
		"a claim on a Wappie row":  `UPDATE contract_commands SET claimed_by = 'wappie' WHERE id = '` + ours.String() + `'`,
		"a claim by someone else":  `UPDATE contract_commands SET claimed_by = 'billing' WHERE id = '` + older.String() + `'`,
		"a second state row":       `INSERT INTO contract_cloud_state (id) VALUES (false)`,
		"a mode Cloud has not":     `UPDATE contract_cloud_state SET mode = 'read'`,
		"a version over 64 bytes":  `UPDATE contract_cloud_state SET version = repeat('v', 65)`,
		"a section of another":     `INSERT INTO contract_cloud_sections VALUES ('` + w.tenant.String() + `', 'numbers', 1, now(), false, '{}', '{}')`,
		"a seq of 0":               `INSERT INTO contract_cloud_sections VALUES ('` + w.tenant.String() + `', 'installations', 0, now(), false, '{}', '{}')`,
		"a document over 1 MiB":    `INSERT INTO contract_cloud_sections VALUES ('` + w.tenant.String() + `', 'installations', 1, now(), false, '{}', decode(repeat('00', 1048577), 'hex'))`,
		"a workspace not recorded": `INSERT INTO contract_cloud_sections VALUES ('` + uuid.NewString() + `', 'installations', 1, now(), false, '{}', '{}')`,
	} {
		if _, err := pool.Exec(ctx, sql); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE contract_commands SET claimed_by = 'wappie' WHERE id = $1`, older); err != nil {
		t.Fatalf("a claim on a wappie-cloud row: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO contract_cloud_sections VALUES ($1, 'installations', 1, now(), true, '{}', '{}')`, w.tenant); err != nil {
		t.Fatalf("a document: %v", err)
	}

	conn, err := pgx.ConnectConfig(ctx, pool.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }() //nolint:errcheck // a test's listener
	if _, err := conn.Exec(ctx, `LISTEN wappie_contract_cloud`); err != nil {
		t.Fatal(err)
	}
	// Every test shares the database, so a notice of another test's
	// session reaches this listener too: the writes below go through one
	// connection, and only its notices count.
	writer, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Release()
	mine := writer.Conn().PgConn().PID()
	notified := func(what string, want bool) {
		t.Helper()
		wait, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		if want {
			wait, cancel = context.WithTimeout(ctx, 5*time.Second)
		}
		defer cancel()
		n, err := conn.WaitForNotification(wait)
		for err == nil && n.PID != mine {
			n, err = conn.WaitForNotification(wait)
		}
		switch {
		case want && (err != nil || n.Payload != "cmd"):
			t.Fatalf("%s: %+v %v, want the notice cmd", what, n, err)
		case !want && err == nil:
			t.Fatalf("%s notified: %+v", what, n)
		}
	}
	cloudRow(t, writer, w.tenant, "wappie", false)
	notified("a Wappie row taken", false)
	again := cloudRow(t, writer, w.tenant, "wappie-cloud", false)
	notified("a wappie-cloud row taken", true)
	if _, err := writer.Exec(ctx, `UPDATE contract_commands SET again = true WHERE id = $1`, again); err != nil {
		t.Fatal(err)
	}
	notified("a wappie-cloud row delivered again", true)
	if _, err := writer.Exec(ctx, `UPDATE contract_commands SET outcome = 'refused', code = 'kind_not_accepted', result_at = now()
		WHERE id = $1`, again); err != nil {
		t.Fatal(err)
	}
	notified("a wappie-cloud row answered", false)
}

// TestMigration0055DownStep: 0055's down-step refuses while a later
// migration is applied, Cloud is on, Cloud beat within the last 120
// seconds (on the database's clock), or a wappie-cloud row delivered again
// is open, and changes nothing then; else it says what it drops, deletes
// the installations sections, and leaves exactly 54's schema, on which a
// binary that knows 54 starts, 0055 applies again, and 0054's down-step
// runs after 0055's.
func TestMigration0055DownStep(t *testing.T) {
	ctx := context.Background()
	lg := quietLogger(t)
	through54 := migrationsThrough(t, 54)
	base := pgtest.Empty(t)
	if err := run(ctx, base, lg, through54); err != nil {
		t.Fatal(err)
	}
	through55 := migrationsThrough(t, 55)
	pool := pgtest.Empty(t)
	if err := run(ctx, pool, lg, through55); err != nil {
		t.Fatal(err)
	}
	w := newContractWorld(t, pool)
	if _, err := pool.Exec(ctx, `INSERT INTO contract_workspaces(workspace_id,kind,wversion,status) VALUES ($1,'team',2,'open')`, w.tenant); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{`INSERT INTO contract_sections (workspace_id, section, state_seq) VALUES ($1, 'installations', 5)`,
		`INSERT INTO contract_cloud_sections VALUES ($1, 'installations', 5, now(), false, '{}', '{}')`} {
		if _, err := pool.Exec(ctx, sql, w.tenant); err != nil {
			t.Fatal(err)
		}
	}
	answered := cloudRow(t, pool, w.tenant, "wappie-cloud", false)
	if _, err := pool.Exec(ctx, `UPDATE contract_commands SET outcome = 'refused', code = 'kind_not_accepted', result_at = now(),
		claimed_by = 'wappie' WHERE id = $1`, answered); err != nil {
		t.Fatal(err)
	}
	again := cloudRow(t, pool, w.tenant, "wappie-cloud", true)
	if _, err := pool.Exec(ctx, `UPDATE contract_cloud_state SET mode = 'on', beat_at = clock_timestamp()`); err != nil {
		t.Fatal(err)
	}

	counts := func() (rows int, has55 bool, sections int) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM schema_migrations),
			EXISTS(SELECT 1 FROM schema_migrations WHERE version = 55), (SELECT count(*) FROM contract_sections)`).
			Scan(&rows, &has55, &sections); err != nil {
			t.Fatal(err)
		}
		return rows, has55, sections
	}
	refused := func(want string) {
		t.Helper()
		before, _, sections := counts()
		if _, err := pool.Exec(ctx, downStepSQL(t, 55)); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("the down-step with %s: %v", want, err)
		}
		if rows, has55, after := counts(); rows != before || !has55 || after != sections {
			t.Fatalf("a refused down-step changed something: %d ledger rows (was %d), version 55 %v, %d sections (was %d)",
				rows, before, has55, after, sections)
		}
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO schema_migrations(version,name,checksum,duration_ms) VALUES (56,'later','x',0)`)
	refused("a migration after 0055 is applied")
	exec(`DELETE FROM schema_migrations WHERE version = 56`)
	refused("Wappie Cloud is on: run whatserverd contract cloud off first")
	exec(`UPDATE contract_cloud_state SET mode = 'off'`)
	refused("Wappie Cloud beat within the last 120 seconds")
	// Within the 120 seconds still, on the database's clock.
	exec(`UPDATE contract_cloud_state SET beat_at = clock_timestamp() - interval '110 seconds'`)
	refused("Wappie Cloud beat within the last 120 seconds")
	exec(`UPDATE contract_cloud_state SET beat_at = clock_timestamp() - interval '121 seconds'`)
	refused("a wappie-cloud command delivered again is still open")
	exec(`UPDATE contract_commands SET outcome = 'ran', result_at = now(), claimed_by = 'wappie-cloud' WHERE id = $1`, again)
	// 0054's guard holds while 55 is applied.
	if _, err := pool.Exec(ctx, downStepSQL(t, 54)); err == nil || !strings.Contains(err.Error(), "a migration after 0054 is applied") {
		t.Fatalf("0054's down-step while 55 is applied: %v", err)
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
	if _, err := operator.Exec(ctx, downStepSQL(t, 55)); err != nil {
		t.Fatalf("the down-step: %v", err)
	}
	mu.Lock()
	want := "dropping 1 installations sections, 1 Wappie Cloud documents, 2 claims"
	if !slices.Contains(notices, want) {
		t.Errorf("the down-step's notices: %q, want %q", notices, want)
	}
	mu.Unlock()
	var installations, numbers int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE section = 'installations'), count(*) FILTER (WHERE section = 'numbers')
		FROM contract_sections`).Scan(&installations, &numbers); err != nil || installations != 0 || numbers != 1 {
		t.Fatalf("after the down-step: %d installations sections, %d numbers sections, %v", installations, numbers, err)
	}

	got, want54 := schemaShape(t, pool), schemaShape(t, base)
	if !slices.Equal(got, want54) {
		for _, f := range got {
			if !slices.Contains(want54, f) {
				t.Errorf("after the down-step: %q is not 54's", f)
			}
		}
		for _, f := range want54 {
			if !slices.Contains(got, f) {
				t.Errorf("after the down-step: 54's %q is missing", f)
			}
		}
	}
	if err := requireCurrent(ctx, pool, through54); err != nil {
		t.Fatalf("a binary that knows 54 after the down-step: %v", err)
	}
	if err := run(ctx, pool, lg, through54); err != nil {
		t.Fatalf("a binary that knows 54 after the down-step: %v", err)
	}
	if err := run(ctx, pool, lg, through55); err != nil {
		t.Fatalf("0055 again: %v", err)
	}
	var mode string
	if err := pool.QueryRow(ctx, `SELECT mode FROM contract_cloud_state`).Scan(&mode); err != nil || mode != "off" {
		t.Fatalf("after 0055 again: mode %q, %v", mode, err)
	}
	// And the chain: 0055 down, then 0054 down.
	if _, err := pool.Exec(ctx, downStepSQL(t, 55)); err != nil {
		t.Fatalf("0055's down-step again: %v", err)
	}
	if _, err := pool.Exec(ctx, downStepSQL(t, 54)); err != nil {
		t.Fatalf("0054's down-step after 0055's: %v", err)
	}
}

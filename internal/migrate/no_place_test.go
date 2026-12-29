package migrate

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/pgtest"
)

// Migration 0060, the pause of a recovered number that waits for a place: it
// changes no row, the new cause is the app's, a recovery's event does not
// make it a person's; and its down-step turns each waiting number into a
// person's pause, says how many, touches nothing else, and lets the older
// release start.
func TestMigration0060(t *testing.T) {
	ctx := context.Background()
	lg := quietLogger(t)
	through59, through60 := migrationsThrough(t, 59), migrationsThrough(t, 60)
	pool := pgtest.Empty(t)
	if err := run(ctx, pool, lg, through59); err != nil {
		t.Fatal(err)
	}
	w := newEnforceWorld(t, pool)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	const waits = `UPDATE devices SET paused = true, pause_cause = 'no_place', pause_seq = pause_seq + 1 WHERE id = $1`
	if err := w.try(waits, w.device); sqlState(err) != "23514" {
		t.Fatalf("at 59, a number waiting for a place: %v, want 23514", err)
	}

	shape59, rows59 := schemaShape(t, pool), contents(t, pool)
	if err := run(ctx, pool, lg, through60); err != nil {
		t.Fatal(err)
	}
	if err := requireCurrent(ctx, pool, through60); err != nil {
		t.Fatalf("at 60: %v", err)
	}
	shape60 := schemaShape(t, pool)
	sameContents(t, "0060", contents(t, pool), rows59)
	var changed []string
	for _, f := range shape60 {
		if !slices.Contains(shape59, f) {
			changed = append(changed, strings.Join(strings.Fields(f)[:2], " "))
		}
	}
	if len(changed) != 2 || !strings.HasPrefix(changed[0], "devices devices_pause_cause_check") || !strings.HasPrefix(changed[1], "devices_pause_times") ||
		len(shape60) != len(shape59) {
		t.Errorf("0060 changed %v in %d facts (were %d), want the check and the function", changed, len(shape60), len(shape59))
	}

	// The new cause is Wappie's own pause, and stays so when the recovery's
	// event names a person; no other cause is new.
	type pause struct {
		cause, kind string
		timed, user bool
	}
	pauseOf := func(device uuid.UUID) pause {
		t.Helper()
		var p pause
		w.exec(ctx, t, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT coalesce(pause_cause, ''), coalesce(paused_by_kind, ''), paused_at IS NOT NULL, paused_by_user IS NOT NULL
				FROM devices WHERE id = $1`, device).Scan(&p.cause, &p.kind, &p.timed, &p.user)
		})
		return p
	}
	if err := w.try(waits, w.device); err != nil {
		t.Fatal(err)
	}
	if err := w.try(`INSERT INTO item_events(event_id, tenant_id, type, item_id, dedupe_key, occurred_at, actor_kind, actor_user_id, deleted_at)
		VALUES (uuidv7(), $1, 'recovered', $2, 'recovered:test', clock_timestamp(), 'person', $3, clock_timestamp())`, w.tenant, w.device, w.owner); err != nil {
		t.Fatal(err)
	}
	if p := pauseOf(w.device); p != (pause{"no_place", "app", true, false}) {
		t.Errorf("a waiting number after its recovery's event: %+v", p)
	}
	if err := w.try(`UPDATE devices SET pause_cause = 'quota' WHERE id = $1`, w.device); sqlState(err) != "23514" {
		t.Errorf("a cause nobody knows: %v, want 23514", err)
	}

	// The older release refuses this schema, and a refused down-step changes
	// nothing.
	if err := run(ctx, pool, lg, through59); err == nil {
		t.Fatal("a binary that knows 59 started at 60")
	}
	rows60 := contents(t, pool)
	refused := func(version int, want string) {
		t.Helper()
		if err := simple(context.Background(), pool, downStepSQL(t, version)); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%04d's down-step, to refuse with %q: %v", version, want, err)
		}
		sameShape(t, "a refused down-step", schemaShape(t, pool), shape60)
		sameContents(t, "a refused down-step", contents(t, pool), rows60)
	}
	refused(59, "a migration after 0059 is applied; run its down-step first")
	exec(`INSERT INTO schema_migrations(version, name, checksum, duration_ms) VALUES (61, 'later', 'x', 0)`)
	refused(60, "a migration after 0060 is applied; run its down-step first")
	exec(`DELETE FROM schema_migrations WHERE version = 61`)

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
	if err := simple(ctx, operator, downStepSQL(t, 60)); err != nil {
		t.Fatalf("the down-step: %v", err)
	}
	mu.Lock()
	if want := "1 numbers waiting for a place become a person's pause"; !slices.Contains(notices, want) {
		t.Errorf("the down-step's notices: %q, want %q", notices, want)
	}
	mu.Unlock()
	sameShape(t, "after the down-step", schemaShape(t, pool), shape59)
	// The waiting number's cause and actor, and nothing else: not its time,
	// its pause_seq or its updated_at, nor another number's pause.
	want := map[string][]map[string]any{}
	for table, rows := range rows60 {
		for _, row := range rows {
			if table == "devices" && row["pause_cause"] == "no_place" {
				row["pause_cause"], row["paused_by_kind"] = "person", nil
			}
			want[table] = append(want[table], row)
		}
	}
	sameContents(t, "after the down-step", contents(t, pool), want)

	// The older release starts, resumes the number and pauses it again.
	if err := run(ctx, pool, lg, through59); err != nil {
		t.Fatalf("the older release after the down-step: %v", err)
	}
	if err := requireCurrent(ctx, pool, through59); err != nil {
		t.Fatalf("the older release's commands after the down-step: %v", err)
	}
	for _, sql := range []string{`UPDATE devices SET paused = false WHERE id = $1`,
		`UPDATE devices SET paused = true, pause_cause = 'person', pause_seq = pause_seq + 1 WHERE id = $1`} {
		if err := w.try(sql, w.device); err != nil {
			t.Fatalf("the older release: %s: %v", sql, err)
		}
	}

	// Forward again, nobody waits; and the down-steps go on in order.
	rows := contents(t, pool)
	if err := run(ctx, pool, lg, through60); err != nil {
		t.Fatalf("0060 again: %v", err)
	}
	sameShape(t, "0060 again", schemaShape(t, pool), shape60)
	sameContents(t, "0060 again", contents(t, pool), rows)
	for _, version := range []int{60, 59, 58} {
		if err := simple(ctx, pool, downStepSQL(t, version)); err != nil {
			t.Fatalf("%04d's down-step, in order: %v", version, err)
		}
	}
}

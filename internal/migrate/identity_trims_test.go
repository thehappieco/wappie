package migrate

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/pgtest"
)

// Migration 0059, the end of the pins and of the security events: what the
// database lets go and what it refuses, on each side of the 13 months; the
// migration and its down-step change no row; and after the down-step the
// older release starts, writes to both tables and may delete nothing.
func TestMigration0059(t *testing.T) {
	ctx := context.Background()
	lg := quietLogger(t)
	through58, through59 := migrationsThrough(t, 58), migrationsThrough(t, 59)
	pool := pgtest.Empty(t)
	if err := run(ctx, pool, lg, through58); err != nil {
		t.Fatal(err)
	}
	w := newEnforceWorld(t, pool)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	const past, within = "13 months 1 day", "12 months 27 days"

	pins := map[string]struct {
		sub  uuid.UUID
		goes bool
	}{}
	pin := func(name, ago string, goes bool) uuid.UUID {
		t.Helper()
		sub := uuid.New()
		exec(`INSERT INTO platform_key_pins(sub, product_key_id, product_key, pinned_at) VALUES ($1, 'wappie:1', sha256('k'), clock_timestamp() - $2::interval)`, sub, ago)
		pins[name] = struct {
			sub  uuid.UUID
			goes bool
		}{sub, goes}
		return sub
	}
	closing := func(sub uuid.UUID, seen, set string) {
		t.Helper()
		exec(`INSERT INTO contract_closings(sub, seen_at) VALUES ($1, clock_timestamp() - $2::interval)`, sub, seen)
		exec(`UPDATE contract_closings SET `+set+` WHERE sub = $1`, sub)
	}
	const (
		approved  = `confirmed_at = seen_at, purge_due_at = seen_at, approved_at = seen_at, approved_by = 'ana'`
		forgotten = approved + `, forgotten_at = clock_timestamp()`
	)
	pin("no account, past", past, true)
	pin("no account, within", within, false)
	linked := pin("an account", "5 years", false)
	exec(`INSERT INTO platform_identities(sub, user_id, email, linked_from) VALUES ($1, $2, 'owner@id.example.test', 'legacy')`, linked, w.owner)
	exec(`INSERT INTO platform_wraps(user_id, product_key_id, wrap, created_at) VALUES ($1, 'wappie:1', decode('03' || repeat('01', 60), 'hex'), now() - interval '5 years')`, w.owner)
	closing(pin("closed, past", "5 years", true), past, forgotten)
	closing(pin("closed, within", "5 years", false), within, forgotten)
	closing(pin("a closing under way", "5 years", false), "3 years", approved)
	closing(pin("a closing cancelled", "5 years", false), "3 years", `canceled_at = seen_at, canceled_by = 'ana'`)
	closing(pin("recorded after its closing", within, false), "3 years", forgotten)
	exec(`INSERT INTO security_events(kind, created_at) VALUES ('platform_linked', clock_timestamp() - $1::interval)`, past)
	exec(`INSERT INTO security_events(kind, created_at) VALUES ('platform_home_taken', clock_timestamp() - $1::interval)`, within)

	shape58, rows := schemaShape(t, pool), contents(t, pool)
	if err := run(ctx, pool, lg, through59); err != nil {
		t.Fatal(err)
	}
	if err := requireCurrent(ctx, pool, through59); err != nil {
		t.Fatalf("at 59: %v", err)
	}
	shape59 := schemaShape(t, pool)
	sameContents(t, "0059", contents(t, pool), rows)
	var changed []string
	for _, f := range shape59 {
		if !slices.Contains(shape58, f) {
			changed = append(changed, strings.Fields(f)[0])
		}
	}
	slices.Sort(changed)
	if want := []string{"CREATE", "CREATE", "platform_key_pins_guard", "security_events_guard"}; !slices.Equal(changed, want) || len(shape59) != len(shape58)+2 {
		t.Errorf("0059 changed %v in %d facts (were %d), want two triggers and their functions", changed, len(shape59), len(shape58))
	}

	refused := func(what, sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err == nil || !strings.Contains(err.Error(), "insert-only") {
			t.Errorf("%s: %v, want it refused as insert-only", what, err)
		}
	}
	// In a transaction taken back, so that every case sees the same rows.
	deletes := func(sql string, args ...any) error {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		_, err = tx.Exec(ctx, sql, args...)
		return err
	}
	guards := func(when string) {
		t.Helper()
		for name, p := range pins {
			err := deletes(`DELETE FROM platform_key_pins WHERE sub = $1`, p.sub)
			if p.goes && err != nil || !p.goes && (err == nil || !strings.Contains(err.Error(), "insert-only")) {
				t.Errorf("%s: the pin %q: %v, may go: %v", when, name, err, p.goes)
			}
		}
		if err := deletes(`DELETE FROM security_events WHERE kind = 'platform_linked'`); err != nil {
			t.Errorf("%s: an event past its 13 months: %v", when, err)
		}
		refused(when+": an event within its 13 months", `DELETE FROM security_events WHERE kind = 'platform_home_taken'`)
	}
	guards("at 59")
	for _, table := range []string{"platform_key_pins", "security_events", "platform_wraps", "platform_identities"} {
		refused("a delete of all of "+table, `DELETE FROM `+table)
		refused("a truncate of "+table, `TRUNCATE `+table)
	}
	refused("an update of old pins", `UPDATE platform_key_pins SET product_key = sha256('other') WHERE sub = $1`, pins["no account, past"].sub)
	refused("an update of old events", `UPDATE security_events SET detail = '{"a": 1}' WHERE kind = 'platform_linked'`)
	refused("an update of wraps", `UPDATE platform_wraps SET created_at = now()`)
	sameContents(t, "after the refusals", contents(t, pool), rows)

	// The older release refuses this schema, and only the down-step lets it
	// back.
	if err := run(ctx, pool, lg, through58); err == nil {
		t.Fatal("a binary that knows 58 started at 59")
	}
	down := func(want string) {
		t.Helper()
		if err := simple(context.Background(), pool, downStepSQL(t, 59)); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("the down-step, to refuse with %q: %v", want, err)
		}
		sameShape(t, "a refused down-step", schemaShape(t, pool), shape59)
	}
	exec(`INSERT INTO schema_migrations(version, name, checksum, duration_ms) VALUES (60, 'later', 'x', 0)`)
	down("a migration after 0059 is applied; run its down-step first")
	exec(`DELETE FROM schema_migrations WHERE version = 60`)
	if err := simple(ctx, pool, downStepSQL(t, 58)); err == nil || !strings.Contains(err.Error(), "a migration after 0058 is applied") {
		t.Fatalf("0058's down-step at 59: %v", err)
	}
	if err := simple(ctx, pool, downStepSQL(t, 59)); err != nil {
		t.Fatalf("the down-step: %v", err)
	}
	sameShape(t, "after the down-step", schemaShape(t, pool), shape58)
	sameContents(t, "after the down-step", contents(t, pool), rows)
	if err := run(ctx, pool, lg, through58); err != nil {
		t.Fatalf("the older release after the down-step: %v", err)
	}
	if err := requireCurrent(ctx, pool, through58); err != nil {
		t.Fatalf("the older release's commands after the down-step: %v", err)
	}
	for name, p := range pins {
		refused("the older release: the pin "+name, `DELETE FROM platform_key_pins WHERE sub = $1`, p.sub)
	}
	refused("the older release: an old event", `DELETE FROM security_events WHERE kind = 'platform_linked'`)
	exec(`INSERT INTO platform_key_pins(sub, product_key_id, product_key) VALUES (gen_random_uuid(), 'wappie:2', sha256('n'))`)
	exec(`INSERT INTO security_events(kind) VALUES ('platform_account_key_changed')`)
	rows = contents(t, pool)

	if err := run(ctx, pool, lg, through59); err != nil {
		t.Fatalf("0059 again: %v", err)
	}
	sameShape(t, "0059 again", schemaShape(t, pool), shape59)
	sameContents(t, "0059 again", contents(t, pool), rows)
	guards("at 59 again")

	// 0052's and 0051's down-steps, below it, still take their events by the
	// trigger's name.
	exec(`DELETE FROM contract_closings`)
	exec(`UPDATE contract_state SET mode = 'off', events_paused_at = now()`)
	for version := 59; version > 50; version-- {
		if err := simple(ctx, pool, downStepSQL(t, version)); err != nil {
			t.Fatalf("%04d's down-step, in order: %v", version, err)
		}
	}
}

// simple runs sql on a connection of its own, left with no transaction open.
func simple(ctx context.Context, pool *pgxpool.Pool, sql string) error {
	return pool.AcquireFunc(ctx, func(conn *pgxpool.Conn) error {
		_, err := conn.Exec(ctx, sql, pgx.QueryExecModeSimpleProtocol)
		if err != nil {
			_, _ = conn.Exec(ctx, `ROLLBACK`)
		}
		return err
	})
}

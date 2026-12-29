package store_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/store"
)

// The two sides of 13 months, far enough from it for any month's length.
const (
	pastRetention   = "13 months 1 day"
	withinRetention = "12 months 27 days"
)

// pinAged records a pin of sub as it would have been that long ago.
func pinAged(t *testing.T, pool *pgxpool.Pool, sub uuid.UUID, epoch, ago string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `INSERT INTO platform_key_pins (sub, product_key_id, product_key, pinned_at)
		VALUES ($1, $2, $3, clock_timestamp() - $4::interval)`, sub, epoch, platformBytes(t, 32), ago); err != nil {
		t.Fatal(err)
	}
}

// pinsLeft are the pins there are, as sub and epoch.
func pinsLeft(t *testing.T, pool *pgxpool.Pool) map[string]bool {
	t.Helper()
	rows, err := pool.Query(context.Background(), `SELECT sub || ' ' || product_key_id FROM platform_key_pins`)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, p := range pins {
		out[p] = true
	}
	return out
}

// The housekeeping deletes a pin 13 months after its use ended, by the
// closing of its account or by its own first record where no account ever
// was, and never one still in use; and a security event 13 months after it.
func TestHousekeepingTrimsIdentityRecords(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	const epoch = "wappie:1"
	names, stays := map[string]string{}, map[string]bool{}
	pin := func(name string, sub uuid.UUID, epoch, ago string, stay bool) {
		t.Helper()
		pinAged(t, w.pool, sub, epoch, ago)
		key := sub.String() + " " + epoch
		names[key], stays[key] = name, stay
	}
	closing := func(sub uuid.UUID, seen, set string) {
		t.Helper()
		w.exec(t, `INSERT INTO contract_closings (sub, seen_at) VALUES ($1, clock_timestamp() - $2::interval)`, sub, seen)
		if set != "" {
			w.exec(t, `UPDATE contract_closings SET `+set+` WHERE sub = $1`, sub)
		}
	}
	const (
		approved  = `confirmed_at = seen_at, purge_due_at = seen_at, approved_at = seen_at, approved_by = 'ana'`
		forgotten = approved + `, forgotten_at = clock_timestamp()`
	)

	// A sign-in left half way: no account, no closing. Each epoch by itself.
	never := uuid.New()
	pin("no account, old", never, epoch, pastRetention, false)
	pin("no account, a later key", never, "wappie:2", withinRetention, true)
	pin("no account, recent", uuid.New(), epoch, withinRetention, true)

	// An account, whatever the age.
	pin("an account", w.person(t).sub, epoch, "5 years", true)

	// A closing carried out counts from when it was seen.
	for _, c := range []struct {
		name, seen string
		stays      bool
	}{{"closed, old", pastRetention, false}, {"closed, recent", withinRetention, true}} {
		sub := uuid.New()
		closing(sub, c.seen, forgotten)
		pin(c.name, sub, epoch, "5 years", c.stays)
	}
	late := uuid.New()
	closing(late, "3 years", forgotten)
	pin("recorded long after the closing", late, epoch, withinRetention, true)

	// One under way, with the account still there and, by its record alone,
	// without; and one cancelled.
	mid := w.person(t)
	w.closes(t, mid)
	w.exec(t, `UPDATE contract_closings SET seen_at = seen_at - interval '3 years' WHERE sub = $1`, mid.sub)
	pin("mid-closing", mid.sub, epoch, "5 years", true)
	open := uuid.New()
	closing(open, "3 years", approved)
	pin("mid-closing, by the record alone", open, epoch, "5 years", true)
	cancelled := uuid.New()
	closing(cancelled, withinRetention, `canceled_at = clock_timestamp(), canceled_by = 'ana'`)
	pin("cancelled", cancelled, epoch, "5 years", true)

	// A sign-in under way, or over for less than an hour: the pin is old and
	// in use, and no account says so yet.
	ticket := func(sub uuid.UUID, ends string) {
		w.exec(t, `INSERT INTO platform_login_tickets (ticket_hash, kind, sub, product_key_id, product_key, email, expires_at)
			VALUES ($1, 'new', $2, $3, $4, 'ivo@example.com', clock_timestamp() + $5::interval)`, platformBytes(t, 32), sub, epoch, platformBytes(t, 32), ends)
	}
	for _, c := range []struct {
		name, ends string
		stays      bool
	}{{"signing in", "5 minutes", true}, {"just signed in", "-55 minutes", true}, {"signed in before", "-65 minutes", false}} {
		sub := uuid.New()
		ticket(sub, c.ends)
		pin(c.name, sub, epoch, "5 years", c.stays)
	}

	for _, ago := range []string{pastRetention, withinRetention} {
		w.exec(t, `INSERT INTO security_events (kind, sub, created_at) VALUES ('platform_linked', $1, clock_timestamp() - $2::interval)`, uuid.New(), ago)
	}

	for _, pass := range []string{"the first pass", "the next one"} {
		if _, _, err := store.Housekeeping(ctx, w.pool, time.Hour); err != nil {
			t.Fatal(err)
		}
		left := pinsLeft(t, w.pool)
		for key, name := range names {
			if left[key] != stays[key] {
				t.Errorf("%s: a pin %q: there %v, want %v", pass, name, left[key], stays[key])
			}
		}
		var all, recent int
		if err := w.pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE created_at > clock_timestamp() - interval '13 months') FROM security_events
			WHERE kind = 'platform_linked'`).Scan(&all, &recent); err != nil || all != 1 || recent != 1 {
			t.Errorf("%s: %d events left, %d of them recent, want the recent one alone (%v)", pass, all, recent, err)
		}
	}
}

// The closing's record may go in the same pass, or before the pin: the pin
// goes all the same.
func TestTrimNeedsNoClosingRecord(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	sub := uuid.New()
	w.exec(t, `INSERT INTO contract_closings (sub, seen_at, confirmed_at, purge_due_at, approved_at, approved_by, forgotten_at, unsubscribed_at)
		SELECT $1, at, at, at, at, 'ana', at, at FROM (SELECT clock_timestamp() - $2::interval) q(at)`, sub, pastRetention)
	pinAged(t, w.pool, sub, "wappie:1", "2 years")
	if _, _, err := store.Housekeeping(ctx, w.pool, time.Hour); err != nil {
		t.Fatal(err)
	}
	var closings int
	if err := w.pool.QueryRow(ctx, `SELECT count(*) FROM contract_closings`).Scan(&closings); err != nil || closings != 0 || len(pinsLeft(t, w.pool)) != 0 {
		t.Fatalf("%d closings and the pins %v are left (%v)", closings, pinsLeft(t, w.pool), err)
	}
}

// Someone back after their pin went is pinned again, with the key they have
// now.
func TestTrimmedPinIsRecordedAgain(t *testing.T) {
	f := newPlatformFixture(t)
	ctx := context.Background()
	sub, key := uuid.New(), platformBytes(t, 32)
	pinAged(t, f.pool, sub, "wappie:1", pastRetention)
	if _, inserted, err := f.pins.InsertPin(ctx, sub.String(), "wappie:1", key); err != nil || inserted {
		t.Fatalf("while the old pin is there: inserted %v, %v", inserted, err)
	}
	if pins, _, err := store.TrimIdentityRecords(ctx, f.pool); err != nil || pins != 1 {
		t.Fatalf("%d pins trimmed, %v", pins, err)
	}
	if got, inserted, err := f.pins.InsertPin(ctx, sub.String(), "wappie:1", key); err != nil || !inserted || !bytes.Equal(got, key) {
		t.Fatalf("back: inserted %v, %v", inserted, err)
	}
	if pins, _, err := store.TrimIdentityRecords(ctx, f.pool); err != nil || pins != 0 {
		t.Fatalf("%d pins trimmed after the return, %v", pins, err)
	}
}

// oldIdentityRecords fills both tables with n rows past their time and two
// that stay, and records how many rows each delete takes.
func oldIdentityRecords(t *testing.T, pool *pgxpool.Pool, n int) {
	t.Helper()
	for _, sql := range []string{
		`INSERT INTO platform_key_pins (sub, product_key_id, product_key, pinned_at)
			SELECT gen_random_uuid(), 'wappie:1', sha256(i::text::bytea), now() - interval '14 months' FROM generate_series(1, $1::int) i`,
		`INSERT INTO security_events (kind, created_at) SELECT 'platform_linked', now() - interval '14 months' FROM generate_series(1, $1::int)`,
	} {
		if _, err := pool.Exec(context.Background(), sql, n); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		pinAged(t, pool, uuid.New(), "wappie:1", withinRetention)
	}
	if _, err := pool.Exec(context.Background(), `INSERT INTO security_events (kind) VALUES ('platform_linked'), ('platform_linked');
		CREATE TABLE trimmed (what text, n bigint);
		CREATE FUNCTION trimmed() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			INSERT INTO trimmed SELECT TG_TABLE_NAME, count(*) FROM gone; RETURN NULL; END $$;
		CREATE TRIGGER trimmed AFTER DELETE ON platform_key_pins REFERENCING OLD TABLE AS gone FOR EACH STATEMENT EXECUTE FUNCTION trimmed();
		CREATE TRIGGER trimmed AFTER DELETE ON security_events REFERENCING OLD TABLE AS gone FOR EACH STATEMENT EXECUTE FUNCTION trimmed()`); err != nil {
		t.Fatal(err)
	}
}

// Many rows go in one pass, a bounded number in each statement; a pass out
// of its time stops, and the next goes on.
func TestTrimIdentityRecordsInBatches(t *testing.T) {
	left := func(t *testing.T, pool *pgxpool.Pool) (pins, events int) {
		t.Helper()
		if err := pool.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM platform_key_pins), (SELECT count(*) FROM security_events)`).Scan(&pins, &events); err != nil {
			t.Fatal(err)
		}
		return pins, events
	}
	t.Run("one pass", func(t *testing.T) {
		pool := newPlatformFixture(t).pool
		oldIdentityRecords(t, pool, 2500)
		if pins, events, err := store.TrimIdentityRecords(context.Background(), pool); err != nil || pins != 2500 || events != 2500 {
			t.Fatalf("trimmed %d pins and %d events, %v", pins, events, err)
		}
		if pins, events := left(t, pool); pins != 2 || events != 2 {
			t.Fatalf("%d pins and %d events are left, want the 2 recent of each", pins, events)
		}
		for _, table := range []string{"platform_key_pins", "security_events"} {
			var statements, most int
			if err := pool.QueryRow(context.Background(), `SELECT count(*), max(n) FROM trimmed WHERE what = $1`, table).Scan(&statements, &most); err != nil || statements != 3 || most != 1000 {
				t.Errorf("%s: %d statements, the largest of %d rows, want 3 of up to 1000 (%v)", table, statements, most, err)
			}
		}
	})
	t.Run("out of time", func(t *testing.T) {
		pool := newPlatformFixture(t).pool
		oldIdentityRecords(t, pool, 25)
		for _, want := range []int{17, 7, 2, 2} {
			if _, _, err := store.TrimIdentityRecordsForTest(context.Background(), pool, 10, 0); err != nil {
				t.Fatal(err)
			}
			if pins, events := left(t, pool); pins != want || events != want {
				t.Fatalf("%d pins and %d events are left, want %d of each", pins, events, want)
			}
		}
	})
}

// A table that refuses stops neither the other's trim nor the rest of the
// housekeeping, and is said.
func TestTrimFailureStopsNothingElse(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	pinAged(t, w.pool, uuid.New(), "wappie:1", pastRetention)
	w.exec(t, `INSERT INTO security_events (kind, created_at) VALUES ('platform_linked', clock_timestamp() - $1::interval)`, pastRetention)
	w.exec(t, `INSERT INTO contract_operator_acts (at, operator, act, mode) VALUES (clock_timestamp() - $1::interval, 'ana', 'plan_read', 'observe')`, pastRetention)
	w.exec(t, `CREATE FUNCTION refuses() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused here'; END $$`)
	w.exec(t, `CREATE TRIGGER refuses BEFORE DELETE ON platform_key_pins FOR EACH ROW EXECUTE FUNCTION refuses()`)
	if _, _, err := store.Housekeeping(ctx, w.pool, time.Hour); err == nil || !strings.Contains(err.Error(), "refused here") {
		t.Fatalf("the housekeeping: %v", err)
	}
	var pins, events, acts int
	if err := w.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM platform_key_pins), (SELECT count(*) FROM security_events),
		(SELECT count(*) FROM contract_operator_acts)`).Scan(&pins, &events, &acts); err != nil || pins != 1 || events != 0 || acts != 0 {
		t.Fatalf("%d pins, %d events and %d acts are left, want 1, 0 and 0 (%v)", pins, events, acts, err)
	}
}

// The trim never waits for a sign-in that holds its pin: it leaves the pin
// and takes the rest.
func TestTrimLeavesAPinHeldByASignIn(t *testing.T) {
	f := newPlatformFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	held, other := uuid.New(), uuid.New()
	pinAged(t, f.pool, held, "wappie:1", pastRetention)
	pinAged(t, f.pool, other, "wappie:1", pastRetention)
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `SELECT 1 FROM platform_key_pins WHERE sub = $1 FOR KEY SHARE`, held); err != nil {
		t.Fatal(err)
	}
	if pins, _, err := store.TrimIdentityRecords(ctx, f.pool); err != nil || pins != 1 {
		t.Fatalf("%d pins trimmed, %v", pins, err)
	}
	if left := pinsLeft(t, f.pool); len(left) != 1 || !left[held.String()+" wappie:1"] {
		t.Fatalf("left: %v", left)
	}
}

// A sign-up whose pin is being trimmed waits for that, and is then refused:
// an account never starts without its pin.
func TestSignupWaitsForThePinsTrim(t *testing.T) {
	f := newPlatformFixture(t)
	ctx := context.Background()
	sub, key := uuid.New(), platformBytes(t, 32)
	if _, err := f.pool.Exec(ctx, `INSERT INTO platform_key_pins (sub, product_key_id, product_key, pinned_at)
		VALUES ($1, 'wappie:1', $2, clock_timestamp() - $3::interval)`, sub, key, pastRetention); err != nil {
		t.Fatal(err)
	}
	ticket, err := f.users.CreatePlatformTicket(ctx, store.PlatformTicket{Kind: store.TicketNew, Sub: sub, ProductKeyID: "wappie:1", ProductKey: key, Email: "ivo@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var holder int
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&holder); err != nil {
		t.Fatal(err)
	}
	// As a trim that looked just before the ticket was made.
	if _, err := tx.Exec(ctx, `DELETE FROM platform_key_pins WHERE sub = $1`, sub); err != nil {
		t.Fatal(err)
	}
	in := store.NewPlatformUser{Ticket: ticket, PublicKey: platformBytes(t, 32), Wrap: platformWrap(t)}
	done := make(chan error, 1)
	go func() {
		_, _, err := f.users.SignupPlatform(ctx, in)
		done <- err
	}()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var waiting int
		if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid))`, holder).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("the sign-up did not wait for the pin: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the sign-up never waited on the pin")
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, store.ErrTicketInvalid) {
		t.Fatalf("the sign-up after its pin went: %v", err)
	}
	var links int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM platform_identities`).Scan(&links); err != nil || links != 0 {
		t.Fatalf("%d accounts with no pin, %v", links, err)
	}
}

// The rights docs/platform-sign-in.md names for a role that does not own the
// pins are enough for a sign-up and for the trim, and the trigger still
// refuses the update one of them allows. A table's owner is held to the rights
// it has left itself, so no second role is needed here.
func TestPinsRightsForAnotherRole(t *testing.T) {
	doc, err := os.ReadFile("../../docs/platform-sign-in.md")
	if err != nil {
		t.Fatal(err)
	}
	if says := "the server also needs `DELETE`, for the [trim](#how-long-they-stay), and `UPDATE` on one column"; !strings.Contains(strings.Join(strings.Fields(string(doc)), " "), says) {
		t.Errorf("docs/platform-sign-in.md no longer says %q", says)
	}
	f := newPlatformFixture(t)
	ctx := context.Background()
	if _, err := f.pool.Exec(ctx, `REVOKE ALL ON platform_key_pins FROM CURRENT_USER;
		GRANT SELECT, INSERT, DELETE, UPDATE (pinned_at) ON platform_key_pins TO CURRENT_USER`); err != nil {
		t.Fatal(err)
	}
	sub, key := uuid.New(), platformBytes(t, 32)
	if _, inserted, err := f.pins.InsertPin(ctx, sub.String(), "wappie:1", key); err != nil || !inserted {
		t.Fatalf("the pin: inserted %v, %v", inserted, err)
	}
	ticket, err := f.users.CreatePlatformTicket(ctx, store.PlatformTicket{Kind: store.TicketNew, Sub: sub, ProductKeyID: "wappie:1", ProductKey: key, Email: "ivo@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.users.SignupPlatform(ctx, store.NewPlatformUser{Ticket: ticket, PublicKey: platformBytes(t, 32), Wrap: platformWrap(t)}); err != nil {
		t.Errorf("a sign-up: %v", err)
	}
	pinAged(t, f.pool, uuid.New(), "wappie:1", pastRetention)
	if pins, _, err := store.TrimIdentityRecords(ctx, f.pool); err != nil || pins != 1 {
		t.Errorf("%d pins trimmed, %v", pins, err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE platform_key_pins SET pinned_at = now()`); err == nil || !strings.Contains(err.Error(), "insert-only") {
		t.Errorf("an update: %v", err)
	}
}

// The events' trim goes by their index, not by a read of the whole table
// every hour.
func TestTrimEventsUsesTheIndex(t *testing.T) {
	f := newPlatformFixture(t)
	ctx := context.Background()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query(ctx, `EXPLAIN `+store.TrimEventsSQLForTest, pgx.QueryExecModeExec, store.IdentityRetention, 1000)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if text := strings.Join(plan, "\n"); !strings.Contains(text, "security_events_by_time") || !strings.Contains(text, "Index Cond: (created_at < ") {
		t.Fatalf("the plan:\n%s", text)
	}
}

package store_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/pg"
	"whatserver2/internal/store"
)

// A closing's steps up to its approval, and its cancel and restart.

// clears has the closing delete every number p has left.
func (w *applyWorld) clears(t *testing.T, p applyPerson) (deleted []uuid.UUID) {
	t.Helper()
	for {
		r, err := w.c.ExcludeClosingNumber(context.Background(), p.sub)
		if err != nil {
			t.Fatalf("the closing's next number: %v", err)
		}
		if r.Number == nil {
			return deleted
		}
		deleted = append(deleted, r.Number.DeviceID)
	}
}

// waits takes p's closing to its confirmation by the real steps, seen that
// long ago.
func (w *applyWorld) waits(t *testing.T, p applyPerson, ago string) store.Closing {
	t.Helper()
	w.closes(t, p)
	w.exec(t, `UPDATE contract_closings SET seen_at = seen_at - $2::interval WHERE sub = $1`, p.sub, ago)
	w.answers(t, p)
	w.clears(t, p)
	c, err := w.c.ConfirmClosing(context.Background(), p.sub)
	if err != nil {
		t.Fatalf("the confirmation: %v", err)
	}
	return c
}

// cancels is an operator's cancel of p's closing.
func (w *applyWorld) cancels(t *testing.T, p applyPerson) store.ClosingCancel {
	t.Helper()
	r, err := w.c.CancelClosing(context.Background(), p.sub, "Operador", false)
	if err != nil {
		t.Fatalf("the cancel: %v", err)
	}
	return r
}

// deletedNumbers counts p's deleted numbers, as an operator approves them.
func (w *applyWorld) deletedNumbers(t *testing.T, p applyPerson) int {
	t.Helper()
	return w.count(t, p.personal, `SELECT count(*) FROM devices WHERE deleted_at IS NOT NULL`)
}

func (w *applyWorld) approved(t *testing.T, p applyPerson, now bool) store.Closing {
	t.Helper()
	w.answers(t, p)
	c, already, err := w.c.ApproveClosing(context.Background(), p.sub, store.ClosingApproval{By: "ana", Numbers: w.deletedNumbers(t, p), Now: now})
	if err != nil || already {
		t.Fatalf("the approval: %v, already %v", err, already)
	}
	return c
}

// purgeAfter is a deleted number's date as stored.
func (w *applyWorld) purgeAfter(t *testing.T, p applyPerson, device uuid.UUID) (at time.Time) {
	t.Helper()
	w.in(t, p.personal, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT purge_after FROM devices WHERE id = $1`, device).Scan(&at)
	})
	return at
}

// held takes a number's lock, as a client does.
func (w *applyWorld) held(t *testing.T, device uuid.UUID) (release func()) {
	t.Helper()
	release, ok, err := pg.NewLocker(w.pool).TryLock(context.Background(), "device:"+device.String())
	if err != nil || !ok {
		t.Fatalf("the device lock: %v %v", ok, err)
	}
	return release
}

// unchanged runs do, which must fail with want and write nothing.
func (w *applyWorld) unchanged(t *testing.T, what string, want error, do func() error) {
	t.Helper()
	sum := w.checksum(t)
	if err := do(); !errors.Is(err, want) {
		t.Fatalf("%s: %v, want %v", what, err, want)
	}
	if w.checksum(t) != sum {
		t.Fatalf("%s: a refusal wrote", what)
	}
}

// No step goes on without a fresh signed answer, after the closing was
// seen, that repeats a closed document.
func TestConfirmNeedsAFreshClosedAnswer(t *testing.T) {
	for _, c := range []struct {
		name string
		do   func(t *testing.T, w *applyWorld, p applyPerson)
		want error
	}{
		{"no answer since", func(t *testing.T, w *applyWorld, p applyPerson) {
			w.exec(t, `UPDATE contract_accounts SET answer_at = NULL, answer_version = NULL, answer_agrees = NULL WHERE sub = $1`, p.sub)
		}, store.ErrClosingUnconfirmed},
		{"the closing's own document", func(t *testing.T, w *applyWorld, p applyPerson) {
			w.exec(t, `UPDATE contract_closings SET seen_at = (SELECT answer_at FROM contract_accounts a WHERE a.sub = $1) WHERE sub = $1`, p.sub)
		}, store.ErrClosingUnconfirmed},
		{"over 5 minutes old", func(t *testing.T, w *applyWorld, p applyPerson) {
			w.exec(t, `UPDATE contract_closings SET seen_at = seen_at - interval '1 hour' WHERE sub = $1`, p.sub)
			w.exec(t, `UPDATE contract_accounts SET answer_at = answer_at - interval '301 seconds' WHERE sub = $1`, p.sub)
		}, store.ErrClosingUnconfirmed},
		{"of another version", func(t *testing.T, w *applyWorld, p applyPerson) {
			w.exec(t, `UPDATE contract_accounts SET answer_version = answer_version - 1 WHERE sub = $1`, p.sub)
		}, store.ErrClosingUnconfirmed},
		{"that differs", func(t *testing.T, w *applyWorld, p applyPerson) {
			w.exec(t, `UPDATE contract_accounts SET answer_agrees = false WHERE sub = $1`, p.sub)
		}, store.ErrClosingContradicted},
		{"an active document", func(t *testing.T, w *applyWorld, p applyPerson) { w.put(t, p, docSpec{}) }, store.ErrClosingContradicted},
		{"a disabled document", func(t *testing.T, w *applyWorld, p applyPerson) {
			at := w.at(t, "0 seconds")
			w.put(t, p, docSpec{status: "disabled", disabled: &at})
		}, store.ErrClosingContradicted},
		{"not_found", func(t *testing.T, w *applyWorld, p applyPerson) {
			if err := w.c.Unfollowed(context.Background(), p.sub); err != nil {
				t.Fatal(err)
			}
		}, store.ErrClosingUnconfirmed},
		{"unconfirmed generation", func(t *testing.T, w *applyWorld, _ applyPerson) { w.settle(t, "unconfirmed") }, store.ErrClosingUnsettled},
		{"unread dry run", func(t *testing.T, w *applyWorld, _ applyPerson) { w.settle(t, "unread") }, store.ErrClosingUnsettled},
		{"observe", func(t *testing.T, w *applyWorld, _ applyPerson) {
			w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
		}, store.ErrApplyNeedsEnforce},
		{"an active account", func(t *testing.T, w *applyWorld, p applyPerson) { w.enabled(t, p, true) }, store.ErrClosingActive},
		{"another account's record", func(t *testing.T, w *applyWorld, p applyPerson) {
			w.exec(t, `UPDATE contract_closings SET user_id = $2 WHERE sub = $1`, p.sub, w.person(t).user)
		}, store.ErrClosingMismatch},
		{"another workspace's record", func(t *testing.T, w *applyWorld, p applyPerson) {
			w.exec(t, `UPDATE contract_closings SET personal_workspace = $2 WHERE sub = $1`, p.sub, w.person(t).personal)
		}, store.ErrClosingMismatch},
		{"no record", func(t *testing.T, w *applyWorld, p applyPerson) {
			w.exec(t, `DELETE FROM contract_closings WHERE sub = $1`, p.sub)
		}, store.ErrNotFound},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newApplyWorld(t)
			p := w.person(t)
			device := w.number(t, p.personal)
			w.closes(t, p)
			w.answers(t, p)
			w.excludes(t, p, device)
			live := w.number(t, p.personal)
			c.do(t, w, p)
			w.unchanged(t, "the exclusion", c.want, func() error { _, err := w.c.ExcludeClosingNumber(context.Background(), p.sub); return err })
			w.unchanged(t, "the confirmation", c.want, func() error { _, err := w.c.ConfirmClosing(context.Background(), p.sub); return err })
			if !w.live(t, p, live) {
				t.Fatal("the live number was deleted")
			}
		})
	}
	w := newApplyWorld(t)
	p := w.person(t)
	w.closes(t, p)
	w.answers(t, p)
	seen, _ := w.closing(t, p)
	c, err := w.c.ConfirmClosing(context.Background(), p.sub)
	if err != nil || c.ConfirmedAt == nil || !c.PurgeDueAt.Equal(seen.seen.Add(28*24*time.Hour)) {
		t.Fatalf("the confirmation: %+v %v", c, err)
	}
	if again, err := w.c.ConfirmClosing(context.Background(), p.sub); err != nil || !again.ConfirmedAt.Equal(*c.ConfirmedAt) {
		t.Fatalf("again: %+v %v", again, err)
	}
	if c := w.waits(t, w.person(t), "90 days"); !c.PurgeDueAt.Equal(*c.ConfirmedAt) {
		t.Fatalf("seen 90 days ago, due %s, confirmed %s", c.PurgeDueAt, c.ConfirmedAt)
	}
}

// A registration that never linked is left for the workspace's own end.
func TestConfirmKeepsUnlinkedRegistrations(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	number, pending := w.number(t, p.personal), w.number(t, p.personal)
	w.in(t, p.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE devices SET pn = NULL, lid = NULL, last_connected_at = NULL WHERE id = $1`, pending)
		return err
	})
	w.closes(t, p)
	w.answers(t, p)
	if got := w.clears(t, p); !slices.Equal(got, []uuid.UUID{number}) {
		t.Fatalf("deleted %v, want %s", got, number)
	}
	if _, err := w.c.ConfirmClosing(context.Background(), p.sub); err != nil || !w.live(t, p, pending) {
		t.Fatalf("the confirmation: %v", err)
	}
	if n := w.count(t, p.personal, `SELECT count(*) FROM item_events WHERE item_id = $1 AND type = 'deleted'`, pending); n != 0 {
		t.Fatal("a pending registration was told as deleted")
	}
}

// Whatever comes between two numbers, the closing waits for the rest of
// them, and what an older approval left on the numbers is put back.
func TestConfirmStopsMidway(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	for range 3 {
		w.number(t, p.personal)
	}
	w.closes(t, p)
	w.answers(t, p)
	first, err := w.c.ExcludeClosingNumber(ctx, p.sub)
	if err != nil || first.Number == nil {
		t.Fatalf("the first: %+v %v", first, err)
	}
	w.unchanged(t, "midway", store.ErrClosingNumbersLeft, func() error { _, err := w.c.ConfirmClosing(ctx, p.sub); return err })
	w.exec(t, `UPDATE contract_accounts SET answer_agrees = false WHERE sub = $1`, p.sub)
	w.unchanged(t, "the answer turned", store.ErrClosingContradicted, func() error { _, err := w.c.ExcludeClosingNumber(ctx, p.sub); return err })
	w.answers(t, p)
	w.clears(t, p)
	w.moveDates(t, p, "3 days")
	w.unchanged(t, "a date before the approval", store.ErrClosingNumbersLeft, func() error { _, err := w.c.ConfirmClosing(ctx, p.sub); return err })
	if r, err := w.c.ExcludeClosingNumber(ctx, p.sub); err != nil || r.Number != nil || r.Held != 3 {
		t.Fatalf("the repair: %+v %v", r, err)
	}
	if n := w.count(t, p.personal, `SELECT count(*) FROM devices WHERE purge_after = $1 AND deleted_by IS NULL`, store.ClosingHoldDate); n != 3 {
		t.Fatalf("%d numbers at the hold date, want 3", n)
	}
	if _, err := w.c.ConfirmClosing(ctx, p.sub); err != nil {
		t.Fatal(err)
	}
	// One restored into an approved closing is deleted, and the approval,
	// which was not of it, goes.
	w.approved(t, p, false)
	w.number(t, p.personal)
	if r, err := w.c.ExcludeClosingNumber(ctx, p.sub); err != nil || r.Number == nil || r.Held != 3 {
		t.Fatalf("a number after the approval: %+v %v", r, err)
	}
	if c, _ := w.closing(t, p); c.confirmed || c.approved {
		t.Fatalf("the closing keeps an approval of other numbers: %+v", c)
	}
}

// The approval asks everything again.
func TestApproveRefusals(t *testing.T) {
	billing := func(ddl, insert string) func(t *testing.T, w *applyWorld, p applyPerson) {
		return func(t *testing.T, w *applyWorld, p applyPerson) {
			w.exec(t, ddl)
			w.exec(t, insert, p.personal)
		}
	}
	for _, c := range []struct {
		name string
		do   func(t *testing.T, w *applyWorld, p applyPerson)
		n    int
		want error
	}{
		{"a live subscription", billing(`CREATE TABLE cloud_stripe_subscriptions (tenant_id uuid, status text)`,
			`INSERT INTO cloud_stripe_subscriptions VALUES ($1, 'past_due')`), 2, store.ErrClosingBilling},
		{"a live storage subscription", billing(`CREATE TABLE cloud_storage_subscriptions (tenant_id uuid, status text)`,
			`INSERT INTO cloud_storage_subscriptions VALUES ($1, 'active')`), 2, store.ErrClosingBilling},
		{"a checkout that expired an hour ago", billing(`CREATE TABLE cloud_stripe_checkouts (tenant_id uuid, state text, expires_at timestamptz)`,
			`INSERT INTO cloud_stripe_checkouts VALUES ($1, 'pending', now() - interval '1 hour')`), 2, store.ErrClosingBilling},
		{"a storage checkout", billing(`CREATE TABLE cloud_storage_checkouts (tenant_id uuid, state text, expires_at timestamptz)`,
			`INSERT INTO cloud_storage_checkouts VALUES ($1, 'pending', now())`), 2, store.ErrClosingBilling},
		{"an event not processed", billing(`CREATE TABLE cloud_stripe_events (tenant_id uuid, processed_at timestamptz)`,
			`INSERT INTO cloud_stripe_events VALUES ($1, NULL)`), 2, store.ErrClosingBilling},
		{"another count", func(*testing.T, *applyWorld, applyPerson) {}, 1, store.ErrClosingCount},
		{"a number left", func(t *testing.T, w *applyWorld, p applyPerson) { w.number(t, p.personal) }, 2, store.ErrClosingNumbersLeft},
		{"a number not held back", func(t *testing.T, w *applyWorld, p applyPerson) { w.moveDates(t, p, "1 day") }, 2, store.ErrClosingNumbersLeft},
		{"not confirmed", func(t *testing.T, w *applyWorld, p applyPerson) {
			w.exec(t, `UPDATE contract_closings SET confirmed_at = NULL, purge_due_at = NULL`)
		}, 2, store.ErrClosingNotConfirmed},
		{"observe", func(t *testing.T, w *applyWorld, _ applyPerson) {
			w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
		}, 2, store.ErrApplyNeedsEnforce},
		{"an old answer", func(t *testing.T, w *applyWorld, p applyPerson) {
			w.exec(t, `UPDATE contract_accounts SET answer_at = answer_at - interval '6 minutes'`)
		}, 2, store.ErrClosingUnconfirmed},
		{"cancelled", func(t *testing.T, w *applyWorld, p applyPerson) {
			if _, err := w.c.CancelClosing(context.Background(), p.sub, "ana", false); err != nil {
				t.Fatal(err)
			}
		}, 2, store.ErrClosingCancelled},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newApplyWorld(t)
			p := w.person(t)
			w.deletes(t, p, w.number(t, p.personal))
			w.number(t, p.personal)
			w.waits(t, p, "0 days")
			w.answers(t, p)
			c.do(t, w, p)
			w.unchanged(t, c.name, c.want, func() error {
				_, _, err := w.c.ApproveClosing(context.Background(), p.sub, store.ClosingApproval{By: "ana", Numbers: c.n, Now: true})
				return err
			})
		})
	}
	// What ended long ago refuses nothing.
	w := newApplyWorld(t)
	p := w.person(t)
	w.exec(t, `CREATE TABLE cloud_stripe_subscriptions (tenant_id uuid, status text)`)
	w.exec(t, `INSERT INTO cloud_stripe_subscriptions VALUES ($1, 'canceled'), (gen_random_uuid(), 'active')`, p.personal)
	w.exec(t, `CREATE TABLE cloud_stripe_checkouts (tenant_id uuid, state text, expires_at timestamptz)`)
	w.exec(t, `INSERT INTO cloud_stripe_checkouts VALUES ($1, 'pending', now() - interval '25 hours'), ($1, 'complete', now())`, p.personal)
	w.waits(t, p, "0 days")
	w.approved(t, p, false)
}

// A second approval changes nothing: not who approved, nor a date, a number
// that went half purged since included.
func TestApproveKeepsTheFirstApprover(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	w.number(t, p.personal)
	w.waits(t, p, "0 days")
	first := w.approved(t, p, false)
	w.exec(t, `UPDATE contract_accounts SET answer_at = answer_at - interval '6 minutes'`)
	sum := w.checksum(t)
	c, already, err := w.c.ApproveClosing(ctx, p.sub, store.ClosingApproval{By: "rui", Numbers: 9})
	if err != nil || !already || c.ApprovedBy != "ana" || !c.ApprovedAt.Equal(*first.ApprovedAt) || w.checksum(t) != sum {
		t.Fatalf("again: %+v %v %v", c, already, err)
	}
	w.answers(t, p)
	c, already, err = w.c.ApproveClosing(ctx, p.sub, store.ClosingApproval{By: "rui", Numbers: 1, Now: true})
	if err != nil || !already || c.ApprovedBy != "ana" || !c.PurgeDueAt.Before(*first.PurgeDueAt) {
		t.Fatalf("again with -now: %+v %v %v", c, already, err)
	}
}

// The approval gives the closing's numbers its date, and the person's own
// the sooner of the two; -now makes both now.
func TestApproveNow(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	own, late, mine := w.number(t, p.personal), w.number(t, p.personal), w.number(t, p.personal)
	w.reads(t, p.personal, late, p.user)
	soon := w.deletes(t, p, own).PurgeAfter
	w.in(t, p.personal, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `UPDATE devices SET purge_after = purge_after - interval '20 days' WHERE id = $1 RETURNING purge_after`, own).Scan(&soon)
	})
	w.deletes(t, p, late)
	w.in(t, p.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO device_notices (tenant_id, device_id, user_id, kind, raised_by_kind, until)
			SELECT tenant_id, id, $2, 'number_deleted', 'person', purge_after FROM devices WHERE id = $1`, late, p.user)
		return err
	})
	w.waits(t, p, "0 days")
	c := w.approved(t, p, false)
	if !w.purgeAfter(t, p, mine).Equal(*c.PurgeDueAt) || !w.purgeAfter(t, p, late).Equal(*c.PurgeDueAt) || !w.purgeAfter(t, p, own).Equal(soon) {
		t.Fatalf("the dates: %s %s %s; due %s, own %s", w.purgeAfter(t, p, mine), w.purgeAfter(t, p, late), w.purgeAfter(t, p, own), c.PurgeDueAt, soon)
	}
	if n := w.count(t, p.personal, `SELECT count(*) FROM device_notices WHERE device_id = $1 AND until = $2`, late, *c.PurgeDueAt); n != 1 {
		t.Fatalf("%d notices follow the date", n)
	}
	if _, err := w.purge(mine, p, store.PurgeOptions{}); !errors.Is(err, store.ErrNotDue) {
		t.Fatalf("a purge before its date: %v", err)
	}
	w.answers(t, p)
	c, _, err := w.c.ApproveClosing(context.Background(), p.sub, store.ClosingApproval{By: "ana", Numbers: 3, Now: true})
	if err != nil || c.PurgeDueAt.After(w.at(t, "0 seconds")) {
		t.Fatalf("-now: %+v %v", c, err)
	}
	for _, d := range []uuid.UUID{own, late, mine} {
		if !w.purgeAfter(t, p, d).Equal(*c.PurgeDueAt) {
			t.Fatalf("-now left %s", w.purgeAfter(t, p, d))
		}
		if res, err := w.purge(d, p, store.PurgeOptions{}); err != nil || !res.Final {
			t.Fatalf("the purge: %+v %v", res, err)
		}
	}
}

// A cancel takes the approval back, and the same closed document can start
// again: the person's own deletion has its days back.
func TestCancelThenTheSameDocument(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	own, mine := w.number(t, p.personal), w.number(t, p.personal)
	q := w.deletes(t, p, own)
	w.in(t, p.personal, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `UPDATE devices SET deleted_at = deleted_at - interval '1 day', purge_after = purge_after - interval '1 day'
			WHERE id = $1 RETURNING purge_after`, own).Scan(&q.PurgeAfter)
	})
	w.put(t, p, docSpec{})
	w.waits(t, p, "0 days")
	w.approved(t, p, true)
	w.exec(t, `UPDATE contract_workspaces SET snapshot_due_at = clock_timestamp() + interval '1 hour'`)
	r, err := w.c.CancelClosing(ctx, p.sub, "ana", false)
	if err != nil || !slices.Equal(r.Back, []uuid.UUID{mine}) || !slices.Equal(r.Own, []uuid.UUID{own}) || len(r.Begun) != 0 || !r.Enabled || !r.StillClosed ||
		r.OperatorDisable || r.Unrecorded {
		t.Fatalf("the cancel: %+v %v", r, err)
	}
	if status, _ := w.account(t, p); status != "active" || !w.live(t, p, mine) || w.live(t, p, own) || !w.purgeAfter(t, p, own).Equal(q.PurgeAfter) {
		t.Fatalf("after the cancel: %s, own number's date %s, was %s", status, w.purgeAfter(t, p, own), q.PurgeAfter)
	}
	if c, found := w.closing(t, p); !found || !c.canceled {
		t.Fatalf("the record: %+v %v", c, found)
	}
	if acts := w.acts(t); !slices.Equal(acts, []string{"account_lift enforce ana"}) {
		t.Fatalf("the acts: %v", acts)
	}
	var due bool
	if err := w.pool.QueryRow(ctx, `SELECT snapshot_due_at <= clock_timestamp() FROM contract_workspaces WHERE workspace_id = $1`, p.personal).Scan(&due); err != nil || !due {
		t.Fatalf("the snapshot is not due: %v", err)
	}
	w.unchanged(t, "a second cancel", store.ErrClosingCancelled, func() error { _, err := w.c.CancelClosing(ctx, p.sub, "ana", false); return err })
	w.answers(t, p)
	if r := w.apply(t, p); r.Changed() {
		t.Fatalf("the cancelled document applied: %v", kinds(r))
	}
	if err := w.c.RestartClosing(ctx, p.sub, "ana"); err != nil {
		t.Fatal(err)
	}
	w.apply(t, p)
	if status, _ := w.account(t, p); status != "disabled" {
		t.Fatalf("restarted, the account is %s", status)
	}
	w.answers(t, p)
	if got := w.clears(t, p); !slices.Equal(got, []uuid.UUID{mine}) {
		t.Fatalf("restarted, it deleted %v", got)
	}
	if _, err := w.c.ConfirmClosing(ctx, p.sub); err != nil {
		t.Fatal(err)
	}
	w.approved(t, p, true)
}

// One lock a client holds, or a busy workspace, leaves the whole cancel for
// later.
func TestCancelBusyChangesNothing(t *testing.T) {
	store.SetApplyLockTimeoutsForTest(t, 100*time.Millisecond, 200*time.Millisecond)
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	devices := []uuid.UUID{w.number(t, p.personal), w.number(t, p.personal)}
	w.waits(t, p, "0 days")
	cancel := func() error { _, err := w.c.CancelClosing(ctx, p.sub, "ana", false); return err }
	for _, d := range devices {
		release := w.held(t, d)
		w.unchanged(t, "a number a client holds", store.ErrApplyBusy, cancel)
		release()
	}
	_, release := w.lockRow(t, "tenants", "id", p.personal)
	w.unchanged(t, "a busy workspace", store.ErrApplyBusy, cancel)
	release()
	if err := cancel(); err != nil {
		t.Fatal(err)
	}
}

// A purge and a cancel: whichever comes first decides, and what a purge
// began never comes back.
func TestCancelAgainstPurgeStart(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	begun, whole := w.number(t, p.personal), w.number(t, p.personal)
	w.messages(t, p.personal, begun, 3)
	w.waits(t, p, "0 days")
	w.approved(t, p, true)
	res, err := w.purge(begun, p, store.PurgeOptions{Batch: 1, AfterBatch: func(string, int64) {
		sum := w.checksum(t)
		r, err := w.c.CancelClosing(context.Background(), p.sub, "ana", false)
		if !errors.Is(err, store.ErrClosingPurging) || !slices.Equal(r.Begun, []uuid.UUID{begun}) || !slices.Equal(r.Back, []uuid.UUID{whole}) {
			t.Fatalf("a cancel after the purge began: %+v %v", r, err)
		}
		if w.checksum(t) != sum {
			t.Fatal("a refused cancel wrote")
		}
		if r, err = w.c.CancelClosing(context.Background(), p.sub, "ana", true); err != nil || !slices.Equal(r.Begun, []uuid.UUID{begun}) {
			t.Fatalf("partly: %+v %v", r, err)
		}
	}})
	if !errors.Is(err, store.ErrNotDue) || res.Final {
		t.Fatalf("the purge the cancel met: %+v %v", res, err)
	}
	if !w.live(t, p, whole) || w.live(t, p, begun) || !w.purgeAfter(t, p, begun).Equal(store.ClosingHoldDate) {
		t.Fatal("the numbers are not as partly says")
	}

	q := w.person(t)
	device := w.number(t, q.personal)
	w.messages(t, q.personal, device, 3)
	w.waits(t, q, "0 days")
	w.approved(t, q, true)
	if _, err := w.c.CancelClosing(context.Background(), q.sub, "ana", false); err != nil {
		t.Fatal(err)
	}
	if _, err := w.purge(device, q, store.PurgeOptions{Now: true}); err == nil || !w.live(t, q, device) {
		t.Fatalf("a purge after the cancel: %v", err)
	}
	if n := w.count(t, q.personal, `SELECT count(*) FROM messages WHERE device_id = $1`, device); n != 3 {
		t.Fatalf("%d messages left, want 3", n)
	}
}

// A number purged whole leaves no row to name it: a cancel tells it all the
// same, however long ago, and the person's own apart. One gone before the
// closing is no part of it.
func TestCancelTellsWhatIsGone(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	before, own, gone, whole := w.number(t, p.personal), w.number(t, p.personal), w.number(t, p.personal), w.number(t, p.personal)
	w.deletes(t, p, before)
	if res, err := w.purge(before, p, store.PurgeOptions{Now: true}); err != nil || !res.Final {
		t.Fatalf("a purge before the closing: %+v %v", res, err)
	}
	w.deletes(t, p, own)
	w.waits(t, p, "0 days")
	w.approved(t, p, true)
	for _, d := range []uuid.UUID{own, gone} {
		if res, err := w.purge(d, p, store.PurgeOptions{}); err != nil || !res.Final {
			t.Fatalf("the purge: %+v %v", res, err)
		}
	}
	told := func(what string, r store.ClosingCancel) {
		t.Helper()
		if !slices.Equal(r.Gone, []uuid.UUID{gone}) || !slices.Equal(r.OwnGone, []uuid.UUID{own}) || !slices.Equal(r.Back, []uuid.UUID{whole}) || len(r.Begun) != 0 {
			t.Fatalf("%s: %+v", what, r)
		}
	}
	refused := func(what string) {
		t.Helper()
		w.unchanged(t, what, store.ErrClosingPurging, func() error {
			r, err := w.c.CancelClosing(context.Background(), p.sub, "ana", false)
			told(what, r)
			return err
		})
	}
	refused("after the purges")
	// An approval taken back, as by another generation, says nothing of what
	// went under it.
	w.exec(t, `UPDATE contract_closings SET confirmed_at = NULL, purge_due_at = NULL, approved_at = NULL, approved_by = NULL`)
	refused("with the approval gone")
	w.settles(t)
	w.exec(t, `UPDATE contract_closings SET seen_at = seen_at - interval '40 days'`)
	w.in(t, p.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE item_events SET occurred_at = occurred_at - interval '40 days', created_at = created_at - interval '40 days'`)
		return err
	})
	housekeeping := func() {
		t.Helper()
		if _, err := store.DeletionHousekeeping(ctx, w.pool, p.personal); err != nil {
			t.Fatal(err)
		}
	}
	housekeeping()
	refused("40 days later")
	r, err := w.c.CancelClosing(ctx, p.sub, "ana", true)
	if err != nil || !r.Enabled || !w.live(t, p, whole) {
		t.Fatalf("partly: %+v %v", r, err)
	}
	told("partly", r)
	housekeeping()
	if n := w.count(t, p.personal, `SELECT count(*) FROM item_events WHERE type = 'purged'`); n != 0 {
		t.Fatalf("%d events of purges outlive the closing", n)
	}
}

// Cancelled on day 20 and restarted, a closing's 28 days do not begin again.
func TestRestartKeepsTheClock(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	w.number(t, p.personal)
	was := w.waits(t, p, "20 days")
	w.unchanged(t, "with no name", nil, func() error {
		if w.c.RestartClosing(ctx, p.sub, "") == nil {
			return errors.New("an act of nobody")
		}
		return nil
	})
	if _, err := w.c.CancelClosing(ctx, p.sub, "ana", false); err != nil {
		t.Fatal(err)
	}
	if err := w.c.RestartClosing(ctx, p.sub, "ana"); err != nil {
		t.Fatal(err)
	}
	c, _ := w.closing(t, p)
	if c.canceled || c.confirmed || c.approved || !c.seen.Equal(was.SeenAt) {
		t.Fatalf("restarted: %+v", c)
	}
	w.apply(t, p)
	w.answers(t, p)
	w.clears(t, p)
	again, err := w.c.ConfirmClosing(ctx, p.sub)
	if err != nil || !again.PurgeDueAt.Equal(was.SeenAt.Add(28*24*time.Hour)) {
		t.Fatalf("confirmed again: %+v %v", again, err)
	}
	w.put(t, p, docSpec{})
	w.unchanged(t, "an active document", store.ErrClosingContradicted, func() error { return w.c.RestartClosing(ctx, p.sub, "ana") })
	w.apply(t, p)
	w.unchanged(t, "no record", store.ErrNotFound, func() error { return w.c.RestartClosing(ctx, p.sub, "ana") })
}

// The brake works past the closing's date and at observe, and with numbers
// alone, whose record an older release dropped.
func TestCancelPastTheDateAndAtObserve(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	device := w.number(t, p.personal)
	w.waits(t, p, "90 days")
	w.approved(t, p, false)
	w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
	w.settle(t, "unconfirmed")
	if r, err := w.c.CancelClosing(ctx, p.sub, "ana", false); err != nil || !r.Enabled || !w.live(t, p, device) {
		t.Fatalf("the cancel: %+v %v", r, err)
	}
	w.settle(t, "")
	w.exec(t, `UPDATE contract_state SET mode = 'enforce'`)

	q := w.person(t)
	held, own := w.number(t, q.personal), w.number(t, q.personal)
	w.deletes(t, q, own)
	w.waits(t, q, "0 days")
	w.exec(t, `DELETE FROM contract_closings WHERE sub = $1`, q.sub)
	cancel := func() error { _, err := w.c.CancelClosing(ctx, q.sub, "ana", false); return err }
	w.unchanged(t, "no record, still closed", store.ErrClosingNotRecorded, cancel)
	w.unchanged(t, "a restart, still closed", store.ErrClosingNotRecorded, func() error { return w.c.RestartClosing(ctx, q.sub, "ana") })
	w.put(t, q, docSpec{})
	w.enabled(t, q, true)
	r, err := w.c.CancelClosing(ctx, q.sub, "ana", false)
	if err != nil || !r.Unrecorded || !slices.Equal(r.Back, []uuid.UUID{held}) || !w.live(t, q, held) || w.live(t, q, own) {
		t.Fatalf("with no record: %+v %v", r, err)
	}
	w.unchanged(t, "nothing held back", store.ErrNotFound, cancel)
	w.unchanged(t, "nobody", store.ErrNotFound, func() error { _, err := w.c.CancelClosing(ctx, uuid.New(), "ana", false); return err })
}

// An operator's own disable is no part of the closing.
func TestCancelLeavesAnOperatorsDisable(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	device := w.number(t, p.personal)
	w.disable(t, p)
	w.waits(t, p, "0 days")
	r, err := w.c.CancelClosing(ctx, p.sub, "ana", false)
	if err != nil || r.Enabled || !r.OperatorDisable || !w.live(t, p, device) {
		t.Fatalf("the cancel: %+v %v", r, err)
	}
	if status, by := w.account(t, p); status != "disabled" || by != "operator" || len(w.acts(t)) != 0 {
		t.Fatalf("the account is %s by %s, acts %v", status, by, w.acts(t))
	}
	// One the platform disabled since is not enabled either.
	q := w.person(t)
	w.waits(t, q, "0 days")
	at := w.at(t, "0 seconds")
	w.put(t, q, docSpec{status: "disabled", disabled: &at})
	if r, err := w.c.CancelClosing(ctx, q.sub, "ana", false); err != nil || r.Enabled || r.OperatorDisable || r.StillClosed {
		t.Fatalf("with a disabled document: %+v %v", r, err)
	}
	if status, by := w.account(t, q); status != "disabled" || by != "contract" {
		t.Fatalf("the account is %s by %s", status, by)
	}
}

// Lifting the suspension of a closing account alone would leave its numbers
// going.
func TestAccountLiftRefusesAnOpenClosing(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	w.closes(t, p)
	lift := func() error { return w.c.LiftSuspension(ctx, p.sub, "ana") }
	w.unchanged(t, "at enforce", store.ErrClosingOpen, lift)
	w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
	w.unchanged(t, "at observe", store.ErrClosingOpen, lift)
	w.exec(t, `UPDATE contract_closings SET canceled_at = clock_timestamp(), canceled_by = 'ana'`)
	if err := lift(); err != nil {
		t.Fatalf("cancelled: %v", err)
	}
}

// An approval without -now deletes nothing at once: a number of the
// person's own whose date passed while the closing waited goes on the
// closing's, and one with a date to come before it keeps that one.
func TestApprovalPurgesNothingAtOnce(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	overdue, soon := w.number(t, p.personal), w.number(t, p.personal)
	w.reads(t, p.personal, overdue, p.user)
	w.deletes(t, p, overdue)
	w.deletes(t, p, soon)
	next := w.at(t, "5 days")
	w.dated(t, p, overdue, w.at(t, "-3 days"))
	w.dated(t, p, soon, next)
	w.waits(t, p, "0 days")
	c := w.approved(t, p, false)
	if at := w.purgeAfter(t, p, overdue); !at.Equal(*c.PurgeDueAt) {
		t.Fatalf("the overdue number goes on %s, the closing on %s", at, c.PurgeDueAt)
	}
	if _, err := w.purge(overdue, p, store.PurgeOptions{}); !errors.Is(err, store.ErrNotDue) {
		t.Fatalf("its purge: %v", err)
	}
	if at := w.purgeAfter(t, p, soon); !at.Equal(next) {
		t.Fatalf("the sooner one goes on %s", at)
	}
	d := w.detail(t, p)
	if s := d.Sooner(w.at(t, "0 seconds"), *c.PurgeDueAt); len(s) != 1 || s[0].ID != soon {
		t.Fatalf("the sooner ones: %+v", s)
	}
}

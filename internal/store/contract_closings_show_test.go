package store_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/store"
)

// What an operator reads of the closings, the return to the release before
// them, and how long their records stay.

// row is p's closing in the whole list.
func (w *applyWorld) row(t *testing.T, p applyPerson) store.ClosingRow {
	t.Helper()
	list, err := w.c.Closings(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(list.Closings, func(r store.ClosingRow) bool { return r.Sub == p.sub })
	if i < 0 {
		t.Fatalf("%s is not in the list %+v", p.sub, list.Closings)
	}
	return list.Closings[i]
}

func (w *applyWorld) detail(t *testing.T, p applyPerson) store.ClosingDetail {
	t.Helper()
	d, err := w.c.ClosingOf(context.Background(), p.sub, nil)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A closing's state in the list, from the closed document to its end. A
// look writes nothing.
func TestClosingsListStates(t *testing.T) {
	ctx := context.Background()
	w := newHeldWorld(t)
	p := w.p
	own, live := w.number(t, p.personal), w.number(t, p.personal)
	w.lists(t, p, "member")
	w.apply(t, p)
	hold, _ := w.removed(t, p)
	w.deletes(t, p, own)
	is := func(want store.ClosingState, numbers, liveNumbers, begun, dated int) store.ClosingRow {
		t.Helper()
		sum := w.checksum(t)
		r := w.row(t, p)
		if r.State != want || r.Numbers != numbers || r.Live != liveNumbers || r.Begun != begun || r.Dated != dated {
			t.Fatalf("the row: %+v, want %s %d %d %d %d", r, want, numbers, liveNumbers, begun, dated)
		}
		if d := w.detail(t, p); d.State != want || len(d.Numbers) != numbers+liveNumbers {
			t.Fatalf("the detail: %+v", d)
		}
		if w.checksum(t) != sum {
			t.Fatal("a look wrote")
		}
		return r
	}
	w.put(t, p, docSpec{status: "closed"})
	if r := is(store.ClosingNotRecorded, 1, 1, 0, 0); r.User == nil || *r.User != p.user || r.Workspace == nil || *r.Workspace != p.personal {
		t.Fatalf("a closed document not applied: %+v", r)
	}
	w.closes(t, p)
	is(store.ClosingSeen, 1, 1, 0, 0)
	w.answers(t, p)
	w.clears(t, p)
	is(store.ClosingSeen, 2, 0, 0, 0)
	w.answers(t, p)
	if _, err := w.c.ConfirmClosing(ctx, p.sub); err != nil {
		t.Fatal(err)
	}
	if r := is(store.ClosingWaiting, 2, 0, 0, 0); r.PurgeDueAt == nil || r.AnsweredAt == nil || !r.Agrees || !r.StoredClosed {
		t.Fatalf("waiting: %+v", r)
	}
	w.approved(t, p, true)
	if r := is(store.ClosingApproved, 2, 0, 0, 2); r.ApprovedBy != "ana" {
		t.Fatalf("approved: %+v", r)
	}
	w.in(t, p.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE devices SET purge_started_at = clock_timestamp() WHERE id = $1`, live)
		return err
	})
	is(store.ClosingApproved, 2, 0, 1, 2)
	for _, d := range []uuid.UUID{own, live} {
		if r, err := w.purge(d, p, store.PurgeOptions{}); err != nil || !r.Final {
			t.Fatalf("the purge: %+v %v", r, err)
		}
	}
	w.settles(t)
	w.answers(t, p)
	w.cleans(t, p)
	if d := w.detail(t, p); !slices.Equal(d.Blockers, []store.ClosingBlocker{store.BlockerHoldOpen}) || len(d.Holds) != 1 || d.Holds[0].ID != hold.ID {
		t.Fatalf("before the end: %v, holds %+v", d.Blockers, d.Holds)
	}
	if end := w.forgets(t, p); !end.Scrubbed {
		t.Fatalf("%+v", end)
	}
	is(store.ClosingHeld, 0, 0, 0, 0)
	if _, err := w.c.ReleaseHold(ctx, hold.ID, "ana", 1); err != nil {
		t.Fatal(err)
	}
	w.cleans(t, p)
	w.answers(t, p)
	w.forgotten(t, p)
	if r := is(store.ClosingForgotten, 0, 0, 0, 0); r.User != nil || r.Workspace != nil || r.ForgottenAt == nil {
		t.Fatalf("forgotten: %+v", r)
	}
	if list, err := w.c.Closings(ctx, false); err != nil || len(list.Closings) != 1 {
		t.Fatalf("not unsubscribed yet: %+v %v", list, err)
	}
	w.exec(t, `UPDATE contract_closings SET unsubscribed_at = clock_timestamp()`)
	is(store.ClosingDone, 0, 0, 0, 0)
	if list, err := w.c.Closings(ctx, false); err != nil || len(list.Closings) != 0 || list.Mode != store.ContractEnforce {
		t.Fatalf("done: %+v %v", list, err)
	}
	if _, err := w.c.ClosingOf(ctx, w.owner.sub, nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a person with no closing: %v", err)
	}
}

// Numbers held back with no open closing are listed by workspace, a purge
// that had begun apart.
func TestClosingsListUnrecorded(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	half, whole := w.number(t, p.personal), w.number(t, p.personal)
	w.waits(t, p, "0 days")
	list, err := w.c.Closings(context.Background(), false)
	if err != nil || len(list.Unrecorded) != 0 {
		t.Fatalf("with its closing open: %+v %v", list.Unrecorded, err)
	}
	w.in(t, p.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE devices SET purge_started_at = clock_timestamp() WHERE id = $1`, half)
		return err
	})
	w.exec(t, `DELETE FROM contract_closings`)
	if list, err = w.c.Closings(context.Background(), false); err != nil || len(list.Unrecorded) != 1 {
		t.Fatalf("with none: %+v %v", list.Unrecorded, err)
	}
	if h := list.Unrecorded[0]; h.Workspace != p.personal || !slices.Equal(h.Whole, []uuid.UUID{whole}) || !slices.Equal(h.HalfPurged, []uuid.UUID{half}) {
		t.Fatalf("the numbers: %+v", h)
	}
}

// Each number tells its logout, its date and whether its purge began, and a
// logout still waited for is a blocker of its own.
func TestClosingShowsItsNumbers(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	devices := store.NewDevices(w.pool)
	sessionStore(t, w.pool)
	p := w.person(t)
	waiting, failed, confirmed, none, own := w.number(t, p.personal), w.number(t, p.personal), w.number(t, p.personal), w.number(t, p.personal), w.number(t, p.personal)
	var jid string
	for i, d := range []uuid.UUID{waiting, failed, confirmed} {
		jid = w.linked(t, p.personal, d, int64(i+1))
	}
	deleted := map[uuid.UUID]store.Quarantined{own: w.deletes(t, p, own)}
	w.closes(t, p)
	for _, d := range []uuid.UUID{waiting, failed, confirmed, none} {
		deleted[d] = w.excludes(t, p, d)
	}
	w.answers(t, p)
	if _, err := w.c.ConfirmClosing(ctx, p.sub); err != nil {
		t.Fatal(err)
	}
	for _, d := range w.detail(t, p).Numbers {
		if d.Held == d.Own || d.PurgeAfter == nil || !d.PurgeAfter.Equal(deleted[d.ID].PurgeAfter) {
			t.Fatalf("waiting: %+v, deleted %+v", d, deleted[d.ID])
		}
	}
	w.approved(t, p, true)
	record := func(d uuid.UUID, ok bool) {
		t.Helper()
		if _, err := devices.RecordUnlink(ctx, p.personal, d, deleted[d].DeletedAt, ok); err != nil {
			t.Fatal(err)
		}
	}
	record(waiting, false)
	for range store.MaxUnlinkAttempts {
		record(failed, false)
	}
	w.exec(t, `DELETE FROM whatsmeow_device WHERE jid = $1`, jid)
	record(confirmed, true)
	d := w.detail(t, p)
	type logout struct {
		is       store.ClosingLogout
		attempts int
	}
	want := map[uuid.UUID]logout{waiting: {store.LogoutWaiting, 1}, failed: {store.LogoutFailed, store.MaxUnlinkAttempts}, confirmed: {store.LogoutConfirmed, 0},
		none: {store.LogoutNone, 0}, own: {store.LogoutNone, 0}}
	for _, n := range d.Numbers {
		if got := (logout{n.Logout, n.Attempts}); got != want[n.ID] || n.Held || n.PurgeStarted || n.Own != (n.ID == own) {
			t.Errorf("%+v, want %+v", n, want[n.ID])
		}
		delete(want, n.ID)
	}
	if len(want) != 0 || !slices.Equal(d.Blockers, []store.ClosingBlocker{store.BlockerNumbersLeft, store.BlockerLogoutWaits, store.BlockerEventsLeft}) {
		t.Fatalf("missing %v, blockers %v", want, d.Blockers)
	}
}

// Before an approval an operator reads what every team loses, and each
// number of a team that nobody else can read: with the person's own live
// key, or in their open hold.
func TestClosingShowsWhatTeamsLose(t *testing.T) {
	ctx := context.Background()
	w := newHeldWorld(t)
	p := w.p
	past := w.at(t, "-1 hour")
	w.lists(t, p, "member")
	w.apply(t, p)
	shared := w.number(t, w.team)
	w.reads(t, w.team, shared, p.user)
	w.reads(t, w.team, shared, w.owner.user)
	w.removed(t, p)
	w.waits(t, p, "0 days")
	// A place the closing did not end.
	other := w.applyWorld.team(t, "Suporte", applyMember{w.owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	alone, both := w.number(t, other), w.number(t, other)
	w.reads(t, other, alone, p.user)
	w.reads(t, other, both, p.user)
	w.reads(t, other, both, w.owner.user)
	w.keychain(t, other, p.user, past)
	w.connection(t, other, p.user, past)
	w.exec(t, `CREATE TABLE cloud_stripe_subscriptions (tenant_id uuid, status text)`)
	w.exec(t, `INSERT INTO cloud_stripe_subscriptions VALUES ($1, 'active')`, p.personal)
	d := w.detail(t, p)
	want := map[uuid.UUID]uuid.UUID{w.team: w.device, other: alone}
	for _, u := range d.Unreadable {
		if !slices.Equal(u.Numbers, []uuid.UUID{want[u.Workspace]}) {
			t.Errorf("unreadable: %+v, want %s", u, want[u.Workspace])
		}
		delete(want, u.Workspace)
	}
	if len(want) != 0 {
		t.Errorf("not listed: %v", want)
	}
	if !slices.Contains(d.Losses, store.ClosingLoss{Workspace: other, SavedKeys: 1, Assistants: 1}) {
		t.Errorf("the losses: %+v", d.Losses)
	}
	if len(d.Billing) != 1 {
		t.Errorf("the billing: %v", d.Billing)
	}
	for _, b := range []store.ClosingBlocker{store.BlockerNotAllowed, store.BlockerAssistantsLeft, store.BlockerBillingLive, store.BlockerStillMember, store.BlockerHoldOpen} {
		if !slices.Contains(d.Blockers, b) {
			t.Errorf("no %s in %v", b, d.Blockers)
		}
	}
	f := w.files(t, p.personal, bucketKeys{p.personal.String() + "/aa/lost"})
	if d, err := w.c.ClosingOf(ctx, p.sub, f); err != nil || !slices.Contains(d.Blockers, store.BlockerFilesLeft) {
		t.Errorf("with a lost file: %v %v", d.Blockers, err)
	}
	w.exec(t, `UPDATE contract_closings SET user_id = $1`, w.owner.user)
	if d := w.detail(t, p); !d.Mismatch {
		t.Error("another account's record is not told")
	}
}

// Every state against the release before closings, whose janitor purges on a
// number's date alone.
func TestClosingsCheckRollback(t *testing.T) {
	for _, c := range []struct {
		name         string
		do           func(t *testing.T, w *applyWorld, p applyPerson)
		refuse, warn bool
	}{
		{"no closing", func(t *testing.T, w *applyWorld, p applyPerson) {}, false, false},
		{"not recorded", func(t *testing.T, w *applyWorld, p applyPerson) { w.put(t, p, docSpec{status: "closed"}) }, false, false},
		{"seen", func(t *testing.T, w *applyWorld, p applyPerson) { w.closes(t, p); w.answers(t, p); w.clears(t, p) }, false, false},
		{"seen, with the person's own deletion", func(t *testing.T, w *applyWorld, p applyPerson) {
			w.deletes(t, p, w.number(t, p.personal))
			w.closes(t, p)
		}, false, false},
		{"seen, a number replayed from the ledger", func(t *testing.T, w *applyWorld, p applyPerson) {
			w.closes(t, p)
			w.answers(t, p)
			w.clears(t, p)
			w.restored(t, p)
			w.closes(t, p)
		}, false, false},
		{"waiting", func(t *testing.T, w *applyWorld, p applyPerson) { w.waits(t, p, "0 days") }, false, false},
		{"approved", func(t *testing.T, w *applyWorld, p applyPerson) { w.waits(t, p, "0 days"); w.approved(t, p, false) }, true, false},
		{"approval cleared at observe", func(t *testing.T, w *applyWorld, p applyPerson) {
			w.waits(t, p, "0 days")
			w.approved(t, p, false)
			w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
			w.put(t, p, docSpec{})
			w.put(t, p, docSpec{status: "closed"})
			if r := w.row(t, p); r.State == store.ClosingApproved {
				t.Fatalf("the approval stands: %+v", r)
			}
		}, true, false},
		{"cancelled", func(t *testing.T, w *applyWorld, p applyPerson) {
			w.waits(t, p, "0 days")
			if _, err := w.c.CancelClosing(context.Background(), p.sub, "ana", false); err != nil {
				t.Fatal(err)
			}
		}, false, true},
		{"forgotten", func(t *testing.T, w *applyWorld, p applyPerson) { w.purged(t, p); w.forgotten(t, p) }, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newApplyWorld(t)
			p := w.person(t)
			w.number(t, p.personal)
			c.do(t, w, p)
			r, err := w.c.CheckRollback(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if (len(r.Refuse) == 1 && r.Refuse[0].Sub == p.sub) != c.refuse || (len(r.Warn) == 1 && r.Warn[0].Sub == p.sub) != c.warn ||
				len(r.Refuse)+len(r.Warn) > 1 {
				t.Fatalf("%+v", r)
			}
		})
	}
	t.Run("emptied", func(t *testing.T) {
		w, _, _ := scrubbed(t, nil)
		for _, state := range []store.ClosingState{store.ClosingHeld, store.ClosingSeen} {
			if r, err := w.c.CheckRollback(context.Background()); err != nil || len(r.Refuse) != 1 || r.Refuse[0].State != state || !r.Refuse[0].Emptied {
				t.Fatalf("%s: %+v %v", state, r, err)
			}
			w.exec(t, `UPDATE contract_closings SET confirmed_at = NULL, purge_due_at = NULL, approved_at = NULL, approved_by = NULL`)
		}
	})
	// This release holds the person's own number back past its date, and the
	// older one purges it: said, and no reason to refuse.
	t.Run("the person's own, overdue", func(t *testing.T) {
		w := newApplyWorld(t)
		p := w.person(t)
		own, later := w.number(t, p.personal), w.number(t, p.personal)
		w.deletes(t, p, own)
		w.deletes(t, p, later)
		past := w.at(t, "-1 day")
		w.dated(t, p, own, past)
		w.number(t, p.personal)
		if r, err := w.c.CheckRollback(context.Background()); err != nil || len(r.Change) != 0 {
			t.Fatalf("with no closing: %+v %v", r, err)
		}
		w.waits(t, p, "0 days")
		r, err := w.c.CheckRollback(context.Background())
		if err != nil || len(r.Refuse)+len(r.Warn) != 0 || len(r.Change) != 1 || r.Change[0].Sub != p.sub || r.Change[0].OwnDated != 2 ||
			!r.Change[0].OwnFirst.Equal(past) || r.Change[0].Sessions != 0 {
			t.Fatalf("%+v %v", r, err)
		}
	})
	// Nor does it know that a waiting closing's number is not to be logged
	// out: said until its logout is done.
	t.Run("a session left", func(t *testing.T) {
		w := newApplyWorld(t)
		p := w.person(t)
		sessionStore(t, w.pool)
		device := w.number(t, p.personal)
		w.linked(t, p.personal, device, 7)
		w.number(t, p.personal)
		w.waits(t, p, "0 days")
		r, err := w.c.CheckRollback(context.Background())
		if err != nil || len(r.Refuse)+len(r.Warn) != 0 || len(r.Change) != 1 || r.Change[0].Sub != p.sub || r.Change[0].Sessions != 1 || r.Change[0].OwnDated != 0 {
			t.Fatalf("%+v %v", r, err)
		}
		w.in(t, p.personal, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `UPDATE devices SET status = 'logged_out' WHERE id = $1`, device)
			return err
		})
		if r, err := w.c.CheckRollback(context.Background()); err != nil || len(r.Change) != 0 {
			t.Fatalf("logged out: %+v %v", r, err)
		}
	})
}

// dated has the person have deleted a number 30 days before at, its date.
func (w *applyWorld) dated(t *testing.T, p applyPerson, device uuid.UUID, at time.Time) {
	t.Helper()
	w.in(t, p.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE devices SET deleted_at = $2::timestamptz - interval '30 days', purge_after = $2 WHERE id = $1`, device, at)
		return err
	})
}

// An emptied account whose approval is gone, as the platform's new
// generation leaves it, waits for a new one like any other, and is never
// said to be approved.
func TestEmptiedClosingWaitsAgain(t *testing.T) {
	ctx := context.Background()
	w, _, _ := scrubbed(t, nil)
	p := w.p
	if r := w.row(t, p); r.State != store.ClosingHeld || !r.Emptied {
		t.Fatalf("approved: %+v", r)
	}
	gen := uuid.New()
	w.restart(t, &gen)
	w.gen = gen
	w.settle(t, "")
	if r := w.row(t, p); r.State != store.ClosingSeen || !r.Emptied {
		t.Fatalf("a new generation: %+v", r)
	}
	w.closes(t, p)
	w.answers(t, p)
	if _, err := w.c.ConfirmClosing(ctx, p.sub); err != nil {
		t.Fatal(err)
	}
	if r := w.row(t, p); r.State != store.ClosingWaiting || !r.Emptied {
		t.Fatalf("confirmed again: %+v", r)
	}
	if _, _, err := w.c.ApproveClosing(ctx, p.sub, store.ClosingApproval{By: "ana"}); err != nil {
		t.Fatal(err)
	}
	if r := w.row(t, p); r.State != store.ClosingHeld {
		t.Fatalf("approved again: %+v", r)
	}
}

// A look goes by the gate's hour of the last answer, where a step asks for
// one of 5 minutes: only what would stop the next step too is said.
func TestLookGoesByTheGatesHour(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	w.number(t, p.personal)
	w.purged(t, p)
	aged := func(by string) {
		w.exec(t, `UPDATE contract_closings SET seen_at = seen_at - interval '1 day', confirmed_at = confirmed_at - interval '1 day', purge_due_at = purge_due_at - interval '1 day',
			approved_at = approved_at - interval '1 day'`)
		w.answers(t, p)
		w.exec(t, `UPDATE contract_accounts SET answer_at = answer_at - $1::interval`, by)
	}
	aged("10 minutes")
	if d := w.detail(t, p); len(d.Blockers) != 0 {
		t.Fatalf("an answer 10 minutes old: %v", d.Blockers)
	}
	if end := w.forgets(t, p); end.Forgotten || !slices.Contains(end.Blockers, store.BlockerNotAllowed) {
		t.Fatalf("the step itself: %+v", end)
	}
	aged("61 minutes")
	if d := w.detail(t, p); !slices.Contains(d.Blockers, store.BlockerNotAllowed) {
		t.Fatalf("an answer 61 minutes old: %v", d.Blockers)
	}
	w.answers(t, p)
	w.put(t, p, docSpec{})
	if d := w.detail(t, p); !slices.Contains(d.Blockers, store.BlockerNotAllowed) || !d.Reopened {
		t.Fatalf("an active document: %+v", d)
	}
}

// Numbers purged since the closing was seen are counted while it is open.
func TestClosingCountsThePurged(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	own, before := w.number(t, p.personal), w.number(t, p.personal)
	w.deletes(t, p, before)
	w.dated(t, p, before, w.at(t, "-1 minute"))
	if r, err := w.purge(before, p, store.PurgeOptions{}); err != nil || !r.Final {
		t.Fatalf("%+v %v", r, err)
	}
	w.deletes(t, p, own)
	gone, left := w.number(t, p.personal), w.number(t, p.personal)
	w.waits(t, p, "0 days")
	if r := w.row(t, p); r.Purged != 0 || r.Numbers != 3 {
		t.Fatalf("before a purge: %+v", r)
	}
	w.approved(t, p, true)
	for _, d := range []uuid.UUID{own, gone} {
		if r, err := w.purge(d, p, store.PurgeOptions{}); err != nil || !r.Final {
			t.Fatalf("%+v %v", r, err)
		}
	}
	if r := w.row(t, p); r.Purged != 2 || r.Numbers != 1 {
		t.Fatalf("after two: %+v", r)
	}
	if d := w.detail(t, p); !slices.Equal(d.Gone, []uuid.UUID{gone}) || !slices.Equal(d.OwnGone, []uuid.UUID{own}) || len(d.Numbers) != 1 || d.Numbers[0].ID != left {
		t.Fatalf("the detail: %+v", d)
	}
}

// What an ended closing left is read of its workspace alone, and nothing
// while one is open; the rows alone look through no workspace.
func TestHeldNumbersOfOneWorkspace(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	p := w.person(t)
	d := w.number(t, p.personal)
	w.waits(t, p, "0 days")
	if h, err := w.c.HeldNumbers(ctx, p.personal); err != nil || len(h.Whole)+len(h.HalfPurged) != 0 {
		t.Fatalf("open: %+v %v", h, err)
	}
	w.exec(t, `DELETE FROM contract_closings`)
	if h, err := w.c.HeldNumbers(ctx, p.personal); err != nil || !slices.Equal(h.Whole, []uuid.UUID{d}) {
		t.Fatalf("with none: %+v %v", h, err)
	}
	list, err := w.c.Closings(ctx, true)
	if err != nil || len(list.Unrecorded) != 1 || list.Unrecorded[0].Sub == nil || *list.Unrecorded[0].Sub != p.sub {
		t.Fatalf("whose they are: %+v %v", list.Unrecorded, err)
	}
	if list, err := w.c.ClosingRows(ctx); err != nil || len(list.Unrecorded) != 0 || len(list.Closings) != 1 || list.Mode != store.ContractEnforce {
		t.Fatalf("the rows: %+v %v", list, err)
	}
}

// Only what an act needs is read before it, while another holds a table of
// the look through every workspace.
func TestActsReadNoOtherWorkspace(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	w.person(t)
	w.number(t, p.personal)
	w.waits(t, p, "0 days")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background()) //nolint:errcheck // The lock's end.
	if _, err := tx.Exec(ctx, `LOCK TABLE mcp_connections IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if d, err := w.c.ClosingBrief(ctx, p.sub); err != nil || d.State != store.ClosingWaiting || len(d.Numbers) != 1 {
		t.Fatalf("%+v %v", d, err)
	}
	if _, err := w.c.ClosingRows(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := w.c.CheckRollback(ctx); err != nil {
		t.Fatal(err)
	}
	short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	if _, err := w.c.ClosingOf(short, p.sub, nil); err == nil {
		t.Fatal("the full look does not read the table this test locks")
	}
}

// A closing's record goes 13 months after its end, and never an open one, a
// cancelled one whose document still says closed (it would begin again), or
// one not unsubscribed. An operator's acts go 13 months after each.
func TestRetainClosings(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	left := map[uuid.UUID]string{}
	add := func(name, age, set string, stays bool) {
		t.Helper()
		p := w.person(t)
		w.closes(t, p)
		w.exec(t, `UPDATE contract_closings SET seen_at = clock_timestamp() - interval '3 years', `+fmt.Sprintf(set, `clock_timestamp() - interval '`+age+`'`)+` WHERE sub = $1`, p.sub)
		if stays {
			left[p.sub] = name
		}
	}
	const (
		forgotten = `user_id = NULL, personal_workspace = NULL, confirmed_at = %[1]s, purge_due_at = %[1]s, approved_at = %[1]s, approved_by = 'ana', forgotten_at = %[1]s`
		done      = forgotten + `, unsubscribed_at = %[1]s`
		cancelled = `canceled_at = %s, canceled_by = 'ana'`
	)
	add("open", "3 years", `confirmed_at = %[1]s, purge_due_at = %[1]s`, true)
	add("not unsubscribed", "3 years", forgotten, true)
	add("done, recent", "12 months 28 days", done, true)
	add("done, old", "13 months 1 day", done, false)
	add("cancelled and still closed", "3 years", cancelled, true)
	for _, c := range []struct {
		age   string
		stays bool
	}{{"13 months 1 day", false}, {"12 months 28 days", true}} {
		p := w.person(t)
		w.waits(t, p, "0 days")
		if _, err := w.c.CancelClosing(ctx, p.sub, "ana", false); err != nil {
			t.Fatal(err)
		}
		w.exec(t, `UPDATE contract_closings SET canceled_at = clock_timestamp() - $2::interval WHERE sub = $1`, p.sub, c.age)
		w.exec(t, `UPDATE contract_accounts SET status = 'active' WHERE sub = $1`, p.sub)
		if c.stays {
			left[p.sub] = "cancelled, recent"
		}
	}
	w.exec(t, `DELETE FROM contract_operator_acts`)
	for _, age := range []string{"13 months 1 day", "12 months 28 days"} {
		w.exec(t, `INSERT INTO contract_operator_acts (at, operator, act, mode) VALUES (clock_timestamp() - $1::interval, 'ana', 'plan_read', 'observe')`, age)
	}
	if _, _, err := store.Housekeeping(ctx, w.pool, time.Hour); err != nil {
		t.Fatal(err)
	}
	rows, err := w.pool.Query(ctx, `SELECT sub FROM contract_closings`)
	if err != nil {
		t.Fatal(err)
	}
	subs, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range subs {
		if left[sub] == "" {
			t.Errorf("%s stayed", sub)
		}
		delete(left, sub)
	}
	for _, name := range left {
		t.Errorf("%q went", name)
	}
	var acts int
	if err := w.pool.QueryRow(ctx, `SELECT count(*) FROM contract_operator_acts WHERE at > clock_timestamp() - interval '13 months'`).Scan(&acts); err != nil || acts != 1 {
		t.Fatalf("%d recent acts, %v", acts, err)
	}
	if err := w.pool.QueryRow(ctx, `SELECT count(*) FROM contract_operator_acts`).Scan(&acts); err != nil || acts != 1 {
		t.Fatalf("%d acts, %v", acts, err)
	}
}

// What the leader's loop reads of the open closings, at each step: whether
// an answer still serves, the date passed, a number got loose, and the
// platform keeps the closing no more. A look writes nothing.
func TestOpenClosings(t *testing.T) {
	ctx := context.Background()
	w := newHeldWorld(t)
	p := w.p
	w.number(t, p.personal)
	is := func(when string, want store.OpenClosing) {
		t.Helper()
		sum := w.checksum(t)
		open, err := w.c.OpenClosings(context.Background())
		if err != nil || len(open) != 1 || open[0].Sub != p.sub {
			t.Fatalf("%s: %+v %v", when, open, err)
		}
		o := open[0]
		if o.Fresh != want.Fresh || o.Due != want.Due || o.Loose != want.Loose || o.Outlived != want.Outlived || o.Live != want.Live || o.Numbers != want.Numbers {
			t.Fatalf("%s: fresh %v due %v loose %d outlived %v live %d numbers %d", when, o.Fresh, o.Due, o.Loose, o.Outlived, o.Live, o.Numbers)
		}
		if w.checksum(t) != sum {
			t.Fatal("a look wrote")
		}
	}
	none := func(when string) {
		t.Helper()
		if open, err := w.c.OpenClosings(context.Background()); err != nil || len(open) != 0 {
			t.Fatalf("%s: %+v %v", when, open, err)
		}
	}
	none("with no closing")
	w.put(t, p, docSpec{status: "closed"})
	none("a closed document not applied")
	w.closes(t, p)
	is("seen, with the document alone", store.OpenClosing{ClosingRow: store.ClosingRow{Live: 1}})
	w.answers(t, p)
	is("answered", store.OpenClosing{ClosingRow: store.ClosingRow{Live: 1}, Fresh: true})
	w.exec(t, `UPDATE contract_closings SET seen_at = seen_at - interval '1 hour' WHERE sub = $1`, p.sub)
	w.exec(t, `UPDATE contract_accounts SET answer_at = answer_at - interval '5 minutes' WHERE sub = $1`, p.sub)
	is("an answer 5 minutes old", store.OpenClosing{ClosingRow: store.ClosingRow{Live: 1}})
	w.answers(t, p)
	w.exec(t, `UPDATE contract_accounts SET answer_agrees = false WHERE sub = $1`, p.sub)
	is("an answer that says something else", store.OpenClosing{ClosingRow: store.ClosingRow{Live: 1}})
	w.answers(t, p)
	w.clears(t, p)
	if _, err := w.c.ConfirmClosing(ctx, p.sub); err != nil {
		t.Fatal(err)
	}
	is("confirmed", store.OpenClosing{ClosingRow: store.ClosingRow{Numbers: 1}, Fresh: true})
	w.in(t, p.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE devices SET purge_after = clock_timestamp() + interval '1 day' WHERE deleted_at IS NOT NULL`)
		return err
	})
	is("a number on a date", store.OpenClosing{ClosingRow: store.ClosingRow{Numbers: 1}, Fresh: true, Loose: 1})
	if _, err := w.c.ExcludeClosingNumber(ctx, p.sub); err != nil {
		t.Fatal(err)
	}
	w.approved(t, p, false)
	is("approved, before its date", store.OpenClosing{ClosingRow: store.ClosingRow{Numbers: 1}, Fresh: true, Loose: 1})
	if _, _, err := w.c.ApproveClosing(ctx, p.sub, store.ClosingApproval{By: "ana", Numbers: 1, Now: true}); err != nil {
		t.Fatal(err)
	}
	is("its date passed", store.OpenClosing{ClosingRow: store.ClosingRow{Numbers: 1}, Fresh: true, Loose: 1, Due: true})
	w.cancels(t, p)
	none("cancelled")

	w, _, _ = scrubbed(t, nil)
	p = w.p
	is("held", store.OpenClosing{Fresh: true, Due: true})
	if err := w.c.Unfollowed(ctx, p.sub); err != nil {
		t.Fatal(err)
	}
	w.exec(t, `UPDATE contract_closings SET seen_at = seen_at - interval '14 months'`)
	is("over 13 months", store.OpenClosing{Due: true, Outlived: true})
}

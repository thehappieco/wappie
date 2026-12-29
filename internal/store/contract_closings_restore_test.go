package store_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/ledger"
	"whatserver2/internal/store"
)

// A closing over a restored copy whose ledger has the purges of the one
// before the restore.

// lines exports p's events to path and reads it.
func (w *applyWorld) lines(t *testing.T, p applyPerson, path string) []ledger.Line {
	t.Helper()
	if _, err := store.ExportLedger(context.Background(), w.pool, p.personal, &ledger.File{Path: path}); err != nil {
		t.Fatal(err)
	}
	return readLedger(t, path)
}

// purgedLine is the purge of a deletion an hour ago.
func (w *applyWorld) purgedLine(t *testing.T, p applyPerson, q store.Quarantined) ledger.Line {
	t.Helper()
	at := w.at(t, "-1 hour")
	return ledger.Line{V: ledger.Version, EventID: uuid.New(), Type: ledger.TypePurged, WorkspaceID: p.personal, DeviceID: q.DeviceID,
		DeletedAt: &q.DeletedAt, PurgeAfter: &at, OccurredAt: at}
}

// ends ends p's closing by a cancel, or by an active document.
func (w *applyWorld) ends(t *testing.T, p applyPerson, cancel bool) {
	t.Helper()
	if cancel {
		w.cancels(t, p)
		return
	}
	at := w.at(t, "0 seconds")
	w.put(t, p, docSpec{disabled: &at})
	if r := w.apply(t, p); r.Held != "" {
		t.Fatalf("the active document: %v held %q", kinds(r), r.Held)
	}
}

// A number a restore brought back from its purge, and the end of its closing
// gave back live, stays live through the next restore: no closing is open
// then, and no approval is asked, so a purge would be of a live number.
func TestSecondRestoreKeepsANumberGivenBack(t *testing.T) {
	for _, cancel := range []bool{true, false} {
		w := newApplyWorld(t)
		ctx := context.Background()
		p := w.person(t)
		device := w.number(t, p.personal)
		w.messages(t, p.personal, device, 3)
		w.closes(t, p)
		q := w.excludes(t, p, device)
		path := filepath.Join(t.TempDir(), "deletion-ledger.jsonl")
		purged := w.purgedLine(t, p, q)
		if r := w.replayedOver(t, p, append(w.lines(t, p, path), purged)); len(r.Changes) != 1 || r.Changes[0].Action != store.ReplayPurgeDue {
			t.Fatalf("the first restore:\n%s", r)
		}
		w.waits(t, p, "0 days")
		w.ends(t, p, cancel)
		if !w.live(t, p, device) {
			t.Fatalf("cancel %v: the number did not come back", cancel)
		}

		lines := append(w.lines(t, p, path), purged)
		if r := w.replayedOver(t, p, lines); len(r.Changes) != 0 || r.Unchanged != 1 {
			t.Fatalf("cancel %v: the second restore:\n%s", cancel, r)
		}
		if due, total, waiting, err := store.NewDevices(w.pool).DueDeletions(ctx, p.personal, 5); err != nil || len(due)+total+waiting != 0 {
			t.Fatalf("cancel %v: due %v, %d, %d waiting, %v", cancel, due, total, waiting, err)
		}
		if n := w.count(t, p.personal, `SELECT count(*) FROM messages WHERE device_id = $1`, device); !w.live(t, p, device) || n != 3 {
			t.Fatalf("cancel %v: live %v, %d messages", cancel, w.live(t, p, device), n)
		}
	}
}

// A number the person had deleted themselves, purged before the restore, is
// theirs still: the end of a closing does not bring it back.
func TestRestoredPurgeStaysThePersonsOwn(t *testing.T) {
	for _, cancel := range []bool{true, false} {
		w := newApplyWorld(t)
		p := w.person(t)
		own, other := w.number(t, p.personal), w.number(t, p.personal)
		q := w.deletes(t, p, own)
		w.replayedOver(t, p, append(w.lines(t, p, filepath.Join(t.TempDir(), "deletion-ledger.jsonl")), w.purgedLine(t, p, q)))
		w.waits(t, p, "0 days")
		if d := w.detail(t, p); d.OwnDated != 1 {
			t.Fatalf("the closing: %+v", d)
		}
		w.ends(t, p, cancel)
		if w.live(t, p, own) || !w.live(t, p, other) {
			t.Fatalf("cancel %v: the person's own live %v, the other %v", cancel, w.live(t, p, own), w.live(t, p, other))
		}
	}
}

// A number a closing deleted, over a copy from before it moved out of its
// team, is held there, where no closing reaches it: an operator's -now ends
// it, and an owner recovers it.
func TestLeftExcludedInATeamHasAWayOut(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p, mate := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{user: mate.user, role: "owner"})
	gone, back := w.number(t, team), w.number(t, team)
	w.messages(t, team, gone, 3)
	at, until := w.at(t, "-31 days"), w.at(t, "-31 days")
	if err := w.pool.QueryRow(ctx, `SELECT $1::timestamptz + interval '30 days'`, at).Scan(&until); err != nil {
		t.Fatal(err)
	}
	var lines []ledger.Line
	for _, d := range []uuid.UUID{gone, back} {
		lines = append(lines, ledger.Line{V: ledger.Version, EventID: uuid.New(), Type: ledger.TypeMovedOut, WorkspaceID: team, ToWorkspaceID: &p.personal, DeviceID: d,
			OccurredAt: w.at(t, "-32 days")},
			ledger.Line{V: ledger.Version, EventID: uuid.New(), Type: ledger.TypeDeleted, WorkspaceID: p.personal, DeviceID: d, DeletedAt: &at, PurgeAfter: &until, OccurredAt: at})
	}
	r, err := store.ReplayLedger(ctx, w.pool, lines, store.ReplayOptions{SnapshotTime: w.at(t, "-40 days"), LeaveExcluded: []uuid.UUID{gone, back}})
	if err != nil || len(r.Changes) != 2 || !strings.Contains(r.String(), "purge-deleted -device "+gone.String()+" -now") || strings.Contains(r.String(), "approves the closing") {
		t.Fatalf("the replay: %v\n%s", err, r)
	}
	// Its own 30 days are over, and nobody approved: nothing is due.
	devices := store.NewDevices(w.pool)
	if due, total, _, err := devices.DueDeletions(ctx, team, 5); err != nil || len(due)+total != 0 {
		t.Fatalf("due: %v %d %v", due, total, err)
	}
	if h, err := w.c.HeldNumbers(ctx, team); err != nil || len(h.Whole) != 2 {
		t.Fatalf("held: %+v %v", h, err)
	}
	if _, err := store.PurgeDevice(ctx, w.pool, team, gone, nil, store.PurgeOptions{}); !errors.Is(err, store.ErrNotDue) {
		t.Fatalf("a purge without -now: %v", err)
	}
	if res, err := store.PurgeDevice(ctx, w.pool, team, gone, nil, store.PurgeOptions{Now: true}); err != nil || !res.Final || res.Rows["messages"] != 3 {
		t.Fatalf("-now: %+v %v", res, err)
	}
	if _, err := devices.Recover(ctx, team, mate.user, back); err != nil {
		t.Fatalf("the owner's recovery: %v", err)
	}
}

// The phone of a number held in a team is logged out before its purge, by an
// operator's -now or an owner's purge now: each makes it due, the janitor's
// logouts come first, and its purge waits for them.
func TestHeldInATeamIsLoggedOutFirst(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	sessionStore(t, w.pool)
	p, mate := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{user: mate.user, role: "owner"})
	at := w.at(t, "-31 days")
	until := at.Add(30 * 24 * time.Hour)
	var lines []ledger.Line
	var numbers []uuid.UUID
	jids := map[uuid.UUID]string{}
	for i := range 3 {
		d := w.number(t, team)
		numbers, jids[d] = append(numbers, d), w.linked(t, team, d, int64(i+1))
		lines = append(lines, ledger.Line{V: ledger.Version, EventID: uuid.New(), Type: ledger.TypeMovedOut, WorkspaceID: team, ToWorkspaceID: &p.personal, DeviceID: d,
			OccurredAt: w.at(t, "-32 days")},
			ledger.Line{V: ledger.Version, EventID: uuid.New(), Type: ledger.TypeDeleted, WorkspaceID: p.personal, DeviceID: d, DeletedAt: &at, PurgeAfter: &until, OccurredAt: at})
	}
	if r, err := store.ReplayLedger(ctx, w.pool, lines, store.ReplayOptions{SnapshotTime: w.at(t, "-40 days"), LeaveExcluded: numbers}); err != nil {
		t.Fatalf("the replay: %v\n%s", err, r)
	}
	devices := store.NewDevices(w.pool)
	toLogOut := func(want int) {
		t.Helper()
		if left, err := devices.LeftoverSessions(ctx, team); err != nil || len(left) != want {
			t.Fatalf("%d to log out, want %d: %v", len(left), want, err)
		}
	}
	toLogOut(0)
	acked, failed, byOwner := numbers[0], numbers[1], numbers[2]
	for _, d := range []uuid.UUID{acked, failed} {
		// Said again, it still waits.
		for n := range 2 {
			res, err := store.PurgeDevice(ctx, w.pool, team, d, nil, store.PurgeOptions{Now: true})
			if !errors.Is(err, store.ErrLogoutWaits) || res.Dated != (n == 0) || res.SessionRemoved {
				t.Fatalf("-now, %d: %+v %v", n, res, err)
			}
		}
	}
	if _, err := devices.PurgeNow(ctx, team, mate.user, byOwner, nil); err != nil {
		t.Fatal(err)
	}
	toLogOut(3)
	for _, d := range numbers {
		if res, err := store.PurgeDevice(ctx, w.pool, team, d, nil, store.PurgeOptions{}); !errors.Is(err, store.ErrLogoutWaits) || res.SessionRemoved {
			t.Fatalf("the janitor's purge before the logout: %+v %v", res, err)
		}
	}
	for _, d := range []uuid.UUID{acked, byOwner} {
		w.exec(t, `DELETE FROM whatsmeow_device WHERE jid = $1`, jids[d])
		if r, err := devices.RecordUnlink(ctx, team, d, at, true); err != nil || !r.Unlinked {
			t.Fatalf("the logout: %+v %v", r, err)
		}
	}
	for range store.MaxUnlinkAttempts {
		if _, err := devices.RecordUnlink(ctx, team, failed, at, false); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range numbers {
		if res, err := store.PurgeDevice(ctx, w.pool, team, d, nil, store.PurgeOptions{}); err != nil || !res.Final || res.SessionRemoved != (d == failed) {
			t.Fatalf("the janitor's purge: %+v %v", res, err)
		}
	}
}

// A closing's number that the copy has on a date, from an approval taken back
// since or a purge now, is held back again.
func TestReplayHoldsADatedClosingNumberBack(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	device := w.number(t, p.personal)
	w.closes(t, p)
	w.excludes(t, p, device)
	lines := w.lines(t, p, filepath.Join(t.TempDir(), "deletion-ledger.jsonl"))
	w.exec(t, `DELETE FROM contract_closings`)
	w.moveDates(t, p, "-1 hour")
	r, err := store.ReplayLedger(ctx, w.pool, lines, store.ReplayOptions{SnapshotTime: w.at(t, "-1 day"), LedgerAddsNothing: true})
	if err != nil || len(r.Changes) != 1 || !r.Changes[0].Held || !strings.Contains(r.String(), "approves the closing") {
		t.Fatalf("the replay: %v\n%s", err, r)
	}
	if at := w.purgeAfter(t, p, device); !at.Equal(store.ClosingHoldDate) {
		t.Fatalf("it goes on %s", at)
	}
}

// Purged again under the closing recorded after a restore, a number is gone
// as any other: the cancel says so and asks for -partly, and the list and
// show count it. One purged again before that closing was seen is no part of
// it.
func TestRestoredPurgeCountsAsGone(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	early, gone, whole := w.number(t, p.personal), w.number(t, p.personal), w.number(t, p.personal)
	qEarly := w.deletes(t, p, early)
	w.closes(t, p)
	q := w.excludes(t, p, gone)
	w.replayedOver(t, p, append(w.lines(t, p, filepath.Join(t.TempDir(), "deletion-ledger.jsonl")), w.purgedLine(t, p, qEarly), w.purgedLine(t, p, q)))
	if res, err := w.purge(early, p, store.PurgeOptions{}); err != nil || !res.Final {
		t.Fatalf("the janitor's purge before the closing: %+v %v", res, err)
	}
	w.waits(t, p, "0 days")
	if r := w.row(t, p); r.Purged != 0 || r.Numbers != 2 {
		t.Fatalf("before the approval: %+v", r)
	}
	w.approved(t, p, true)
	if res, err := w.purge(gone, p, store.PurgeOptions{}); err != nil || !res.Final {
		t.Fatalf("the purge: %+v %v", res, err)
	}
	if r := w.row(t, p); r.Purged != 1 || r.Numbers != 1 {
		t.Fatalf("the list: %+v", r)
	}
	if d := w.detail(t, p); !slices.Equal(d.Gone, []uuid.UUID{gone}) {
		t.Fatalf("show: %+v", d)
	}
	w.unchanged(t, "a cancel", store.ErrClosingPurging, func() error {
		r, err := w.c.CancelClosing(context.Background(), p.sub, "ana", false)
		if !slices.Equal(r.Gone, []uuid.UUID{gone}) || !slices.Equal(r.Back, []uuid.UUID{whole}) {
			t.Fatalf("the cancel: %+v", r)
		}
		return err
	})
}

// A copy holds a closing as cancelled that had begun again since: the replay
// holds its numbers back, and a cancel, once more, gives them back, with the
// record as it was. A restart takes the closing up again.
func TestCancelledCopyGivesItsNumbersBack(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	device := w.number(t, p.personal)
	w.waits(t, p, "0 days")
	w.cancels(t, p)
	again := func() error {
		_, err := w.c.CancelClosing(ctx, p.sub, "bia", false)
		return err
	}
	w.unchanged(t, "with nothing held", store.ErrClosingCancelled, again)
	hold := func() {
		t.Helper()
		w.excludes(t, p, device)
		if h, err := w.c.HeldNumbers(context.Background(), p.personal); err != nil || len(h.Whole) != 1 || w.live(t, p, device) {
			t.Fatalf("held: %+v %v", h, err)
		}
	}
	hold()
	was, _ := w.closing(t, p)
	r, err := w.c.CancelClosing(ctx, p.sub, "bia", false)
	if err != nil || !r.Unrecorded || r.Workspace != p.personal || !slices.Equal(r.Back, []uuid.UUID{device}) || !w.live(t, p, device) {
		t.Fatalf("the second cancel: %+v %v", r, err)
	}
	if c, found := w.closing(t, p); !found || !c.canceled || !c.seen.Equal(was.seen) {
		t.Fatalf("the record then: %+v %v", c, found)
	}
	hold()
	if err := w.c.RestartClosing(ctx, p.sub, "bia"); err != nil {
		t.Fatal(err)
	}
	w.apply(t, p)
	w.answers(t, p)
	w.clears(t, p)
	if _, err := w.c.ConfirmClosing(ctx, p.sub); err != nil {
		t.Fatalf("taken up again: %v", err)
	}
}

// The end of a closing gives a number its person had deleted at least 7 days
// more, and no line has them. Whatever the copy, its restore leaves the person
// as many to recover the number, and the report says so.
func TestRestoreKeepsTheDaysAClosingsEndGave(t *testing.T) {
	ctx := context.Background()
	for _, cancel := range []bool{true, false} {
		w := newApplyWorld(t)
		p := w.person(t)
		devices := store.NewDevices(w.pool)
		// The copies: from before the deletion, from after it, and from after an
		// approval that cut the number's days short.
		live, deleted, cut := w.number(t, p.personal), w.number(t, p.personal), w.number(t, p.personal)
		numbers := []uuid.UUID{live, deleted, cut}
		for _, id := range numbers {
			w.messages(t, p.personal, id, 3)
			w.deletes(t, p, id)
		}
		var at, until, cutAt, cutUntil time.Time
		if err := w.pool.QueryRow(ctx, `SELECT a, a + interval '30 days', b, b + interval '30 days'
			FROM (SELECT clock_timestamp() - interval '31 days' AS a, clock_timestamp() - interval '12 days' AS b) x`).Scan(&at, &until, &cutAt, &cutUntil); err != nil {
			t.Fatal(err)
		}
		line := func(id uuid.UUID, at, until time.Time) ledger.Line {
			return ledger.Line{V: ledger.Version, EventID: uuid.New(), Type: ledger.TypeDeleted, WorkspaceID: p.personal, DeviceID: id,
				DeletedAt: &at, PurgeAfter: &until, DeletedBy: &p.user, OccurredAt: at}
		}
		lines := []ledger.Line{line(live, at, until), line(deleted, at, until), line(cut, cutAt, cutUntil)}
		for id, dates := range map[uuid.UUID][2]time.Time{live: {at, until}, deleted: {at, until}, cut: {cutAt, cutUntil}} {
			w.in(t, p.personal, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE devices SET deleted_at = $2, purge_after = $3 WHERE id = $1`, id, dates[0], dates[1])
				return err
			})
		}
		w.closes(t, p)
		w.ends(t, p, cancel)
		truth := map[uuid.UUID]time.Time{}
		for _, id := range numbers {
			truth[id] = w.purgeAfter(t, p, id)
		}

		w.exec(t, `DELETE FROM contract_closings`)
		w.in(t, p.personal, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE devices SET deleted_at = NULL, deleted_by = NULL, purge_after = NULL WHERE id = $1`, live); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE devices SET purge_after = $2 WHERE id = $1`, deleted, until); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE devices SET purge_after = clock_timestamp() WHERE id = $1`, cut)
			return err
		})
		r, err := store.ReplayLedger(ctx, w.pool, lines, store.ReplayOptions{SnapshotTime: w.at(t, "-1 day"), LedgerAddsNothing: true})
		if err != nil || len(r.Changes) != 3 || strings.Count(r.String(), "7 days from this replay") != 2 || strings.Contains(r.String(), ", due") {
			t.Errorf("cancel %v: the replay: %v\n%s", cancel, err, r)
		}
		for i, id := range numbers {
			if got := w.purgeAfter(t, p, id); got.Before(truth[id]) {
				t.Errorf("cancel %v: copy %d is purged at %s, in truth at %s", cancel, i, got, truth[id])
			}
			if _, err := store.PurgeDevice(ctx, w.pool, p.personal, id, nil, store.PurgeOptions{}); !errors.Is(err, store.ErrNotDue) {
				t.Errorf("cancel %v: the purge of copy %d: %v", cancel, i, err)
			}
			if _, err := devices.Recover(ctx, p.personal, p.user, id); err != nil {
				t.Errorf("cancel %v: the recovery of copy %d: %v", cancel, i, err)
			}
			if n := w.count(t, p.personal, `SELECT count(*) FROM messages WHERE device_id = $1`, id); n != 3 {
				t.Errorf("cancel %v: copy %d has %d messages", cancel, i, n)
			}
		}
	}
}

// A copy from between a number's purge and the restore that brought it back
// has nothing of it. With the ledger having it live, or deleted and not purged,
// the replay stops and names the snapshot that has it; one purged for good is
// no more than a line.
func TestReplayStopsForANumberTheCopyLost(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	device, again, old := w.number(t, p.personal), w.number(t, p.personal), w.number(t, p.personal)
	path := filepath.Join(t.TempDir(), "deletion-ledger.jsonl")
	qOld := w.deletes(t, p, old)
	w.closes(t, p)
	q, qAgain := w.excludes(t, p, device), w.excludes(t, p, again)
	purges := []ledger.Line{w.purgedLine(t, p, q), w.purgedLine(t, p, qAgain), w.purgedLine(t, p, qOld)}
	w.replayedOver(t, p, append(w.lines(t, p, path), purges...))
	w.waits(t, p, "0 days")
	w.ends(t, p, true)
	if !w.live(t, p, device) || !w.live(t, p, again) || w.live(t, p, old) {
		t.Fatal("the cancel did not give the closing's numbers back")
	}
	if _, err := store.NewDevices(w.pool).Quarantine(ctx, p.personal, p.user, again, nil); err != nil {
		t.Fatal(err)
	}
	late := uuid.New()
	at, until := w.at(t, "-1 hour"), w.at(t, "-1 hour")
	if err := w.pool.QueryRow(ctx, `SELECT $1::timestamptz + interval '30 days'`, at).Scan(&until); err != nil {
		t.Fatal(err)
	}
	lines := append(append(w.lines(t, p, path), purges...), ledger.Line{V: ledger.Version, EventID: uuid.New(), Type: ledger.TypeDeleted,
		WorkspaceID: p.personal, DeviceID: late, DeletedAt: &at, PurgeAfter: &until, DeletedBy: &p.user, OccurredAt: at})
	w.in(t, p.personal, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.device_quarantine', 'on', true)`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM devices`)
		return err
	})
	opts := store.ReplayOptions{SnapshotTime: w.at(t, "-1 day"), LedgerAddsNothing: true}
	r, err := store.ReplayLedger(ctx, w.pool, lines, opts)
	if !errors.Is(err, store.ErrReplayRefused) || len(r.Refusals) != 2 {
		t.Fatalf("without the flag: %v\n%s", err, r)
	}
	for id, is := range map[uuid.UUID]string{device: "LIVE", again: "deleted"} {
		if !slices.ContainsFunc(r.Refusals, func(s string) bool {
			return strings.Contains(s, "number "+id.String()) && strings.Contains(s, "has it "+is+" in "+p.personal.String()) &&
				strings.Contains(s, "restore a snapshot from before that purge") && strings.Contains(s, "--leave-excluded "+id.String())
		}) {
			t.Fatalf("%s:\n%s", is, r)
		}
	}
	opts.LeaveExcluded = []uuid.UUID{device, again}
	if r, err = store.ReplayLedger(ctx, w.pool, lines, opts); err != nil || len(r.Missing) != 4 || r.Missing[3].DeviceID != old {
		t.Fatalf("with the flag: %v\n%s", err, r)
	}
	for _, want := range []string{device.String() + ": in no workspace, skipped; the ledger has it LIVE in " + p.personal.String() + ": only a snapshot from before its purge",
		again.String() + ": in no workspace, skipped; the ledger has it deleted in " + p.personal.String() + ": only a snapshot from before its purge",
		late.String() + ": in no workspace, skipped; the ledger has it deleted in " + p.personal.String() + ": it was linked after",
		old.String() + ": in no workspace, skipped; the ledger has it purged\n"} {
		if !strings.Contains(r.String(), want) {
			t.Errorf("no %q in\n%s", want, r)
		}
	}
}

// An approval puts a number whose own date passed while the closing waited on
// the closing's date, weeks on. That date ends with the closing: its person has
// 7 days then, as a restore gives, not a date that no line has.
func TestAClosingsDateEndsWithIt(t *testing.T) {
	ctx := context.Background()
	for _, cancel := range []bool{true, false} {
		w := newApplyWorld(t)
		p := w.person(t)
		own := w.number(t, p.personal)
		w.deletes(t, p, own)
		var at, until time.Time
		w.in(t, p.personal, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `UPDATE devices SET deleted_at = clock_timestamp() - interval '31 days',
				purge_after = clock_timestamp() - interval '31 days' + interval '30 days' WHERE id = $1 RETURNING deleted_at, deleted_at + interval '30 days'`, own).Scan(&at, &until)
		})
		w.waits(t, p, "2 days")
		c, _, err := w.c.ApproveClosing(ctx, p.sub, store.ClosingApproval{By: "ana", Numbers: 1})
		if err != nil || !w.purgeAfter(t, p, own).Equal(*c.PurgeDueAt) || c.PurgeDueAt.Before(w.at(t, "20 days")) {
			t.Fatalf("the approval: %+v %v, the number on %s", c, err, w.purgeAfter(t, p, own))
		}
		w.ends(t, p, cancel)
		truth := w.purgeAfter(t, p, own)
		if truth.After(w.at(t, "7 days")) || truth.Before(w.at(t, "6 days")) {
			t.Fatalf("cancel %v: after the closing it is purged at %s", cancel, truth)
		}
		// The copy from the night before the approval.
		w.exec(t, `DELETE FROM contract_closings`)
		w.in(t, p.personal, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE devices SET purge_after = $2 WHERE id = $1`, own, until)
			return err
		})
		r, err := store.ReplayLedger(ctx, w.pool, []ledger.Line{{V: ledger.Version, EventID: uuid.New(), Type: ledger.TypeDeleted, WorkspaceID: p.personal,
			DeviceID: own, DeletedAt: &at, PurgeAfter: &until, DeletedBy: &p.user, OccurredAt: at}},
			store.ReplayOptions{SnapshotTime: w.at(t, "-1 day"), LedgerAddsNothing: true})
		if got := w.purgeAfter(t, p, own); err != nil || got.Before(truth) {
			t.Fatalf("cancel %v: restored it is purged at %s, in truth at %s: %v\n%s", cancel, got, truth, err, r)
		}
	}
}

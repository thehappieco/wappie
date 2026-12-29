package store_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/store"
)

// The recovery's notice in the person's document (0058, DS64).

// recovery inserts an unseen notice of user's own account, raised ago
// before now; it returns its id.
func (w *actWorld) recovery(t *testing.T, user uuid.UUID, ago time.Duration) int64 {
	t.Helper()
	var id int64
	if err := w.pool.QueryRow(context.Background(), `INSERT INTO contract_person_notices (user_id, kind, at, counts, raised_at)
		VALUES ($1, 'credentials_revoked', clock_timestamp() - $2::interval - interval '1 minute', '{"sessions": 2, "api_keys": 1}',
			clock_timestamp() - $2::interval) RETURNING id`, user, ago).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// document is sub's document as it would be sent now.
func (w *actWorld) document(t *testing.T, sub uuid.UUID) store.ContractPerson {
	t.Helper()
	d, ok, err := w.c.PersonOf(context.Background(), sub)
	if err != nil || !ok {
		t.Fatalf("the document of %s: %v %v", sub, ok, err)
	}
	return d
}

func noticeIDs(d store.ContractPerson) []int64 {
	out := []int64{}
	for _, n := range d.Notices {
		out = append(out, n.ID)
	}
	return out
}

// answered records the platform's answer to d.
func (w *actWorld) answered(t *testing.T, d store.ContractPerson, outcome store.ContractSnapshotOutcome) {
	t.Helper()
	rec, err := w.c.PersonSent(context.Background(), d.Sub, d.Seq, d.MeasuredAt, outcome, "", store.ContractSnapshotTimes{
		Every: 55 * time.Minute, BackoffMin: time.Second, BackoffMax: time.Minute})
	if err != nil || !rec.Recorded {
		t.Fatalf("the answer: %+v %v", rec, err)
	}
}

func (w *actWorld) turn(t *testing.T, mode, from string, due int64) {
	t.Helper()
	change, err := w.c.SetRecoveryNotice(context.Background(), mode)
	if err != nil || change.From != from || change.To != mode || change.Due != due {
		t.Fatalf("turned %s: %+v %v, want from %s with %d due", mode, change, err, from, due)
	}
}

func (w *actWorld) carrying(t *testing.T) (subs []uuid.UUID, st store.RecoveryNoticeStatus) {
	t.Helper()
	st, err := w.c.RecoveryNoticeStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range st.Carrying {
		subs = append(subs, d.Sub)
	}
	return subs, st
}

// quiet puts every document an hour ahead, as after an accepted one.
func (w *actWorld) quiet(t *testing.T) {
	t.Helper()
	w.exec(t, `UPDATE contract_persons SET due_at = clock_timestamp() + interval '1 hour'`)
}

func (w *actWorld) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := w.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// dueNow are the subs whose document is due.
func (w *actWorld) dueNow(t *testing.T) []uuid.UUID {
	t.Helper()
	rows, err := w.pool.Query(context.Background(), `SELECT sub FROM contract_persons WHERE due_at <= clock_timestamp() AND parked_at IS NULL ORDER BY sub`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The switch's whole way: off, as it starts, a document has no notice of a
// recovery and the row no mark; on, whoever has one unseen is due, and gets
// it by its time among the others; off again, exactly the documents made
// with it are due, and each stays listed until the platform accepted one
// without it. A new Contract, as after a restart, finds the switch as it was.
func TestRecoveryNoticeSwitch(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	user, sub := w.actor(t, "member", "member")
	_, other := w.actor(t, "member", "member")
	older := w.notice(t, w.tenant, w.number(t, "A"), user, store.NoticeNumberMovedOut, &w.owner, "raised_at = clock_timestamp() - interval '2 hours'")
	newer := w.notice(t, w.tenant, w.number(t, "B"), user, store.NoticeNumberMovedOut, &w.owner, "")
	mine := w.recovery(t, user, time.Hour)

	d := w.document(t, sub)
	w.answered(t, d, store.SnapshotAccepted)
	w.answered(t, w.document(t, other), store.SnapshotAccepted)
	if got := noticeIDs(d); !slices.Equal(got, []int64{newer, older}) {
		t.Fatalf("off: %v", got)
	}
	if subs, st := w.carrying(t); len(subs) != 0 || st.Mode != store.RecoveryNoticeOff || st.ChangedAt != nil || st.Unseen != 1 || st.Following {
		t.Fatalf("off: %+v", st)
	}

	w.quiet(t)
	w.turn(t, store.RecoveryNoticeOn, store.RecoveryNoticeOff, 1)
	if got := w.dueNow(t); !slices.Equal(got, []uuid.UUID{sub}) {
		t.Fatalf("due after on: %v, want %s", got, sub)
	}
	w.c = store.NewContract(w.pool)
	d = w.document(t, sub)
	if got := noticeIDs(d); !slices.Equal(got, []int64{newer, mine, older}) {
		t.Fatalf("on: %v, want %v", got, []int64{newer, mine, older})
	}
	n := d.Notices[1]
	if n.Kind != store.NoticeCredentialsRevoked || n.Workspace != uuid.Nil || n.Device != uuid.Nil || n.Recovery == nil || n.Recovery.Version != 1 ||
		n.Recovery.Counts != (store.RecoveryCounts{Sessions: 2, APIKeys: 1}) || !n.Recovery.RecoveredAt.Before(n.At()) {
		t.Fatalf("the notice: %+v %+v", n, n.Recovery)
	}
	w.answered(t, d, store.SnapshotAccepted)
	w.answered(t, w.document(t, other), store.SnapshotAccepted)
	if subs, st := w.carrying(t); !slices.Equal(subs, []uuid.UUID{sub}) || st.ChangedAt == nil {
		t.Fatalf("on: %+v", st)
	}

	w.quiet(t)
	w.turn(t, store.RecoveryNoticeOff, store.RecoveryNoticeOn, 1)
	if got := w.dueNow(t); !slices.Equal(got, []uuid.UUID{sub}) {
		t.Fatalf("due after off: %v, want %s", got, sub)
	}
	w.c = store.NewContract(w.pool)
	d = w.document(t, sub)
	if got := noticeIDs(d); !slices.Equal(got, []int64{newer, older}) {
		t.Fatalf("off again: %v", got)
	}
	w.answered(t, d, store.SnapshotFailed)
	if subs, _ := w.carrying(t); !slices.Equal(subs, []uuid.UUID{sub}) {
		t.Fatalf("one that failed left the list: %v", subs)
	}
	// Parked, a second off gives it one more try.
	w.exec(t, `UPDATE contract_persons SET parked_at = clock_timestamp()`)
	w.turn(t, store.RecoveryNoticeOff, store.RecoveryNoticeOff, 1)
	if got := w.dueNow(t); !slices.Equal(got, []uuid.UUID{sub}) {
		t.Fatalf("due after a second off: %v, want %s", got, sub)
	}
	w.answered(t, w.document(t, sub), store.SnapshotAccepted)
	if subs, _ := w.carrying(t); len(subs) != 0 {
		t.Fatalf("sent again without it and still listed: %v", subs)
	}
	w.turn(t, store.RecoveryNoticeOff, store.RecoveryNoticeOff, 0)
	if _, err := w.c.SetRecoveryNotice(ctx, "read"); !errors.Is(err, store.ErrRecoveryNoticeMode) {
		t.Fatalf("a mode the switch does not have: %v", err)
	}

	// A closed account is sent nothing: listed as closed, and not made due.
	w.turn(t, store.RecoveryNoticeOn, store.RecoveryNoticeOff, 1)
	w.document(t, sub)
	w.exec(t, `UPDATE contract_accounts SET status = 'closed' WHERE sub = $1`, sub)
	w.turn(t, store.RecoveryNoticeOff, store.RecoveryNoticeOn, 0)
	if _, st := w.carrying(t); len(st.Carrying) != 1 || !st.Carrying[0].Closed {
		t.Fatalf("a closed account's: %+v", st.Carrying)
	}
	// It leaves the list by the operator's word alone, and only it does.
	if err := w.c.ClosedRecoveryNotice(ctx, sub); err != nil {
		t.Fatal(err)
	}
	if subs, _ := w.carrying(t); len(subs) != 0 {
		t.Fatalf("a closed account's, after the word: %v", subs)
	}
	w.exec(t, `UPDATE contract_persons SET recovery_notice_seq = 1 WHERE sub = $1`, other)
	for _, refused := range []uuid.UUID{sub, other, uuid.New()} {
		if err := w.c.ClosedRecoveryNotice(ctx, refused); !errors.Is(err, store.ErrNotClosed) {
			t.Fatalf("%s, not a closed account's mark: %v", refused, err)
		}
	}
	if subs, _ := w.carrying(t); !slices.Equal(subs, []uuid.UUID{other}) {
		t.Fatalf("after the refusals: %v, want %s", subs, other)
	}
}

// A platform that does not know the notice refuses the document. While the
// switch is on that parks the person; once it is off the refusal of the one
// in flight does not, and the person is sent again without it, whose own
// refusal parks as any does.
func TestRecoveryNoticeRefusedAfterOff(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	user, sub := w.actor(t, "member", "member")
	w.recovery(t, user, 0)
	w.answered(t, w.document(t, sub), store.SnapshotAccepted)
	refused := func(d store.ContractPerson, parked bool) {
		t.Helper()
		rec, err := w.c.PersonSent(ctx, sub, d.Seq, d.MeasuredAt, store.SnapshotRefused, "refused:invalid", store.ContractSnapshotTimes{
			Every: 55 * time.Minute, BackoffMin: time.Minute, BackoffMax: time.Minute})
		if err != nil || !rec.Recorded || rec.Parked != parked {
			t.Fatalf("refused: %+v %v, want parked %v", rec, err, parked)
		}
	}
	w.turn(t, store.RecoveryNoticeOn, store.RecoveryNoticeOff, 1)
	refused(w.document(t, sub), true)
	w.turn(t, store.RecoveryNoticeOn, store.RecoveryNoticeOn, 1)

	inFlight := w.document(t, sub)
	w.turn(t, store.RecoveryNoticeOff, store.RecoveryNoticeOn, 1)
	refused(inFlight, false)
	if next, ok, err := w.c.NextPerson(ctx); err != nil || !ok || next.Sub != sub || !next.Due {
		t.Fatalf("after the refusal: %+v %v %v, want %s due", next, ok, err, sub)
	}
	if subs, _ := w.carrying(t); !slices.Equal(subs, []uuid.UUID{sub}) {
		t.Fatalf("after the refusal: %v listed", subs)
	}
	d := w.document(t, sub)
	if len(d.Notices) != 0 {
		t.Fatalf("off: %+v", d.Notices)
	}
	refused(d, true)
}

// After a restore of a copy from before on, the marks say nothing of what
// was sent since: off with all lists every person's document, one never
// sent in the copy too, until one without the notice is accepted for each.
func TestRecoveryNoticeOffAll(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	user, sub := w.actor(t, "member", "member")
	_, never := w.actor(t, "member", "member")
	_, closed := w.actor(t, "member", "member")
	w.recovery(t, user, 0)
	w.answered(t, w.document(t, sub), store.SnapshotAccepted)
	w.exec(t, `CREATE TABLE copy_persons AS SELECT * FROM contract_persons`)
	w.exec(t, `CREATE TABLE copy_state AS SELECT * FROM contract_settings_state`)
	w.turn(t, store.RecoveryNoticeOn, store.RecoveryNoticeOff, 1)
	w.answered(t, w.document(t, sub), store.SnapshotAccepted)
	w.exec(t, `UPDATE contract_settings_state s SET recovery_notice = c.recovery_notice, recovery_notice_at = c.recovery_notice_at FROM copy_state c`)
	w.exec(t, `UPDATE contract_persons p SET seq = c.seq, sent_seq = c.sent_seq, recovery_notice_seq = c.recovery_notice_seq FROM copy_persons c WHERE c.sub = p.sub`)
	w.exec(t, `UPDATE contract_accounts SET status = 'closed' WHERE sub = $1`, closed)
	if subs, st := w.carrying(t); len(subs) != 0 || st.Mode != store.RecoveryNoticeOff {
		t.Fatalf("the restored copy: %+v", st)
	}

	w.quiet(t)
	sendable := []uuid.UUID{sub, never}
	slices.SortFunc(sendable, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	change, err := w.c.RecoveryNoticeOffAll(ctx)
	if err != nil || change.Changed() || change.Due != 2 {
		t.Fatalf("off with all: %+v %v", change, err)
	}
	if subs, _ := w.carrying(t); !slices.Equal(subs, sendable) || !slices.Equal(w.dueNow(t), sendable) {
		t.Fatalf("off with all: %v listed, %v due, want %v", subs, w.dueNow(t), sendable)
	}
	for _, s := range sendable {
		w.answered(t, w.document(t, s), store.SnapshotAccepted)
	}
	if subs, _ := w.carrying(t); len(subs) != 0 {
		t.Fatalf("each sent again and still listed: %v", subs)
	}
}

// An account that is not active has its notice wait, unsent and unmarked,
// and gets it once active again.
func TestRecoveryNoticeWaitsForTheAccount(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	user, sub := w.actor(t, "member", "member")
	mine := w.recovery(t, user, 0)
	w.document(t, sub)
	w.turn(t, store.RecoveryNoticeOn, store.RecoveryNoticeOff, 1)
	status := func(s string) {
		t.Helper()
		inTenantTx(ctx, t, w.pool, w.tenant, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `UPDATE users SET status = $2 WHERE id = $1`, user, s)
			if err == nil && tag.RowsAffected() != 1 {
				err = errors.New("no such user in this scope")
			}
			return err
		})
	}
	status("disabled")
	if d := w.document(t, sub); len(d.Notices) != 0 {
		t.Fatalf("disabled: %+v", d.Notices)
	}
	if subs, st := w.carrying(t); len(subs) != 0 || st.Unseen != 1 {
		t.Fatalf("disabled: %+v", st)
	}
	status("active")
	if got := noticeIDs(w.document(t, sub)); !slices.Equal(got, []int64{mine}) {
		t.Fatalf("active again: %v, want %d", got, mine)
	}
}

// Off waits for a document being made with the notice, and then finds its
// mark; one whose snapshot is from before off runs again and is made
// without it.
func TestRecoveryNoticeOffAgainstADocument(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	user, sub := w.actor(t, "member", "member")
	w.recovery(t, user, 0)
	w.document(t, sub)
	w.turn(t, store.RecoveryNoticeOn, store.RecoveryNoticeOff, 1)

	// off, held before its commit: the document waits for the switch.
	off, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer off.Rollback(ctx) //nolint:errcheck // committed below
	if _, err := off.Exec(ctx, `UPDATE contract_settings_state SET recovery_notice = 'off'`); err != nil {
		t.Fatal(err)
	}
	type read struct {
		d   store.ContractPerson
		err error
	}
	done := make(chan read, 1)
	go func() {
		d, _, err := w.c.PersonOf(ctx, sub)
		done <- read{d, err}
	}()
	w.blockedBy(t, off.Conn().PgConn().PID())
	if err := off.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil || len(r.d.Notices) != 0 {
			t.Fatalf("a document that began before off: %+v %v", r.d.Notices, r.err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the document did not end")
	}

	// A document being made with the notice, held before its commit: off
	// waits for it, and makes it due.
	w.turn(t, store.RecoveryNoticeOn, store.RecoveryNoticeOff, 1)
	making, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer making.Rollback(ctx) //nolint:errcheck // committed below
	for _, sql := range []string{`SELECT 1 FROM contract_settings_state FOR SHARE`,
		`UPDATE contract_persons SET recovery_notice_seq = seq, due_at = clock_timestamp() + interval '1 hour'`} {
		if _, err := making.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	turned := make(chan error, 1)
	var change store.RecoveryNoticeChange
	go func() {
		var err error
		change, err = w.c.SetRecoveryNotice(ctx, store.RecoveryNoticeOff)
		turned <- err
	}()
	w.blockedBy(t, making.Conn().PgConn().PID())
	if err := making.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-turned:
		if err != nil || change.Due != 1 {
			t.Fatalf("off after a document in the making: %+v %v", change, err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("off did not end")
	}
}

// blockedBy waits until a session waits for pid.
func (w *actWorld) blockedBy(t *testing.T, pid uint32) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		var n int
		if err := w.pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid))`, int32(pid)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("nothing waited for %d", pid)
		}
	}
}

// person.notices_dismiss marks a recovery's notice seen at the version
// shown, with the switch off or on: one whose version rose stays and the
// answer is state_changed, and another person's is left alone.
func TestRecoveryNoticeDismissed(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	user, sub := w.actor(t, "member", "member")
	stranger, _ := w.actor(t, "member", "member")
	theirs := w.recovery(t, stranger, 0)
	seen := func(id int64) (yes bool) {
		t.Helper()
		if err := w.pool.QueryRow(ctx, `SELECT seen_at IS NOT NULL FROM contract_person_notices WHERE id = $1`, id).Scan(&yes); err != nil {
			t.Fatal(err)
		}
		return yes
	}
	dismiss := func(refs ...store.NoticeRef) store.CommandResult {
		t.Helper()
		act, err := w.c.RunNoticesDismiss(context.Background(), w.command(t, kc.OpPersonNoticesDismiss, user, sub), refs)
		if err != nil {
			t.Fatal(err)
		}
		return act.Result
	}
	id := func(n int64) string { return strconv.FormatInt(n, 10) }
	for _, mode := range []string{store.RecoveryNoticeOff, store.RecoveryNoticeOn} {
		if _, err := w.c.SetRecoveryNotice(ctx, mode); err != nil {
			t.Fatal(err)
		}
		mine := w.recovery(t, user, 0)
		paused := w.notice(t, w.tenant, w.number(t, "N-"+mode), user, store.NoticeSyncPaused, &w.owner, "")
		w.exec(t, `UPDATE contract_person_notices SET version = 2 WHERE id = $1`, mine)
		version := int64(2)
		if mode == store.RecoveryNoticeOn {
			// What the person sees is what they dismiss.
			d := w.document(t, sub)
			i := slices.IndexFunc(d.Notices, func(n store.ContractNotice) bool { return n.ID == mine })
			if i < 0 || d.Notices[i].Recovery == nil {
				t.Fatalf("the document: %+v", d.Notices)
			}
			version = d.Notices[i].Recovery.Version
		}
		r := dismiss(store.NoticeRef{ID: id(mine), Version: 1}, store.NoticeRef{ID: id(paused), Version: 1}, store.NoticeRef{ID: id(theirs), Version: 1})
		if r.Outcome != store.CommandRefused || r.Code != kc.CodeStateChanged || seen(mine) || seen(theirs) {
			t.Fatalf("%s, at an old version: %+v, seen %v, theirs %v", mode, r, seen(mine), seen(theirs))
		}
		if r = dismiss(store.NoticeRef{ID: id(mine), Version: version}, store.NoticeRef{ID: id(paused), Version: 1}); r.Outcome != store.CommandRan || !seen(mine) {
			t.Fatalf("%s, at its version: %+v, seen %v", mode, r, seen(mine))
		}
		if d := w.document(t, sub); len(d.Notices) != 0 {
			t.Fatalf("%s, dismissed: %v", mode, noticeIDs(d))
		}
		// Seen already is done.
		if r = dismiss(store.NoticeRef{ID: id(mine), Version: 2}); r.Outcome != store.CommandRan {
			t.Fatalf("%s, seen already: %+v", mode, r)
		}
	}
}

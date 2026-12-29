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
	"whatserver2/internal/pg"
	"whatserver2/internal/store"
)

// How a closing begins, is doubted and ends by the platform's documents.

// closingRow is p's closing as the tests read it.
type closingRow struct {
	user, workspace               *uuid.UUID
	seen                          time.Time
	confirmed, approved, canceled bool
}

func (w *applyWorld) closing(t *testing.T, p applyPerson) (c closingRow, found bool) {
	t.Helper()
	err := w.pool.QueryRow(context.Background(), `SELECT user_id, personal_workspace, seen_at, confirmed_at IS NOT NULL, approved_at IS NOT NULL,
		canceled_at IS NOT NULL FROM contract_closings WHERE sub = $1`, p.sub).Scan(&c.user, &c.workspace, &c.seen, &c.confirmed, &c.approved, &c.canceled)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return c, true
}

// live reports whether a number of p's is not deleted.
func (w *applyWorld) live(t *testing.T, p applyPerson, device uuid.UUID) bool {
	t.Helper()
	return w.count(t, p.personal, `SELECT count(*) FROM devices WHERE id = $1 AND deleted_at IS NULL`, device) == 1
}

// A document that is not closed ends a closing wherever it stands, its date
// passed too: the numbers it deleted come back paused, those the person had
// deleted get their days back, and the record goes.
func TestDocumentEndsAConfirmedClosing(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	for _, state := range []string{"seen", "waiting", "approved"} {
		for _, status := range []string{"active", "disabled"} {
			what := state + ", then " + status
			p := w.person(t)
			gone, own, old := w.number(t, p.personal), w.number(t, p.personal), w.number(t, p.personal)
			w.reads(t, p.personal, gone, p.user)
			w.reads(t, p.personal, own, p.user)
			q := w.deletes(t, p, own)
			w.deletes(t, p, old)
			w.in(t, p.personal, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE devices SET deleted_at = deleted_at - interval '29 days', purge_after = purge_after - interval '29 days' WHERE id = $1`, old)
				if err == nil {
					_, err = tx.Exec(ctx, `INSERT INTO device_notices (tenant_id, device_id, user_id, kind, raised_by_kind, until)
						SELECT tenant_id, id, $2, 'number_deleted', 'person', purge_after FROM devices WHERE id = $1`, old, p.user)
				}
				return err
			})
			w.closes(t, p)
			w.excludes(t, p, gone)
			switch state {
			case "waiting":
				w.confirms(t, p)
			case "approved":
				w.approves(t, p)
			}
			at := w.at(t, "0 seconds")
			w.put(t, p, docSpec{status: status, disabled: &at})
			if c, found := w.closing(t, p); !found || c.confirmed || c.approved {
				t.Fatalf("%s: stored, the closing: %+v %v", what, c, found)
			}
			w.purgeRefused(t, what, p, gone, store.ErrClosingWaits)
			w.exec(t, `UPDATE contract_workspaces SET snapshot_due_at = clock_timestamp() + interval '1 hour'`)
			plan, err := w.c.PlanForTest(ctx, p.sub)
			if err != nil {
				t.Fatal(err)
			}
			r := w.apply(t, p)
			for _, one := range []store.ApplyResult{plan, r} {
				n := int64(-1)
				for _, a := range one.Actions {
					if a.Kind == store.ApplyClosingEnded && a.Workspace == p.personal {
						n = a.Count
					}
				}
				if n != 1 || one.Held != "" {
					t.Fatalf("%s: the plan or the apply: %+v held %q", what, one.Actions, one.Held)
				}
			}
			if _, found := w.closing(t, p); found {
				t.Fatalf("%s: the record stays", what)
			}
			if n := w.count(t, p.personal, `SELECT count(*) FROM devices WHERE id = $1 AND deleted_at IS NULL AND paused`, gone); n != 1 {
				t.Fatalf("%s: the number is not back, paused", what)
			}
			readers := 0
			if status == "active" {
				readers = 1
			}
			if n := w.count(t, p.personal, `SELECT count(*) FROM item_events WHERE item_id = $1 AND type = 'recovered' AND actor_sub = $2
				AND actor_user_id IS NULL AND cardinality(reader_subs) = $3`, gone, p.sub, readers); n != 1 {
				t.Fatalf("%s: %d recovered events", what, n)
			}
			if n := w.count(t, p.personal, `SELECT count(*) FROM devices WHERE id = $1 AND deleted_by = $2 AND purge_after = $3`, own, p.user, q.PurgeAfter); n != 1 {
				t.Fatalf("%s: the person's own deletion has not its 30 days", what)
			}
			if n := w.count(t, p.personal, `SELECT count(*) FROM devices d JOIN device_notices n ON n.device_id = d.id AND n.until = d.purge_after
				WHERE d.id = $1 AND d.deleted_at IS NOT NULL
				  AND d.purge_after BETWEEN clock_timestamp() + interval '6 days 23 hours' AND clock_timestamp() + interval '7 days'`, old); n != 1 {
				t.Fatalf("%s: an old deletion of theirs has not its 7 days", what)
			}
			var due bool
			if err := w.pool.QueryRow(ctx, `SELECT snapshot_due_at <= clock_timestamp() FROM contract_workspaces WHERE workspace_id = $1`, p.personal).
				Scan(&due); err != nil || !due {
				t.Fatalf("%s: the snapshot is not due: %v", what, err)
			}
			if again := w.apply(t, p); again.Changed() {
				t.Fatalf("%s: a second apply did %v", what, kinds(again))
			}
		}
	}
}

// A number a client still holds, one whose phone is linked again, or a row
// or a workspace another transaction keeps, leaves the whole closing for the next pass, and its gate shut; the person is
// enabled all the same.
func TestDocumentEndBusyKeepsTheGate(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	store.SetApplyLockTimeoutsForTest(t, 100*time.Millisecond, time.Second)
	p := w.person(t)
	first, second, own := w.number(t, p.personal), w.number(t, p.personal), w.number(t, p.personal)
	w.deletes(t, p, own)
	w.closes(t, p)
	w.excludes(t, p, first)
	w.excludes(t, p, second)
	w.approves(t, p)
	at := w.at(t, "0 seconds")
	w.put(t, p, docSpec{disabled: &at})
	numbers := func() (s string) {
		t.Helper()
		w.in(t, p.personal, func(tx pgx.Tx) error {
			return tx.QueryRow(context.Background(), `SELECT string_agg(to_jsonb(d)::text, ',' ORDER BY id) FROM devices d`).Scan(&s)
		})
		return s
	}
	was := numbers()
	busy := func(what string) {
		t.Helper()
		if r := w.apply(t, p); r.Held != store.HeldWorkspaceBusy || has(r, store.ApplyClosingEnded) {
			t.Fatalf("%s: %v held %q", what, kinds(r), r.Held)
		}
		if _, found := w.closing(t, p); !found || numbers() != was {
			t.Fatalf("%s: the record there %v, the numbers changed %v", what, found, numbers() != was)
		}
		for _, d := range []uuid.UUID{first, second, own} {
			w.purgeRefused(t, what, p, d, store.ErrClosingWaits)
		}
		if status, _ := w.account(t, p); status != "active" {
			t.Fatalf("%s: the account is %s", what, status)
		}
	}
	later := first
	if second.String() > first.String() {
		later = second
	}
	release, ok, err := pg.NewLocker(w.pool).TryLock(ctx, "device:"+later.String())
	if err != nil || !ok {
		t.Fatalf("the device lock: %v %v", ok, err)
	}
	busy("a number held")
	release()

	again := w.number(t, p.personal)
	w.in(t, p.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE devices SET pn = (SELECT pn FROM devices WHERE id = $2) WHERE id = $1`, again, later)
		return err
	})
	was = numbers()
	busy("a phone linked again")
	w.in(t, p.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM devices WHERE id = $1`, again)
		return err
	})
	was = numbers()

	tx, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // ends below
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true), set_config('app.device_quarantine', 'on', true)`, p.personal.String()); err != nil {
		t.Fatal(err)
	}
	if tag, err := tx.Exec(ctx, `SELECT 1 FROM devices WHERE id = $1 FOR UPDATE`, own); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("the row's lock: %v %v", tag, err)
	}
	if r := w.apply(t, p); r.Held != store.HeldWorkspaceBusy || has(r, store.ApplyClosingEnded) {
		t.Fatalf("a row held: %v held %q", kinds(r), r.Held)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, found := w.closing(t, p); !found || numbers() != was {
		t.Fatalf("a row held: the record there %v, the numbers changed %v", found, numbers() != was)
	}
	if status, _ := w.account(t, p); status != "active" {
		t.Fatalf("a row held: the account is %s", status)
	}

	if tx, err = w.pool.Begin(ctx); err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // ends below
	if _, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, p.personal); err != nil {
		t.Fatal(err)
	}
	if r := w.apply(t, p); r.Held != store.HeldWorkspaceBusy {
		t.Fatalf("a workspace held: %v held %q", kinds(r), r.Held)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if r := w.apply(t, p); r.Held != "" || !has(r, store.ApplyClosingEnded) || !w.live(t, p, first) || !w.live(t, p, second) || w.live(t, p, own) {
		t.Fatalf("the next pass: %v held %q", kinds(r), r.Held)
	}
	if _, found := w.closing(t, p); found {
		t.Fatal("the next pass left the record")
	}
}

// A purge that began cannot be undone: the end of the closing holds what is
// left of the number, and only an operator goes on with it, or its owner.
func TestDocumentEndsAHalfPurge(t *testing.T) {
	for _, status := range []string{"active", "disabled"} {
		t.Run(status, func(t *testing.T) { documentEndsAHalfPurge(t, status) })
	}
}

func documentEndsAHalfPurge(t *testing.T, status string) {
	w := newApplyWorld(t)
	ctx := context.Background()
	devices := store.NewDevices(w.pool)
	p := w.person(t)
	begun, whole := w.number(t, p.personal), w.number(t, p.personal)
	w.messages(t, p.personal, begun, 4)
	w.closes(t, p)
	w.excludes(t, p, begun)
	w.excludes(t, p, whole)
	w.approves(t, p)
	at := w.at(t, "0 seconds")
	res, err := w.purge(begun, p, store.PurgeOptions{Batch: 1, AfterBatch: func(string, int64) {
		w.put(t, p, docSpec{status: status, disabled: &at})
		w.apply(t, p)
	}})
	if !errors.Is(err, store.ErrNotDue) || res.Batches != 1 {
		t.Fatalf("the purge the document met: %+v %v", res, err)
	}
	if !w.live(t, p, whole) || w.live(t, p, begun) {
		t.Fatal("the whole number is not back, or the half purged one is")
	}
	if due, total, waiting, err := devices.DueDeletions(ctx, p.personal, 5); err != nil || len(due)+total+waiting != 0 {
		t.Fatalf("the janitor's numbers: %v %d %d %v", due, total, waiting, err)
	}
	if _, err := w.purge(begun, p, store.PurgeOptions{}); !errors.Is(err, store.ErrNotDue) {
		t.Fatalf("the plain command: %v", err)
	}
	if n := w.count(t, p.personal, `SELECT count(*) FROM messages WHERE device_id = $1`, begun); n != 3 {
		t.Fatalf("%d messages left, want 3", n)
	}
	listed, err := devices.ListAllDeleted(ctx, p.personal)
	if err != nil || len(listed) != 1 || !listed[0].Held || !listed[0].PurgeStarted || listed[0].ClosingWaits {
		t.Fatalf("the operator's list: %+v %v", listed, err)
	}
	if status != "active" {
		if res, err := w.purge(begun, p, store.PurgeOptions{Now: true}); err != nil || !res.Final {
			t.Fatalf("the operator's -now: %+v %v", res, err)
		}
		return
	}

	// Its owner is told neither that it comes back nor that it is going, and
	// may have it go.
	if _, err := devices.Recover(ctx, p.personal, p.user, begun); !errors.Is(err, store.ErrRecoveryClosed) {
		t.Fatalf("its recovery: %v", err)
	}
	if mine, err := devices.ListDeleted(ctx, p.personal, p.user); err != nil || len(mine) != 1 || mine[0].Purging || mine[0].Recoverable || !mine[0].PurgeStarted {
		t.Fatalf("the owner's list: %+v %v", mine, err)
	}
	if check, err := devices.RecoverCheck(ctx, p.personal, p.user, begun); err != nil || check.Recoverable || !check.PurgeStarted {
		t.Fatalf("its preflight: %+v %v", check, err)
	}
	seen := store.DeletedSeen{DeletedAt: listed[0].DeletedAt, Recoverable: true}
	if _, err := devices.PurgeNow(ctx, p.personal, p.user, begun, &seen); !errors.Is(err, store.ErrDeletedChanged) {
		t.Fatalf("a purge now of it seen whole: %v", err)
	}
	seen.Recoverable = false
	now, err := devices.PurgeNow(ctx, p.personal, p.user, begun, &seen)
	if err != nil || now.Already || now.PurgeAfter.After(w.at(t, "0 seconds")) {
		t.Fatalf("the owner's purge now: %+v %v", now, err)
	}
	if now, err = devices.PurgeNow(ctx, p.personal, p.user, begun, nil); err != nil || !now.Already {
		t.Fatalf("again: %+v %v", now, err)
	}
	if mine, err := devices.ListDeleted(ctx, p.personal, p.user); err != nil || len(mine) != 1 || !mine[0].Purging {
		t.Fatalf("the owner's list then: %+v %v", mine, err)
	}
	if due, _, _, err := devices.DueDeletions(ctx, p.personal, 5); err != nil || len(due) != 1 || due[0].DeviceID != begun {
		t.Fatalf("the janitor's numbers then: %v %v", due, err)
	}
	if res, err := w.purge(begun, p, store.PurgeOptions{}); err != nil || !res.Final {
		t.Fatalf("the janitor's purge then: %+v %v", res, err)
	}
}

// A document that ends the closing after the last batch still keeps the
// number's row, with its keys and grants.
func TestDocumentEndsAPurgeBeforeItsEnd(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	device := w.number(t, p.personal)
	w.reads(t, p.personal, device, p.user)
	w.closes(t, p)
	w.excludes(t, p, device)
	w.approves(t, p)
	at := w.at(t, "0 seconds")
	res, err := w.purge(device, p, store.PurgeOptions{BeforeEnd: func() {
		w.put(t, p, docSpec{disabled: &at})
		w.apply(t, p)
	}})
	if !errors.Is(err, store.ErrNotDue) || res.Final || res.Done {
		t.Fatalf("the end: %+v %v", res, err)
	}
	if n := w.count(t, p.personal, `SELECT count(*) FROM devices d JOIN device_key_grants g ON g.device_id = d.id
		WHERE d.id = $1 AND d.purge_after = $2`, device, store.ClosingHoldDate); n != 1 {
		t.Fatal("the number is not at the hold date with its grant")
	}
}

// Closed while the contract observes, a person is recorded at the first
// apply, with the time their document came; the answer that brought it is no
// confirmation of it.
func TestClosingAtObserveKeepsItsClock(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	device := w.number(t, p.personal)
	w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
	at := w.at(t, "0 seconds")
	w.put(t, p, docSpec{status: "closed", disabled: &at})
	if _, err := w.applyErr(context.Background(), p); !errors.Is(err, store.ErrApplyNeedsEnforce) {
		t.Fatalf("an apply at observe: %v", err)
	}
	w.exec(t, `UPDATE contract_accounts SET applied_at = applied_at - interval '10 days', answer_at = answer_at - interval '10 days' WHERE sub = $1`, p.sub)
	w.exec(t, `UPDATE contract_state SET mode = 'enforce'`)
	w.apply(t, p)
	var same bool
	if err := w.pool.QueryRow(context.Background(), `SELECT c.seen_at = a.applied_at AND a.answer_at = a.applied_at FROM contract_closings c
		JOIN contract_accounts a USING (sub) WHERE sub = $1`, p.sub).Scan(&same); err != nil || !same {
		t.Fatalf("the closing is not seen when its document came: %v %v", same, err)
	}
	w.excludes(t, p, device)
	w.confirms(t, p)
	w.exec(t, `UPDATE contract_closings c SET approved_at = clock_timestamp(), approved_by = 'Operador', seen_at = a.applied_at FROM contract_accounts a WHERE a.sub = c.sub`)
	w.exec(t, `UPDATE contract_accounts SET answer_at = applied_at`)
	w.exec(t, `UPDATE contract_state SET published_through = clock_timestamp()`)
	w.moveDates(t, p, "-1 minute")
	w.purgeRefused(t, "only the answer that brought it", p, device, store.ErrClosingWaits)
	w.answers(t, p)
	if res, err := w.purge(device, p, store.PurgeOptions{}); err != nil || !res.Final {
		t.Fatalf("after another answer: %+v %v", res, err)
	}
}

// Any word that the account is not closed ends the approval when it is
// stored, applied or not; a cancel stands but over a newer document. What
// says closed changes nothing.
func TestApprovalDiesWithItsClosing(t *testing.T) {
	for _, c := range []struct {
		name string
		do   func(t *testing.T, w *applyWorld, p applyPerson, active store.ContractDoc)
		// approval and cancel say whether each stands.
		approval, cancel bool
		// anew: seen again, at a later time.
		anew bool
	}{
		{name: "active, then closed, at observe", anew: true, do: func(t *testing.T, w *applyWorld, p applyPerson, _ store.ContractDoc) {
			w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
			w.put(t, p, docSpec{})
			at := w.at(t, "0 seconds")
			w.put(t, p, docSpec{status: "closed", disabled: &at})
			w.exec(t, `UPDATE contract_state SET mode = 'enforce'`)
			w.apply(t, p)
		}},
		{name: "active, not applied", do: func(t *testing.T, w *applyWorld, p applyPerson, _ store.ContractDoc) { w.put(t, p, docSpec{}) }},
		{name: "active from the feed", do: func(t *testing.T, w *applyWorld, p applyPerson, active store.ContractDoc) {
			active.Version = w.last[p.sub].Version + 1
			storeDocs(t, w.c, store.ContractFeed, active)
		}},
		{name: "an active answer of a lower version", cancel: true, do: func(t *testing.T, w *applyWorld, _ applyPerson, active store.ContractDoc) {
			storeDocs(t, w.c, store.ContractAnswer, active)
		}},
		{name: "an active answer of the same version", cancel: true, do: func(t *testing.T, w *applyWorld, p applyPerson, active store.ContractDoc) {
			active.Version = w.last[p.sub].Version
			storeDocs(t, w.c, store.ContractAnswer, active)
		}},
		{name: "an active answer that cannot be stored", cancel: true, do: func(t *testing.T, w *applyWorld, p applyPerson, active store.ContractDoc) {
			active.Version, active.Workspaces = w.last[p.sub].Version+1, nil
			if out := storeDocs(t, w.c, store.ContractAnswer, active); out[0] != store.ContractDocInvalid {
				t.Fatalf("the document was %s", out[0])
			}
		}},
		{name: "an active answer whose workspace changed kind", cancel: true, do: func(t *testing.T, w *applyWorld, p applyPerson, active store.ContractDoc) {
			active.Version = w.last[p.sub].Version + 1
			active.Workspaces = append(slices.Clone(active.Workspaces),
				store.ContractDocWorkspace{ID: w.person(t).personal, Kind: "team", Role: "member", Status: "open", WVersion: 1})
			if out := storeDocs(t, w.c, store.ContractAnswer, active); out[0] != store.ContractDocKindChanged {
				t.Fatalf("the document was %s", out[0])
			}
		}},
		{name: "an active answer of another generation", cancel: true, do: func(t *testing.T, w *applyWorld, _ applyPerson, active store.ContractDoc) {
			active.Generation = uuid.New()
			storeDocs(t, w.c, store.ContractAnswer, active)
		}},
		{name: "another generation", cancel: true, do: func(t *testing.T, w *applyWorld, _ applyPerson, _ store.ContractDoc) {
			gen := uuid.New()
			w.restart(t, &gen)
		}},
		{name: "no generation", cancel: true, do: func(t *testing.T, w *applyWorld, _ applyPerson, _ store.ContractDoc) { w.restart(t, nil) }},
		{name: "the same generation from its start", approval: true, cancel: true, do: func(t *testing.T, w *applyWorld, _ applyPerson, _ store.ContractDoc) {
			w.restart(t, &w.gen)
		}},
		{name: "an old active page of the feed", approval: true, cancel: true, do: func(t *testing.T, w *applyWorld, _ applyPerson, active store.ContractDoc) {
			storeDocs(t, w.c, store.ContractFeed, active)
		}},
		{name: "a newer closed document", approval: true, cancel: true, do: func(t *testing.T, w *applyWorld, p applyPerson, _ store.ContractDoc) {
			at := w.at(t, "0 seconds")
			w.put(t, p, docSpec{status: "closed", disabled: &at})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newApplyWorld(t)
			p, other := w.person(t), w.person(t)
			device := w.number(t, p.personal)
			active := w.put(t, p, docSpec{})
			w.closes(t, p)
			w.excludes(t, p, device)
			w.approves(t, p)
			w.closes(t, other)
			w.cancels(t, other)
			was, _ := w.closing(t, p)
			c.do(t, w, p, active)
			got, found := w.closing(t, p)
			if !found || got.confirmed != c.approval || got.approved != c.approval || got.seen.After(was.seen) != c.anew {
				t.Fatalf("the closing: %+v %v, was %+v", got, found, was)
			}
			if !c.approval {
				w.purgeRefused(t, c.name, p, device, store.ErrClosingWaits)
			}

			// The same of a cancelled one.
			w.exec(t, `UPDATE contract_state SET generation = $1, generation_confirmed = true, feed_cursor = 0`, w.gen)
			q := w.person(t)
			active = w.put(t, q, docSpec{})
			w.closes(t, q)
			w.cancels(t, q)
			c.do(t, w, q, active)
			if got, found := w.closing(t, q); !found || got.canceled != c.cancel {
				t.Fatalf("the cancelled closing: %+v %v", got, found)
			}
		})
	}
}

// restart is the follower's restart to gen.
func (w *applyWorld) restart(t *testing.T, gen *uuid.UUID) {
	t.Helper()
	s, err := w.c.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if done, err := w.c.Restart(context.Background(), s.Generation, s.FeedCursor, gen, true); err != nil || !done {
		t.Fatalf("the restart: %v %v", done, err)
	}
}

// Cancelled by an operator, a closing suspends nobody and takes no team
// again while the document goes on saying closed; a closing after an active
// document does.
func TestCancelledClosingIsNotApplied(t *testing.T) {
	w := newApplyWorld(t)
	p, owner := w.person(t), w.person(t)
	device := w.number(t, p.personal)
	w.closes(t, p)
	w.cancels(t, p)
	w.enabled(t, p, true)
	team := w.team(t, "Piloto", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	s := w.session(t, p.user, p.personal, w.at(t, "0 seconds"), uuid.Nil)
	check := func(what string, r store.ApplyResult, stays bool) {
		t.Helper()
		status, _ := w.account(t, p)
		role, _ := w.membership(t, team, p.user)
		if (status == "active") != stays || (role == "member") != stays || w.revoked(t, "sessions", s) == stays {
			t.Fatalf("%s: %v; the account is %s, in the team as %q, its session ended %v", what, kinds(r), status, role, w.revoked(t, "sessions", s))
		}
	}
	at := w.at(t, "0 seconds")
	w.put(t, p, docSpec{status: "closed", disabled: &at})
	r := w.apply(t, p)
	if len(r.Actions) != 0 {
		t.Fatalf("the closed document again: %v", kinds(r))
	}
	check("the closed document again", r, true)
	q := w.deletes(t, p, device)
	if _, err := w.purge(device, p, store.PurgeOptions{}); !errors.Is(err, store.ErrNotDue) || !q.PurgeAfter.Equal(q.DeletedAt.Add(30*24*time.Hour)) {
		t.Fatalf("their own deletion since: %+v %v", q, err)
	}
	w.put(t, p, docSpec{disabled: &at})
	at = w.at(t, "0 seconds")
	w.put(t, p, docSpec{status: "closed", disabled: &at})
	r = w.apply(t, p)
	check("closed anew", r, false)
	if c, found := w.closing(t, p); !found || c.canceled {
		t.Fatalf("closed anew, the closing: %+v %v", c, found)
	}
}

// The record of a person forgotten, or of another account of the sub, gives
// way when the sub is held and closed again: a new closing after the first,
// the same one after the second, a cancelled one too.
func TestClosingReplacesAStaleRecord(t *testing.T) {
	w := newApplyWorld(t)
	for _, c := range []struct {
		name, sql string
		anew      bool
	}{
		{"forgotten", `INSERT INTO contract_closings (sub, seen_at, confirmed_at, purge_due_at, approved_at, approved_by, forgotten_at, unsubscribed_at)
			SELECT $1, t, t, t, t, 'Operador', t, t FROM (SELECT clock_timestamp() - interval '20 days' AS t) x`, true},
		{"another account's", `INSERT INTO contract_closings (sub, user_id, personal_workspace, seen_at, confirmed_at, purge_due_at)
			SELECT $1, gen_random_uuid(), gen_random_uuid(), t, t, t FROM (SELECT clock_timestamp() - interval '20 days' AS t) x`, false},
		{"another account's, cancelled", `INSERT INTO contract_closings (sub, user_id, personal_workspace, seen_at, canceled_at, canceled_by)
			SELECT $1, gen_random_uuid(), gen_random_uuid(), t, t, 'Operador' FROM (SELECT clock_timestamp() - interval '20 days' AS t) x`, false},
	} {
		p := w.person(t)
		w.exec(t, c.sql, p.sub)
		was, _ := w.closing(t, p)
		w.closes(t, p)
		got, found := w.closing(t, p)
		if !found || got.user == nil || *got.user != p.user || got.workspace == nil || *got.workspace != p.personal || got.confirmed || got.approved || got.canceled ||
			got.seen.After(was.seen) != c.anew {
			t.Fatalf("%s: %+v %v, was %+v", c.name, got, found, was)
		}
		if status, _ := w.account(t, p); status != "disabled" {
			t.Fatalf("%s: the account is %s", c.name, status)
		}
		w.exec(t, `UPDATE contract_accounts SET applied_version = NULL`)
		if r := w.apply(t, p); len(r.Actions) != 0 {
			t.Fatalf("%s: a second pass: %v", c.name, kinds(r))
		}
	}
}

// An open record is all that holds back the deleted numbers of the workspace
// it names, so it is not replaced while there are any: an operator is told.
func TestClosingKeepsAStaleRecordWithNumbers(t *testing.T) {
	w := newApplyWorld(t)
	p, other := w.person(t), w.person(t)
	device := w.number(t, other.personal)
	w.deletes(t, other, device)
	w.moveDates(t, other, "-1 day")
	w.exec(t, `INSERT INTO contract_closings (sub, user_id, personal_workspace) VALUES ($1, $2, $3)`, p.sub, other.user, other.personal)
	was, _ := w.closing(t, p)
	at := w.at(t, "0 seconds")
	w.put(t, p, docSpec{status: "closed", disabled: &at})
	plan, err := w.c.PlanForTest(context.Background(), p.sub)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []store.ApplyResult{plan, w.apply(t, p)} {
		if r.Held != store.HeldPersonalMismatch || has(r, store.ApplyClosingSeen) {
			t.Fatalf("the plan or the apply: %v held %q", kinds(r), r.Held)
		}
	}
	if got, found := w.closing(t, p); !found || *got.user != other.user || *got.workspace != other.personal || !got.seen.Equal(was.seen) {
		t.Fatalf("the record: %+v %v, was %+v", got, found, was)
	}
	if status, _ := w.account(t, p); status != "disabled" {
		t.Fatalf("the account is %s", status)
	}
	w.purgeRefused(t, "the other workspace's number", other, device, store.ErrClosingWaits)
	w.in(t, other.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE devices SET deleted_at = NULL, deleted_by = NULL, purge_after = NULL WHERE id = $1`, device)
		return err
	})
	if r := w.apply(t, p); r.Held != "" || !has(r, store.ApplyClosingSeen) {
		t.Fatalf("with no number left: %v held %q", kinds(r), r.Held)
	}
	if got, found := w.closing(t, p); !found || *got.user != p.user || *got.workspace != p.personal {
		t.Fatalf("the record then: %+v %v", got, found)
	}
}

// restored replays p's deletions over a copy of the database from before
// them, and before the closing.
func (w *applyWorld) restored(t *testing.T, p applyPerson) {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "deletion-ledger.jsonl")
	if _, err := store.ExportLedger(ctx, w.pool, p.personal, &ledger.File{Path: path}); err != nil {
		t.Fatal(err)
	}
	w.replayedOver(t, p, readLedger(t, path))
}

// replayedOver puts p's workspace back to a copy from before any deletion
// and any closing, and replays lines over it.
func (w *applyWorld) replayedOver(t *testing.T, p applyPerson, lines []ledger.Line) store.ReplayReport {
	t.Helper()
	ctx := context.Background()
	w.in(t, p.personal, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE devices SET deleted_at = NULL, deleted_by = NULL, purge_after = NULL, wa_leftover = NULL, paused = false, pause_cause = NULL`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM item_events`)
		return err
	})
	w.exec(t, `DELETE FROM contract_closings`)
	w.exec(t, `DELETE FROM contract_accounts`)
	r, err := store.ReplayLedger(ctx, w.pool, lines, store.ReplayOptions{SnapshotTime: w.at(t, "-1 day")})
	if err != nil {
		t.Fatalf("the replay: %v\n%s", err, r)
	}
	return r
}

// Restored so, the numbers are deleted again, by nobody, and an active
// document brings each back.
func TestRestoreThenActive(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	device := w.number(t, p.personal)
	w.closes(t, p)
	w.excludes(t, p, device)
	w.restored(t, p)
	w.closes(t, p)
	w.purgeRefused(t, "closed again", p, device, store.ErrClosingWaits)
	at := w.at(t, "0 seconds")
	w.put(t, p, docSpec{disabled: &at})
	if r := w.apply(t, p); r.Held != "" || !w.live(t, p, device) {
		t.Fatalf("then active: %v held %q, the number live %v", kinds(r), r.Held, w.live(t, p, device))
	}
}

// Restored so, the numbers are held back before any closing is recorded, and
// its cancel brings each back.
func TestRestoreThenCancel(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	replayed, live := w.number(t, p.personal), w.number(t, p.personal)
	w.closes(t, p)
	w.excludes(t, p, replayed)
	w.restored(t, p)
	w.closes(t, p)
	w.answers(t, p)
	if at := w.purgeAfter(t, p, replayed); !at.Equal(store.ClosingHoldDate) {
		t.Fatalf("the replayed number goes on %s", at)
	}
	if r, err := w.c.ExcludeClosingNumber(ctx, p.sub); err != nil || r.Number == nil || r.Number.DeviceID != live {
		t.Fatalf("the next number: %+v %v", r, err)
	}
	if at := w.purgeAfter(t, p, replayed); !at.Equal(store.ClosingHoldDate) {
		t.Fatalf("the replayed number goes on %s", at)
	}
	if _, err := w.c.CancelClosing(ctx, p.sub, "ana", false); err != nil || !w.live(t, p, replayed) || !w.live(t, p, live) {
		t.Fatalf("the cancel: %v", err)
	}
}

// A replay takes back the confirmation and the approval of every open
// closing the copy holds: one may have been cancelled since. A dry run does
// not, and an emptied account the platform no longer knows keeps its own.
func TestReplayTakesApprovalsBack(t *testing.T) {
	ctx := context.Background()
	w, _, _ := scrubbed(t, nil)
	w.exec(t, `UPDATE contract_closings SET seen_at = seen_at - interval '14 months'`)
	p, team := w.person(t), w.person(t)
	w.number(t, p.personal)
	w.waits(t, p, "0 days")
	w.approved(t, p, false)
	device := w.number(t, team.personal)
	w.deletes(t, team, device)
	lines := readLedger(t, w.settles(t))
	snapshot := w.at(t, "-1 day")
	replay := func(dry bool) {
		t.Helper()
		r, err := store.ReplayLedger(ctx, w.pool, lines, store.ReplayOptions{SnapshotTime: snapshot, LedgerAddsNothing: true, DryRun: dry})
		if err != nil || r.Doubted != 1 || !strings.Contains(r.String(), "1 open ones need a new confirmation and a new approval") {
			t.Fatalf("dry %v: %v\n%s", dry, err, r)
		}
	}
	replay(true)
	if c, _ := w.closing(t, p); !c.approved {
		t.Fatal("a dry run took the approval back")
	}
	replay(false)
	if c, _ := w.closing(t, p); c.approved || c.confirmed {
		t.Fatalf("the approval stands: %+v", c)
	}
	if c, _ := w.closing(t, w.p); !c.approved {
		t.Fatalf("the emptied one, 14 months old: %+v", c)
	}
	w.exec(t, `UPDATE contract_closings SET seen_at = clock_timestamp() - interval '12 months' WHERE sub = $1`, w.p.sub)
	replay(false)
	if c, _ := w.closing(t, w.p); c.approved {
		t.Fatalf("the emptied one, 12 months old: %+v", c)
	}
}

// With no closing recorded, what a replay held back is neither due nor
// logged out, however old its deletion.
func TestReplayedNumberIsNeitherDueNorLoggedOut(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	sessionStore(t, w.pool)
	device := w.number(t, p.personal)
	w.linked(t, p.personal, device, 7)
	w.closes(t, p)
	q := w.excludes(t, p, device)
	w.exec(t, `DELETE FROM contract_closings`)
	devices := store.NewDevices(w.pool)
	if due, total, waiting, err := devices.DueDeletions(ctx, p.personal, 5); err != nil || len(due)+total+waiting != 0 {
		t.Fatalf("due: %v %d %d %v", due, total, waiting, err)
	}
	if left, err := devices.LeftoverSessions(ctx, p.personal); err != nil || len(left) != 0 {
		t.Fatalf("to log out: %+v %v", left, err)
	}
	reg := int64(7)
	still := func(want bool) {
		t.Helper()
		if ok, err := devices.StillExcluded(ctx, p.personal, device, q.DeletedAt, &reg); err != nil || ok != want {
			t.Fatalf("a logout may go on: %v %v, want %v", ok, err, want)
		}
	}
	still(false)
	w.moveDates(t, p, "1 day")
	still(true)
	if left, err := devices.LeftoverSessions(ctx, p.personal); err != nil || len(left) != 1 {
		t.Fatalf("on a date: %+v %v", left, err)
	}
}

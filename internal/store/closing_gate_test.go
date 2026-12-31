package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/domain"
	"whatserver2/internal/ledger"
	"whatserver2/internal/membership"
	"whatserver2/internal/pg"
	"whatserver2/internal/store"
)

// The gate on a closing account's numbers (closing_gate.go), their deletion
// by the closing and their way back.

// closes stores and applies p's closed document.
func (w *applyWorld) closes(t *testing.T, p applyPerson) {
	t.Helper()
	at := w.at(t, "0 seconds")
	w.put(t, p, docSpec{status: "closed", disabled: &at})
	w.apply(t, p)
}

// confirms confirms p's closing, seen 29 days ago: its date passed.
func (w *applyWorld) confirms(t *testing.T, p applyPerson) {
	t.Helper()
	w.exec(t, `UPDATE contract_closings SET seen_at = seen_at - interval '29 days' WHERE sub = $1 AND confirmed_at IS NULL`, p.sub)
	w.answers(t, p)
	w.clears(t, p)
	if _, err := w.c.ConfirmClosing(context.Background(), p.sub); err != nil {
		t.Fatalf("the confirmation: %v", err)
	}
}

// approves is an approval for now: every deleted number of p's is due.
func (w *applyWorld) approves(t *testing.T, p applyPerson) {
	t.Helper()
	w.confirms(t, p)
	if _, _, err := w.c.ApproveClosing(context.Background(), p.sub, store.ClosingApproval{By: "Operador", Numbers: w.deletedNumbers(t, p), Now: true}); err != nil {
		t.Fatalf("the approval: %v", err)
	}
}

// moveDates puts every deleted number of p's at the clock plus offset.
func (w *applyWorld) moveDates(t *testing.T, p applyPerson, offset string) {
	t.Helper()
	w.in(t, p.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE devices SET purge_after = clock_timestamp() + $1::interval WHERE deleted_at IS NOT NULL`, offset)
		return err
	})
}

// excludes deletes p's number as the closing does.
func (w *applyWorld) excludes(t *testing.T, p applyPerson, device uuid.UUID) store.Quarantined {
	t.Helper()
	q, err := store.ExcludeByClosingForTest(context.Background(), w.pool, p.personal, device, p.sub)
	if err != nil {
		t.Fatalf("the closing's deletion: %v", err)
	}
	return q
}

// deletes is p deleting their own number.
func (w *applyWorld) deletes(t *testing.T, p applyPerson, device uuid.UUID) store.Quarantined {
	t.Helper()
	q, err := store.NewDevices(w.pool).Quarantine(context.Background(), p.personal, p.user, device, nil)
	if err != nil {
		t.Fatalf("the person's deletion: %v", err)
	}
	return q
}

// messages gives a number n messages.
func (w *applyWorld) messages(t *testing.T, tenant, device uuid.UUID, n int) {
	t.Helper()
	for i := range n {
		if _, err := store.NewMessages(w.pool).Insert(context.Background(), store.InsertMessage{UID: uuid.New(), TenantID: tenant, DeviceID: device,
			WAID: fmt.Sprintf("m%d", i), ChatKey: "chat", Kind: domain.KindMessage, Type: domain.TypeText, Source: domain.SourceLive,
			TS: time.Now(), BodySealed: []byte{1}}); err != nil {
			t.Fatal(err)
		}
	}
}

// linked gives a number a WhatsApp session, whose store sessionStore made.
func (w *applyWorld) linked(t *testing.T, tenant, device uuid.UUID, reg int64) (jid string) {
	t.Helper()
	w.in(t, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `INSERT INTO whatsmeow_device (jid, registration_id) SELECT pn, $2 FROM devices WHERE id = $1 RETURNING jid`,
			device, reg).Scan(&jid)
	})
	return jid
}

func (w *applyWorld) purge(device uuid.UUID, p applyPerson, opts store.PurgeOptions) (store.PurgeResult, error) {
	return store.PurgeDevice(context.Background(), w.pool, p.personal, device, nil, opts)
}

// purgeRefused checks that no purge of device writes anything, the
// operator's -now included.
func (w *applyWorld) purgeRefused(t *testing.T, what string, p applyPerson, device uuid.UUID, want error) {
	t.Helper()
	sum := w.checksum(t)
	for _, now := range []bool{false, true} {
		if _, err := w.purge(device, p, store.PurgeOptions{Now: now}); !errors.Is(err, want) {
			t.Fatalf("%s: a purge (now %v): %v, want %v", what, now, err, want)
		}
	}
	if w.checksum(t) != sum {
		t.Fatalf("%s: a refused purge wrote", what)
	}
}

// Seen or waiting, no purge, no logout and no recovery touches a number of
// the closing account, whatever its date, one its person had deleted before
// included.
func TestClosingGateShutsEveryPurge(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	devices := store.NewDevices(w.pool)
	p := w.person(t)
	w.put(t, p, docSpec{})
	w.exec(t, `UPDATE contract_workspaces SET snapshot_seq = 1`)
	own, gone := w.number(t, p.personal), w.number(t, p.personal)
	w.deletes(t, p, own)
	w.closes(t, p)
	w.excludes(t, p, gone)
	for _, state := range []string{"seen", "waiting"} {
		if state == "waiting" {
			w.confirms(t, p)
			w.answers(t, p)
		}
		w.moveDates(t, p, "-3 days")
		for _, d := range []uuid.UUID{own, gone} {
			w.purgeRefused(t, state, p, d, store.ErrClosingWaits)
		}
		due, total, waiting, err := devices.DueDeletions(ctx, p.personal, 5)
		if err != nil || len(due) != 0 || total != 0 || waiting != 2 {
			t.Fatalf("%s: due %v, %d in all, %d waiting, %v", state, due, total, waiting, err)
		}
		listed, err := devices.ListAllDeleted(ctx, p.personal)
		if err != nil || len(listed) != 2 || !listed[0].ClosingWaits || !listed[1].ClosingWaits {
			t.Fatalf("%s: the operator's list: %+v %v", state, listed, err)
		}
		// With the account enabled by hand, its owner cannot either.
		w.moveDates(t, p, "3 days")
		w.enabled(t, p, true)
		sum := w.checksum(t)
		if _, err := devices.PurgeNow(ctx, p.personal, p.user, own, nil); !errors.Is(err, store.ErrClosingWaits) {
			t.Fatalf("%s: the owner's purge now: %v", state, err)
		}
		if _, err := devices.Recover(ctx, p.personal, p.user, own); !errors.Is(err, store.ErrRecoveryClosed) {
			t.Fatalf("%s: the owner's recovery: %v", state, err)
		}
		if check, err := devices.RecoverCheck(ctx, p.personal, p.user, own); err != nil || check.Recoverable {
			t.Fatalf("%s: the recovery's check: %+v %v", state, check, err)
		}
		mine, err := devices.ListDeleted(ctx, p.personal, p.user)
		if err != nil || len(mine) != 2 || mine[0].Recoverable || mine[1].Recoverable {
			t.Fatalf("%s: the owner's list: %+v %v", state, mine, err)
		}
		if w.checksum(t) != sum {
			t.Fatalf("%s: a refusal wrote", state)
		}
		numbers, ok, err := w.c.NumbersOf(ctx, p.personal)
		if err != nil || !ok || strings.Contains(asJSON(t, numbers), `"RecoveryOpen":true`) {
			t.Fatalf("%s: the numbers section: %v %+v %v", state, ok, numbers, err)
		}
		w.enabled(t, p, false)
	}
}

// enabled sets whether p's account is active, as an operator's enable would.
func (w *applyWorld) enabled(t *testing.T, p applyPerson, on bool) {
	t.Helper()
	w.in(t, p.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE users SET status = CASE WHEN $2 THEN 'active' ELSE 'disabled' END, disabled_by = NULL WHERE id = $1`, p.user, on)
		return err
	})
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// An approval opens the gate only while everything else holds; then the
// purge goes.
func TestClosingGateNeedsAll(t *testing.T) {
	w := newApplyWorld(t)
	active := map[uuid.UUID]store.ContractDoc{}
	for _, c := range []struct {
		name  string
		sql   string
		still bool // open all the same
		do    func(p applyPerson)
	}{
		{name: "not approved", sql: `UPDATE contract_closings SET approved_at = NULL, approved_by = NULL WHERE sub = $1`},
		{name: "observe", sql: `UPDATE contract_state SET mode = 'observe' WHERE $1::uuid IS NOT NULL`},
		{name: "the generation not confirmed", sql: `UPDATE contract_state SET generation_confirmed = false WHERE $1::uuid IS NOT NULL`},
		{name: "its dry run not read", sql: `UPDATE contract_state SET apply_read_generation = gen_random_uuid() WHERE $1::uuid IS NOT NULL`},
		{name: "a document of another generation", sql: `UPDATE contract_accounts SET generation = gen_random_uuid() WHERE sub = $1`},
		{name: "a sub the platform does not know", do: func(p applyPerson) {
			if err := w.c.Unfollowed(context.Background(), p.sub); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "no account's row", sql: `DELETE FROM contract_accounts WHERE sub = $1`},
		{name: "an active document not applied", do: func(p applyPerson) { w.put(t, p, docSpec{}) }},
		// The approval stands in these four, as after a write that forgot to
		// take it back.
		{name: "the stored document active", sql: `UPDATE contract_accounts SET status = 'active' WHERE sub = $1`},
		{name: "an answer that disagrees", sql: `UPDATE contract_accounts SET answer_agrees = false WHERE sub = $1`},
		{name: "an answer of a lower version", sql: `UPDATE contract_accounts SET answer_version = version - 1 WHERE sub = $1`},
		{name: "a newer closed document with no answer yet", do: func(p applyPerson) {
			d := w.last[p.sub]
			d.Version++
			if out := storeDocs(t, w.c, store.ContractFeed, d); out[0] != store.ContractDocStored {
				t.Fatalf("the document was %s", out[0])
			}
			if c, found := w.closing(t, p); !found || !c.approved {
				t.Fatalf("the closing: %+v %v", c, found)
			}
		}},
		{name: "no answer", sql: `UPDATE contract_accounts SET answer_at = NULL, answer_version = NULL, answer_agrees = NULL WHERE sub = $1`},
		{name: "an answer older than the closing", sql: `UPDATE contract_accounts SET answer_at = (SELECT seen_at FROM contract_closings WHERE sub = $1) WHERE sub = $1`},
		{name: "a silent hour", sql: `UPDATE contract_accounts SET answer_at = clock_timestamp() - interval '61 minutes' WHERE sub = $1`},
		{name: "a silent hour the feed renews", still: true, sql: `WITH s AS (UPDATE contract_state SET published_through = clock_timestamp())
			UPDATE contract_accounts SET answer_at = clock_timestamp() - interval '61 minutes' WHERE sub = $1`},
		{name: "a feed past the clock", sql: `WITH s AS (UPDATE contract_state SET published_through = clock_timestamp() + interval '1 day')
			UPDATE contract_accounts SET answer_at = clock_timestamp() - interval '61 minutes' WHERE sub = $1`},
		{name: "an active answer of a lower version", do: func(p applyPerson) {
			d := active[p.sub]
			w.exec(t, `UPDATE contract_state SET published_through = clock_timestamp()`)
			storeDocs(t, w.c, store.ContractAnswer, d)
		}},
		{name: "an active answer of the same version", do: func(p applyPerson) {
			d := active[p.sub]
			d.Version = w.last[p.sub].Version
			w.exec(t, `UPDATE contract_state SET published_through = clock_timestamp()`)
			storeDocs(t, w.c, store.ContractAnswer, d)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := w.person(t)
			device := w.number(t, p.personal)
			active[p.sub] = w.put(t, p, docSpec{})
			w.closes(t, p)
			w.exec(t, `UPDATE contract_closings SET seen_at = seen_at - interval '2 hours' WHERE sub = $1`, p.sub)
			w.excludes(t, p, device)
			w.approves(t, p)
			if due, _, waiting, err := store.NewDevices(w.pool).DueDeletions(context.Background(), p.personal, 5); err != nil || len(due) != 1 || waiting != 0 {
				t.Fatalf("approved, the numbers due: %v, %d waiting, %v", due, waiting, err)
			}
			if c.sql != "" {
				w.exec(t, c.sql, p.sub)
			} else {
				c.do(p)
			}
			if !c.still {
				w.purgeRefused(t, c.name, p, device, store.ErrClosingWaits)
			}
			w.exec(t, `UPDATE contract_state SET mode = 'enforce', generation_confirmed = true, apply_read_generation = generation, published_through = NULL`)
			if c.still {
				w.exec(t, `UPDATE contract_state SET published_through = clock_timestamp()`)
				if res, err := w.purge(device, p, store.PurgeOptions{}); err != nil || !res.Final {
					t.Fatalf("the purge: %+v %v", res, err)
				}
				w.exec(t, `UPDATE contract_state SET published_through = NULL`)
			}
		})
	}
}

// A purge under way stops at the batch after the gate shuts, and at the
// end; it goes on once the gate opens.
func TestObserveStopsAPurgeBetweenBatches(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	device := w.number(t, p.personal)
	w.messages(t, p.personal, device, 4)
	w.closes(t, p)
	w.excludes(t, p, device)
	w.approves(t, p)
	observe := func() { w.exec(t, `UPDATE contract_state SET mode = 'observe'`) }
	left := func() int {
		return w.count(t, p.personal, `SELECT count(*) FROM messages WHERE device_id = $1`, device)
	}
	res, err := w.purge(device, p, store.PurgeOptions{Batch: 1, AfterBatch: func(string, int64) { observe() }})
	if !errors.Is(err, store.ErrClosingWaits) || res.Batches != 1 || left() != 3 {
		t.Fatalf("the purge: %+v %v, %d messages left", res, err, left())
	}
	w.purgeRefused(t, "observe", p, device, store.ErrClosingWaits)
	w.exec(t, `UPDATE contract_state SET mode = 'enforce'`)
	if res, err = w.purge(device, p, store.PurgeOptions{BeforeEnd: observe}); !errors.Is(err, store.ErrClosingWaits) || res.Final || left() != 0 {
		t.Fatalf("the end: %+v %v, %d messages left", res, err, left())
	}
	w.exec(t, `UPDATE contract_state SET mode = 'enforce'`)
	if res, err = w.purge(device, p, store.PurgeOptions{}); err != nil || !res.Final {
		t.Fatalf("the purge at enforce again: %+v %v", res, err)
	}
}

// Nothing changes for an account that is not closed: every read and every
// act on its deleted numbers is what it is with no closing in the database,
// whatever the state of other people's, or of one of its own that ended.
func TestClosingGateLeavesOthersAlone(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	devices := store.NewDevices(w.pool)
	sessionStore(t, w.pool)
	p := w.person(t)
	w.put(t, p, docSpec{})
	w.exec(t, `UPDATE contract_workspaces SET snapshot_seq = 1`)
	due, open, now, live := w.number(t, p.personal), w.number(t, p.personal), w.number(t, p.personal), w.number(t, p.personal)
	w.linked(t, p.personal, open, 7)
	for _, d := range []uuid.UUID{due, open, now, live} {
		w.reads(t, p.personal, d, p.user)
		w.messages(t, p.personal, d, 2)
	}
	for _, d := range []uuid.UUID{due, open, now} {
		q := w.deletes(t, p, d)
		if !q.PurgeAfter.Equal(q.DeletedAt.Add(30 * 24 * time.Hour)) {
			t.Fatalf("the deletion's dates: %s, %s", q.DeletedAt, q.PurgeAfter)
		}
		if n := w.count(t, p.personal, `SELECT count(*) FROM devices WHERE id = $1 AND deleted_by = $2 AND purge_after = $3`, d, p.user, q.PurgeAfter); n != 1 {
			t.Fatal("the deletion's row has not its owner and its 30 days")
		}
	}
	makeDue(t, w.pool, p.personal, due)
	var stamp time.Time
	w.in(t, p.personal, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT deleted_at FROM devices WHERE id = $1`, open).Scan(&stamp)
	})
	reads := func() string {
		t.Helper()
		var out []any
		add := func(v any, err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, v)
		}
		dues, total, waiting, err := devices.DueDeletions(ctx, p.personal, 5)
		for i := range dues {
			dues[i].DueFor = 0
		}
		add([]any{dues, total, waiting}, err)
		listed, err := devices.ListAllDeleted(ctx, p.personal)
		for i := range listed {
			listed[i].DueFor = 0
		}
		add(listed, err)
		add(devices.LeftoverSessions(ctx, p.personal))
		reg := int64(7)
		add(devices.StillExcluded(ctx, p.personal, open, stamp, &reg))
		add(devices.ListDeleted(ctx, p.personal, p.user))
		add(devices.GetExcluded(ctx, p.personal, p.user, open))
		add(devices.RecoverCheck(ctx, p.personal, p.user, open))
		snapshot, err := w.c.Snapshot(ctx, p.personal)
		add(snapshot.Items, err)
		numbers, ok, err := w.c.NumbersOf(ctx, p.personal)
		if !ok {
			t.Fatal("no numbers section")
		}
		numbers.MeasuredAt, numbers.Seq = time.Time{}, 0
		add(numbers, err)
		return asJSON(t, out)
	}
	before := reads()
	for _, want := range []string{due.String(), open.String(), `"RecoveryOpen":true`, `"Recoverable":true`} {
		if !strings.Contains(before, want) {
			t.Fatalf("the reads do not say %s: %s", want, before)
		}
	}

	for _, state := range []string{"seen", "waiting", "approved"} {
		other := w.person(t)
		w.excludes(t, other, w.number(t, other.personal))
		w.closes(t, other)
		switch state {
		case "waiting":
			w.confirms(t, other)
		case "approved":
			w.approves(t, other)
		}
	}
	w.exec(t, `INSERT INTO contract_closings (sub, user_id, personal_workspace, canceled_at, canceled_by) VALUES ($1, $2, $3, clock_timestamp(), 'Operador')`,
		p.sub, p.user, p.personal)
	w.exec(t, `INSERT INTO contract_closings (sub, confirmed_at, purge_due_at, approved_at, approved_by, forgotten_at)
		VALUES (gen_random_uuid(), clock_timestamp(), clock_timestamp(), clock_timestamp(), 'Operador', clock_timestamp())`)
	if after := reads(); after != before {
		t.Fatalf("the reads changed:\n%s\n%s", before, after)
	}

	if _, err := w.purge(open, p, store.PurgeOptions{}); !errors.Is(err, store.ErrNotDue) {
		t.Fatalf("a purge before its date: %v", err)
	}
	if res, err := w.purge(due, p, store.PurgeOptions{Batch: 1}); err != nil || !res.Final || res.Rows["messages"] != 2 {
		t.Fatalf("the due purge: %+v %v", res, err)
	}
	if _, err := devices.PurgeNow(ctx, p.personal, p.user, now, nil); err != nil {
		t.Fatalf("the purge now: %v", err)
	}
	if res, err := w.purge(now, p, store.PurgeOptions{}); err != nil || !res.Final {
		t.Fatalf("its purge: %+v %v", res, err)
	}
	if r, err := devices.Recover(ctx, p.personal, p.user, open); err != nil || r.Already || !r.CanResume {
		t.Fatalf("the recovery: %+v %v", r, err)
	}
	w.deletes(t, p, live)
	if res, err := w.purge(live, p, store.PurgeOptions{Now: true}); err != nil || !res.Final {
		t.Fatalf("the operator's -now, with its session never left: %+v %v", res, err)
	}
}

// The phone stays linked until the approval: no leftover session is listed
// for a logout, and one listed before is not logged out.
func TestNoLogoutBeforeApproval(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	devices := store.NewDevices(w.pool)
	sessionStore(t, w.pool)
	p := w.person(t)
	device := w.number(t, p.personal)
	w.linked(t, p.personal, device, 7)
	w.closes(t, p)
	q := w.excludes(t, p, device)
	if q.Session == nil || q.Session.RegistrationID != 7 {
		t.Fatalf("the session's fingerprint: %+v", q.Session)
	}
	reg := int64(7)
	check := func(what string, want bool) {
		t.Helper()
		left, err := devices.LeftoverSessions(ctx, p.personal)
		if err != nil || (len(left) == 1) != want {
			t.Fatalf("%s: %+v %v", what, left, err)
		}
		if still, err := devices.StillExcluded(ctx, p.personal, device, q.DeletedAt, &reg); err != nil || still != want {
			t.Fatalf("%s: still to log out %v %v", what, still, err)
		}
	}
	check("seen", false)
	w.confirms(t, p)
	w.answers(t, p)
	check("waiting", false)
	w.approves(t, p)
	check("approved", true)
	w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
	check("observe", false)
}

// A closing's number goes only once its session is logged out or gone, or
// after the last attempt.
func TestPurgeWaitsForTheLogout(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	devices := store.NewDevices(w.pool)
	sessionStore(t, w.pool)
	p := w.person(t)
	failed, confirmed, lost := w.number(t, p.personal), w.number(t, p.personal), w.number(t, p.personal)
	at := map[uuid.UUID]time.Time{}
	jids := map[uuid.UUID]string{}
	for i, d := range []uuid.UUID{failed, confirmed, lost} {
		jids[d] = w.linked(t, p.personal, d, int64(i+1))
	}
	w.closes(t, p)
	for d := range jids {
		at[d] = w.excludes(t, p, d).DeletedAt
	}
	w.approves(t, p)
	signsOut := func(d uuid.UUID) { w.exec(t, `DELETE FROM whatsmeow_device WHERE jid = $1`, jids[d]) }
	for n := range store.MaxUnlinkAttempts {
		w.purgeRefused(t, fmt.Sprintf("%d attempts", n), p, failed, store.ErrLogoutWaits)
		if _, err := devices.RecordUnlink(ctx, p.personal, failed, at[failed], false); err != nil {
			t.Fatal(err)
		}
	}
	if res, err := w.purge(failed, p, store.PurgeOptions{}); err != nil || !res.Final || !res.SessionRemoved {
		t.Fatalf("after the last attempt: %+v %v", res, err)
	}
	signsOut(confirmed)
	if r, err := devices.RecordUnlink(ctx, p.personal, confirmed, at[confirmed], true); err != nil || !r.Unlinked {
		t.Fatalf("the logout: %+v %v", r, err)
	}
	signsOut(lost)
	for _, d := range []uuid.UUID{confirmed, lost} {
		if res, err := w.purge(d, p, store.PurgeOptions{}); err != nil || !res.Final {
			t.Fatalf("a purge with the session gone: %+v %v", res, err)
		}
	}
}

// The hold date is in the row alone: everything that tells the purge's date
// tells 30 days from the deletion.
func TestHoldDateIsNeverPublished(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	devices := store.NewDevices(w.pool)
	owner, p := w.person(t), w.person(t)
	// A team too, for the reads only a team has: an owner told that a member
	// is the last to read a deleted number.
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	mine, theirs := w.number(t, p.personal), w.number(t, team)
	w.reads(t, p.personal, mine, p.user)
	w.reads(t, team, theirs, p.user)
	w.messages(t, p.personal, mine, 1)
	until := map[uuid.UUID]time.Time{}
	for tenant, device := range map[uuid.UUID]uuid.UUID{p.personal: mine, team: theirs} {
		q, err := store.ExcludeByClosingForTest(ctx, w.pool, tenant, device, p.sub)
		if err != nil || !q.PurgeAfter.Equal(q.DeletedAt.Add(30*24*time.Hour)) {
			t.Fatalf("the closing's deletion: %+v %v", q, err)
		}
		until[device] = q.PurgeAfter
		if again, err := store.ExcludeByClosingForTest(ctx, w.pool, tenant, device, p.sub); err != nil || !again.Already || !again.PurgeAfter.Equal(q.PurgeAfter) {
			t.Fatalf("again: %+v %v", again, err)
		}
		if n := w.count(t, tenant, `SELECT count(*) FROM devices WHERE id = $1 AND purge_after = $2 AND deleted_by IS NULL`, device, store.ClosingHoldDate); n != 1 {
			t.Fatal("the row is not at the hold date, by nobody")
		}
	}
	type said struct {
		where string
		v     any
		err   error
		want  uuid.UUID
	}
	var all []said
	say := func(where string, device uuid.UUID, v any, err error) { all = append(all, said{where, v, err, device}) }
	list, err := devices.ListDeleted(ctx, p.personal, p.user)
	say("the owner's list", mine, list, err)
	one, err := devices.GetExcluded(ctx, p.personal, p.user, mine)
	say("one number", mine, one, err)
	snapshot, err := w.c.Snapshot(ctx, p.personal)
	say("the snapshot", mine, snapshot.Items, err)
	usage, err := w.c.MeasureUsage(ctx, p.personal)
	say("the usage", mine, usage.Items, err)
	members, err := store.NewUsers(w.pool).Members(ctx, team, owner.user)
	say("the members' list", theirs, members, err)
	var last *store.ErrLastReaderOfDeleted
	if err := store.NewUsers(w.pool).RemoveMember(ctx, team, owner.user, p.user); !errors.As(err, &last) {
		t.Fatalf("removing the last reader: %v", err)
	}
	say("the refusal", theirs, last.Numbers, nil)
	// The platform ends the membership, and the other owners are told.
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	w.put(t, p, docSpec{})
	w.apply(t, p)
	for tenant, device := range map[uuid.UUID]uuid.UUID{p.personal: mine, team: theirs} {
		var rows []string
		w.in(t, tenant, func(tx pgx.Tx) error {
			r, err := tx.Query(ctx, `SELECT to_jsonb(n)::text FROM device_notices n WHERE device_id = $1
				UNION ALL SELECT to_jsonb(e)::text FROM item_events e WHERE item_id = $1 AND type = 'deleted'`, device)
			if err != nil {
				return err
			}
			rows, err = pgx.CollectRows(r, pgx.RowTo[string])
			return err
		})
		if len(rows) < 2 {
			t.Fatalf("the notices and events of %s: %v", device, rows)
		}
		say("notices and events", device, rows, nil)
	}
	for _, s := range all {
		got, day := asJSON(t, s.v), until[s.want]
		// The database writes the day in UTC and Go in the machine's zone.
		if s.err != nil || strings.Contains(got, "2999-01-01") ||
			!strings.Contains(got, day.UTC().Format("2006-01-02")) && !strings.Contains(got, day.Local().Format("2006-01-02")) {
			t.Errorf("%s: %s %v, want %s", s.where, got, s.err, until[s.want])
		}
	}
}

// Release 1's janitor asks only the date, and its purge too: neither ever
// finds a number the closing deleted.
func TestReleaseOneLeavesTheHoldDate(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	device := w.number(t, p.personal)
	w.closes(t, p)
	w.excludes(t, p, device)
	for _, q := range []string{
		`SELECT count(*) FROM devices WHERE deleted_at IS NOT NULL AND purge_after <= clock_timestamp()`,
		`SELECT count(*) FROM devices WHERE deleted_at IS NOT NULL AND purge_after <= clock_timestamp() + interval '100 years'`,
	} {
		if n := w.count(t, p.personal, q); n != 0 {
			t.Fatalf("%s: %d", q, n)
		}
	}
	// This one leaves it too with the record gone, unless the account is
	// active or its purge had begun: then the operator may finish it.
	w.exec(t, `DELETE FROM contract_closings`)
	if _, err := w.purge(device, p, store.PurgeOptions{}); !errors.Is(err, store.ErrNotDue) {
		t.Fatalf("a purge with no record: %v", err)
	}
	if _, err := w.purge(device, p, store.PurgeOptions{Now: true}); !errors.Is(err, store.ErrClosingWaits) {
		t.Fatalf("-now with no record: %v", err)
	}
	w.enabled(t, p, true)
	if res, err := w.purge(device, p, store.PurgeOptions{Now: true}); err != nil || !res.Final {
		t.Fatalf("-now for an active account: %+v %v", res, err)
	}
}

// A closing's deletion is one line of the ledger that a restore replays,
// with nobody as its author; so are its recovery and a deletion again.
func TestExcludeByAppKeepsTheLedgerReplayable(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	device, back := w.number(t, p.personal), w.number(t, p.personal)
	w.closes(t, p)
	q := w.excludes(t, p, device)
	w.excludes(t, p, back)
	if _, err := store.TakeBackForTest(ctx, w.pool, p.personal, back, p.sub); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "deletion-ledger.jsonl")
	if n, err := store.ExportLedger(ctx, w.pool, p.personal, &ledger.File{Path: path}); err != nil || n != 3 {
		t.Fatalf("the export: %d %v", n, err)
	}
	lines := readLedger(t, path)
	for _, l := range lines {
		if l.DeletedBy != nil {
			t.Fatalf("a line names an author: %+v", l)
		}
	}
	// The copy from before both.
	w.in(t, p.personal, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE devices SET deleted_at = NULL, deleted_by = NULL, purge_after = NULL, wa_leftover = NULL, paused = false, pause_cause = NULL`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM item_events`)
		return err
	})
	if _, err := store.ReplayLedger(ctx, w.pool, lines, store.ReplayOptions{SnapshotTime: w.at(t, "-1 day")}); err != nil {
		t.Fatalf("the replay: %v", err)
	}
	if n := w.count(t, p.personal, `SELECT count(*) FROM devices WHERE id = $1 AND deleted_by IS NULL AND deleted_at = $2 AND purge_after = $3`,
		device, q.DeletedAt, store.ClosingHoldDate); n != 1 {
		t.Fatal("the replayed number is not held back at the ledger's deletion")
	}
	if n := w.count(t, p.personal, `SELECT count(*) FROM item_events WHERE item_id = $1 AND type = 'deleted' AND purge_after = $2`, device, q.PurgeAfter); n != 1 {
		t.Fatal("the replayed event has not the ledger's date")
	}
	if n := w.count(t, p.personal, `SELECT count(*) FROM devices WHERE id = $1 AND deleted_at IS NULL`, back); n != 1 {
		t.Fatal("the number taken back is deleted again")
	}
}

// The platform takes the events of a closing's deletion and of its end,
// whose actor is the closed person by sub; after a replay too, with none.
func TestClosingEventsPassTheKit(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	device := w.number(t, p.personal)
	w.reads(t, p.personal, device, p.user)
	w.put(t, p, docSpec{})
	w.exec(t, `UPDATE contract_workspaces SET named_at = clock_timestamp() - interval '1 hour'`)
	w.exec(t, `UPDATE contract_state SET events_from = clock_timestamp() - interval '1 hour'`)
	w.excludes(t, p, device)
	if _, err := store.TakeBackForTest(ctx, w.pool, p.personal, device, p.sub); err != nil {
		t.Fatal(err)
	}
	check := func(what string, actor bool) {
		t.Helper()
		batch, err := w.c.EventBatch(ctx, p.personal, 100)
		if err != nil {
			t.Fatal(err)
		}
		var types []string
		for _, e := range batch.Events {
			ev := membership.EventOf(p.personal, e)
			if err := ev.Validate(); err != nil {
				t.Errorf("%s: %s: %v", what, ev.Type, err)
			}
			if ev.ActorKind != "person" || (ev.Actor != nil) != actor || actor && *ev.Actor != p.sub.String() {
				t.Errorf("%s: %s: by %s %v", what, ev.Type, ev.ActorKind, ev.Actor)
			}
			types = append(types, ev.Type)
		}
		if !slices.Equal(types, []string{kc.EventDeleted, kc.EventRecovered}) {
			t.Fatalf("%s: the events %v", what, types)
		}
	}
	check("now", true)
	w.in(t, p.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE item_events SET actor_sub = NULL, actor_user_id = NULL`)
		return err
	})
	check("after a replay", false)
}

// The end of a closing brings a number back whatever its date and its
// workspace's plan, paused, with the readers' notices gone; never one whose
// purge began, nor one a client holds.
func TestTakeBack(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	device, begun := w.number(t, p.personal), w.number(t, p.personal)
	w.reads(t, p.personal, device, p.user)
	w.closes(t, p)
	w.excludes(t, p, device)
	w.excludes(t, p, begun)
	w.moveDates(t, p, "-1 day")
	w.number(t, p.personal)
	w.in(t, p.personal, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO workspace_capacity (tenant_id, max_devices) VALUES ($1, 1)
			ON CONFLICT (tenant_id) DO UPDATE SET max_devices = 1`, p.personal); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE devices SET purge_started_at = clock_timestamp() WHERE id = $1`, begun)
		return err
	})
	release, ok, err := pg.NewLocker(w.pool).TryLock(ctx, "device:"+device.String())
	if err != nil || !ok {
		t.Fatalf("the device lock: %v %v", ok, err)
	}
	sum := w.checksum(t)
	if _, err := store.TakeBackForTest(ctx, w.pool, p.personal, device, p.sub); !errors.Is(err, store.ErrDeviceBusy) {
		t.Fatalf("a number a client holds: %v", err)
	}
	if _, err := store.TakeBackForTest(ctx, w.pool, p.personal, begun, p.sub); !errors.Is(err, store.ErrRecoveryClosed) {
		t.Fatalf("a number whose purge began: %v", err)
	}
	if w.checksum(t) != sum {
		t.Fatal("a refusal wrote")
	}
	release()
	if r, err := store.TakeBackForTest(ctx, w.pool, p.personal, device, p.sub); err != nil || r.Already {
		t.Fatalf("the number taken back: %+v %v", r, err)
	}
	if n := w.count(t, p.personal, `SELECT count(*) FROM devices WHERE id = $1 AND deleted_at IS NULL AND purge_after IS NULL AND paused AND pause_cause = 'person'`, device); n != 1 {
		t.Fatal("the number is not back, paused")
	}
	if n := w.count(t, p.personal, `SELECT count(*) FROM device_notices WHERE device_id = $1 AND kind = 'number_deleted'`, device); n != 0 {
		t.Fatalf("%d deletion notices left", n)
	}
	if n := w.count(t, p.personal, `SELECT count(*) FROM item_events WHERE item_id = $1 AND type = 'recovered' AND actor_kind = 'person'
		AND actor_sub = $2 AND actor_user_id IS NULL`, device, p.sub); n != 1 {
		t.Fatalf("%d recovered events by the person's sub", n)
	}
}

package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/store"
)

// An owner's purge at once (the console's purge-number act; decision
// 0045's conditions, the route's part in internal/authapi): the date of a
// deleted number whose recovery is open brought to now, which closes the
// recovery, fires the numbers section's trigger and leaves the purge to
// the janitor's PurgeDevice; owners only; a number already due, or whose
// purge has started, answered as done with nothing written.

// settingsHeard runs fn and returns what the settings channel (0052's
// wappie_contract_settings) carried meanwhile, by payload, read up to a
// fence notified after fn returned.
func settingsHeard(t *testing.T, pool *pgxpool.Pool, fn func()) map[string]int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	listener, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Release()
	if _, err := listener.Exec(ctx, `LISTEN wappie_contract_settings`); err != nil {
		t.Fatal(err)
	}
	fn()
	fence := "fence:" + uuid.NewString()
	if _, err := pool.Exec(ctx, `SELECT pg_notify('wappie_contract_settings', $1)`, fence); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for {
		n, err := listener.Conn().WaitForNotification(ctx)
		if err != nil {
			t.Fatalf("waiting for the fence: %v", err)
		}
		if n.Payload == fence {
			break
		}
		got[n.Payload]++
	}
	if _, err := listener.Exec(ctx, `UNLISTEN *`); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestPurgeNow(t *testing.T) {
	ctx := context.Background()
	w := newDelWorld(t)
	sessionStore(t, w.pool)
	admin := w.person(t, "admin", "admin")
	member := w.person(t, "member", "member")
	reader := w.person(t, "reader", "member")
	device := w.number(t, "Vendas")
	w.reads(t, reader, device)
	q := w.quarantine(t, device, reader)
	state := func(d uuid.UUID) (time.Time, bool) {
		t.Helper()
		var at time.Time
		var due bool
		w.scopedCtx(ctx, t, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT purge_after, purge_after <= clock_timestamp() FROM devices WHERE id = $1`, d).Scan(&at, &due)
		})
		return at, due
	}
	until := func(d, user uuid.UUID) time.Time {
		t.Helper()
		var at time.Time
		w.scopedCtx(ctx, t, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT until FROM device_notices WHERE device_id = $1 AND user_id = $2 AND kind = 'number_deleted'`,
				d, user).Scan(&at)
		})
		return at
	}
	if got := until(device, reader); !got.Equal(q.PurgeAfter) {
		t.Fatalf("the reader's deletion notice says %v, the purge is %v", got, q.PurgeAfter)
	}

	// Anyone but an owner: owner_only, an admin and a member alike, and a
	// stranger to the workspace; nothing moves.
	for name, actor := range map[string]uuid.UUID{"an admin": admin, "a member": member, "a stranger": uuid.New()} {
		if _, err := w.devices.PurgeNow(ctx, w.tenant, actor, device, nil); !errors.Is(err, store.ErrOwnerOnly) {
			t.Fatalf("%s: %v, want ErrOwnerOnly", name, err)
		}
	}
	// A live number: not deleted. An id this workspace does not have, and
	// another workspace's deleted number: not found, and that one keeps its
	// date.
	live := w.number(t, "live")
	if _, err := w.devices.PurgeNow(ctx, w.tenant, w.owner, live, nil); !errors.Is(err, store.ErrNotDeleted) {
		t.Fatalf("a live number: %v, want ErrNotDeleted", err)
	}
	if _, err := w.devices.PurgeNow(ctx, w.tenant, w.owner, uuid.New(), nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an unknown id: %v, want ErrNotFound", err)
	}
	other := uuid.MustParse(newTenant(t, w.pool, "other"))
	foreign := linkedNumber(t, w.pool, other, "Outro", "5521987650001", "200000000000001")
	excludeNumber(t, w.pool, other, foreign)
	if _, err := w.devices.PurgeNow(ctx, w.tenant, w.owner, foreign, nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another workspace's number: %v, want ErrNotFound", err)
	}
	var foreignDue bool
	inTenantTx(ctx, t, w.pool, other, func(tx pgx.Tx) error {
		return store.WithQuarantineForTest(ctx, tx, func() error {
			return tx.QueryRow(ctx, `SELECT purge_after <= clock_timestamp() FROM devices WHERE id = $1`, foreign).Scan(&foreignDue)
		})
	})
	if foreignDue {
		t.Fatal("another workspace's number was made due")
	}
	if at, due := state(device); due || !at.Equal(q.PurgeAfter) {
		t.Fatalf("a refusal moved the date: %v (due %v), was %v", at, due, q.PurgeAfter)
	}

	// The owner: the date is now, the recovery closed, the reader's notice
	// says so, and the devices trigger makes the numbers section due, with
	// recovery_open false.
	c := store.NewContract(w.pool)
	w.recordLocal(t, c)
	if it, ok := itemOf(w.numbers(ctx, t, c), device); !ok || !it.RecoveryOpen {
		t.Fatalf("before: %+v %v", it, ok)
	}
	var purged store.PurgedNow
	heard := settingsHeard(t, w.pool, func() {
		var err error
		if purged, err = w.devices.PurgeNow(ctx, w.tenant, w.owner, device, nil); err != nil {
			t.Fatalf("the owner's purge now: %v", err)
		}
	})
	if purged.Already || !purged.DeletedAt.Equal(q.DeletedAt) || !purged.PurgeAfter.Before(q.PurgeAfter) {
		t.Fatalf("the purge now: %+v, the deletion %+v", purged, q)
	}
	if heard[w.tenant.String()] == 0 {
		t.Fatalf("the settings channel heard %v, not the workspace", heard)
	}
	if at, due := state(device); !due || !at.Equal(purged.PurgeAfter) {
		t.Fatalf("after: %v (due %v), answered %v", at, due, purged.PurgeAfter)
	}
	if it, ok := itemOf(w.numbers(ctx, t, c), device); !ok || it.RecoveryOpen || !it.Deleted {
		t.Fatalf("the numbers row after: %+v %v", it, ok)
	}
	if got := until(device, reader); !got.Equal(purged.PurgeAfter) {
		t.Fatalf("the reader's deletion notice says %v, the purge is now %v", got, purged.PurgeAfter)
	}
	if _, err := w.devices.Recover(ctx, w.tenant, w.owner, device); !errors.Is(err, store.ErrRecoveryClosed) {
		t.Fatalf("a recovery after: %v, want ErrRecoveryClosed", err)
	}

	// Already due: done again, nothing written.
	again, err := w.devices.PurgeNow(ctx, w.tenant, w.owner, device, nil)
	if err != nil || !again.Already || !again.PurgeAfter.Equal(purged.PurgeAfter) || !again.DeletedAt.Equal(q.DeletedAt) {
		t.Fatalf("again: %+v %v", again, err)
	}
	// A number whose purge has started, its date still ahead: its recovery
	// is closed, and it is done as well, its date kept.
	started := w.number(t, "started")
	sq := w.quarantine(t, started)
	w.scoped(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE devices SET purge_started_at = clock_timestamp() WHERE id = $1`, started)
		return err
	})
	if got, err := w.devices.PurgeNow(ctx, w.tenant, w.owner, started, nil); err != nil || !got.Already || !got.PurgeAfter.Equal(sq.PurgeAfter) {
		t.Fatalf("a purge that started: %+v %v", got, err)
	}
	if at, _ := state(started); !at.Equal(sq.PurgeAfter) {
		t.Fatalf("a started purge's date moved: %v, was %v", at, sq.PurgeAfter)
	}

	// The janitor's next pass finds it due and purges it with PurgeDevice,
	// with the app's purged event at the date the owner set.
	due, _, _, err := w.devices.DueDeletions(ctx, w.tenant, 5)
	if err != nil {
		t.Fatal(err)
	}
	listed := false
	for _, d := range due {
		listed = listed || d.DeviceID == device
	}
	if !listed {
		t.Fatalf("the due numbers %+v leave it out", due)
	}
	res, err := store.PurgeDevice(ctx, w.pool, w.tenant, device, nil, store.PurgeOptions{})
	if err != nil || !res.Final {
		t.Fatalf("the janitor's purge: %+v %v", res, err)
	}
	events := 0
	for _, e := range readEvents(t, w.pool, w.tenant, device) {
		if e.Type == "purged" {
			events++
			if e.ActorKind != "app" || e.PurgeAfter == nil || !e.PurgeAfter.Equal(purged.PurgeAfter) {
				t.Fatalf("the purged event: %+v", e)
			}
		}
	}
	if events != 1 {
		t.Fatalf("%d purged events", events)
	}
	// Gone: done as well (conformance fix 3, the last step of the same
	// purge), with the purged event's dates and nothing written: a retry
	// after a lost reply, or a link drawn before the number fell due.
	before := len(readEvents(t, w.pool, w.tenant, device))
	gone, err := w.devices.PurgeNow(ctx, w.tenant, w.owner, device, nil)
	if err != nil || !gone.Already || !gone.DeletedAt.Equal(q.DeletedAt) || !gone.PurgeAfter.Equal(purged.PurgeAfter) {
		t.Fatalf("after the purge: %+v %v, want already with the event's dates", gone, err)
	}
	if after := len(readEvents(t, w.pool, w.tenant, device)); after != before {
		t.Fatalf("an answer after the purge wrote events: %d, was %d", after, before)
	}
	// Still owners only once it is gone.
	if _, err := w.devices.PurgeNow(ctx, w.tenant, admin, device, nil); !errors.Is(err, store.ErrOwnerOnly) {
		t.Fatalf("an admin after the purge: %v, want ErrOwnerOnly", err)
	}
	// Another workspace's purged number is still not found here: its
	// purged event is that workspace's.
	if res, err := store.PurgeDevice(ctx, w.pool, other, foreign, nil, store.PurgeOptions{Now: true}); err != nil || !res.Final {
		t.Fatalf("the other workspace's purge: %+v %v", res, err)
	}
	if _, err := w.devices.PurgeNow(ctx, w.tenant, w.owner, foreign, nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another workspace's purged number: %v, want ErrNotFound", err)
	}
}

// A purge now that says what the owner saw goes only on that number: not on
// another deletion of it, nor on one that can be recovered and could not. A
// retry whose first call went through is done.
func TestPurgeNowAsSeen(t *testing.T) {
	ctx := context.Background()
	w := newDelWorld(t)
	device := w.number(t, "Vendas")
	purge := func(seen store.DeletedSeen) (store.PurgedNow, error) {
		return w.devices.PurgeNow(ctx, w.tenant, w.owner, device, &seen)
	}
	first := w.quarantine(t, device)
	if _, err := w.devices.Recover(ctx, w.tenant, w.owner, device); err != nil {
		t.Fatal(err)
	}
	if _, err := purge(store.DeletedSeen{DeletedAt: first.DeletedAt, Recoverable: true}); !errors.Is(err, store.ErrNotDeleted) {
		t.Fatalf("a number that is live again: %v, want ErrNotDeleted", err)
	}
	q := w.quarantine(t, device)
	for name, seen := range map[string]store.DeletedSeen{
		"another deletion":             {DeletedAt: first.DeletedAt, Recoverable: true},
		"one that could not come back": {DeletedAt: q.DeletedAt},
	} {
		if _, err := purge(seen); !errors.Is(err, store.ErrDeletedChanged) {
			t.Fatalf("%s: %v, want ErrDeletedChanged", name, err)
		}
	}
	listed, err := w.devices.ListDeleted(ctx, w.tenant, w.owner)
	if err != nil || len(listed) != 1 || !listed[0].Recoverable || !listed[0].RecoverableUntil.Equal(q.PurgeAfter) {
		t.Fatalf("after the refusals: %+v %v", listed, err)
	}
	seen := store.DeletedSeen{DeletedAt: listed[0].DeletedAt, Recoverable: listed[0].Recoverable}
	if got, err := purge(seen); err != nil || got.Already {
		t.Fatalf("as seen: %+v %v", got, err)
	}
	if got, err := purge(seen); err != nil || !got.Already {
		t.Fatalf("a retry: %+v %v", got, err)
	}
	if res, err := store.PurgeDevice(ctx, w.pool, w.tenant, device, nil, store.PurgeOptions{}); err != nil || !res.Final {
		t.Fatalf("the janitor's purge: %+v %v", res, err)
	}
	if got, err := purge(seen); err != nil || !got.Already {
		t.Fatalf("a retry once it is gone: %+v %v", got, err)
	}
}

// scopedCtx is delWorld.scoped with the caller's ctx (contextcheck: a closure
// that has the test's ctx passes it on).
func (w *delWorld) scopedCtx(ctx context.Context, t *testing.T, fn func(pgx.Tx) error) {
	t.Helper()
	inTenantTx(ctx, t, w.pool, w.tenant, func(tx pgx.Tx) error {
		return store.WithQuarantineForTest(ctx, tx, func() error { return fn(tx) })
	})
}

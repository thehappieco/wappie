package store_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/pg"
	"whatserver2/internal/store"
	"whatserver2/internal/wa"
)

// A recovered number that waits for a place in the plan (0060's no_place).

// noLimit takes the workspace's capacity row away.
func (w *delWorld) noLimit(t *testing.T) {
	t.Helper()
	inTenantTx(context.Background(), t, w.pool, w.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `DELETE FROM workspace_capacity WHERE tenant_id = $1`, w.tenant)
		return err
	})
}

// wantWaits is a number whose pause is still the want of a place, Wappie's
// own, with the place the reads say.
func (w *delWorld) wantWaits(t *testing.T, step string, device uuid.UUID, seq int64, place string) {
	t.Helper()
	if r := w.pauseRow(t, device); !r.Paused || r.Cause != store.PauseForNoPlace || r.Kind != "app" || r.User != nil || r.Seq != seq {
		t.Fatalf("%s: %+v, want Wappie's pause for no place at %d", step, r, seq)
	}
	w.wantPlace(t, step, device, place)
}

// wantPlace is the place Get, List and Resolve say.
func (w *delWorld) wantPlace(t *testing.T, step string, device uuid.UUID, place string) {
	t.Helper()
	ctx := context.Background()
	got, err := w.devices.Get(ctx, w.tenant.String(), device.String())
	if err != nil || got.Place != place {
		t.Fatalf("%s: Get says %q %v, want %q", step, got.Place, err, place)
	}
	if got, err = w.devices.Resolve(ctx, w.tenant.String(), device.String()); err != nil || got.Place != place {
		t.Fatalf("%s: Resolve says %q %v, want %q", step, got.Place, err, place)
	}
	all, err := w.devices.List(ctx, w.tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range all {
		if d.ID == device.String() && d.Place != place {
			t.Fatalf("%s: List says %q, want %q", step, d.Place, place)
		}
	}
}

func (w *delWorld) lift(device uuid.UUID) error {
	return w.devices.SetPaused(context.Background(), w.tenant.String(), device.String(), false)
}

// recovers deletes a number and brings it back with the plan at max.
func (w *delWorld) recovers(t *testing.T, device uuid.UUID, max int) store.Recovered {
	t.Helper()
	w.quarantine(t, device)
	w.capacity(t, max)
	return w.recover(t, device)
}

// TestRecoverWithNoPlace: a full plan never refuses a recovery. The number
// comes back paused for want of a place, readable, with its event, and its
// pause stays Wappie's through any stop; only a place lets it be resumed.
func TestRecoverWithNoPlace(t *testing.T) {
	w := newDelWorld(t)
	ctx := context.Background()
	sessionStore(t, w.pool)
	reader := w.person(t, "reader", "member")
	live, device := w.number(t, "Vendas"), w.number(t, "Suporte")
	w.reads(t, w.owner, device)
	w.reads(t, reader, device)
	// WhatsApp did not confirm the logout: a session is left.
	jid := w.withSession(ctx, t, device)
	q := w.quarantine(t, device, reader)
	if _, err := w.devices.RecordUnlink(ctx, w.tenant, device, q.DeletedAt, false); err != nil {
		t.Fatal(err)
	}
	// says is what the list and the preflight say of the deleted number.
	says := func(step, place string, resume bool) {
		t.Helper()
		check, err := w.devices.RecoverCheck(ctx, w.tenant, w.owner, device)
		if err != nil || !check.Recoverable || check.Place != place || check.CanResume != resume || check.Status != wa.StatusOffline || check.LoggedOut {
			t.Fatalf("%s: the preflight says %+v %v", step, check.RecoveryState, err)
		}
		list, err := w.devices.ListDeleted(ctx, w.tenant, w.owner)
		if err != nil || len(list) != 1 || list[0].Place != place || list[0].CanResume != resume || !list[0].Recoverable {
			t.Fatalf("%s: the list says %+v %v", step, list, err)
		}
	}
	says("no limit", "", true)
	w.capacity(t, 2)
	says("a free place", "", true)
	// A deleted number is never one of those that count.
	w.capacity(t, 1)
	says("a full plan", store.PlaceWaiting, false)

	r := w.recover(t, device)
	if r.Already || r.Place != store.PlaceWaiting || r.CanResume || r.LoggedOut || r.Status != wa.StatusOffline || r.KeyHolders != 2 {
		t.Fatalf("the recovery: %+v", r)
	}
	seq := w.pauseRow(t, device).Seq
	w.wantWaits(t, "the recovery", device, seq, store.PlaceWaiting)
	if p, err := w.users.DevicePermission(ctx, w.tenant, reader, device); err != nil || !p.Allows(store.ActionRead) {
		t.Fatalf("the reader's access did not come back: %+v %v", p, err)
	}
	if n := w.count(t, `SELECT count(*) FROM item_events WHERE type = 'recovered' AND item_id = $1 AND actor_kind = 'person' AND actor_user_id = $2`, device, w.owner); n != 1 {
		t.Fatalf("%d recovered events", n)
	}
	if again := w.recover(t, device); !again.Already || again.Place != store.PlaceWaiting || again.CanResume {
		t.Fatalf("a retried recovery: %+v", again)
	}

	// Nothing but a place lets it sync: not a stop and a start, whoever
	// stops it.
	if err := w.lift(device); !errors.Is(err, store.ErrCapacity) {
		t.Fatalf("a start = %v", err)
	}
	if p := w.pause(t, device, store.PauseActor{User: w.owner}); p.Changed || len(p.Notices) != 0 || p.Recorded {
		t.Fatalf("a stop told someone: %+v", p)
	}
	w.pause(t, device, store.PauseActor{Key: w.keyBy(t, &w.owner, device)})
	if err := w.devices.SetPaused(ctx, w.tenant.String(), device.String(), true); err != nil {
		t.Fatal(err)
	}
	if err := w.lift(device); !errors.Is(err, store.ErrCapacity) {
		t.Fatalf("a stop then a start = %v", err)
	}
	w.wantWaits(t, "three stops", device, seq+3, store.PlaceWaiting)

	// A place appears by itself; the pause does not end by itself.
	w.quarantine(t, live)
	w.wantWaits(t, "a place freed", device, seq+3, store.PlaceFree)
	if again := w.recover(t, device); !again.Already || again.Place != store.PlaceFree || !again.CanResume {
		t.Fatalf("a retried recovery with a place: %+v", again)
	}
	if err := w.lift(device); err != nil {
		t.Fatal(err)
	}
	if p := w.pauseRow(t, device); p.Paused || p.Cause != "" {
		t.Fatalf("after the start: %+v", p)
	}
	w.wantPlace(t, "after the start", device, "")
	// Its client did not run: it waits again, at the same place.
	if err := w.devices.RestorePause(ctx, w.tenant.String(), device.String(), store.PauseForNoPlace); err != nil {
		t.Fatal(err)
	}
	w.wantWaits(t, "a failed start", device, seq+4, store.PlaceFree)
	if err := w.lift(device); err != nil {
		t.Fatal(err)
	}
	// From now on it is as any other: a stop is a person's, and a full or
	// lowered plan stops none of its resumes.
	w.pause(t, device, store.PauseActor{User: w.owner})
	w.capacity(t, 0)
	if p := w.pauseRow(t, device); p.Cause != store.PauseByPerson || p.Kind != "person" {
		t.Fatalf("a stop once it left the wait: %+v", p)
	}
	w.wantPlace(t, "a person's pause over the plan", device, "")
	if err := w.lift(device); err != nil {
		t.Fatalf("a person's pause over the plan = %v", err)
	}
	if _, err := w.pool.Exec(ctx, `DELETE FROM whatsmeow_device WHERE jid = $1`, jid); err != nil {
		t.Fatal(err)
	}

	// With a free place, or no limit, a recovery is a person's pause.
	w.noLimit(t)
	for _, max := range []int{2, 0} {
		other := w.number(t, "Loja")
		w.quarantine(t, other)
		if max > 0 {
			w.capacity(t, max)
		}
		if r := w.recover(t, other); r.Place != "" {
			t.Fatalf("a recovery with a place (%d): %+v", max, r)
		}
		if p := w.pauseRow(t, other); p.Cause != store.PauseByPerson || p.Kind != "person" || p.User == nil || *p.User != w.owner {
			t.Fatalf("a recovery with a place (%d): %+v", max, p)
		}
		w.noLimit(t)
		if err := w.lift(other); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.devices.SetPaused(ctx, w.tenant.String(), uuid.NewString(), false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a number that is not here = %v", err)
	}
}

// TestPlacesInOrder: the numbers that sync go before the waiting ones, and of
// those the one recovered first; every way a place frees or goes shows at
// once, and nothing that syncs changes a column for it.
func TestPlacesInOrder(t *testing.T) {
	w := newDelWorld(t)
	ctx := context.Background()
	one, two := w.number(t, "Vendas"), w.number(t, "Suporte")
	a, b := w.number(t, "A"), w.number(t, "B")
	stopped := w.number(t, "Parado")
	w.pause(t, stopped, store.PauseActor{User: w.owner})
	w.quarantine(t, a)
	w.quarantine(t, b)
	w.capacity(t, 3)
	w.recover(t, a)
	w.recover(t, b)
	others := []uuid.UUID{one, two, stopped}
	const still = `SELECT string_agg(to_jsonb(d)::text, E'\n' ORDER BY id) FROM devices d WHERE id = ANY($1)`
	rows := func() string {
		t.Helper()
		var out string
		w.scoped(t, func(tx pgx.Tx) error { return tx.QueryRow(context.Background(), still, others).Scan(&out) })
		return out
	}
	before := rows()
	places := func(step, first, second string) {
		t.Helper()
		w.wantPlace(t, step, a, first)
		w.wantPlace(t, step, b, second)
		for _, x := range []struct {
			device uuid.UUID
			place  string
		}{{a, first}, {b, second}} {
			if err := w.lift(x.device); x.place == store.PlaceWaiting && !errors.Is(err, store.ErrCapacity) || x.place == store.PlaceFree && err != nil {
				t.Fatalf("%s: a start of a number with place %q = %v", step, x.place, err)
			}
			if x.place == store.PlaceFree {
				if err := w.devices.RestorePause(context.Background(), w.tenant.String(), x.device.String(), store.PauseForNoPlace); err != nil {
					t.Fatal(err)
				}
			}
		}
		if now := rows(); now != before {
			t.Fatalf("%s changed a number that does not wait:\n%s\nwas\n%s", step, now, before)
		}
	}
	const waiting, free = store.PlaceWaiting, store.PlaceFree
	places("two over", waiting, waiting)
	w.capacity(t, 4)
	places("the plan raised by one", free, waiting)
	w.capacity(t, 5)
	places("the plan raised by two", free, free)
	w.capacity(t, 1)
	places("the plan lowered under the numbers in use", waiting, waiting)
	w.noLimit(t)
	places("no limit", free, free)
	w.execOne(t, `INSERT INTO workspace_capacity (tenant_id) VALUES ($1)`, w.tenant)
	places("a limit of NULL", free, free)
	w.capacity(t, 3)

	// Numbers another app holds count in the same function, as Wappie Cloud's
	// licences do, and one that expires frees its place.
	w.exec(t, `CREATE TABLE elsewhere_places (tenant_id uuid NOT NULL, expires_at timestamptz NOT NULL)`)
	w.exec(t, `CREATE OR REPLACE FUNCTION workspace_device_usage(t uuid) RETURNS bigint LANGUAGE sql STABLE AS $$
		SELECT (SELECT count(*) FROM devices WHERE tenant_id=t) + (SELECT count(*) FROM elsewhere_places WHERE tenant_id=t AND expires_at>now()) $$`)
	w.exec(t, `INSERT INTO elsewhere_places VALUES ($1, now() + interval '1 hour')`, w.tenant)
	w.capacity(t, 4)
	places("a licence elsewhere", waiting, waiting)
	w.exec(t, `UPDATE elsewhere_places SET expires_at = now() - interval '1 second'`)
	places("the licence expired", free, waiting)
	w.capacity(t, 3)

	// A new number is refused while one waits. A deletion frees a place, and
	// its purge none: a deleted number took none.
	if _, err := w.devices.Create(ctx, w.tenant.String(), "novo", wa.ModePassive); err == nil {
		t.Fatal("a new number took the place of one that waits")
	}
	w.quarantine(t, one)
	others = []uuid.UUID{two, stopped}
	before = rows()
	places("a number deleted", free, waiting)
	if res, err := store.PurgeDevice(ctx, w.pool, w.tenant, one, nil, store.PurgeOptions{Now: true}); err != nil || !res.Final {
		t.Fatalf("the purge: %+v %v", res, err)
	}
	places("the deleted number purged", free, waiting)
	if _, err := w.devices.Create(ctx, w.tenant.String(), "novo", wa.ModePassive); err == nil {
		t.Fatal("a new number took the place that freed")
	}

	// The earlier one deleted and back again goes to the end.
	w.quarantine(t, a)
	w.wantPlace(t, "the earlier one deleted", b, free)
	if r := w.recover(t, a); r.Place != waiting {
		t.Fatalf("back again: %+v", r)
	}
	w.wantPlace(t, "back again", a, waiting)
	w.wantPlace(t, "back again", b, free)
	if err := w.lift(b); err != nil {
		t.Fatal(err)
	}
	if err := w.lift(a); !errors.Is(err, store.ErrCapacity) {
		t.Fatalf("the last place is taken: %v", err)
	}
}

// TestPlacesAreTakenOnce: at the same moment, two recoveries, a recovery and
// a link, or two resumes never both take the last place. Each round starts
// both acts behind the workspace's row, in either order.
func TestPlacesAreTakenOnce(t *testing.T) {
	w := newDelWorld(t)
	ctx := context.Background()
	// race runs both behind the workspace's row, first in the queue first.
	race := func(first, second func() error) (error, error) {
		t.Helper()
		blocker, pid := w.blockWorkspace(t)
		var errs [2]error
		var wg sync.WaitGroup
		wg.Go(func() { errs[0] = first() })
		waitBlocked(t, w, pid, 1)
		wg.Go(func() { errs[1] = second() })
		waitBlocked(t, w, pid, 2)
		if err := blocker.Rollback(context.Background()); err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		return errs[0], errs[1]
	}
	recovers := func(device uuid.UUID) func() error {
		return func() error { _, err := w.devices.Recover(ctx, w.tenant, w.owner, device); return err }
	}
	w.number(t, "Vendas")

	a, b := w.number(t, "A"), w.number(t, "B")
	w.quarantine(t, a)
	w.quarantine(t, b)
	w.capacity(t, 2)
	if one, two := race(recovers(a), recovers(b)); one != nil || two != nil {
		t.Fatalf("two recoveries: %v, %v", one, two)
	}
	got := map[string]bool{w.pauseRow(t, a).Cause: true, w.pauseRow(t, b).Cause: true}
	if !got[store.PauseByPerson] || !got[store.PauseForNoPlace] {
		t.Fatalf("two recoveries for one place: %v", got)
	}

	link := func() error {
		_, err := w.devices.Create(ctx, w.tenant.String(), "novo", wa.ModePassive)
		return err
	}
	for _, linkFirst := range []bool{true, false} {
		w.quarantine(t, a)
		w.quarantine(t, b)
		numbers := w.count(t, `SELECT count(*) FROM devices WHERE deleted_at IS NULL`)
		w.capacity(t, numbers+1)
		var linked error
		if linkFirst {
			linked, _ = race(link, recovers(a))
		} else {
			_, linked = race(recovers(a), link)
		}
		// Whichever the database let go first, one of the two has the place.
		if waits := w.pauseRow(t, a).Cause == store.PauseForNoPlace; waits != (linked == nil) {
			t.Fatalf("a recovery and a link for one place (link first %v): the number waits %v, the link %v", linkFirst, waits, linked)
		}
		w.recover(t, b)
	}

	// Both wait, one place: only the earlier one runs, in either order.
	for _, earlierFirst := range []bool{true, false} {
		w.quarantine(t, a)
		w.quarantine(t, b)
		numbers := w.count(t, `SELECT count(*) FROM devices WHERE deleted_at IS NULL`)
		w.capacity(t, numbers)
		w.recover(t, a)
		w.recover(t, b)
		w.capacity(t, numbers+1)
		var ea, eb error
		if earlierFirst {
			ea, eb = race(func() error { return w.lift(a) }, func() error { return w.lift(b) })
		} else {
			eb, ea = race(func() error { return w.lift(b) }, func() error { return w.lift(a) })
		}
		if ea != nil || !errors.Is(eb, store.ErrCapacity) || w.pauseRow(t, a).Paused || !w.pauseRow(t, b).Paused {
			t.Fatalf("two resumes for one place: the earlier %v, the later %v", ea, eb)
		}
	}
}

// TestPlacesLockOrder: a resume of a waiting number takes the workspace's row
// before the number's, and any other resume never waits for the workspace's.
func TestPlacesLockOrder(t *testing.T) {
	w := newDelWorld(t)
	ctx := context.Background()
	other, device := w.number(t, "Vendas"), w.number(t, "Suporte")
	w.recovers(t, device, 1)
	w.pause(t, other, store.PauseActor{User: w.owner})
	blocker, pid := w.blockWorkspace(t)
	lifted := make(chan error, 1)
	go func() { lifted <- w.lift(device) }()
	waitBlocked(t, w, pid, 1)
	if _, err := blocker.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, w.tenant.String()); err != nil {
		t.Fatal(err)
	}
	// The number's row is free while the resume waits.
	if _, err := blocker.Exec(ctx, `SELECT 1 FROM devices WHERE id = $1 FOR UPDATE NOWAIT`, device); err != nil {
		t.Fatalf("the number's row is held before the workspace's: %v", err)
	}
	quick, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := w.devices.SetPaused(quick, w.tenant.String(), other.String(), false); err != nil {
		t.Fatalf("a person's pause waits for the workspace: %v", err)
	}
	if err := blocker.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-lifted; !errors.Is(err, store.ErrCapacity) {
		t.Fatalf("the resume that waited = %v", err)
	}
}

// TestConsoleNoPlace is the wait by the console's commands, with what the
// numbers section reads of the number and of the workspace at each step.
func TestConsoleNoPlace(t *testing.T) {
	w := newActWorld(t)
	ctx := context.Background()
	user, sub := w.actor(t, "admin", "admin")
	live, device := w.number(t, "Vendas"), w.number(t, "Suporte")
	w.recovers(t, device, 1)
	seq := w.pauseRow(t, device).Seq
	section := func(step string, noPlace, canLink bool) {
		t.Helper()
		n := w.numbers(ctx, t, w.c)
		it, ok := itemOf(n, device)
		if !ok || it.PauseCause != store.PauseForNoPlace || it.PausedByKind != kc.ActorApp || it.PausedBySub != nil || it.PausedAt == nil ||
			it.NoPlace != noPlace || n.CanLink != canLink || n.StoragePaused {
			t.Fatalf("%s: the section reads %+v, can_link %v", step, it, n.CanLink)
		}
		if o, ok := itemOf(n, live); ok && o.NoPlace {
			t.Fatalf("%s: a number that does not wait has no place", step)
		}
	}
	resume := func() (store.ContractAct, store.Device, error) {
		return w.c.RunSyncResume(context.Background(), w.command(t, kc.OpItemSyncResume, user, sub), device)
	}
	// Logged out or banned says more than the want of a place.
	w.execOne(t, `UPDATE devices SET status = 'logged_out' WHERE id = $1`, device)
	act, _, err := resume()
	refusedWith(t, "a resume, logged out", act, err, kc.CodeStateChanged)
	w.execOne(t, `UPDATE devices SET status = 'offline' WHERE id = $1`, device)

	act, _, err = resume()
	refusedWith(t, "a resume with no place", act, err, kc.CodeCapacityReached)
	act, paused, err := w.c.RunSyncStop(ctx, w.command(t, kc.OpItemSyncStop, user, sub), device)
	ranAct(t, "a stop", act, err)
	if paused.Changed || len(paused.Notices) != 0 {
		t.Fatalf("the stop told someone: %+v", paused)
	}
	w.wantWaits(t, "the stop", device, seq+1, store.PlaceWaiting)
	act, _, err = resume()
	refusedWith(t, "a stop then a resume", act, err, kc.CodeCapacityReached)
	section("no place", true, false)

	w.capacity(t, 2)
	section("a place", false, false)
	act, dev, err := resume()
	ranAct(t, "a resume with a place", act, err)
	if dev.Paused || w.pauseRow(t, device).Paused {
		t.Fatalf("the resume left the pause: %+v", dev)
	}
	w.capacity(t, 3)
	if n := w.numbers(ctx, t, w.c); !n.CanLink {
		t.Fatal("a third place, and no number may be linked")
	}
}

// TestSnapshotNoPlace: a number that waits is sent as by_person, whether there
// is a place now or not, before quota and after what comes before it.
func TestSnapshotNoPlace(t *testing.T) {
	w := newDelWorld(t)
	ctx := context.Background()
	c := store.NewContract(w.pool)
	device := w.number(t, "Suporte")
	w.recovers(t, device, 0)
	for _, max := range []int{0, 1} {
		w.capacity(t, max)
		for _, x := range []struct{ what, tenant, status, reason string }{
			{"it waits", `status = 'active'`, "offline", store.SnapshotByPerson},
			{"over its storage", `storage_paused_at = now()`, "offline", store.SnapshotByPerson},
			{"over its storage, suspended", `status = 'suspended'`, "offline", store.SnapshotError},
			{"logged out", `status = 'active'`, "logged_out", store.SnapshotNeedsReauth},
			{"banned", `storage_paused_at = NULL`, "banned", store.SnapshotError},
		} {
			w.exec(t, `UPDATE tenants SET `+x.tenant+` WHERE id = $1`, w.tenant)
			w.execOne(t, `UPDATE devices SET status = $2 WHERE id = $1`, device, x.status)
			s, err := c.Snapshot(ctx, w.tenant)
			if err != nil || len(s.Items) != 1 {
				t.Fatalf("%s: %+v %v", x.what, s, err)
			}
			if it := s.Items[0]; it.State != store.SnapshotSyncPaused || it.Reason != x.reason {
				t.Errorf("%s, plan %d: %s/%s, want %s", x.what, max, it.State, it.Reason, x.reason)
			}
		}
	}
}

// TestRelinkNoPlace: a waiting number is not linked again while there is no
// place for it, at each look the relink takes, and its attach writes nothing;
// with a place the attach ends the wait.
func TestRelinkNoPlace(t *testing.T) {
	w := newDelWorld(t)
	ctx := context.Background()
	sessionStore(t, w.pool)
	device, id := w.loggedOutNumber(t, "Loja", "155501000701", "100000000000701")
	w.recovers(t, device, 0)
	row := func(want bool) {
		t.Helper()
		if r, err := w.devices.RelinkRow(ctx, w.tenant, device); err != nil || r.Status != wa.StatusLoggedOut || r.NoPlace != want {
			t.Fatalf("the relink's row: %+v %v, want NoPlace %v", r, err, want)
		}
	}
	row(true)
	seen, linked := w.seen(t, device), newLink(id)
	w.putSession(t, linked.PN.String())
	looks := func(want error) {
		t.Helper()
		for what, err := range map[string]error{
			"RelinkState":      w.devices.RelinkState(ctx, w.tenant, device, seen),
			"RelinkRecheck":    w.devices.RelinkRecheck(ctx, w.tenant, device, seen, id),
			"RelinkStartCheck": w.devices.RelinkStartCheck(ctx, w.tenant, device, seen, id),
		} {
			if !errors.Is(err, want) {
				t.Errorf("%s = %v, want %v", what, err, want)
			}
		}
	}
	looks(store.ErrCapacity)
	before := w.pauseRow(t, device)
	if _, err := w.devices.AttachRelink(ctx, w.tenant, device, seen, linked); !errors.Is(err, store.ErrCapacity) {
		t.Fatalf("an attach with no place = %v", err)
	}
	if d, err := w.devices.Get(ctx, w.tenant.String(), device.String()); err != nil || d.Identity.PN != id.PN || w.pauseRow(t, device) != before {
		t.Fatalf("a refused attach wrote: %+v %v", d, err)
	}
	// Its other causes go first.
	stale := seen
	stale.PauseSeq--
	if err := w.devices.RelinkState(ctx, w.tenant, device, stale); !errors.Is(err, store.ErrRelinkStateChanged) {
		t.Fatalf("paused since = %v", err)
	}

	w.capacity(t, 1)
	row(false)
	looks(nil)
	a, err := w.devices.AttachRelink(ctx, w.tenant, device, seen, linked)
	if err != nil || !a.ResumedPause {
		t.Fatalf("an attach with a place: %+v %v", a, err)
	}
	if r := w.pauseRow(t, device); r.Paused || r.Cause != "" {
		t.Fatalf("after the attach: %+v", r)
	}

	// Any other logged-out number keeps its place over a lowered plan.
	other, otherID := w.loggedOutNumberOver(t)
	w.capacity(t, 0)
	otherLink := newLink(otherID)
	w.putSession(t, otherLink.PN.String())
	if _, err := w.devices.AttachRelink(ctx, w.tenant, other, w.seen(t, other), otherLink); err != nil {
		t.Fatalf("a relink of a number that does not wait, over the plan = %v", err)
	}
}

// loggedOutNumberOver is a second logged-out number, with no limit.
func (w *delWorld) loggedOutNumberOver(t *testing.T) (uuid.UUID, wa.Identity) {
	t.Helper()
	w.noLimit(t)
	return w.loggedOutNumber(t, "Loja 2", "155501000702", "100000000000702")
}

// TestAttachesForOnePlace: two waiting numbers scanned at once, one place:
// the earlier one is linked, whichever the database lets go first.
func TestAttachesForOnePlace(t *testing.T) {
	w := newDelWorld(t)
	ctx := context.Background()
	sessionStore(t, w.pool)
	a, idA := w.loggedOutNumber(t, "A", "155501000711", "100000000000711")
	b, idB := w.loggedOutNumber(t, "B", "155501000712", "100000000000712")
	w.quarantine(t, a)
	w.quarantine(t, b)
	w.capacity(t, 0)
	w.recover(t, a)
	w.recover(t, b)
	w.capacity(t, 1)
	linkA, linkB := newLink(idA), newLink(idB)
	w.putSession(t, linkA.PN.String())
	w.putSession(t, linkB.PN.String())
	seenA, seenB := w.seen(t, a), w.seen(t, b)
	blocker, pid := w.blockWorkspace(t)
	var ea, eb error
	var wg sync.WaitGroup
	wg.Go(func() { _, eb = w.devices.AttachRelink(ctx, w.tenant, b, seenB, linkB) })
	waitBlocked(t, w, pid, 1)
	wg.Go(func() { _, ea = w.devices.AttachRelink(ctx, w.tenant, a, seenA, linkA) })
	waitBlocked(t, w, pid, 2)
	if err := blocker.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if ea != nil || !errors.Is(eb, store.ErrCapacity) {
		t.Fatalf("the earlier %v, the later %v", ea, eb)
	}
}

// TestMoveOfAWaitingNumber: a move that fails leaves the number waiting; one
// that ends leaves it a move's pause in Personal, where it has a place, and
// it is resumed there. With Personal full it is refused.
func TestMoveOfAWaitingNumber(t *testing.T) {
	w := newTransferWorld(t)
	ctx := context.Background()
	limit := func(tenant uuid.UUID, max int) {
		t.Helper()
		inTenantTx(ctx, t, w.pool, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO workspace_capacity(tenant_id,max_devices) VALUES ($1,$2)
				ON CONFLICT (tenant_id) DO UPDATE SET max_devices=excluded.max_devices`, tenant, max)
			return err
		})
	}
	if _, err := w.devices.Quarantine(ctx, w.tenant, w.owner, w.device, nil); err != nil {
		t.Fatal(err)
	}
	limit(w.tenant, 0)
	if r, err := w.devices.Recover(ctx, w.tenant, w.owner, w.device); err != nil || r.Place != store.PlaceWaiting {
		t.Fatalf("the recovery: %+v %v", r, err)
	}
	waits := func(step string) {
		t.Helper()
		if d, err := w.devices.Get(ctx, w.tenant.String(), w.device.String()); err != nil || d.PauseCause != store.PauseForNoPlace || d.Place != store.PlaceWaiting {
			t.Fatalf("%s: %+v %v", step, d, err)
		}
	}
	p, err := w.devices.PauseForMove(ctx, w.tenant, w.device)
	if err != nil || p.Changed {
		t.Fatalf("the move's pause: %+v %v", p, err)
	}
	limit(w.personal, 0)
	var denied *store.TransferDenied
	if _, err := w.devices.TransferPersonal(ctx, w.tenant, w.owner, w.device, w.personal); !errors.As(err, &denied) {
		t.Fatalf("a move into a full Personal = %v", err)
	}
	if undone, err := w.devices.UndoMovePause(ctx, w.tenant, w.device, p); err != nil || undone {
		t.Fatalf("the undo of a failed move: %v %v", undone, err)
	}
	waits("a failed move")

	limit(w.personal, 1)
	if _, err := w.devices.TransferPersonal(ctx, w.tenant, w.owner, w.device, w.personal); err != nil {
		t.Fatal(err)
	}
	if d, err := w.devices.Get(ctx, w.personal.String(), w.device.String()); err != nil || !d.Paused || d.PauseCause != store.PauseForMove || d.Place != "" {
		t.Fatalf("the moved number: %+v %v", d, err)
	}
	if err := w.devices.SetPaused(ctx, w.personal.String(), w.device.String(), false); err != nil {
		t.Fatalf("a resume in Personal = %v", err)
	}
}

// TestMoveUndoAfterARecovery: a number deleted and recovered while its move
// ran is paused as the recovery left it, and the failed move's undo leaves
// that pause: the count of pauses is still the move's.
func TestMoveUndoAfterARecovery(t *testing.T) {
	w := newDelWorld(t)
	ctx := context.Background()
	w.number(t, "Vendas")
	device := w.number(t, "Suporte")
	for _, c := range []struct {
		name  string
		max   int
		cause string
	}{
		{"a full plan", 1, store.PauseForNoPlace},
		{"a free place", 2, store.PauseByPerson},
	} {
		p, err := w.devices.PauseForMove(ctx, w.tenant, device)
		if err != nil || !p.Changed {
			t.Fatalf("%s: the move's pause: %+v %v", c.name, p, err)
		}
		w.recovers(t, device, c.max)
		if undone, err := w.devices.UndoMovePause(ctx, w.tenant, device, p); err != nil || undone {
			t.Errorf("%s: the undo after a recovery: %v %v", c.name, undone, err)
		}
		if r := w.pauseRow(t, device); !r.Paused || r.Cause != c.cause || r.Seq != p.Seq {
			t.Errorf("%s: after the undo: %+v, want the pause %q at %d", c.name, r, c.cause, p.Seq)
		}
		w.capacity(t, 2)
		if err := w.lift(device); err != nil {
			t.Fatal(err)
		}
	}
}

// TestPlacesDoNotDeadlock: the acts that lock the workspace and its numbers,
// all at once, on one workspace.
func TestPlacesDoNotDeadlock(t *testing.T) {
	w := newActWorld(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	user, sub := w.actor(t, "admin", "admin")
	a, b, c := w.number(t, "A"), w.number(t, "B"), w.number(t, "C")
	w.capacity(t, 1)
	tenant := w.tenant.String()
	gone := uuid.New()
	runs := make([]store.ContractRun, 0, 24)
	for range cap(runs) {
		runs = append(runs, w.command(t, kc.OpItemSyncResume, user, sub))
	}
	var mu sync.Mutex
	next := func() (store.ContractRun, bool) {
		mu.Lock()
		defer mu.Unlock()
		if len(runs) == 0 {
			return store.ContractRun{}, false
		}
		run := runs[0]
		runs = runs[1:]
		return run, true
	}
	numbers := []uuid.UUID{a, b, c}
	acts := map[string]func(uuid.UUID) error{
		"a deletion": func(d uuid.UUID) error { _, err := w.devices.Quarantine(ctx, w.tenant, w.owner, d, nil); return err },
		"a recovery": func(d uuid.UUID) error { _, err := w.devices.Recover(ctx, w.tenant, w.owner, d); return err },
		"a closing's end": func(d uuid.UUID) error {
			_, err := store.TakeBackForTest(ctx, w.pool, w.tenant, d, gone)
			return err
		},
		"a resume":       func(d uuid.UUID) error { return w.devices.SetPaused(ctx, tenant, d.String(), false) },
		"a failed start": func(d uuid.UUID) error { return w.devices.RestorePause(ctx, tenant, d.String(), store.PauseForNoPlace) },
		"a stop": func(d uuid.UUID) error {
			_, err := w.devices.Pause(ctx, w.tenant, d, store.PauseActor{User: w.owner})
			return err
		},
		"the console's resume": func(d uuid.UUID) error {
			run, ok := next()
			if !ok {
				return nil
			}
			_, _, err := w.c.RunSyncResume(ctx, run, d)
			return err
		},
		"a move": func(d uuid.UUID) error {
			p, err := w.devices.PauseForMove(ctx, w.tenant, d)
			if err != nil {
				return err
			}
			_, _ = w.devices.TransferPersonal(ctx, w.tenant, w.owner, d, w.tenant)
			_, err = w.devices.UndoMovePause(ctx, w.tenant, d, p)
			return err
		},
	}
	expected := []error{store.ErrCapacity, store.ErrNotFound, store.ErrDeviceBusy}
	var wg sync.WaitGroup
	for name, act := range acts {
		wg.Go(func() {
			for i := range 24 {
				err := act(numbers[i%len(numbers)])
				ok := err == nil
				for _, e := range expected {
					ok = ok || errors.Is(err, e)
				}
				if !ok {
					t.Errorf("%s: %v (%s)", name, err, sqlState(err))
				}
			}
		})
	}
	wg.Wait()
	// Whatever the order, the count holds: no more numbers run than the plan
	// and the closing's give-backs let.
	if err := pg.InTenantTx(ctx, w.pool, tenant, func(tx pgx.Tx) error {
		var odd int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM devices WHERE (pause_cause IS NOT NULL) <> paused`).Scan(&odd); err != nil {
			return err
		}
		if odd != 0 {
			t.Errorf("%d numbers with a cause and no pause", odd)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

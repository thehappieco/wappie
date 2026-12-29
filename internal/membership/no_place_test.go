package membership

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"
	"github.com/thehappieco/kit/contract/contracttest"
	"go.mau.fi/whatsmeow/types"

	"whatserver2/internal/membership/membershiptest"
	"whatserver2/internal/relink"
	"whatserver2/internal/store"
)

// How the platform tells a recovered number that waits for a place
// (docs/contract.md, "A number that waits for a place"), over every pause
// cause, status, identity and key held, live and deleted, as the snapshot and
// the numbers section read them from the database.
//
// Case 1, the session left: the snapshot's sync_paused by_person with the
// row's can_resume false and read_only false. Only a waiting number gives it.
//
// Case 2, logged out: needs_reauth, paused by the app, not resumable and not
// to be linked, in a full team. Other numbers give it too. The set is pinned
// here, so a word for it in the kit is noticed.
func TestWaitingNumberOnTheContract(t *testing.T) {
	w := newSnapshotWorld(t)
	ctx := context.Background()
	w.inWorkspace(t, w.team, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE devices SET pn = NULL WHERE id = $1`, w.device)
		return err
	})

	type number struct {
		cause, status, identity string
		held, deleted           bool
	}
	causes := []string{"", store.PauseByPerson, store.PauseForMove, store.PauseForDeletion, store.PauseForNoReader, store.PauseForNoPlace}
	// Every cause the database knows is here.
	var check string
	if err := w.pool.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint
		WHERE conname = 'devices_pause_cause_check' AND connamespace = current_schema()::regnamespace`).Scan(&check); err != nil {
		t.Fatal(err)
	}
	var known int
	if err := w.pool.QueryRow(ctx, `SELECT count(*) FROM regexp_matches($1, '''[a-z_]+''', 'g')`, check).Scan(&known); err != nil || known != len(causes)-1 {
		t.Fatalf("the causes of %s: %d %v, want these %q", check, known, err, causes[1:])
	}
	numbers := map[uuid.UUID]number{}
	w.inWorkspace(t, w.team, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.device_quarantine', 'on', true)`); err != nil {
			return err
		}
		n := 0
		for _, cause := range causes {
			for _, status := range []string{"new", "pairing", "online", "offline", "logged_out", "banned"} {
				for _, identity := range []string{"none", "phone", "both"} {
					for _, held := range []bool{false, true} {
						for _, deleted := range []bool{false, true} {
							// A deleted number is always paused.
							if deleted && (cause == "" || identity == "none" || !held) {
								continue
							}
							n++
							var pn, lid *string
							if identity != "none" {
								pn = new(fmt.Sprintf("15550109%04d@s.whatsapp.net", n))
							}
							if identity == "both" {
								lid = new(fmt.Sprintf("10000000009%04d@lid", n))
							}
							var id uuid.UUID
							if err := tx.QueryRow(ctx, `INSERT INTO devices (tenant_id, label, pn, lid, last_connected_at, current_epoch)
								VALUES ($1, 'Loja', $2, $3, now(), 1) RETURNING id`, w.team, pn, lid).Scan(&id); err != nil {
								return err
							}
							if held {
								if _, err := tx.Exec(ctx, `INSERT INTO device_archive_keys (tenant_id, device_id, epoch, public_key)
									VALUES ($1, $2, 1, decode(repeat('ab', 32), 'hex'))`, w.team, id); err != nil {
									return err
								}
								if err := readsTx(ctx, tx, w.team, id, w.owner); err != nil {
									return err
								}
							}
							if _, err := tx.Exec(ctx, `UPDATE devices SET status = $2, paused = $3 <> '', pause_cause = nullif($3, ''),
								deleted_at = CASE WHEN $4 THEN clock_timestamp() END, purge_after = CASE WHEN $4 THEN clock_timestamp() + interval '1 day' END
								WHERE id = $1`, id, status, cause, deleted); err != nil {
								return err
							}
							numbers[id] = number{cause, status, identity, held, deleted}
						}
					}
				}
			}
		}
		return nil
	})
	live := 0
	for _, n := range numbers {
		if !n.deleted {
			live++
		}
	}
	live++ // the registration of newSnapshotWorld

	limit := func(max *int) {
		t.Helper()
		w.inWorkspace(t, w.team, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `INSERT INTO workspace_capacity (tenant_id, max_devices) VALUES ($1, $2)
				ON CONFLICT (tenant_id) DO UPDATE SET max_devices = excluded.max_devices`, w.team, max)
			return err
		})
	}
	lookAlikes := map[string]bool{}
	for _, at := range []struct {
		name string
		max  *int
		// full: no new number may be linked. waits: the waiting numbers have
		// no place.
		full, waits, storage, suspended bool
	}{
		{"over the plan", new(0), true, true, false, false},
		{"exactly at the plan", new(live), true, false, false, false},
		{"no limit", nil, false, false, false, false},
		{"over the plan and the storage", new(0), true, true, true, false},
		{"over the plan, suspended", new(0), true, true, false, true},
	} {
		limit(at.max)
		w.exec(ctx, t, `UPDATE tenants SET storage_paused_at = CASE WHEN $2 THEN clock_timestamp() END,
			status = CASE WHEN $3 THEN 'suspended' ELSE 'active' END WHERE id = $1`, w.team, at.storage, at.suspended)
		snap, err := w.contract.Snapshot(ctx, w.team)
		if err != nil {
			t.Fatal(err)
		}
		items := map[uuid.UUID]store.ContractSnapshotItem{}
		for _, it := range snap.Items {
			items[it.ID] = it
		}
		doc, err := numbersDoc(w.numbersOf(t, w.team), store.SettingsOn, looks{})
		if err != nil {
			t.Fatal(err)
		}
		if err := doc.Validate(); err != nil {
			t.Fatalf("%s: %v", at.name, err)
		}
		section := rowsOf(t, doc)
		if section.CanLink != (!at.full && !at.storage && !at.suspended) || section.PlacesFree != nil {
			t.Fatalf("%s: can_link %v, places_free %v", at.name, section.CanLink, section.PlacesFree)
		}
		seen, ones, twos := 0, 0, 0
		for _, row := range section.Items {
			id := uuid.MustParse(row.ID)
			n, ok := numbers[id]
			it, sent := items[id]
			if !ok || !sent {
				t.Fatalf("%s: row %s in the section, in the snapshot %v", at.name, row.ID, sent)
			}
			seen++
			if n.deleted {
				if it.State != store.SnapshotDeleted {
					t.Errorf("%s, %+v: the snapshot says %s", at.name, n, it.State)
				}
				continue
			}
			byApp := row.PausedBy != nil && row.PausedBy.Kind == kc.ActorApp
			loggedOut, dead := n.status == "logged_out", n.status == "logged_out" || n.status == "banned"
			waits := n.cause == store.PauseForNoPlace && at.waits

			one := it.State == store.SnapshotSyncPaused && it.Reason == store.SnapshotByPerson && !row.CanResume && !row.ReadOnly
			if want := waits && !dead && n.identity != "none" && !at.suspended; one != want {
				t.Errorf("%s, %+v: case 1 is %v, want %v (%s/%s, %+v)", at.name, n, one, want, it.State, it.Reason, row)
			}
			if one {
				ones++
				if !byApp || row.CanRelink == nil || *row.CanRelink || row.Capture != "paused" {
					t.Errorf("%s, %+v: a waiting number's row %+v", at.name, n, row)
				}
			}

			two := it.State == store.SnapshotSyncPaused && it.Reason == store.SnapshotNeedsReauth && byApp && !row.CanResume &&
				row.CanRelink != nil && !*row.CanRelink && !section.CanLink && !section.StoragePaused
			// What stops the relink of a logged-out number that has a place,
			// or asks for none.
			other := n.identity != "both" || !n.held
			app := n.cause != "" && n.cause != store.PauseByPerson
			if want := loggedOut && app && at.full && !at.storage && (waits || other); two != want {
				t.Errorf("%s, %+v: case 2 is %v, want %v (%s/%s, %+v)", at.name, n, two, want, it.State, it.Reason, row)
			}
			if two {
				twos++
				if !waits {
					lookAlikes[n.cause] = true
				}
			}
		}
		if seen != len(numbers) {
			t.Fatalf("%s: %d rows of %d", at.name, seen, len(numbers))
		}
		if at.name == "over the plan" && (ones != 4*2*2 || twos == 0) {
			t.Fatalf("%s: %d of case 1 and %d of case 2", at.name, ones, twos)
		}
	}
	// A live number's pause for its deletion is none Wappie writes: a
	// recovery puts a person's or the want of a place over it.
	if got, want := slices.Sorted(maps.Keys(lookAlikes)), []string{store.PauseForDeletion, store.PauseForMove, store.PauseForNoPlace,
		store.PauseForNoReader}; !slices.Equal(got, want) {
		t.Errorf("logged-out numbers the platform cannot tell from a waiting one: paused for %q, want %q", got, want)
	}
}

// recoveredWithNoPlace deletes a number of the team and brings it back with
// the plan full.
func (w *world) recoveredWithNoPlace(t *testing.T, ws, owner, device uuid.UUID, max int) {
	t.Helper()
	ctx := context.Background()
	devices := store.NewDevices(w.pool)
	if _, err := devices.Quarantine(ctx, ws, owner, device, []uuid.UUID{owner}); err != nil {
		t.Fatal(err)
	}
	w.limit(t, ws, max)
	if r, err := devices.Recover(ctx, ws, owner, device); err != nil || r.Place != store.PlaceWaiting {
		t.Fatalf("the recovery: %+v %v", r, err)
	}
}

func (w *world) limit(t *testing.T, ws uuid.UUID, max int) {
	t.Helper()
	w.inWorkspace(t, ws, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO workspace_capacity (tenant_id, max_devices) VALUES ($1, $2)
			ON CONFLICT (tenant_id) DO UPDATE SET max_devices = excluded.max_devices`, ws, max)
		return err
	})
}

// TestWaitingNumberRelinksOncePlaced: can_relink says no while the number
// waits, a relink issued all the same is capacity_reached before any QR, a
// place freed is sent at once, and a plan lowered while it pairs ends the
// pairing capacity_reached.
func TestWaitingNumberRelinksOncePlaced(t *testing.T) {
	w := newEventWorld(t)
	logs := &membershiptest.Logs{}
	w.settingsOn(t, store.SettingsOn)
	rig := w.relinkRig(t, logs)
	run(t, w.settingsLeader(w.members, logs, rig.cfg))
	device, ident := w.loggedOut(t, w.team, "Loja", 95, w.owner)
	w.canRelinkSent(t, w.team, device, true)
	w.recoveredWithNoPlace(t, w.team, w.owner, device, 0)
	w.canRelinkSent(t, w.team, device, false)
	id := w.issueRelink(t, w.team, device, w.sub)
	w.resultKept(t, id, kc.OutcomeRefused, kc.CodeCapacityReached)
	if n := w.fake.Count(contracttest.CallPairing); n != 0 {
		t.Fatalf("%d QRs sent for a number with no place", n)
	}

	w.limit(t, w.team, 50)
	w.canRelinkSent(t, w.team, device, true)
	id = w.issueRelink(t, w.team, device, w.sub)
	sp := rig.p.next(t)
	w.resultKept(t, id, kc.OutcomeInProgress, "")
	w.limit(t, w.team, 0)
	linked := newLink(ident)
	w.sessionFor(t, linked)
	if err := sp.scan(linked); err == nil {
		t.Fatal("a scan took a place that is not there")
	}
	w.resultKept(t, id, kc.OutcomeRefused, kc.CodeCapacityReached)
	if relink.CodeCapacityReached != kc.CodeCapacityReached {
		t.Fatal("the relink's code is not the kit's")
	}
}

// TestCapacityReachedIsTheKits: the kit takes the code from the two commands
// that answer it, so Wappie posts it.
func TestCapacityReachedIsTheKits(t *testing.T) {
	seq := int64(7)
	for _, kind := range []string{kc.OpItemSyncResume, kc.OpItemRelink} {
		if _, why := resultOf(store.ContractResult{ID: uuid.New(), Kind: kind, Outcome: kc.OutcomeRefused, Code: kc.CodeCapacityReached,
			StateSeq: &seq, At: time.Now()}); why != "" {
			t.Errorf("%s: %s", kind, why)
		}
	}
}

// TestLookAgreesWithCanRelink: what a number's detail says of its relink
// (relink.Service.Look) is what the section's can_relink says, over every
// status, identity, key and pause cause, a twin, a number that pairs, one the
// process holds, a move that runs and a half the map fills.
func TestLookAgreesWithCanRelink(t *testing.T) {
	w := newSnapshotWorld(t)
	p := newScriptPairer()
	book := &learningBook{}
	svc := &relink.Service{Devices: store.NewDevices(w.pool), Pairer: p, LIDs: book, Log: slog.New(slog.DiscardHandler)}
	n := 0
	number := func(status, identity, cause string, held bool) uuid.UUID {
		t.Helper()
		n++
		readers := []uuid.UUID{w.owner}
		if !held {
			readers = nil
		}
		id, _ := w.loggedOut(t, w.team, "Loja", n, readers...)
		w.inWorkspace(t, w.team, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `UPDATE devices SET status = $2, paused = $3 <> '', pause_cause = nullif($3, ''),
				lid = CASE WHEN $4 = 'both' THEN lid END, pn = CASE WHEN $4 <> 'none' THEN pn END WHERE id = $1`, id, status, cause, identity)
			return err
		})
		return id
	}
	for _, status := range []string{"online", "logged_out", "banned"} {
		for _, identity := range []string{"none", "phone", "both"} {
			for _, cause := range []string{"", store.PauseByPerson, store.PauseForNoReader, store.PauseForNoPlace} {
				for _, held := range []bool{false, true} {
					number(status, identity, cause, held)
				}
			}
		}
	}
	twin := number("logged_out", "both", "", true)
	w.inWorkspace(t, w.team, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO devices (tenant_id, label, pn, status) SELECT tenant_id, 'Loja', replace(pn, ':3@', ':7@'), 'offline' FROM devices WHERE id = $1`, twin)
		return err
	})
	p.since[number("logged_out", "both", "", true).String()] = time.Now()
	p.held[number("logged_out", "both", "", true).String()] = true

	codes := map[string]bool{}
	agree := func(name string) {
		t.Helper()
		read := w.numbersOf(t, w.team)
		fillIdentities(context.Background(), &read, book)
		yes := 0
		for _, item := range read.Items {
			row := numberRow(item, read.Items, p)
			r, err := svc.Look(context.Background(), w.team, item.ID)
			if err != nil {
				t.Fatal(err)
			}
			if (r == nil) != *row.CanRelink {
				t.Errorf("%s, %+v: can_relink %v, the look %+v", name, item, *row.CanRelink, r)
			}
			if r == nil {
				yes++
			} else {
				codes[r.Code] = true
			}
		}
		if want := name != "a move runs"; len(read.Items) < n || (yes > 0) != want {
			t.Fatalf("%s: %d of %d may be linked again", name, yes, len(read.Items))
		}
	}
	w.limit(t, w.team, 0)
	agree("no place")
	w.limit(t, w.team, 500)
	agree("a place for all")
	book.learn(types.JID{User: "100000000099999", Server: types.HiddenUserServer})
	agree("the map fills a half")
	release, err := svc.Devices.HoldMove(context.Background(), w.team, uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	agree("a move runs")
	want := []string{relink.CodeCapacityReached, relink.CodeItemBusy, relink.CodeNoReader, relink.CodeNumberHeld, relink.CodeReadOnly,
		relink.CodeStateChanged, relink.CodeWorkspaceBusy}
	if got := slices.Sorted(maps.Keys(codes)); !slices.Equal(got, want) {
		t.Errorf("the looks answered %q, want every one of %q", got, want)
	}
}

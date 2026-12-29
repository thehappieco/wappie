package relink_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mau.fi/whatsmeow/types"

	"whatserver2/internal/relink"
	wstore "whatserver2/internal/store"
	"whatserver2/internal/wa"
)

// Look gives the refusal Check would, for every code, and only reads: a hold
// stays, stale or not, nothing pairs and nothing is logged.
func TestLookIsCheckWithNoSideEffect(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	pairer := &fakePairer{since: map[string]time.Time{}, held: map[string]bool{}, stale: map[string]bool{}}
	var lines strings.Builder
	svc := &relink.Service{Devices: w.devices, Pairer: pairer, Log: slog.New(slog.NewTextHandler(&lines, nil))}
	// check is Check's code, with no line of its own in the log looked at.
	checker := &relink.Service{Devices: w.devices, Pairer: pairer, Log: slog.New(slog.DiscardHandler)}
	look := func(name string, device uuid.UUID, want string, wait time.Duration) {
		t.Helper()
		r, err := svc.Look(ctx, w.tenant, device)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, checked := checker.Check(ctx, w.tenant, device)
		if want == "" {
			if r != nil || checked != nil {
				t.Fatalf("%s: looked %+v, checked %v, want neither refused", name, r, checked)
			}
			return
		}
		if c := code(t, checked); r == nil || r.Code != want || c.Code != want {
			t.Fatalf("%s: looked %+v, checked %+v, want %s", name, r, c, want)
		}
		if r.RetryAfter > wait || r.RetryAfter <= wait-10*time.Second {
			t.Fatalf("%s: wait %s, want about %s", name, r.RetryAfter, wait)
		}
	}

	device := w.number(t, ownPN, ownLID)
	id := device.String()
	look("a number to link again", device, "", 0)
	pairer.since[id] = time.Now()
	look("a pairing here", device, relink.CodeItemBusy, wa.PairWindow)
	delete(pairer.since, id)
	release, err := w.devices.HoldMove(ctx, w.tenant, uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	look("a move running", device, relink.CodeWorkspaceBusy, wstore.MoveBusyRetry)
	release()
	w.status(t, device, wa.StatusOnline)
	look("online", device, relink.CodeStateChanged, 0)
	w.status(t, device, wa.StatusLoggedOut)

	half := w.number(t, "155501000902", "")
	look("half an identity", half, relink.CodeReadOnly, 0)
	svc.LIDs = phoneBook{lid: types.NewJID("100000000000902", types.HiddenUserServer)}
	checker.LIDs = svc.LIDs
	look("half an identity the map fills", half, "", 0)
	svc.LIDs, checker.LIDs = nil, nil

	alone := w.number(t, "155501000904", "100000000000904")
	w.exec(t, `DELETE FROM device_key_grants WHERE device_id = $1`, alone)
	look("nobody holds the key", alone, relink.CodeNoReader, 0)

	twin := w.number(t, "155501000903", "100000000000903")
	other, err := w.devices.Create(ctx, w.tenant.String(), "twin", wa.ModePassive)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.devices.SetIdentity(ctx, w.tenant.String(), other.ID, wa.Identity{PN: types.JID{User: "155501000903", Device: 5, Server: types.DefaultUserServer}}); err != nil {
		t.Fatal(err)
	}
	look("the account linked as another number", twin, relink.CodeNumberHeld, 0)

	waiting := w.number(t, "155501000905", "100000000000905")
	w.exec(t, `UPDATE devices SET paused = true, pause_cause = 'no_place' WHERE id = $1`, waiting)
	w.limit(t, 0)
	look("no place", waiting, relink.CodeCapacityReached, 0)
	w.limit(t, 50)
	look("a place for it", waiting, "", 0)

	if _, err := svc.Look(ctx, w.tenant, uuid.New()); !errors.Is(err, wstore.ErrNotFound) {
		t.Fatalf("no such number = %v", err)
	}

	// A hold reads as passing, stale or not, and stays: Check would release
	// the stale one and refuse the other.
	for _, stale := range []bool{false, true} {
		pairer.held[id], pairer.stale[id] = true, stale
		if r, err := svc.Look(ctx, w.tenant, device); r != nil || err != nil {
			t.Fatalf("a hold, stale %v = %+v, %v", stale, r, err)
		}
		if !pairer.held[id] {
			t.Fatalf("a look released a hold, stale %v", stale)
		}
	}
	if len(pairer.started) != 0 {
		t.Fatal("a look started a pairing")
	}
	if lines.Len() != 0 {
		t.Fatalf("a look wrote to the log: %s", lines.String())
	}
}

// LookBack judges a deleted number on the facts it is given, whatsmeow's map
// filling a missing half as for a live one, and asks for a place last.
func TestLookBack(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	svc := &relink.Service{Devices: w.devices, Pairer: &fakePairer{}, Log: slog.New(slog.DiscardHandler)}
	pn := types.JID{User: ownPN, Device: 3, Server: types.DefaultUserServer}
	half := wstore.RelinkFacts{Identity: wa.Identity{PN: pn}, Epoch: 1, KeyHeld: true}
	look := func(name string, n wstore.RelinkFacts, noPlace bool, want string) {
		t.Helper()
		r, err := svc.LookBack(ctx, w.tenant, uuid.New(), n, noPlace)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := ""
		if r != nil {
			got = r.Code
		}
		if got != want {
			t.Fatalf("%s: %q, want %q", name, got, want)
		}
	}
	look("half an identity", half, true, relink.CodeReadOnly)
	svc.LIDs = phoneBook{lid: types.NewJID(ownLID, types.HiddenUserServer)}
	look("a half the map fills", half, false, "")
	look("no place", half, true, relink.CodeCapacityReached)
	half.KeyHeld = false
	look("nobody holds the key", half, true, relink.CodeNoReader)
}

package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/store"
)

// The janitor and the operator's commands on the deleted numbers of a
// closing account (store's closing_gate.go).

// A number of a closing not approved outlives its date: the janitor leaves
// it, and so does every form of the command, which says why.
func TestPurgesWaitForTheClosing(t *testing.T) {
	w := newPurgeWorld(t)
	ctx := context.Background()
	home, owner := w.workspace(t, "home")
	device, _ := w.number(t, home)
	w.deleteNumber(t, home, owner, device, "-3 hours")
	execSQL(t, w.pool, `INSERT INTO contract_closings (sub, user_id, personal_workspace) VALUES (gen_random_uuid(), $1, $2)`, owner, home)

	w.app.maintainOnce(ctx, 30*24*time.Hour, &bucket{})
	if lines := w.log.find(slog.LevelInfo, "wait for the closing of their account"); len(lines) != 1 || lines[0].attrs["numbers"] != "1" {
		t.Fatalf("the janitor said %+v", lines)
	}
	var out bytes.Buffer
	if err := purgeDeleted(ctx, w.app, &bucket{}, "", "", false, &out); err != nil || !strings.Contains(out.String(), "wait for the closing of their account; skipped") {
		t.Fatalf("purge-deleted: %v\n%s", err, out.String())
	}
	for _, now := range []bool{false, true} {
		if err := purgeDeleted(ctx, w.app, &bucket{}, "", device.String(), now, &out); err == nil || !strings.Contains(err.Error(), "waits for the closing") {
			t.Fatalf("purge-deleted of the number, now %v: %v", now, err)
		}
	}
	list := func() string {
		t.Helper()
		var listed bytes.Buffer
		if err := listDeleted(ctx, w.app, "", &listed); err != nil {
			t.Fatal(err)
		}
		return listedRow(listed.String(), device)
	}
	if row := list(); !strings.Contains(row, "waits for the closing's approval") {
		t.Fatalf("list-deleted: %s", row)
	}
	execSQL(t, w.pool, `ALTER TABLE devices DISABLE ROW LEVEL SECURITY`)
	execSQL(t, w.pool, `UPDATE devices SET purge_after = $1 WHERE deleted_at IS NOT NULL`, store.ClosingHoldDate)
	execSQL(t, w.pool, `ALTER TABLE devices ENABLE ROW LEVEL SECURITY; ALTER TABLE devices FORCE ROW LEVEL SECURITY`)
	if row := list(); !strings.Contains(row, " held ") || strings.Contains(row, "2999-01-01") {
		t.Fatalf("list-deleted at the hold date: %s", row)
	}
	if !w.exists(t, home, device) {
		t.Fatal("the number went")
	}
}

// A closing's number that a restore left held in a team: -now says that the
// phone is logged out first, and the next pass does it and purges the number.
func TestNowLogsAHeldNumberOutFirst(t *testing.T) {
	unlinker := &fakeSessionUnlinker{}
	w := newJanitorWorld(t, unlinker)
	unlinker.pool = w.pool
	ctx := context.Background()
	device, _ := w.deleted(t, 7)
	execSQL(t, w.pool, `ALTER TABLE devices DISABLE ROW LEVEL SECURITY`)
	execSQL(t, w.pool, `UPDATE devices SET purge_after = $1, deleted_by = NULL WHERE deleted_at IS NOT NULL`, store.ClosingHoldDate)
	execSQL(t, w.pool, `ALTER TABLE devices ENABLE ROW LEVEL SECURITY; ALTER TABLE devices FORCE ROW LEVEL SECURITY`)
	w.app.storage = store.NewStorage(w.pool)
	w.app.maintainOnce(ctx, 30*24*time.Hour, &bucket{})
	var out bytes.Buffer
	for n, want := range []string{"logged out of WhatsApp first", "waits for its WhatsApp logout"} {
		if err := purgeDeleted(ctx, w.app, &bucket{}, "", device.String(), true, &out); err == nil || !strings.Contains(err.Error(), want) || unlinker.logouts != 0 {
			t.Fatalf("-now, %d: %v, %d logouts\n%s", n, err, unlinker.logouts, out.String())
		}
	}
	w.app.maintainOnce(ctx, 30*24*time.Hour, &bucket{})
	if listed, err := w.devices.ListAllDeleted(ctx, w.tenant); err != nil || len(listed) != 0 || unlinker.logouts != 1 {
		t.Fatalf("after the pass: %+v %v, %d logouts", listed, err, unlinker.logouts)
	}
}

// With the closing approved and the date passed, a pass tries the logout
// first and purges only once it is done, or after the last attempt.
func TestJanitorLogsOutBeforeAClosingsPurge(t *testing.T) {
	unlinker := &fakeSessionUnlinker{err: errors.New("WhatsApp did not answer")}
	w := newJanitorWorld(t, unlinker)
	unlinker.pool = w.pool
	ctx := context.Background()
	device, _ := w.deleted(t, 7)
	setPurgeAfter(t, w.pool, device, "-1 minute")
	sub, gen := uuid.New(), uuid.New()
	execSQL(t, w.pool, `UPDATE contract_state SET generation = $1, generation_confirmed = true, apply_read_generation = $1,
		apply_read_at = clock_timestamp(), apply_read_by = 'test', apply_read_digest = sha256('test'), mode = 'enforce', events_from = clock_timestamp()`, gen)
	execSQL(t, w.pool, `INSERT INTO contract_closings (sub, user_id, personal_workspace, confirmed_at, purge_due_at, approved_at, approved_by)
		VALUES ($1, $2, $3, clock_timestamp(), clock_timestamp(), clock_timestamp(), 'Operador')`, sub, w.owner, w.tenant)
	if _, err := store.NewContract(w.pool).StoreDocuments(ctx, store.ContractAnswer, store.ContractDoc{Sub: sub, Generation: gen, Version: 1,
		Status: "closed", Raw: []byte(`{"status":"closed","version":1,"workspaces":[]}`)}); err != nil {
		t.Fatal(err)
	}
	w.app.storage = store.NewStorage(w.pool)
	left := func() bool {
		listed, err := w.devices.ListAllDeleted(ctx, w.tenant)
		if err != nil {
			t.Fatal(err)
		}
		return len(listed) == 1
	}
	for pass := 1; pass < store.MaxUnlinkAttempts; pass++ {
		w.app.maintainOnce(ctx, 30*24*time.Hour, &bucket{})
		if n := unlinker.failed[device.String()]; n != pass || !left() {
			t.Fatalf("pass %d: %d logouts tried, the number left %v", pass, n, left())
		}
	}
	w.app.maintainOnce(ctx, 30*24*time.Hour, &bucket{})
	if n := unlinker.failed[device.String()]; n != store.MaxUnlinkAttempts || left() {
		t.Fatalf("the last pass: %d logouts tried, the number left %v", n, left())
	}
}

package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/store"
)

// A number Wappie paused because nobody can read it any more (0057's
// no_reader): no release writes it yet, so these tests do.

// noReader pauses a number as the release of a held removal does, with
// nobody holding its key.
func (w *delWorld) noReader(t *testing.T, device uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	w.scoped(t, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM device_key_grants WHERE device_id = $1`, device); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE devices SET paused = true, pause_cause = 'no_reader', pause_seq = pause_seq + 1 WHERE id = $1`, device)
		return err
	})
}

// pauseRow is a number's pause as stored.
type pauseRow struct {
	Paused      bool
	Cause, Kind string
	User        *uuid.UUID
	Seq         int64
}

func (w *delWorld) pauseRow(t *testing.T, device uuid.UUID) pauseRow {
	t.Helper()
	var r pauseRow
	w.scoped(t, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT paused, coalesce(pause_cause, ''), coalesce(paused_by_kind, ''), paused_by_user, pause_seq
			FROM devices WHERE id = $1`, device).Scan(&r.Paused, &r.Cause, &r.Kind, &r.User, &r.Seq)
	})
	return r
}

// wantNoReader is a pause for no reader that is still Wappie's own.
func (w *delWorld) wantNoReader(t *testing.T, step string, device uuid.UUID, seq int64) {
	t.Helper()
	if r := w.pauseRow(t, device); !r.Paused || r.Cause != store.PauseForNoReader || r.Kind != "app" || r.User != nil || r.Seq != seq {
		t.Fatalf("%s: %+v, want Wappie's pause for no reader at %d", step, r, seq)
	}
}

// TestNoReaderPause: a number paused for no reader is resumed only while a
// person holds its key; a stop leaves the cause and names nobody, so a stop
// then a start is refused as the start alone is.
func TestNoReaderPause(t *testing.T) {
	w := newDelWorld(t)
	ctx := context.Background()
	device := w.number(t, "Vendas")
	w.reads(t, w.owner, device)
	w.noReader(t, device)
	seq := w.pauseRow(t, device).Seq
	start := func() error { return w.devices.SetPaused(ctx, w.tenant.String(), device.String(), false) }

	if err := start(); !errors.Is(err, store.ErrNoReader) {
		t.Fatalf("a start with no key holder = %v", err)
	}
	w.wantNoReader(t, "after the refused start", device, seq)

	// Each stop counts and is done, and the cause stays.
	if p := w.pause(t, device, store.PauseActor{User: w.owner}); p.Changed || len(p.Notices) != 0 || p.Recorded {
		t.Fatalf("a stop told someone: %+v", p)
	}
	w.wantNoReader(t, "a person's stop", device, seq+1)
	w.pause(t, device, store.PauseActor{Key: w.keyBy(t, &w.owner, device)})
	w.wantNoReader(t, "a key's stop", device, seq+2)
	if err := w.devices.SetPaused(ctx, w.tenant.String(), device.String(), true); err != nil {
		t.Fatal(err)
	}
	w.wantNoReader(t, "SetPaused", device, seq+3)
	if err := start(); !errors.Is(err, store.ErrNoReader) {
		t.Fatalf("a stop then a start = %v", err)
	}

	// A service account is no person.
	svc, err := w.users.CreateService(ctx, w.tenant, "erp", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	w.reads(t, svc.ID, device)
	if err := start(); !errors.Is(err, store.ErrNoReader) {
		t.Fatalf("a start with a service account's key = %v", err)
	}

	// A key given to a person resumes nothing by itself; a person does.
	w.reads(t, w.owner, device)
	w.wantNoReader(t, "a key given again", device, seq+3)
	if err := start(); err != nil {
		t.Fatalf("a start with a key holder = %v", err)
	}
	if r := w.pauseRow(t, device); r.Paused || r.Cause != "" {
		t.Fatalf("after the start: %+v", r)
	}
	// The start's client did not run: the pause comes back as it was.
	if err := w.devices.RestorePause(ctx, w.tenant.String(), device.String(), store.PauseForNoReader); err != nil {
		t.Fatal(err)
	}
	w.wantNoReader(t, "a failed start", device, seq+4)

	if err := w.devices.SetPaused(ctx, w.tenant.String(), uuid.NewString(), false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a number that is not here = %v", err)
	}
	// Any other pause is lifted with nobody holding the key, as before.
	other := w.number(t, "Suporte")
	w.pause(t, other, store.PauseActor{User: w.owner})
	w.resume(t, other)
}

// TestResumeWaitsForAPause: a resume that meets a pause for no reader not
// yet committed waits for it, and is refused; it does not wait for a row
// that only refers to the number, as each message stored does.
func TestResumeWaitsForAPause(t *testing.T) {
	w := newDelWorld(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	device := w.number(t, "Vendas")
	w.reads(t, w.owner, device)
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := w.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.WithoutCancel(ctx)) })
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, w.tenant.String()); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	must := func(tx pgx.Tx, sql string) {
		t.Helper()
		if tag, err := tx.Exec(ctx, sql, device); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("%s: %v %v", sql, tag, err)
		}
	}
	start := func() error { return w.devices.SetPaused(ctx, w.tenant.String(), device.String(), false) }

	w.pause(t, device, store.PauseActor{User: w.owner})
	storing := begin()
	must(storing, `SELECT 1 FROM devices WHERE id = $1 FOR KEY SHARE`)
	if err := start(); err != nil {
		t.Fatalf("a resume beside a message being stored = %v", err)
	}
	if err := storing.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	w.pause(t, device, store.PauseActor{User: w.owner})
	seq := w.pauseRow(t, device).Seq
	release := begin()
	must(release, `DELETE FROM device_key_grants WHERE device_id = $1`)
	must(release, `UPDATE devices SET paused = true, pause_cause = 'no_reader', pause_seq = pause_seq + 1 WHERE id = $1`)
	resumed := make(chan error, 1)
	go func() { resumed <- start() }()
	waitBlocked(t, w, int(release.Conn().PgConn().PID()), 1)
	if err := release.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-resumed; !errors.Is(err, store.ErrNoReader) {
		t.Fatalf("a resume that waited for the pause = %v", err)
	}
	w.wantNoReader(t, "after the resume that waited", device, seq+1)
}

// TestConsoleNoReader is the same by the console's commands, with what the
// numbers section reads of the number at each step.
func TestConsoleNoReader(t *testing.T) {
	w := newActWorld(t)
	ctx := context.Background()
	user, sub := w.actor(t, "admin", "admin")
	device := w.number(t, "Vendas")
	w.noReader(t, device)
	seq := w.pauseRow(t, device).Seq
	keyHeld := func(want bool) {
		t.Helper()
		if it, ok := itemOf(w.numbers(ctx, t, w.c), device); !ok || it.PauseCause != store.PauseForNoReader || it.KeyHeld != want {
			t.Fatalf("the section reads %+v, want KeyHeld %v", it, want)
		}
	}
	resume := func() (store.ContractAct, store.Device, error) {
		return w.c.RunSyncResume(context.Background(), w.command(t, kc.OpItemSyncResume, user, sub), device)
	}

	act, _, err := resume()
	refusedWith(t, "a resume with no key holder", act, err, kc.CodeStateChanged)
	act, paused, err := w.c.RunSyncStop(ctx, w.command(t, kc.OpItemSyncStop, user, sub), device)
	ranAct(t, "a stop", act, err)
	if paused.Changed || len(paused.Notices) != 0 {
		t.Fatalf("the stop told someone: %+v", paused)
	}
	w.wantNoReader(t, "the stop", device, seq+1)
	act, _, err = resume()
	refusedWith(t, "a stop then a resume", act, err, kc.CodeStateChanged)
	keyHeld(false)

	w.reads(t, w.owner, device)
	keyHeld(true)
	act, dev, err := resume()
	ranAct(t, "a resume with a key holder", act, err)
	if dev.Paused || w.pauseRow(t, device).Paused {
		t.Fatalf("the resume left the pause: %+v", dev)
	}
}

// TestSnapshotNoReader: a pause for no reader is sent as no_reader, before
// quota and after what comes before it.
func TestSnapshotNoReader(t *testing.T) {
	w := newDelWorld(t)
	ctx := context.Background()
	c := store.NewContract(w.pool)
	device := w.number(t, "Vendas")
	w.noReader(t, device)
	for _, x := range []struct{ what, tenant, status, reason string }{
		{"nobody reads it", `status = 'active'`, "online", store.SnapshotNoReader},
		{"over its storage", `storage_paused_at = now()`, "online", store.SnapshotNoReader},
		{"over its storage, suspended", `status = 'suspended'`, "online", store.SnapshotError},
		{"logged out", `status = 'active'`, "logged_out", store.SnapshotNeedsReauth},
	} {
		w.exec(t, `UPDATE tenants SET `+x.tenant+` WHERE id = $1`, w.tenant)
		w.execOne(t, `UPDATE devices SET status = $2 WHERE id = $1`, device, x.status)
		s, err := c.Snapshot(ctx, w.tenant)
		if err != nil || len(s.Items) != 1 {
			t.Fatalf("%s: %+v %v", x.what, s, err)
		}
		if it := s.Items[0]; it.State != store.SnapshotSyncPaused || it.Reason != x.reason {
			t.Errorf("%s: %s/%s, want %s", x.what, it.State, it.Reason, x.reason)
		}
	}
}

// TestSnapshotTeamClosedIsTheApplysOnly: team_closed is a workspace the
// apply suspended for the platform's closing (applied_status); one an
// operator suspended is error, as before, whatever the record says of the
// team. A number's own reason, banned or logged out, stays.
func TestSnapshotTeamClosedIsTheApplysOnly(t *testing.T) {
	w := newDelWorld(t)
	ctx := context.Background()
	c := store.NewContract(w.pool)
	device := w.number(t, "Vendas")
	if _, err := w.pool.Exec(ctx, `INSERT INTO contract_workspaces (workspace_id, kind, status) VALUES ($1, 'team', 'closed')`, w.tenant); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		what, tenant string
		applied      *string
		status       string
		state        string
		reason       string
	}{
		{"closed, not applied", "active", nil, "online", store.SnapshotActive, ""},
		{"an operator's suspension", "suspended", nil, "online", store.SnapshotSyncPaused, store.SnapshotError},
		{"an operator's, the team applied open", "suspended", new("open"), "online", store.SnapshotSyncPaused, store.SnapshotError},
		{"the apply's", "suspended", new("closed"), "online", store.SnapshotSyncPaused, store.SnapshotTeamClosed},
		{"the apply's, a banned number", "suspended", new("closed"), "banned", store.SnapshotSyncPaused, store.SnapshotError},
		{"the apply's, a logged-out number", "suspended", new("closed"), "logged_out", store.SnapshotSyncPaused, store.SnapshotNeedsReauth},
		{"lifted by an operator", "active", new("closed"), "online", store.SnapshotActive, ""},
	} {
		w.exec(t, `UPDATE tenants SET status = $2 WHERE id = $1`, w.tenant, x.tenant)
		w.exec(t, `UPDATE contract_workspaces SET applied_status = $2 WHERE workspace_id = $1`, w.tenant, x.applied)
		w.execOne(t, `UPDATE devices SET status = $2 WHERE id = $1`, device, x.status)
		s, err := c.Snapshot(ctx, w.tenant)
		if err != nil || len(s.Items) != 1 {
			t.Fatalf("%s: %+v %v", x.what, s, err)
		}
		if it := s.Items[0]; it.State != x.state || it.Reason != x.reason {
			t.Errorf("%s: %s/%s, want %s/%s", x.what, it.State, it.Reason, x.state, x.reason)
		}
	}
}

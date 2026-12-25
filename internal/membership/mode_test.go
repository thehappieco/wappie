package membership

import (
	"context"
	"testing"
	"time"

	"whatserver2/internal/membership/membershiptest"
)

// enforce puts the contract at enforce, by SQL with the dry run read (what
// only an operator's switch will write), and has the process read it at
// each act.
func (w *world) enforce(t *testing.T) {
	t.Helper()
	w.exec(context.Background(), t, `UPDATE contract_state SET mode = 'enforce', mode_changed_at = clock_timestamp(),
		events_from = coalesce(events_from, clock_timestamp()), events_paused_at = NULL,
		apply_read_generation = coalesce(generation, gen_random_uuid()), apply_read_at = clock_timestamp(),
		apply_read_by = 'test', apply_read_digest = sha256('test')`)
	w.members.ModeCache = -1
}

// enforceApplied is enforce, with every stored document applied, as the
// leader's first pass leaves them.
func (w *world) enforceApplied(t *testing.T) {
	t.Helper()
	w.enforce(t)
	if err := w.members.ApplyPending(context.Background()); err != nil {
		t.Fatal(err)
	}
	if subs, workspaces, err := w.contract.PendingApply(context.Background(), 10); err != nil || len(subs)+len(workspaces) != 0 {
		t.Fatalf("still pending: people %v, workspaces %v, %v\n%s", subs, workspaces, err, w.logs)
	}
}

// observe puts the contract back at observe, by SQL.
func (w *world) observe(t *testing.T) {
	t.Helper()
	w.exec(context.Background(), t, `UPDATE contract_state SET mode = 'observe', mode_changed_at = clock_timestamp(),
		events_from = coalesce(events_from, clock_timestamp()), events_paused_at = NULL`)
}

// later moves the GETs that acts shared back by d, as if they had ended
// that long ago (staleRetry).
func (w *world) later(d time.Duration) {
	w.members.mu.Lock()
	defer w.members.mu.Unlock()
	for _, f := range w.members.flights {
		if !f.at.IsZero() {
			f.at = f.at.Add(-d)
		}
	}
}

// The mode as a process knows it: the database's while it can be read, the
// last one read when it cannot, however old, and with none ever read the
// contract counts as on and enforcing, so no gate opens.
func TestModeKnown(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	unread, cancel := context.WithCancel(ctx)
	cancel()
	logs := &membershiptest.Logs{}
	m := &Members{Contract: w.contract, Log: logs.Logger(), ModeCache: -1}
	says := func(ctx context.Context, when, mode string, on, enforcing bool) {
		t.Helper()
		if got, err := m.mode(ctx); got != mode || (err != nil) != (mode == "") {
			t.Fatalf("%s: mode %q %v, want %q", when, got, err, mode)
		}
		if got := m.on(ctx); got != on {
			t.Fatalf("%s: on %v", when, got)
		}
		if got := m.enforcing(ctx); got != enforcing {
			t.Fatalf("%s: enforcing %v", when, got)
		}
	}
	says(unread, "never read", "", true, true)
	if n := len(logs.Lines("level=WARN", "contract: could not read the contract's state")); n != 3 {
		t.Fatalf("%d lines of three failed reads:\n%s", n, logs.String())
	}
	for _, s := range []struct {
		mode          string
		set           func()
		on, enforcing bool
	}{
		{"observe", func() {}, true, false},
		{"enforce", func() { w.enforce(t) }, true, true},
		{"off", func() {
			w.exec(ctx, t, `UPDATE contract_state SET mode = 'off', events_paused_at = clock_timestamp()`)
		}, false, false},
	} {
		s.set()
		says(ctx, s.mode, s.mode, s.on, s.enforcing)
		m.mu.Lock()
		m.read = time.Now().Add(-24 * time.Hour)
		m.mu.Unlock()
		says(unread, s.mode+", the database unread for a day", s.mode, s.on, s.enforcing)
	}
	// A switch reaches the process once what it read is older than the cache.
	m.ModeCache = time.Hour
	says(ctx, "read now", "off", false, false)
	w.enforce(t)
	says(ctx, "within the cache", "off", false, false)
	m.mu.Lock()
	m.read = time.Now().Add(-2 * time.Hour)
	m.mu.Unlock()
	says(ctx, "past the cache", "enforce", true, true)
}

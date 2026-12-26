package main

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"whatserver2/internal/closingalert"
	"whatserver2/internal/config"
	"whatserver2/internal/mailer"
	"whatserver2/internal/pg"
	"whatserver2/internal/store"
)

// The closing alerts are on with an address, a mail server and a state
// directory, and off with why otherwise; either way one line says so.
func TestClosingAlertsOnOff(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name   string
		change func(*config.Config)
		says   string
	}{
		{"on", func(*config.Config) {}, `msg="contract closing alerts on"`},
		{"no address", func(c *config.Config) { c.Platform.AlertEmail = "" }, "WS_SECURITY_ALERT_EMAIL"},
		{"no mail server", func(c *config.Config) { c.Signup.SMTP = config.SMTP{} }, "WS_SMTP_ADDR"},
		{"no state directory", func(c *config.Config) { c.Deletion.Ledger = "" }, "WS_DELETION_LEDGER"},
	} {
		cfg := alertConfig(dir)
		tc.change(&cfg)
		var buf bytes.Buffer
		alerts := closingAlerts(cfg, nil, slog.New(slog.NewTextHandler(&buf, nil)))
		on := tc.name == "on"
		if on != (alerts != nil) || on && (alerts.Dir != dir || alerts.Mail == nil || alerts.Look == nil || alerts.Held == nil) || !strings.Contains(buf.String(), tc.says) ||
			on == strings.Contains(buf.String(), `msg="contract closing alerts off"`) || strings.Count(buf.String(), "\n") != 1 {
			t.Errorf("%s: %+v\n%s", tc.name, alerts, buf.String())
		}
	}
}

// closingMails is a loop of the alerts over w's closings, with its mails
// recorded.
type closingMails struct {
	mu   sync.Mutex
	sent []string
	last mailer.ClosingAlert
}

func (m *closingMails) all() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.sent, "; ")
}

func (w *closer) mails(t *testing.T, dir string) (*closingMails, func()) {
	t.Helper()
	m := &closingMails{}
	alerts := &closingalert.Alerts{Dir: dir, Log: slog.New(slog.DiscardHandler),
		Look: func(ctx context.Context, r store.ClosingRow, early bool) (closingalert.Look, error) {
			return w.tools.alertLook(ctx, w.c, r, early)
		},
		Held: w.c.HeldNumbers,
		Mail: func(_ context.Context, kind string, c mailer.ClosingAlert) error {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.sent, m.last = append(m.sent, kind+" "+c.Sub), c
			return nil
		}}
	ctx, cancel := context.WithCancel(context.Background())
	gone := make(chan struct{})
	go func() { defer close(gone); watchClosings(ctx, w.c, alerts, 5*time.Millisecond) }()
	stop := func() { cancel(); <-gone }
	t.Cleanup(stop)
	return m, stop
}

// mailed runs the loop until the closing's mail of kind went, the only one,
// and returns it.
func (w *closer) mailed(t *testing.T, dir, kind string) mailer.ClosingAlert {
	t.Helper()
	m, stop := w.mails(t, dir)
	eventually(t, "the mail "+kind, func() bool { return m.all() != "" })
	time.Sleep(50 * time.Millisecond)
	stop()
	if got := m.all(); got != kind+" "+w.p.sub.String() {
		t.Fatalf("mailed %q, want %s", got, kind)
	}
	return m.last
}

// TestClosingAlertsOverTheirRows: from the closed document at observe to the
// document that ends it, over the database's own rows. The first mail names
// each blocker that does not go by itself, and one past its date all.
func TestClosingAlertsOverTheirRows(t *testing.T) {
	w, dir := newCloser(t), t.TempDir()
	w.tools.files = bucketFiles{keys: []string{w.p.user.String() + "/a"}}
	execSQL(t, w.pool, `CREATE TABLE cloud_stripe_subscriptions (tenant_id uuid, status text)`)
	execSQL(t, w.pool, `INSERT INTO cloud_stripe_subscriptions VALUES ($1, 'active')`, w.p.user)
	w.observe(t)
	at := w.now(t)
	w.put(t, w.p, "closed", &at)
	c := w.mailed(t, dir, mailer.ClosingAlertStopped)
	if c.State != "not_recorded" || c.Mode != "observe" || !slices.Equal(c.Blockers, []string{"billing_live", "files_left"}) || c.Hold {
		t.Fatalf("at observe: %+v", c)
	}

	w.enforce(t)
	w.apply(t, w.p)
	w.shift(t, "10 minutes")
	w.answersAgain(t)
	w.steps(t)
	w.shift(t, "10 minutes")
	c = w.mailed(t, dir, mailer.ClosingAlertWaits)
	if c.State != "waiting" || c.Numbers != 2 || c.DaysLeft != 30 || !c.Hold || !slices.Equal(c.Blockers, []string{"files_left", "billing_live", "hold_open"}) {
		t.Fatalf("waiting: %+v", c)
	}

	execSQL(t, w.pool, `DROP TABLE cloud_stripe_subscriptions`)
	w.asked(t)
	w.says(t, 0, fmt.Sprintf("approve %s -numbers 2 -by ana -now", w.p.sub))
	w.shift(t, "3 hours")
	w.excluded(t, `UPDATE devices SET purge_started_at = clock_timestamp() WHERE id = $1`, w.own[0])
	c = w.mailed(t, dir, mailer.ClosingAlertUnfinished)
	if c.State != "approved" || c.Begun != 1 || !slices.Contains(c.Blockers, "numbers_left") || !slices.Contains(c.Blockers, "files_left") || !c.Hold {
		t.Fatalf("past its date: %+v", c)
	}

	w.put(t, w.p, "active", nil)
	w.apply(t, w.p)
	c = w.mailed(t, dir, mailer.ClosingAlertEnded)
	if c.EndedAs != "answered" || c.Workspace != w.p.user.String() || !slices.Equal(c.HalfPurged, []string{w.own[0].String()}) {
		t.Fatalf("the end: %+v", c)
	}
	m, stop := w.mails(t, dir)
	time.Sleep(50 * time.Millisecond)
	if stop(); m.all() != "" {
		t.Fatalf("mailed after the end: %s", m.all())
	}
}

// TestEndedMailNamesWhatIsHeld: a release that knows no closing took the row
// away with an active document, and left its numbers held back: the end's
// mail names them, and the command that gives them back works.
func TestEndedMailNamesWhatIsHeld(t *testing.T) {
	w, dir := newCloser(t), t.TempDir()
	w.waits(t, "0 days")
	w.shift(t, "10 minutes")
	w.mailed(t, dir, mailer.ClosingAlertWaits)
	w.put(t, w.p, "active", nil)
	execSQL(t, w.pool, `DELETE FROM contract_closings`)
	c := w.mailed(t, dir, mailer.ClosingAlertEnded)
	if c.EndedAs != "answered" || len(c.HalfPurged) != 0 || !slices.Equal(c.Held, []string{w.own[0].String(), w.own[1].String()}) {
		t.Fatalf("the end: %+v", c)
	}
	w.says(t, 0, "cancel "+w.p.sub.String()+" -by ana", "no closing was recorded: 2 numbers of workspace "+w.p.user.String()+" are back, paused\n")
}

// Every blocker the store knows has its words in the mail.
func TestClosingAlertsKnowEveryBlocker(t *testing.T) {
	for _, b := range []store.ClosingBlocker{store.BlockerNotAllowed, store.BlockerNumbersLeft, store.BlockerLogoutWaits, store.BlockerObjectsLeft,
		store.BlockerFilesLeft, store.BlockerEventsLeft, store.BlockerAssistantsLeft, store.BlockerBillingLive, store.BlockerMoving,
		store.BlockerStillMember, store.BlockerTracesLeft, store.BlockerHoldOpen, store.BlockerRefused, store.BlockerPurgesHeld, store.BlockerLook} {
		if mailer.ClosingAlertBlockers[string(b)] == "" {
			t.Errorf("no words for %s", b)
		}
	}
}

// A list that cannot be read mails nothing, and least of all an end.
func TestClosingsUnreadMailNothing(t *testing.T) {
	w, dir := newCloser(t), t.TempDir()
	w.waits(t, "10 minutes")
	w.shift(t, "10 minutes")
	w.mailed(t, dir, mailer.ClosingAlertWaits)
	execSQL(t, w.pool, `ALTER TABLE contract_closings RENAME TO contract_closings_away`)
	m, stop := w.mails(t, dir)
	time.Sleep(100 * time.Millisecond)
	if stop(); m.all() != "" {
		t.Fatalf("mailed with no list: %s", m.all())
	}
}

// A serving start mails a closing through the mail server itself, and one
// the server refused is logged as failed. A maintenance start does not look.
func TestClosingAlertsReachTheMailServer(t *testing.T) {
	w := newCloser(t)
	w.waits(t, "10 minutes")
	w.shift(t, "10 minutes")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close() //nolint:errcheck // Test listener cleanup.
	reached := make(chan struct{}, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		reached <- struct{}{}
		c.Close() //nolint:errcheck,gosec // the refusal
	}()
	cfg := alertConfig(t.TempDir())
	cfg.Signup.SMTP.Address = listener.Addr().String()
	logs := &lockedBuffer{}
	a := &app{cfg: cfg, log: slog.New(slog.NewTextHandler(logs, nil)), pools: &pg.Pools{API: w.pool}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.startClosingAlerts(ctx)
	if !slices.Contains(a.started, "closing alerts") {
		t.Fatalf("started: %q", a.started)
	}
	eventually(t, "the mail's outcome", func() bool { return strings.Contains(logs.String(), "outcome=") })
	if got := logs.String(); !strings.Contains(got, "kind=waits sub="+w.p.sub.String()) || !strings.Contains(got, "outcome=failed") {
		t.Fatalf("log:\n%s", got)
	}
	select {
	case <-reached:
	default:
		t.Fatal("the mail server was not reached")
	}

	cfg.Platform.AlertEmail = ""
	off := &app{cfg: cfg, log: slog.New(slog.DiscardHandler), pools: a.pools}
	if off.startClosingAlerts(ctx); len(off.started) != 0 {
		t.Fatalf("started with no address: %q", off.started)
	}
	// Every minute, so by the rows alone.
	if !strings.Contains(funcBody(t, rawCode(t, "."), "watchClosings"), "c.ClosingRows(") {
		t.Fatal("the alerts look through every workspace")
	}
	if !strings.Contains(funcBody(t, rawCode(t, "."), "(a *app) begin"), "a.startClosingAlerts(ctx)") {
		t.Fatal("serve does not look at the closings")
	}
}

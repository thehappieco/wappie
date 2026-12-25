package main

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"whatserver2/internal/config"
	"whatserver2/internal/holdalert"
	"whatserver2/internal/mailer"
	"whatserver2/internal/pg"
	"whatserver2/internal/store"
)

// The hold alerts are on with an address, a mail server and a state
// directory, and off with why otherwise; either way one line says so.
func TestHoldAlertsOnOff(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name   string
		change func(*config.Config)
		says   string
	}{
		{"on", func(*config.Config) {}, `msg="contract hold alerts on"`},
		{"no address", func(c *config.Config) { c.Platform.AlertEmail = "" }, "WS_SECURITY_ALERT_EMAIL"},
		{"no mail server", func(c *config.Config) { c.Signup.SMTP = config.SMTP{} }, "WS_SMTP_ADDR"},
		{"no state directory", func(c *config.Config) { c.Deletion.Ledger = "" }, "WS_DELETION_LEDGER"},
	} {
		cfg := alertConfig(dir)
		tc.change(&cfg)
		var buf bytes.Buffer
		alerts := holdAlerts(cfg, slog.New(slog.NewTextHandler(&buf, nil)))
		on := tc.name == "on"
		if on != (alerts != nil) || on && (alerts.Dir != dir || alerts.Mail == nil) || !strings.Contains(buf.String(), tc.says) ||
			on == strings.Contains(buf.String(), `msg="contract hold alerts off"`) || strings.Count(buf.String(), "\n") != 1 {
			t.Errorf("%s: %+v\n%s", tc.name, alerts, buf.String())
		}
	}
}

// holdMails is a loop of the alerts over w's holds, with its mail recorded
// as "kind hold".
type holdMails struct {
	mu   sync.Mutex
	sent []string
}

func (m *holdMails) all() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.sent...)
}

func watch(t *testing.T, w *opWorld, dir string) (*holdMails, func()) {
	t.Helper()
	m := &holdMails{}
	alerts := &holdalert.Alerts{Dir: dir, Log: slog.New(slog.DiscardHandler), Mail: func(_ context.Context, kind string, holds []mailer.HoldAlert) error {
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, h := range holds {
			m.sent = append(m.sent, kind+" "+h.ID)
		}
		return nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); watchHolds(ctx, w.c, alerts, 5*time.Millisecond) }()
	stop := func() { cancel(); <-done }
	t.Cleanup(stop)
	return m, stop
}

// TestHoldAlertsInEveryMode: a hold is mailed at enforce, at observe and
// off, and so is its end; a contract with no hold mails nothing. A serving
// start looks at the holds, and a maintenance start does not.
func TestHoldAlertsInEveryMode(t *testing.T) {
	w, h := removedReader(t)
	for _, mode := range []string{store.ContractEnforce, store.ContractObserve, store.ContractOff} {
		switch mode {
		case store.ContractObserve:
			w.observe(t)
		case store.ContractOff:
			if _, err := w.c.SetMode(context.Background(), store.ContractOff); err != nil {
				t.Fatal(err)
			}
		}
		execSQL(t, w.pool, `UPDATE contract_holds SET opened_at = clock_timestamp() - interval '6 minutes'`)
		m, stop := watch(t, w.opWorld, t.TempDir())
		eventually(t, "the mail at "+mode, func() bool { return len(m.all()) > 0 })
		if mode == store.ContractOff {
			w.does(t, 0, words("holds lift %s -by ana", h))
			eventually(t, "the end's mail", func() bool { return len(m.all()) > 1 })
		}
		stop()
		got := strings.Join(m.all(), "; ")
		if want := "open " + h.String(); mode != store.ContractOff && got != want || mode == store.ContractOff && got != want+"; closed "+h.String() {
			t.Fatalf("at %s: %s", mode, got)
		}
	}

	src := rawCode(t, ".")
	if !strings.Contains(funcBody(t, src, "(a *app) begin"), "a.startHoldAlerts(ctx)") {
		t.Fatal("serve does not look at the holds")
	}
	quiet := &app{maintenance: &maintenance{}, cfg: alertConfig(t.TempDir()), log: slog.New(slog.DiscardHandler)}
	if err := quiet.begin(context.Background()); err != nil || len(quiet.started) != 0 {
		t.Fatalf("a maintenance start: %q %v", quiet.started, err)
	}
}

// A serving start mails an open hold through the mail server itself, and one
// the server refused is logged as failed, never as sent.
func TestHoldAlertsReachTheMailServer(t *testing.T) {
	w, h := removedReader(t)
	execSQL(t, w.pool, `UPDATE contract_holds SET opened_at = clock_timestamp() - interval '6 minutes'`)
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
	a.startHoldAlerts(ctx)
	if !slices.Contains(a.started, "hold alerts") {
		t.Fatalf("started: %q", a.started)
	}
	eventually(t, "the mail's outcome", func() bool { return strings.Contains(logs.String(), "outcome=") })
	if got := logs.String(); !strings.Contains(got, "hold="+h.String()) || !strings.Contains(got, "outcome=failed") {
		t.Fatalf("log:\n%s", got)
	}
	select {
	case <-reached:
	default:
		t.Fatal("the mail server was not reached")
	}

	cfg.Platform.AlertEmail = ""
	off := &app{cfg: cfg, log: slog.New(slog.DiscardHandler)}
	if off.startHoldAlerts(ctx); len(off.started) != 0 {
		t.Fatalf("started with no address: %q", off.started)
	}
}

// With no hold nothing is mailed, whatever else the contract did.
func TestNoHoldNoMail(t *testing.T) {
	w := newReader(t)
	w.enforce(t)
	w.apply(t, w.p)
	holds, err := w.c.Holds(context.Background(), false)
	if err != nil || len(holds) != 0 {
		t.Fatalf("%+v %v", holds, err)
	}
	alerts := &holdalert.Alerts{Dir: t.TempDir(), Log: slog.New(slog.DiscardHandler), Mail: func(_ context.Context, kind string, _ []mailer.HoldAlert) error {
		t.Errorf("mailed %s with no hold", kind)
		return nil
	}}
	alerts.Observe(context.Background(), holds, time.Now())
}

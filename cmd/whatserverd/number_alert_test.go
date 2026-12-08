package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	waStore "go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/store/sqlstore"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	waLog "go.mau.fi/whatsmeow/util/log"

	"whatserver2/internal/config"
	"whatserver2/internal/mailer"
	"whatserver2/internal/numalert"
	"whatserver2/internal/store"
	"whatserver2/internal/wa"
	"whatserver2/internal/wa/fakewa"
)

// The number offline alerts are on with an address, a mail server and a
// state directory, whatever the assistant connector is, and off with why
// otherwise; either way one line says so.
func TestNumberOfflineAlertsOnOff(t *testing.T) {
	dir := t.TempDir()
	cfg := alertConfig(dir)
	cfg.MCP = config.MCP{}
	cfg.NumberOfflineAlertAfter = 45 * time.Minute
	var buf bytes.Buffer
	alerts := numberOfflineAlerts(cfg, slog.New(slog.NewTextHandler(&buf, nil)))
	if alerts == nil || alerts.Dir != dir || alerts.After != 45*time.Minute || alerts.Mail == nil ||
		!strings.Contains(buf.String(), `msg="number offline alerts on"`) || !strings.Contains(buf.String(), "after=45m0s") ||
		strings.Count(buf.String(), "\n") != 1 {
		t.Fatalf("on: %+v\n%s", alerts, buf.String())
	}
	for _, tc := range []struct {
		name   string
		change func(*config.Config)
		reason string
	}{
		{"no address", func(c *config.Config) { c.Platform.AlertEmail = "" }, "WS_SECURITY_ALERT_EMAIL"},
		{"no mail server", func(c *config.Config) { c.Signup.SMTP = config.SMTP{} }, "WS_SMTP_ADDR"},
		{"no state directory", func(c *config.Config) { c.Deletion.Ledger = "" }, "WS_DELETION_LEDGER"},
	} {
		cfg := alertConfig(dir)
		tc.change(&cfg)
		buf.Reset()
		alerts := numberOfflineAlerts(cfg, slog.New(slog.NewTextHandler(&buf, nil)))
		if alerts != nil || !strings.Contains(buf.String(), `msg="number offline alerts off"`) ||
			!strings.Contains(buf.String(), tc.reason) || strings.Count(buf.String(), "\n") != 1 {
			t.Errorf("%s: %+v\n%s", tc.name, alerts, buf.String())
		}
	}
}

// fakeLive is a device this process holds.
type fakeLive struct {
	connected bool
	status    wa.Status
}

func (f fakeLive) IsConnected() bool { return f.connected }
func (f fakeLive) Status() wa.Status { return f.status }

const (
	tenantOne = "c2b0a4f4-1d0e-4b8f-a3a6-5e6f7a8b9c0d"
	tenantTwo = "d3c1b5a5-2e1f-4c9a-b4b7-6f7a8b9c0d1e"
)

// alertDevice is a paired device row with a phone number, which no alert
// may carry.
func alertDevice(n int, status wa.Status, reason string) store.Device {
	return store.Device{
		ID:     fmt.Sprintf("00000000-0000-4000-8000-%012d", n),
		Status: status, StatusReason: reason,
		Identity: wa.Identity{PN: types.NewJID("5511999999999", types.DefaultUserServer), PushName: "Maria"},
		Label:    "Maria's phone",
	}
}

// What a pass hands the alerts: live numbers only, online by this
// process's connected client or by another process's lock and an online
// row, and a fixed word for each state and reason.
func TestNumberPass(t *testing.T) {
	online := alertDevice(1, wa.StatusOnline, "")
	outdated := alertDevice(2, wa.StatusOffline, "client version rejected by the server")
	loggedOut := alertDevice(3, wa.StatusLoggedOut, "unlinked (logged out)")
	missing := alertDevice(4, wa.StatusLoggedOut, "session missing at startup")
	notStarted := alertDevice(5, wa.StatusOnline, "")
	elsewhere := alertDevice(6, wa.StatusOnline, "")
	paused := alertDevice(7, wa.StatusOffline, "paused by request")
	paused.Paused = true
	never := alertDevice(8, wa.StatusNew, "")
	never.Identity = wa.Identity{}
	banned := alertDevice(9, wa.StatusBanned, "unknown, lifts in 1h")
	dropped := alertDevice(10, wa.StatusOffline, "")
	replaced := alertDevice(11, wa.StatusOffline, "replaced by another session")
	stoppedDev := alertDevice(12, wa.StatusOffline, "")
	unreadDev := alertDevice(13, wa.StatusOffline, "")

	held := map[string]fakeLive{
		online.ID:    {connected: true, status: wa.StatusOnline},
		outdated.ID:  {status: wa.StatusOffline},
		loggedOut.ID: {status: wa.StatusLoggedOut},
		banned.ID:    {status: wa.StatusBanned},
		dropped.ID:   {status: wa.StatusOffline},
		replaced.ID:  {status: wa.StatusOffline},
		// A paused number this process still holds is not live either.
		paused.ID: {status: wa.StatusOffline},
	}
	get := func(id string) (liveDevice, bool) {
		d, ok := held[id]
		return d, ok
	}
	listed := map[string]tenantList{
		tenantOne: {devices: []store.Device{online, outdated, loggedOut, missing, notStarted, elsewhere, paused, never, banned, dropped, replaced}},
		"stopped": {devices: []store.Device{stoppedDev}},
		tenantTwo: {err: errors.New("list failed"), devices: []store.Device{unreadDev}},
	}
	pass := numberPass(listed, map[string]bool{"stopped": true}, map[string]bool{elsewhere.ID: true}, get)

	got := map[string]numalert.Number{}
	for _, n := range pass.Numbers {
		got[n.Device] = n
	}
	want := map[string]numalert.Number{
		online.ID:     {Online: true, State: "online", Reason: "disconnected"},
		outdated.ID:   {State: "offline", Reason: "client_outdated"},
		loggedOut.ID:  {State: "logged_out", Reason: "logged_out"},
		missing.ID:    {State: "logged_out", Reason: "session_missing"},
		notStarted.ID: {State: "online", Reason: "not_connected"},
		elsewhere.ID:  {Online: true, State: "online", Reason: "not_connected"},
		banned.ID:     {State: "banned", Reason: "banned"},
		dropped.ID:    {State: "offline", Reason: "disconnected"},
		replaced.ID:   {State: "offline", Reason: "replaced"},
	}
	if len(got) != len(want) {
		t.Fatalf("numbers %+v", pass.Numbers)
	}
	for id, w := range want {
		g, ok := got[id]
		w.Device, w.Tenant = id, tenantOne
		if !ok || g != w {
			t.Errorf("%s: %+v, want %+v", id[len(id)-2:], g, w)
		}
	}
	if !pass.Unread[tenantTwo] || len(pass.Unread) != 1 {
		t.Errorf("unread %v", pass.Unread)
	}
}

// From the rows to the mail: the 405 number is mailed after the threshold
// with its ids, state and reason, a paused or deleted number never is, and
// nothing in what reaches the mailer is the phone number, the JID, the push
// name or the label; the mailer then refuses anything else.
func TestNumberAlertsFromRows(t *testing.T) {
	outdated := alertDevice(2, wa.StatusOffline, "client version rejected by the server")
	paused := alertDevice(7, wa.StatusOffline, "paused by request")
	paused.Paused = true
	var mails [][]mailer.NumberAlert
	alerts := &numalert.Alerts{Dir: t.TempDir(), After: 30 * time.Minute, Log: slog.New(slog.DiscardHandler),
		Mail: func(_ context.Context, kind string, nums []mailer.NumberAlert) error {
			if kind != mailer.NumberAlertOffline {
				t.Errorf("kind %s", kind)
			}
			mails = append(mails, nums)
			return nil
		}}
	get := func(id string) (liveDevice, bool) {
		if id == outdated.ID {
			return fakeLive{status: wa.StatusOffline}, true
		}
		return nil, false
	}
	start := time.Date(2026, 12, 7, 23, 23, 0, 0, time.UTC)
	// The deleted number is simply not listed.
	listed := map[string]tenantList{tenantOne: {devices: []store.Device{outdated, paused}}}
	for m := time.Duration(0); m <= 31*time.Minute; m += 30 * time.Second {
		alerts.Observe(context.Background(), numberPass(listed, nil, nil, get), start.Add(m))
	}
	if len(mails) != 1 || len(mails[0]) != 1 {
		t.Fatalf("mails %+v", mails)
	}
	n := mails[0][0]
	if n.Device != outdated.ID || n.Tenant != tenantOne || n.State != "offline" || n.Reason != "client_outdated" || !n.Since.Equal(start) {
		t.Fatalf("alert %+v", n)
	}
	all := fmt.Sprintf("%+v", mails)
	for _, secret := range []string{"5511999999999", "s.whatsapp.net", "Maria"} {
		if strings.Contains(all, secret) {
			t.Fatalf("%q reached the mailer: %s", secret, all)
		}
	}
}

// One process's supervisor passes over the database: the live number that
// does not come online is mailed on the pass after the threshold, a
// paused and a deleted number never are, and the live one's back-online
// mail follows its Connected.
func TestSupervisorFeedsNumberAlerts(t *testing.T) {
	ctx := context.Background()
	w := newJanitorWorld(t, nil)
	live, err := w.devices.Create(ctx, w.tenant.String(), "n", wa.ModePassive)
	if err != nil {
		t.Fatal(err)
	}
	paused, err := w.devices.Create(ctx, w.tenant.String(), "n", wa.ModePassive)
	if err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{live.ID, paused.ID} {
		pn := types.NewJID(fmt.Sprintf("551197777666%d", i), types.DefaultUserServer)
		if err := w.devices.SetIdentity(ctx, w.tenant.String(), id, wa.Identity{PN: pn}); err != nil {
			t.Fatal(err)
		}
		if err := w.devices.SetStatus(ctx, w.tenant.String(), id, wa.StatusOffline, "client version rejected by the server"); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.devices.SetPaused(ctx, w.tenant.String(), paused.ID, true); err != nil {
		t.Fatal(err)
	}
	deleted, _ := w.deleted(t, 1)

	var mu sync.Mutex
	clients := map[string]*fakewa.Client{}
	registry, err := wa.NewRegistry(wa.RegistryConfig{Container: &sqlstore.Container{}, Store: w.devices,
		Log:         slog.New(slog.DiscardHandler),
		LoadSession: func(context.Context, types.JID) (*waStore.Device, error) { return &waStore.Device{}, nil },
		NewClient: func(_ *waStore.Device, _ waLog.Logger) wa.Client {
			c := fakewa.New()
			mu.Lock()
			clients[fmt.Sprint(len(clients))] = c
			mu.Unlock()
			return c
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer registry.StopAll(context.WithoutCancel(ctx))
	w.app.registry = registry
	var mails []string
	w.app.numberAlerts = &numalert.Alerts{Dir: t.TempDir(), After: time.Nanosecond, Log: slog.New(slog.DiscardHandler),
		Mail: func(_ context.Context, kind string, nums []mailer.NumberAlert) error {
			for _, n := range nums {
				mails = append(mails, fmt.Sprintf("%s %s %s %s %s", kind, n.Device, n.Tenant, n.State, n.Reason))
			}
			return nil
		}}
	attempts, elsewhere := map[string]int{}, map[string]bool{}

	// First pass: the live number is claimed, connects its socket and is
	// not yet logged in, so its episode opens.
	w.app.claimUnheldDevices(ctx, attempts, elsewhere)
	if _, held := registry.Get(live.ID); !held || len(mails) != 0 {
		t.Fatalf("held %v, mails %v", held, mails)
	}
	w.app.claimUnheldDevices(ctx, attempts, elsewhere)
	want := fmt.Sprintf("offline %s %s offline client_outdated", live.ID, w.tenant)
	if len(mails) != 1 || mails[0] != want {
		t.Fatalf("mails %q, want %q", mails, want)
	}
	if strings.Contains(strings.Join(mails, "\n"), paused.ID) || strings.Contains(strings.Join(mails, "\n"), deleted.String()) {
		t.Fatalf("a paused or deleted number was mailed: %v", mails)
	}

	mu.Lock()
	for _, c := range clients {
		c.Emit(&events.Connected{})
	}
	mu.Unlock()
	w.app.claimUnheldDevices(ctx, attempts, elsewhere)
	if len(mails) != 2 || mails[1] != fmt.Sprintf("online %s %s  ", live.ID, w.tenant) {
		t.Fatalf("mails %q", mails)
	}
}

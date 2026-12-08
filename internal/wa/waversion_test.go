package wa_test

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types/events"

	"whatserver2/internal/wa"
	"whatserver2/internal/wa/fakewa"
)

var (
	oldVersion = store.WAVersionContainer{2, 3000, 1045649367}
	newVersion = store.WAVersionContainer{2, 3000, 1054751086}
)

// webVersions is a Versions with no network: the advertised version is a
// variable, the web's is whatever web holds, and the clock is a field.
type webVersions struct {
	mu         sync.Mutex
	advertised store.WAVersionContainer
	web        store.WAVersionContainer
	err        error
	delay      time.Duration
	fetches    int
	now        time.Time
}

func newWebVersions(advertised, web store.WAVersionContainer) (*webVersions, *wa.Versions) {
	w := &webVersions{advertised: advertised, web: web, now: time.Unix(1_800_000_000, 0)}
	return w, &wa.Versions{
		Fetch: func(ctx context.Context) (store.WAVersionContainer, error) {
			if _, ok := ctx.Deadline(); !ok {
				return store.WAVersionContainer{}, errors.New("a fetch with no deadline")
			}
			w.mu.Lock()
			delay := w.delay
			w.mu.Unlock()
			if err := ctx.Err(); err != nil {
				return store.WAVersionContainer{}, err
			}
			select {
			case <-ctx.Done():
				return store.WAVersionContainer{}, ctx.Err()
			case <-time.After(delay):
			}
			w.mu.Lock()
			defer w.mu.Unlock()
			w.fetches++
			return w.web, w.err
		},
		Current: func() store.WAVersionContainer { w.mu.Lock(); defer w.mu.Unlock(); return w.advertised },
		Set:     func(v store.WAVersionContainer) { w.mu.Lock(); defer w.mu.Unlock(); w.advertised = v },
		Now:     func() time.Time { w.mu.Lock(); defer w.mu.Unlock(); return w.now },
		Every:   10 * time.Minute,
		Backoff: func(int) time.Duration { return 5 * time.Millisecond },
		Log:     slog.New(slog.DiscardHandler),
	}
}

func (w *webVersions) state() (advertised store.WAVersionContainer, fetches int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.advertised, w.fetches
}

func (w *webVersions) advance(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.now = w.now.Add(d)
}

func TestVersionsRefreshAdoptsANewerWebVersion(t *testing.T) {
	ctx := context.Background()
	w, v := newWebVersions(oldVersion, newVersion)
	if !v.Refresh(ctx, oldVersion) {
		t.Fatal("a newer web version was not adopted")
	}
	if adv, fetches := w.state(); adv != newVersion || fetches != 1 {
		t.Fatalf("advertised %v after %d fetches", adv, fetches)
	}
	// Another number refused at the old version needs no fetch.
	if !v.Refresh(ctx, oldVersion) {
		t.Fatal("a number refused at the old version may not connect again")
	}
	if _, fetches := w.state(); fetches != 1 {
		t.Fatalf("%d fetches", fetches)
	}
}

func TestVersionsRefreshIsRateLimited(t *testing.T) {
	ctx := context.Background()
	w, v := newWebVersions(newVersion, newVersion)
	for range 5 {
		if v.Refresh(ctx, newVersion) {
			t.Fatal("no newer version, and yet a reconnect")
		}
	}
	if _, fetches := w.state(); fetches != 1 {
		t.Fatalf("%d fetches within the limit, want 1", fetches)
	}
	w.advance(10 * time.Minute)
	w.mu.Lock()
	w.web = store.WAVersionContainer{2, 3000, 1054751087}
	w.mu.Unlock()
	if !v.Refresh(ctx, newVersion) {
		t.Fatal("after the limit a newer version was not adopted")
	}
	if adv, fetches := w.state(); fetches != 2 || adv != (store.WAVersionContainer{2, 3000, 1054751087}) {
		t.Fatalf("advertised %v after %d fetches", adv, fetches)
	}
}

func TestVersionsRefreshSurvivesAFailedFetch(t *testing.T) {
	ctx := context.Background()
	w, v := newWebVersions(oldVersion, newVersion)
	w.err = errors.New("unexpected response with status 503")
	if v.Refresh(ctx, oldVersion) {
		t.Fatal("a failed fetch reported a newer version")
	}
	// Neither an older web version is adopted.
	w.mu.Lock()
	w.err, w.web = nil, store.WAVersionContainer{2, 3000, 1}
	w.mu.Unlock()
	w.advance(time.Hour)
	if v.Refresh(ctx, oldVersion) {
		t.Fatal("an older web version was adopted")
	}
	if adv, fetches := w.state(); adv != oldVersion || fetches != 2 {
		t.Fatalf("advertised %v after %d fetches", adv, fetches)
	}
}

// TestVersionsCancelledFetchKeepsTheLimitOpen: a fetch cancelled with its
// number is not a failed fetch; the next number may ask at once.
func TestVersionsCancelledFetchKeepsTheLimitOpen(t *testing.T) {
	w, v := newWebVersions(oldVersion, newVersion)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if v.Refresh(ctx, oldVersion) {
		t.Fatal("a cancelled fetch reported a newer version")
	}
	if !v.Refresh(context.Background(), oldVersion) {
		t.Fatal("the fetch after a cancelled one was rate limited")
	}
	if adv, fetches := w.state(); adv != newVersion || fetches != 1 {
		t.Fatalf("advertised %v after %d fetches", adv, fetches)
	}
}

func outdatedDevice(t *testing.T, v *wa.Versions, pairing bool) (*wa.Device, *fakewa.Client, *memStore) {
	t.Helper()
	fake, st := fakewa.New(), &memStore{}
	dev, err := wa.NewDevice(wa.DeviceConfig{
		ID: "11111111-1111-1111-1111-111111111111", TenantID: "22222222-2222-2222-2222-222222222222",
		Client: fake, Store: st, Log: slog.New(slog.DiscardHandler), Versions: v, Pairing: pairing,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dev.Stop(context.Background()) })
	if err := dev.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	fake.Emit(&events.Connected{})
	return dev, fake, st
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestOutdatedDeviceReconnectsWithANewerVersion is the 2026-12-07 outage:
// a 405 leaves the number offline until something connects it again.
func TestOutdatedDeviceReconnectsWithANewerVersion(t *testing.T) {
	w, v := newWebVersions(oldVersion, newVersion)
	dev, fake, _ := outdatedDevice(t, v, false)
	fake.Emit(&events.ClientOutdated{})
	if dev.Status() != wa.StatusOffline {
		t.Fatalf("status %s after a 405", dev.Status())
	}
	waitFor(t, "the reconnect", func() bool { return fake.Connects() == 2 })
	if fake.Disconnects() < 1 {
		t.Fatal("the refused socket was not closed before connecting again")
	}
	if adv, fetches := w.state(); adv != newVersion || fetches != 1 {
		t.Fatalf("advertised %v after %d fetches", adv, fetches)
	}
	fake.Emit(&events.Connected{})
	if dev.Status() != wa.StatusOnline {
		t.Fatalf("status %s after the reconnect", dev.Status())
	}
}

// TestOutdatedDeviceWithNoNewerVersionWaits: no newer version, no reconnect
// and no second fetch within the limit, however often the recovery looks.
func TestOutdatedDeviceWithNoNewerVersionWaits(t *testing.T) {
	w, v := newWebVersions(newVersion, newVersion)
	_, fake, _ := outdatedDevice(t, v, false)
	fake.Emit(&events.ClientOutdated{})
	fake.Emit(&events.ClientOutdated{})
	time.Sleep(100 * time.Millisecond) // twenty backoffs
	if fake.Connects() != 1 {
		t.Fatalf("%d connects with no newer version", fake.Connects())
	}
	if _, fetches := w.state(); fetches != 1 {
		t.Fatalf("%d fetches within the limit", fetches)
	}
	// The web client moves on: the next look past the limit reconnects.
	w.mu.Lock()
	w.web = store.WAVersionContainer{2, 3000, 1054751087}
	w.mu.Unlock()
	w.advance(10 * time.Minute)
	waitFor(t, "the reconnect", func() bool { return fake.Connects() == 2 })
}

// TestOutdatedDevicesShareOneFetch: every refused number of the process
// waits on the same fetch.
func TestOutdatedDevicesShareOneFetch(t *testing.T) {
	w, v := newWebVersions(oldVersion, newVersion)
	var fakes []*fakewa.Client
	for range 4 {
		_, fake, _ := outdatedDevice(t, v, false)
		fakes = append(fakes, fake)
	}
	for _, fake := range fakes {
		fake.Emit(&events.ClientOutdated{})
	}
	for _, fake := range fakes {
		waitFor(t, "every reconnect", func() bool { return fake.Connects() == 2 })
	}
	if _, fetches := w.state(); fetches != 1 {
		t.Fatalf("%d fetches for four numbers", fetches)
	}
}

// TestLateOutdatedEventStillReconnects: two numbers connect at the old
// version and both are refused, but the second's ClientOutdated is handled
// only after the first's recovery moved the version on (whatsmeow dispatches
// it on its own goroutine). The second number was refused at the old
// version, not at the one advertised by then, so it connects again too,
// without another fetch.
func TestLateOutdatedEventStillReconnects(t *testing.T) {
	w, v := newWebVersions(oldVersion, newVersion)
	_, a, _ := outdatedDevice(t, v, false)
	_, b, _ := outdatedDevice(t, v, false)
	a.Emit(&events.ClientOutdated{})
	waitFor(t, "the first number's reconnect", func() bool { return a.Connects() == 2 })
	if adv, _ := w.state(); adv != newVersion {
		t.Fatalf("advertised %v after the first recovery", adv)
	}
	b.Emit(&events.ClientOutdated{})
	waitFor(t, "the second number's reconnect", func() bool { return b.Connects() == 2 })
	if _, fetches := w.state(); fetches != 1 {
		t.Fatalf("%d fetches", fetches)
	}
	// Refused again at the new version, it waits for a newer one: no loop.
	b.Emit(&events.ClientOutdated{})
	time.Sleep(100 * time.Millisecond) // twenty backoffs
	if b.Connects() != 2 {
		t.Fatalf("%d connects with no newer version", b.Connects())
	}
}

// TestOutdatedPairingOnlyRefreshes: a pairing's attempt ends with its 405;
// the version is refreshed for the next one, and nothing reconnects.
func TestOutdatedPairingOnlyRefreshes(t *testing.T) {
	w, v := newWebVersions(oldVersion, newVersion)
	w.delay = 30 * time.Millisecond
	dev, fake, _ := outdatedDevice(t, v, true)
	fake.Emit(&events.ClientOutdated{})
	// The pairing ends at once, as runPairing's abandon does; the fetch
	// for the next attempt carries on.
	dev.Stop(context.Background())
	waitFor(t, "the refresh", func() bool { adv, _ := w.state(); return adv == newVersion })
	if fake.Connects() != 1 {
		t.Fatalf("a pairing connected again: %d connects", fake.Connects())
	}
}

// TestStopEndsARecovery: a stopped device is never connected again.
func TestStopEndsARecovery(t *testing.T) {
	_, v := newWebVersions(newVersion, newVersion)
	dev, fake, _ := outdatedDevice(t, v, false)
	fake.Emit(&events.ClientOutdated{})
	time.Sleep(20 * time.Millisecond)
	done := make(chan struct{})
	go func() { dev.Stop(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop waited on the recovery")
	}
	connects := fake.Connects()
	time.Sleep(50 * time.Millisecond)
	if fake.Connects() != connects || connects != 1 {
		t.Fatalf("connects %d, then %d, after Stop", connects, fake.Connects())
	}
}

// TestNoVersionsLeavesARefusedDeviceOffline: without Versions, as before.
func TestNoVersionsLeavesARefusedDeviceOffline(t *testing.T) {
	dev, fake, _ := outdatedDevice(t, nil, false)
	fake.Emit(&events.ClientOutdated{})
	time.Sleep(20 * time.Millisecond)
	if dev.Status() != wa.StatusOffline || fake.Connects() != 1 {
		t.Fatalf("status %s, %d connects", dev.Status(), fake.Connects())
	}
}

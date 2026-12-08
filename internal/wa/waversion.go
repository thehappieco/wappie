package wa

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/store"
)

// Versions keeps the WhatsApp Web version this process advertises current.
//
// whatsmeow advertises the web client version compiled into it, and WhatsApp
// refuses a version it considers too old with a 405 ("client outdated").
// whatsmeow then stops reconnecting, so every number stays offline until a
// build with a newer whatsmeow is deployed — the outage of 2026-12-07, when
// the pilot's number was offline from 23:23Z.
//
// Upstream's own remedy is to keep the library current, and that remains the
// fix: a newer library may need protocol changes a version string cannot
// supply. This is the bridge until that deploy. Only after a 405 does it ask
// web.whatsapp.com which version the web client runs (whatsmeow's
// GetLatestVersion), and if that is newer it is what this process advertises
// from then on, and the rejected numbers connect again. Nothing is fetched at
// start-up: a start advertises the compiled-in version, deterministically.
//
// The fetch is process-wide and rate-limited: one at a time, and at most one
// per Every, however many numbers were refused.
//
// store.SetWAVersion replaces package globals of whatsmeow's without a lock,
// which a handshake of another number reads. It runs only after a 405 and
// only with a newer version, and a handshake that read the old value is
// refused and recovered like any other; the alternative, stopping every
// client to change one string, costs more than that window.
type Versions struct {
	// Fetch asks for the current web client version. Nil is
	// whatsmeow.GetLatestVersion over an HTTP client bounded by Timeout.
	Fetch func(ctx context.Context) (store.WAVersionContainer, error)
	// Current and Set read and replace the advertised version. Nil is
	// whatsmeow's store.GetWAVersion and store.SetWAVersion.
	Current func() store.WAVersionContainer
	Set     func(store.WAVersionContainer)
	// Every is the least time between two fetches (default 10 minutes).
	Every time.Duration
	// Timeout bounds one fetch (default 20 seconds).
	Timeout time.Duration
	Log     *slog.Logger
	// Now is the clock (default time.Now).
	Now func() time.Time
	// Backoff is the wait before a refused number's next try (default
	// outdatedBackoff: jittered, one minute up to half an hour).
	Backoff func(attempt int) time.Duration

	mu        sync.Mutex
	lastFetch time.Time
}

// Defaults for Versions.
const (
	DefaultVersionEvery   = 10 * time.Minute
	DefaultVersionTimeout = 20 * time.Second
)

// NewVersions is Versions with whatsmeow's fetch and store.
func NewVersions(lg *slog.Logger) *Versions {
	return &Versions{Log: lg}
}

func (v *Versions) current() store.WAVersionContainer {
	if v.Current != nil {
		return v.Current()
	}
	return store.GetWAVersion()
}

// Advertised is the version this process advertises.
func (v *Versions) Advertised() store.WAVersionContainer { return v.current() }

func (v *Versions) set(ver store.WAVersionContainer) {
	if v.Set != nil {
		v.Set(ver)
		return
	}
	store.SetWAVersion(ver)
}

func (v *Versions) log() *slog.Logger {
	if v.Log != nil {
		return v.Log
	}
	return slog.Default()
}

func (v *Versions) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Versions) fetch(ctx context.Context) (store.WAVersionContainer, error) {
	timeout := v.Timeout
	if timeout <= 0 {
		timeout = DefaultVersionTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if v.Fetch != nil {
		return v.Fetch(ctx)
	}
	latest, err := whatsmeow.GetLatestVersion(ctx, &http.Client{Timeout: timeout})
	if err != nil {
		return store.WAVersionContainer{}, err
	}
	return *latest, nil
}

// Refresh reports whether the advertised version is now newer than
// rejected, the one WhatsApp refused, fetching the web client's version
// first if the rate limit allows. A number refused at rejected may connect
// again when it returns true.
//
// Another number's refresh counts: if the version moved on since rejected
// was refused, nothing is fetched.
func (v *Versions) Refresh(ctx context.Context, rejected store.WAVersionContainer) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	advertised := v.current()
	if rejected.LessThan(advertised) {
		return true
	}
	every := v.Every
	if every <= 0 {
		every = DefaultVersionEvery
	}
	now := v.now()
	if !v.lastFetch.IsZero() && now.Sub(v.lastFetch) < every {
		return false
	}
	previous := v.lastFetch
	v.lastFetch = now
	latest, err := v.fetch(ctx)
	if err != nil && ctx.Err() != nil {
		// Cancelled with its number, not failed: the next number may ask.
		v.lastFetch = previous
		return false
	}
	if err != nil {
		v.log().Warn("WhatsApp refused the client version, and the current web version could not be fetched",
			"advertised", advertised.String(), "error", clip(err.Error(), 200))
		return false
	}
	if !advertised.LessThan(latest) {
		v.log().Warn("WhatsApp refused the client version, and the web client's is no newer; a whatsmeow upgrade is needed",
			"advertised", advertised.String(), "web", latest.String())
		return false
	}
	v.set(latest)
	v.log().Warn("WhatsApp refused the client version; advertising the web client's from now on",
		"from", advertised.String(), "to", latest.String())
	return rejected.LessThan(v.current())
}

func (v *Versions) backoff(attempt int) time.Duration {
	if v.Backoff != nil {
		return v.Backoff(attempt)
	}
	return outdatedBackoff(attempt)
}

// clip shortens s to n bytes: GetLatestVersion's error carries the response
// body.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// outdatedBackoff is the wait between two tries of an outdated number's
// recovery: jittered, from one minute up to half an hour. A fetch is rate
// limited separately (Versions.Every), so this bounds the retries of the
// reconnect itself and how soon a refused number looks again.
//
//nolint:gosec // G404: scheduling jitter, not a security decision
func outdatedBackoff(attempt int) time.Duration {
	const base, ceiling = time.Minute, 30 * time.Minute
	d := base << min(attempt, 5)
	if d > ceiling || d <= 0 {
		d = ceiling
	}
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1))
}

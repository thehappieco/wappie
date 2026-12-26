package main

import (
	"context"
	"net/http"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	signallog "go.mau.fi/libsignal/logger"

	"whatserver2/internal/migrate"
	"whatserver2/internal/pgtest"
)

// A start listens while the names and groups are still being brought up to
// date, runs their steps in order, and stops in the middle of one (DS65).
func TestServeListensBeforeTheNames(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	commandEnv(t, pool, filepath.Join(t.TempDir(), "deletion-ledger.jsonl"))
	t.Setenv("WS_HTTP_ADDR", "127.0.0.1:0")

	var (
		mu   sync.Mutex
		ran  []string
		note = func(name string) {
			mu.Lock()
			defer mu.Unlock()
			ran = append(ran, name)
		}
		seen = func() []string {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(ran)
		}
		first  = make(chan struct{})
		second = make(chan struct{})
	)
	steps := []nameStep{
		{"first", func(ctx context.Context) {
			note("first")
			select {
			case <-first:
			case <-ctx.Done():
			}
		}},
		{"second", func(ctx context.Context) {
			note("second")
			close(second)
			<-ctx.Done()
		}},
		{"third", func(context.Context) { note("third") }},
	}

	// It returns once the listener is up, although the first step waits.
	signallog.Logger = nil
	a, base, stop := startServe(t, serveOptions{nameSteps: steps})
	if signallog.Logger == nil {
		t.Error("the Signal library still has its own logger, which prints past the mask")
	}
	if !slices.Contains(a.started, "names and groups") {
		t.Fatalf("a normal start did not start the names: %q", a.started)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, base+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("the server does not answer while the names are brought up to date: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // only the status
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health while the names are brought up to date: %d", resp.StatusCode)
	}
	if got := seen(); slices.Contains(got, "second") {
		t.Fatalf("the second step did not wait for the first: %q", got)
	}

	close(first)
	select {
	case <-second:
	case <-time.After(10 * time.Second):
		t.Fatal("the second step never ran")
	}
	stop()
	if got := seen(); !slices.Equal(got, []string{"first", "second"}) {
		t.Fatalf("a stop did not end the steps: %q", got)
	}
}

// The steps a real start runs, in the order each needs the one before it.
func TestNameStepsAreAllThere(t *testing.T) {
	var got []string
	for _, step := range (&app{}).nameSteps() {
		got = append(got, step.name)
	}
	if want := []string{"contact import", "group sync", "group identities", "phone number backfill"}; !slices.Equal(got, want) {
		t.Fatalf("steps %q, want %q", got, want)
	}
}

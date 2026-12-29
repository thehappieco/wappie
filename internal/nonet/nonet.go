// Package nonet keeps tests off the internet.
//
// A test that builds a real whatsmeow client and connects it talks to
// WhatsApp's servers. Nothing about that is visible in the test: it passes
// while WhatsApp happens to answer the way the test expects, and fails on the
// day WhatsApp stops accepting the client version the library advertises.
// That is how a console test started failing with "err-client-outdated" in
// CI, a week after the pairing it exercised had quietly been a real one.
//
// Main installs a dialer on http.DefaultTransport that refuses every address
// that is not loopback, before any test runs. whatsmeow clones that transport
// for its websocket, its pre-login requests and its media requests, so a real
// client built anywhere in the test binary cannot leave the machine. Each
// refused dial is recorded, and Main fails the package if there was one, even
// when every test passed — so a test that tolerates the refusal still cannot
// hide that it tried.
//
// Postgres is unaffected: pgx dials with its own net.Dialer, and the test
// database is local anyway. httptest servers listen on loopback and are
// allowed.
package nonet

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"sync"
	"testing"
)

var (
	mu       sync.Mutex
	attempts []string
)

// ErrRefused is what a refused dial returns.
type ErrRefused struct{ Addr string }

func (e *ErrRefused) Error() string {
	return "nonet: a test dialled " + e.Addr + "; tests must not reach the network (use fakewa)"
}

// Install makes http.DefaultTransport refuse non-loopback addresses. It is
// idempotent and changes the transport in place, because whatsmeow requires
// http.DefaultTransport to stay an *http.Transport.
func Install() {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		panic("nonet: http.DefaultTransport is not an *http.Transport")
	}
	var d net.Dialer
	t.Proxy = nil // a proxy would turn a refused host into an allowed loopback dial
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !Loopback(addr) {
			mu.Lock()
			attempts = append(attempts, addr)
			mu.Unlock()
			return nil, &ErrRefused{Addr: addr}
		}
		return d.DialContext(ctx, network, addr)
	}
}

// Loopback reports whether addr (host:port) names this machine, without a
// DNS lookup.
func Loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Attempts is every refused address so far, in order.
func Attempts() []string {
	mu.Lock()
	defer mu.Unlock()
	return slices.Clone(attempts)
}

// Main is a TestMain: Install, run the tests, and fail if any dialled out.
func Main(m *testing.M) {
	Install()
	code := m.Run()
	if a := Attempts(); len(a) > 0 {
		fmt.Fprintf(os.Stderr, "nonet: tests in this package tried to reach the network %d time(s): %v\n", len(a), a)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

package nonet_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"whatserver2/internal/nonet"
)

func TestInstallRefusesTheInternetAndKeepsLoopback(t *testing.T) {
	nonet.Install()
	// 192.0.2.0/24 is TEST-NET-1: never routed, so even a broken guard
	// cannot reach anybody from here.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://192.0.2.1:443/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("a non-loopback dial went through")
	}
	var refused *nonet.ErrRefused
	if !errors.As(err, &refused) {
		t.Fatalf("not refused by the guard: %v", err)
	}
	if !slices.Contains(nonet.Attempts(), "192.0.2.1:443") {
		t.Fatalf("the attempt was not recorded: %v", nonet.Attempts())
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	req, err = http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("loopback refused: %v", err)
	}
	_ = resp.Body.Close()
}

func TestLoopback(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:80": true, "[::1]:443": true, "localhost:5432": true, "127.8.9.1:1": true,
		"web.whatsapp.com:443": false, "157.240.0.53:443": false, "[2a03:2880::1]:443": false, "localhost.evil:1": false,
	} {
		if got := nonet.Loopback(addr); got != want {
			t.Errorf("Loopback(%q) = %v, want %v", addr, got, want)
		}
	}
}

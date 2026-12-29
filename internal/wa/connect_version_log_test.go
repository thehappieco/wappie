package wa_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"testing"

	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types/events"

	"whatserver2/internal/wa"
	"whatserver2/internal/wa/fakewa"
)

// lockedBuffer is a log destination the device's goroutines share.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// connectVersions returns the version of every "connecting with WhatsApp Web
// version" record, failing t on one that is not INFO or carries more than
// the device id and the version.
func (b *lockedBuffer) connectVersions(t *testing.T, device string) []string {
	t.Helper()
	b.mu.Lock()
	lines := strings.Split(strings.TrimSpace(b.buf.String()), "\n")
	b.mu.Unlock()
	var versions []string
	for _, line := range lines {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if rec["msg"] != "connecting with WhatsApp Web version" {
			continue
		}
		var keys []string
		for k := range rec {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if got := strings.Join(keys, ","); got != "device,level,msg,time,version" {
			t.Fatalf("connect version record has %s: %s", got, line)
		}
		if rec["level"] != "INFO" || rec["device"] != device {
			t.Fatalf("connect version record: %s", line)
		}
		versions = append(versions, rec["version"].(string))
	}
	return versions
}

const logDevice = "11111111-1111-1111-1111-111111111111"

func loggedDevice(t *testing.T, v *wa.Versions, out *lockedBuffer) *fakewa.Client {
	t.Helper()
	fake := fakewa.New()
	dev, err := wa.NewDevice(wa.DeviceConfig{
		ID: logDevice, TenantID: "22222222-2222-2222-2222-222222222222",
		Client: fake, Store: &memStore{}, Versions: v,
		Log: slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: slog.LevelInfo})),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dev.Stop(context.Background()) })
	if err := dev.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	fake.Emit(&events.Connected{})
	return fake
}

// TestConnectLogsTheAdvertisedVersion: every connectWithBackoff attempt logs, at INFO,
// the version it advertises; a 405 recovery's reconnect logs the newer one.
func TestConnectLogsTheAdvertisedVersion(t *testing.T) {
	_, v := newWebVersions(oldVersion, newVersion)
	out := &lockedBuffer{}
	fake := loggedDevice(t, v, out)
	if got := out.connectVersions(t, logDevice); len(got) != 1 || got[0] != oldVersion.String() {
		t.Fatalf("versions logged at start: %v", got)
	}
	fake.Emit(&events.ClientOutdated{})
	waitFor(t, "the reconnect", func() bool { return fake.Connects() == 2 })
	got := out.connectVersions(t, logDevice)
	if len(got) != 2 || got[0] != oldVersion.String() || got[1] != newVersion.String() {
		t.Fatalf("versions logged: %v", got)
	}
}

// TestConnectLogsWhatsmeowsVersionWithoutVersions: with no Versions the
// device advertises whatsmeow's own version, and logs that.
func TestConnectLogsWhatsmeowsVersionWithoutVersions(t *testing.T) {
	out := &lockedBuffer{}
	loggedDevice(t, nil, out)
	if got := out.connectVersions(t, logDevice); len(got) != 1 || got[0] != store.GetWAVersion().String() {
		t.Fatalf("versions logged: %v", got)
	}
}

package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"whatserver2/internal/config"
	"whatserver2/internal/wa"
)

func TestLinkedDeviceNameMatchesConfig(t *testing.T) {
	if config.WALinkedDeviceName != wa.LinkedDeviceName {
		t.Fatalf("config names links %q, wa registers %q", config.WALinkedDeviceName, wa.LinkedDeviceName)
	}
}

func TestLogObsoleteDeviceName(t *testing.T) {
	for _, tc := range []struct{ old, want string }{
		{"", ""},
		{"whappie cloud", `level=WARN msg="WS_WA_DEVICE_NAME is obsolete and can be removed; new WhatsApp links are named wappie and existing links keep their name until linked again" value="whappie cloud"`},
	} {
		var buf bytes.Buffer
		cfg := config.Config{WADeviceName: config.WALinkedDeviceName, WADeviceNameObsolete: tc.old}
		logObsoleteSettings(cfg, slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{
			ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
				if a.Key == slog.TimeKey {
					return slog.Attr{}
				}
				return a
			},
		})))
		if got := strings.TrimSpace(buf.String()); got != tc.want {
			t.Fatalf("obsolete %q logged %q, want %q", tc.old, got, tc.want)
		}
	}
}

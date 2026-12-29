package config

import (
	"strings"
	"testing"
)

func TestWhatsAppDeviceName(t *testing.T) {
	for _, tc := range []struct {
		name, value, obsolete string
	}{
		{"default", "", ""},
		{"explicit", "wappie", ""},
		{"trimmed", " wappie ", ""},
		// Deployed runtime files still carry the retired spellings. They must
		// keep loading, renamed, so the next release starts with them unchanged.
		{"legacy standalone", "whappie", "whappie"},
		{"legacy managed", "whappie cloud", "whappie cloud"},
		{"legacy trimmed", " whappie cloud ", "whappie cloud"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			minimalEnv(t)
			t.Setenv("WS_WA_DEVICE_NAME", tc.value)
			cfg, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.WADeviceName != "wappie" || cfg.WADeviceNameObsolete != tc.obsolete {
				t.Fatalf("device name = %q (obsolete %q), want wappie (obsolete %q)",
					cfg.WADeviceName, cfg.WADeviceNameObsolete, tc.obsolete)
			}
		})
	}
}

func TestWhatsAppDeviceNameRejectsUnsupportedBrand(t *testing.T) {
	for _, value := range []string{"whatsmeow", "wappie cloud", "Wappie", "wappie.", `"whappie cloud"`} {
		t.Run(value, func(t *testing.T) {
			minimalEnv(t)
			t.Setenv("WS_WA_DEVICE_NAME", value)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "WS_WA_DEVICE_NAME") {
				t.Fatalf("expected device name configuration error, got %v", err)
			}
		})
	}
}

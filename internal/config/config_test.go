package config

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// minimalEnv is the smallest set of variables that must load cleanly.
func minimalEnv(t *testing.T) {
	t.Helper()
	for k, v := range map[string]string{
		"WS_POSTGRES_DSN":  "postgres://user:hunter2@localhost:5433/whatserver2?sslmode=disable",
		"WS_S3_BUCKET":     "whatserver2-media",
		"WS_S3_ACCESS_KEY": "whatserver",
		"WS_S3_SECRET_KEY": "devdevdev",
		// Required in prod, so set here for the tests that load prod.
		"WS_LOGIN_DECOY_KEY_HEX": strings.Repeat("5a", 32),
	} {
		t.Setenv(k, v)
	}
}

func TestLoadDefaults(t *testing.T) {
	minimalEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Env != EnvDev {
		t.Errorf("Env = %q, want dev", cfg.Env)
	}
	if cfg.HTTPAddr != ":8080" {
		t.Errorf("HTTPAddr = %q", cfg.HTTPAddr)
	}
	if cfg.Log.Format != "text" {
		t.Errorf("dev should default to text logs, got %q", cfg.Log.Format)
	}
	// History gets a smaller pool than live on purpose: a bulk backfill must
	// not be able to starve live ingest, which is what SetMaxOpenConns(1) let
	// happen in v1.
	if cfg.Postgres.HistoryConns >= cfg.Postgres.LiveConns {
		t.Errorf("history pool (%d) should be smaller than live (%d)",
			cfg.Postgres.HistoryConns, cfg.Postgres.LiveConns)
	}
}

// The stop record is in the API unit's state directory, beside the
// deletion ledger, unless WS_TOKEN_STOP_RECORD says otherwise, its spaces
// trimmed. Set but empty is unset, as for the ledger: only spaces alone
// mean none.
func TestTokenStopRecordSetting(t *testing.T) {
	minimalEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if DefaultTokenStopRecord != "/var/lib/wappie/token-stops.jsonl" || cfg.TokenStopRecord != DefaultTokenStopRecord {
		t.Fatalf("the default stop record: %q", cfg.TokenStopRecord)
	}
	for set, want := range map[string]string{" /srv/wappie/token-stops.jsonl ": "/srv/wappie/token-stops.jsonl", "  ": "", "": DefaultTokenStopRecord} {
		t.Setenv("WS_TOKEN_STOP_RECORD", set)
		if cfg, err := Load(); err != nil || cfg.TokenStopRecord != want {
			t.Fatalf("WS_TOKEN_STOP_RECORD=%q: %q, %v; want %q", set, cfg.TokenStopRecord, err, want)
		}
	}
}

func TestProdDefaultsToJSONLogs(t *testing.T) {
	minimalEnv(t)
	t.Setenv("WS_ENV", "prod")
	t.Setenv("WS_POSTGRES_DSN", "postgres://user:hunter2@db/whatserver2")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Log.Format != "json" {
		t.Errorf("prod should default to json logs, got %q", cfg.Log.Format)
	}
}

// The whole point of an env-only loader is that a missing variable stops the
// process instead of silently falling back to something insecure.
func TestRequiredVarsAreRequired(t *testing.T) {
	for _, missing := range []string{
		"WS_POSTGRES_DSN", "WS_S3_BUCKET", "WS_S3_ACCESS_KEY", "WS_S3_SECRET_KEY",
	} {
		t.Run(missing, func(t *testing.T) {
			minimalEnv(t)
			t.Setenv(missing, "")
			if _, err := Load(); err == nil {
				t.Fatalf("Load succeeded without %s", missing)
			}
		})
	}
}

// Load reports every problem at once so a bad deployment is fixable in one
// pass rather than one restart per typo.
func TestLoadReportsAllErrorsAtOnce(t *testing.T) {
	minimalEnv(t)
	t.Setenv("WS_POSTGRES_DSN", "")
	t.Setenv("WS_S3_BUCKET", "")
	t.Setenv("WS_LOG_LEVEL", "verbose")
	_, err := Load()
	if err == nil {
		t.Fatal("expected an error")
	}
	msg := err.Error()
	for _, want := range []string{"WS_POSTGRES_DSN", "WS_S3_BUCKET", "WS_LOG_LEVEL"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error does not mention %s:\n%s", want, msg)
		}
	}
}

func TestInvalidValues(t *testing.T) {
	for name, kv := range map[string][2]string{
		"log level":     {"WS_LOG_LEVEL", "verbose"},
		"log format":    {"WS_LOG_FORMAT", "xml"},
		"env":           {"WS_ENV", "staging"},
		"non-numeric":   {"WS_PG_LIVE_CONNS", "many"},
		"zero conns":    {"WS_PG_LIVE_CONNS", "0"},
		"bad duration":  {"WS_PG_STATEMENT_TIMEOUT", "30 seconds"},
		"zero duration": {"WS_PG_STATEMENT_TIMEOUT", "0s"},
		"bad bool":      {"WS_S3_USE_SSL", "yes-please"},
		"short key":     {"WS_LOGIN_DECOY_KEY_HEX", strings.Repeat("ab", 16)},
		"non-hex key":   {"WS_LOGIN_DECOY_KEY_HEX", strings.Repeat("zz", 32)},
	} {
		t.Run(name, func(t *testing.T) {
			minimalEnv(t)
			t.Setenv(kv[0], kv[1])
			if _, err := Load(); err == nil {
				t.Fatalf("Load accepted %s=%q", kv[0], kv[1])
			}
		})
	}
}

// Settings that are fine in dev and dangerous in production are checked, not
// merely defaulted.
func TestProdGuards(t *testing.T) {
	t.Run("rejects sslmode=disable", func(t *testing.T) {
		minimalEnv(t)
		t.Setenv("WS_ENV", "prod")
		err := mustFail(t)
		if !strings.Contains(err.Error(), "sslmode=disable") {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("rejects cleartext object storage", func(t *testing.T) {
		minimalEnv(t)
		t.Setenv("WS_ENV", "prod")
		t.Setenv("WS_POSTGRES_DSN", "postgres://user:pw@db/whatserver2")
		t.Setenv("WS_S3_ENDPOINT", "http://minio:9000")
		t.Setenv("WS_S3_USE_SSL", "false")
		err := mustFail(t)
		if !strings.Contains(err.Error(), "cleartext") {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("rejects the wire log", func(t *testing.T) {
		minimalEnv(t)
		t.Setenv("WS_POSTGRES_DSN", "postgres://user:pw@db/whatserver2")
		t.Setenv("WS_LOG_WIRE", "true")
		// Unset is dev for everything else.
		for _, env := range []string{"prod", ""} {
			t.Setenv("WS_ENV", env)
			if err := mustFail(t); !strings.Contains(err.Error(), "plaintext") {
				t.Errorf("WS_ENV=%q: error = %v", env, err)
			}
		}
		t.Setenv("WS_ENV", "dev")
		if cfg, err := Load(); err != nil || !cfg.Log.Wire {
			t.Errorf("WS_ENV=dev: %v %v", cfg.Log.Wire, err)
		}
	})
	t.Run("requires the login decoy key", func(t *testing.T) {
		minimalEnv(t)
		t.Setenv("WS_ENV", "prod")
		t.Setenv("WS_POSTGRES_DSN", "postgres://user:pw@db/whatserver2")
		t.Setenv("WS_LOGIN_DECOY_KEY_HEX", "")
		err := mustFail(t)
		if !strings.Contains(err.Error(), "WS_LOGIN_DECOY_KEY_HEX") {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("runs without the login decoy key in dev", func(t *testing.T) {
		minimalEnv(t)
		t.Setenv("WS_LOGIN_DECOY_KEY_HEX", "")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("dev should run with a per-process decoy key: %v", err)
		}
		if cfg.LoginDecoyKey != nil {
			t.Errorf("LoginDecoyKey = %x, want none", cfg.LoginDecoyKey)
		}
	})
	t.Run("allows both in dev", func(t *testing.T) {
		minimalEnv(t)
		t.Setenv("WS_S3_ENDPOINT", "http://localhost:9000")
		t.Setenv("WS_S3_USE_SSL", "false")
		if _, err := Load(); err != nil {
			t.Fatalf("dev should allow local plaintext: %v", err)
		}
	})
}

// The decoy key is a secret: if it leaked, decoys could be computed again.
func TestLoginDecoyKeyNeverRendered(t *testing.T) {
	minimalEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.LoginDecoyKey) != 32 {
		t.Fatalf("LoginDecoyKey has %d bytes, want 32", len(cfg.LoginDecoyKey))
	}
	for _, s := range []string{cfg.String(), fmt.Sprint(cfg), fmt.Sprintf("%+v", cfg)} {
		if strings.Contains(s, "5a5a") || strings.Contains(s, "ZZZZ") || strings.Contains(s, "90 90") {
			t.Fatalf("the decoy key is rendered: %s", s)
		}
	}
}

func mustFail(t *testing.T) error {
	t.Helper()
	_, err := Load()
	if err == nil {
		t.Fatal("expected an error")
	}
	return err
}

// The v1 server logged its whole config, and its config held live secrets.
// Nothing that renders configuration may ever emit a credential.
func TestNoSecretsInRenderedConfig(t *testing.T) {
	minimalEnv(t)
	t.Setenv("WS_S3_SECRET_KEY", "s3-secret-please-do-not-print")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	rendered := cfg.String() + " " + cfg.Postgres.RedactedDSN()
	for _, secret := range []string{"hunter2", "s3-secret-please-do-not-print", "devdevdev"} {
		if strings.Contains(rendered, secret) {
			t.Errorf("rendered config leaks %q:\n%s", secret, rendered)
		}
	}
	// Redaction must not destroy the parts that make the log useful.
	for _, want := range []string{"localhost:5433", "whatserver2", "user"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("rendered config lost %q, which makes it useless for debugging:\n%s", want, rendered)
		}
	}
}

// url.Parse quotes the whole DSN in its error, and this one goes to stderr
// before there is any logger to mask it.
func TestABadDSNIsNotRepeated(t *testing.T) {
	minimalEnv(t)
	t.Setenv("WS_POSTGRES_DSN", "postgres://user:hunter2%zz@db/x")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "WS_POSTGRES_DSN is not a valid URL") {
		t.Fatalf("Load: %v", err)
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Errorf("the error repeats the password: %v", err)
	}
}

func TestRedactedDSNEdgeCases(t *testing.T) {
	for name, tc := range map[string]struct{ dsn, wantContains, wantNotContains string }{
		"no password":  {"postgres://user@db/x", "user", "xxxxx"},
		"no user info": {"postgres://db/x", "db", "xxxxx"},
		"unparseable":  {"://:::", "unparseable", ""},
		"in the query": {"postgres://db/x?user=u&password=hunter2&sslmode=disable", "sslmode=disable", "hunter2"},
		"odd escaping": {"postgres://db/x?user=u&password=hun%zz2", "unparseable", "hun"},
		"semicolon":    {"postgres://db/x?password=hunter2;x", "unparseable", "hunter2"},
		"no slashes":   {"user:hunter2@db:5432/x", "unparseable", "hunter2"},
		"as key=value": {"host=db user=u password=hunter2", "unparseable", "hunter2"},
	} {
		t.Run(name, func(t *testing.T) {
			got := Postgres{DSN: tc.dsn}.RedactedDSN()
			if !strings.Contains(got, tc.wantContains) {
				t.Errorf("RedactedDSN(%q) = %q, want it to contain %q", tc.dsn, got, tc.wantContains)
			}
			if tc.wantNotContains != "" && strings.Contains(got, tc.wantNotContains) {
				t.Errorf("RedactedDSN(%q) = %q, should not contain %q", tc.dsn, got, tc.wantNotContains)
			}
		})
	}
}

func TestDurationsParse(t *testing.T) {
	minimalEnv(t)
	t.Setenv("WS_PG_STATEMENT_TIMEOUT", "45s")
	t.Setenv("WS_PG_CONN_MAX_LIFETIME", "2h")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Postgres.StatementTimeout != 45*time.Second {
		t.Errorf("StatementTimeout = %v", cfg.Postgres.StatementTimeout)
	}
	if cfg.Postgres.ConnMaxLifetime != 2*time.Hour {
		t.Errorf("ConnMaxLifetime = %v", cfg.Postgres.ConnMaxLifetime)
	}
}

// Object storage is not required until media exists in phase 4. Demanding
// credentials for an unimplemented subsystem is friction with no safety
// benefit, and it blocked commands that never touch storage at all.
func TestStorageIsOptional(t *testing.T) {
	t.Setenv("WS_POSTGRES_DSN", "postgres://user:pw@localhost:5432/db?sslmode=disable")
	for _, k := range []string{"WS_S3_BUCKET", "WS_S3_ACCESS_KEY", "WS_S3_SECRET_KEY"} {
		t.Setenv(k, "")
	}
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load should succeed without object storage: %v", err)
	}
	if cfg.Storage.Configured {
		t.Error("Configured should be false when nothing is set")
	}
	if !strings.Contains(cfg.String(), "unconfigured") {
		t.Errorf("the startup line should say storage is unconfigured: %s", cfg.String())
	}
}

// All three or none. A bucket with no credentials is a mistake worth catching
// at boot rather than at the first upload.
func TestHalfConfiguredStorageIsRejected(t *testing.T) {
	for name, set := range map[string][]string{
		"bucket only":      {"WS_S3_BUCKET"},
		"credentials only": {"WS_S3_ACCESS_KEY", "WS_S3_SECRET_KEY"},
		"missing secret":   {"WS_S3_BUCKET", "WS_S3_ACCESS_KEY"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("WS_POSTGRES_DSN", "postgres://user:pw@localhost:5432/db?sslmode=disable")
			for _, k := range []string{"WS_S3_BUCKET", "WS_S3_ACCESS_KEY", "WS_S3_SECRET_KEY"} {
				t.Setenv(k, "")
			}
			for _, k := range set {
				t.Setenv(k, "value")
			}
			_, err := Load()
			if err == nil {
				t.Fatal("a half-configured store was accepted")
			}
			if !strings.Contains(err.Error(), "half configured") {
				t.Errorf("error should explain: %v", err)
			}
		})
	}
}

func TestFullyConfiguredStorage(t *testing.T) {
	minimalEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Storage.Configured {
		t.Error("Configured should be true when all three are set")
	}
}

// The number offline alerts' threshold is 30 minutes unless set, and only
// whole minutes from 5m to 24h are taken.
func TestNumberOfflineAlertAfter(t *testing.T) {
	minimalEnv(t)
	cfg, err := Load()
	if err != nil || cfg.NumberOfflineAlertAfter != 30*time.Minute {
		t.Fatalf("default: %v, %v", cfg.NumberOfflineAlertAfter, err)
	}
	t.Setenv("WS_NUMBER_OFFLINE_ALERT_AFTER", "2h")
	if cfg, err := Load(); err != nil || cfg.NumberOfflineAlertAfter != 2*time.Hour {
		t.Fatalf("2h: %v, %v", cfg.NumberOfflineAlertAfter, err)
	}
	for _, v := range []string{"4m", "25h", "90s", "30m30s", "0s", "-30m", "half an hour"} {
		t.Setenv("WS_NUMBER_OFFLINE_ALERT_AFTER", v)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "WS_NUMBER_OFFLINE_ALERT_AFTER") {
			t.Errorf("%q accepted: %v", v, err)
		}
	}
}

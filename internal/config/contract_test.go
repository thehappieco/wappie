package config

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// The documentation placeholders AWS itself uses: no real account or key.
const (
	testKeyARN = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	testRegion = "eu-west-1"
	// The current envelope's path, as the installer makes it.
	sealedCurrent = "/opt/wappie/sealed/contract-secret.thcseal"
)

func prodContract(t *testing.T) {
	t.Helper()
	minimalEnv(t)
	t.Setenv("WS_ENV", "prod")
	t.Setenv("WS_POSTGRES_DSN", "postgres://user:hunter2@db/whatserver2")
	t.Setenv("WS_CONTRACT_SOCKET", "/run/platform/contract.sock")
	t.Setenv("WS_CONTRACT_SECRET_FILE", sealedCurrent)
	t.Setenv("WS_CONTRACT_SECRET_OTHER_FILE", "/opt/wappie/sealed/contract-secret.other.thcseal")
	t.Setenv("WS_CONTRACT_KMS_KEY_ARN", testKeyARN)
	t.Setenv("WS_CONTRACT_KMS_REGION", testRegion)
}

func TestContractIsOffByDefault(t *testing.T) {
	minimalEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Contract.Configured() || cfg.Contract.Transport() != "none" || cfg.Contract.Sealed() {
		t.Fatalf("defaults: %+v", cfg.Contract)
	}
	if cfg.Contract.LoadedFile != DefaultContractLoaded {
		t.Fatalf("loaded file: %q", cfg.Contract.LoadedFile)
	}
}

func TestContractInProduction(t *testing.T) {
	prodContract(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Contract
	if !c.Configured() || c.Transport() != "socket" || !c.Sealed() || c.KMSRegion != testRegion {
		t.Fatalf("%+v", c)
	}
	// LoadContract reads the same, without the rest of the configuration.
	for _, k := range []string{"WS_POSTGRES_DSN", "WS_S3_BUCKET", "WS_S3_ACCESS_KEY", "WS_S3_SECRET_KEY"} {
		t.Setenv(k, "")
	}
	only, env, err := LoadContract()
	if err != nil || env != EnvProd || only != c {
		t.Fatalf("LoadContract: %+v %s %v", only, env, err)
	}
}

func TestContractRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  map[string]string
		want string
	}{
		{"the secret as a setting", map[string]string{"WS_CONTRACT_SECRET": "x"}, "WS_CONTRACT_SECRET is refused"},
		{"an empty secret setting", map[string]string{"WS_CONTRACT_SECRET": ""}, "WS_CONTRACT_SECRET is refused"},
		{"no socket", map[string]string{"WS_CONTRACT_SOCKET": ""}, "half configured"},
		{"the development address", map[string]string{"WS_CONTRACT_ADDR": "127.0.0.1:8291"}, "exclusive"},
		{"the development address alone", map[string]string{"WS_CONTRACT_SOCKET": "", "WS_CONTRACT_ADDR": "127.0.0.1:8291"}, "refused in prod"},
		{"a relative socket", map[string]string{"WS_CONTRACT_SOCKET": "contract.sock"}, "absolute path"},
		{"no secret file", map[string]string{"WS_CONTRACT_SECRET_FILE": ""}, "WS_CONTRACT_SECRET_FILE is required"},
		{"no other file", map[string]string{"WS_CONTRACT_SECRET_OTHER_FILE": ""}, "WS_CONTRACT_SECRET_OTHER_FILE is required in prod"},
		{"the same file twice", map[string]string{"WS_CONTRACT_SECRET_OTHER_FILE": sealedCurrent}, "another file"},
		{"no key", map[string]string{"WS_CONTRACT_KMS_KEY_ARN": "", "WS_CONTRACT_KMS_REGION": ""}, "required in prod"},
		{"a key without its region", map[string]string{"WS_CONTRACT_KMS_REGION": ""}, "go together"},
		{"an alias", map[string]string{"WS_CONTRACT_KMS_KEY_ARN": "arn:aws:kms:eu-west-1:111122223333:alias/wappie-contract-prod"}, "never an alias"},
		{"a key in another region", map[string]string{"WS_CONTRACT_KMS_REGION": "us-east-1"}, "never an alias"},
		{"a bare key id", map[string]string{"WS_CONTRACT_KMS_KEY_ARN": testKeyARN[strings.LastIndex(testKeyARN, "/")+1:]}, "never an alias"},
		{"a relative file", map[string]string{"WS_CONTRACT_SECRET_FILE": "sealed/contract-secret.thcseal"}, "absolute path in prod"},
		{"a relative published load", map[string]string{"WS_CONTRACT_LOADED_FILE": "contract-secrets.loaded"}, "absolute path in prod"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prodContract(t)
			for k, v := range tc.set {
				t.Setenv(k, v)
			}
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
			// No message echoes a value it refuses.
			if err != nil && (strings.Contains(err.Error(), "111122223333") || strings.Contains(err.Error(), "=x")) {
				t.Fatalf("the error echoes a value: %v", err)
			}
			if _, _, err := LoadContract(); err == nil {
				t.Fatal("LoadContract accepted what Load refuses")
			}
		})
	}
}

// The mode the installation was last left at: optional, one of the three,
// checked with or without a contract, and only a mode below it is lower.
func TestContractExpectedMode(t *testing.T) {
	below := map[string][]string{"": nil, "off": nil, "observe": {"off"}, "enforce": {"off", "observe"}}
	for expected, lower := range below {
		minimalEnv(t)
		t.Setenv("WS_CONTRACT_EXPECTED_MODE", " "+expected+" ")
		cfg, err := Load()
		if err != nil || cfg.Contract.ExpectedMode != expected {
			t.Fatalf("%q: %q %v", expected, cfg.Contract.ExpectedMode, err)
		}
		for _, mode := range []string{"off", "observe", "enforce", "unknown", ""} {
			if got := cfg.Contract.ModeBelow(mode); got != slices.Contains(lower, mode) {
				t.Errorf("expected %q, at %q: lower is %v", expected, mode, got)
			}
		}
	}
	for _, set := range []func(*testing.T){minimalEnv, prodContract} {
		set(t)
		t.Setenv("WS_CONTRACT_EXPECTED_MODE", "Enforce")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "WS_CONTRACT_EXPECTED_MODE must be off, observe or enforce") {
			t.Fatalf("an unknown mode: %v", err)
		}
	}
}

func TestContractInDevelopment(t *testing.T) {
	minimalEnv(t)
	t.Setenv("WS_CONTRACT_ADDR", "127.0.0.1:8291")
	t.Setenv("WS_CONTRACT_SECRET_FILE", "contract-secret.txt")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c := cfg.Contract; c.Transport() != "tcp" || c.Sealed() || c.SecretOtherFile != "" {
		t.Fatalf("%+v", c)
	}
	for _, addr := range []string{"[::1]:8291", "127.0.0.2:8291"} {
		t.Setenv("WS_CONTRACT_ADDR", addr)
		if _, err := Load(); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	for _, addr := range []string{"10.0.0.1:8291", "localhost:8291", "0.0.0.0:8291", "127.0.0.1", "127.0.0.1:"} {
		t.Setenv("WS_CONTRACT_ADDR", addr)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "loopback IP") {
			t.Errorf("%s: %v", addr, err)
		}
	}
	// Envelopes in development too, when a key is set.
	t.Setenv("WS_CONTRACT_ADDR", "127.0.0.1:8291")
	t.Setenv("WS_CONTRACT_KMS_KEY_ARN", testKeyARN)
	t.Setenv("WS_CONTRACT_KMS_REGION", testRegion)
	if cfg, err = Load(); err != nil || !cfg.Contract.Sealed() {
		t.Fatalf("%+v %v", cfg.Contract, err)
	}
	t.Setenv("WS_ENV", "staging")
	if _, _, err := LoadContract(); err == nil {
		t.Fatal("LoadContract took an unknown WS_ENV")
	}
	t.Setenv("WS_ENV", "dev")
	// The secret as a setting is refused in development too, with the
	// transport and without one: nothing reads it.
	t.Setenv("WS_CONTRACT_SECRET", "x")
	for _, transport := range []bool{true, false} {
		if !transport {
			for _, k := range []string{"WS_CONTRACT_ADDR", "WS_CONTRACT_SECRET_FILE", "WS_CONTRACT_KMS_KEY_ARN", "WS_CONTRACT_KMS_REGION"} {
				t.Setenv(k, "")
			}
		}
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "WS_CONTRACT_SECRET is refused") {
			t.Errorf("Load, transport %v: %v", transport, err)
		}
		if _, _, err := LoadContract(); err == nil || !strings.Contains(err.Error(), "WS_CONTRACT_SECRET is refused") {
			t.Errorf("LoadContract, transport %v: %v", transport, err)
		}
	}
}

func TestParseDotEnvTouchesNoEnvironment(t *testing.T) {
	const body = `
# runtime.env, as the installer reads it
WS_POSTGRES_DSN=postgres://wappie:hunter2@db/wappie
export WS_CONTRACT_KMS_KEY_ARN="arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
WS_CONTRACT_KMS_REGION = eu-west-1
WS_LOGIN_DECOY_KEY_HEX=00
WS_LOGIN_DECOY_KEY_HEX=01
`
	for _, k := range []string{"WS_POSTGRES_DSN", "WS_CONTRACT_KMS_KEY_ARN", "WS_CONTRACT_KMS_REGION"} {
		t.Setenv(k, "")
		if err := os.Unsetenv(k); err != nil {
			t.Fatal(err)
		}
	}
	// The keys named, and nothing else of the file; a key it does not name
	// may repeat.
	got, err := ParseDotEnv(strings.NewReader(body), "WS_CONTRACT_KMS_KEY_ARN", "WS_CONTRACT_KMS_REGION", "WS_ABSENT")
	if err != nil {
		t.Fatal(err)
	}
	if got["WS_CONTRACT_KMS_KEY_ARN"] != testKeyARN || got["WS_CONTRACT_KMS_REGION"] != testRegion || len(got) != 2 {
		t.Fatalf("%v", got)
	}
	for _, k := range []string{"WS_POSTGRES_DSN", "WS_CONTRACT_KMS_KEY_ARN", "WS_CONTRACT_KMS_REGION"} {
		if _, set := os.LookupEnv(k); set {
			t.Errorf("ParseDotEnv set %s", k)
		}
	}
	// A named key assigned twice is refused, by name and lines, never by
	// value: systemd would take the last, LoadDotEnv the first.
	_, err = ParseDotEnv(strings.NewReader(body+"WS_CONTRACT_KMS_KEY_ARN=arn:aws:kms:eu-west-1:111122223333:key/other\n"),
		"WS_CONTRACT_KMS_KEY_ARN", "WS_CONTRACT_KMS_REGION")
	if err == nil || !strings.Contains(err.Error(), "WS_CONTRACT_KMS_KEY_ARN is assigned twice, lines 4 and 8") ||
		strings.Contains(err.Error(), "arn:") {
		t.Fatalf("a repeated key: %v", err)
	}
	// A malformed line is named, its text never echoed: it may be a secret.
	_, err = ParseDotEnv(strings.NewReader("WS_OK=1\nhunter2-pasted-alone\n"), "WS_OK")
	if err == nil || !strings.Contains(err.Error(), "line 2") || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("malformed: %v", err)
	}
	if _, err := ParseDotEnv(strings.NewReader("=value\n"), "WS_OK"); err == nil || !strings.Contains(err.Error(), "empty key") {
		t.Fatalf("empty key: %v", err)
	}
}

// TestTokenSwitchesAreCheckedWithTheConnectorOff (F12): with the contract
// configured and MCP off, a deny list or a default that does not parse
// refuses to start, since platform tokens read both; with neither
// configured, they stay a disabled connector's leftovers.
func TestTokenSwitchesAreCheckedWithTheConnectorOff(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"deny not a uuid":   {"WS_MCP_DENY_TENANTS": "acme"},
		"deny half a list":  {"WS_MCP_DENY_TENANTS": "0199aaaa-bbbb-7ccc-8ddd-eeeeeeeeeeee,acme"},
		"default neither":   {"WS_MCP_WORKSPACE_DEFAULT": "true"},
		"deny the nil uuid": {"WS_MCP_DENY_TENANTS": "00000000-0000-0000-0000-000000000000"},
	} {
		t.Run(name, func(t *testing.T) {
			minimalEnv(t)
			for k, v := range env {
				t.Setenv(k, v)
			}
			if _, err := Load(); err != nil {
				t.Fatalf("with no contract: %v", err)
			}
			t.Setenv("WS_CONTRACT_ADDR", "127.0.0.1:8291")
			t.Setenv("WS_CONTRACT_SECRET_FILE", "contract-secret.txt")
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "WS_MCP_") {
				t.Fatalf("with the contract: %v", err)
			}
		})
	}
	minimalEnv(t)
	t.Setenv("WS_CONTRACT_ADDR", "127.0.0.1:8291")
	t.Setenv("WS_CONTRACT_SECRET_FILE", "contract-secret.txt")
	t.Setenv("WS_MCP_DENY_TENANTS", "0199aaaa-bbbb-7ccc-8ddd-eeeeeeeeeeee")
	t.Setenv("WS_MCP_WORKSPACE_DEFAULT", "on")
	cfg, err := Load()
	if err != nil || len(cfg.MCP.DenyTenants) != 1 || !cfg.MCP.WorkspaceDefault {
		t.Fatalf("a good deny list and default: %v %+v", err, cfg.MCP.DenyTenants)
	}
}

// WS_TRIAL_KEY_RETIRED lists sha256 sums, by commas or spaces; anything
// else is refused, naming the setting, never its value.
func TestTrialKeyRetired(t *testing.T) {
	minimalEnv(t)
	a, b := strings.Repeat("ab", 32), strings.Repeat("0F", 32)
	t.Setenv("WS_TRIAL_KEY_RETIRED", a+", "+b)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Contract.TrialKeyRetiredSums(); len(got) != 2 || got[0] != a || got[1] != strings.ToLower(b) {
		t.Fatalf("the sums: %v", got)
	}
	t.Setenv("WS_TRIAL_KEY_RETIRED", "not-a-sum")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "WS_TRIAL_KEY_RETIRED") || strings.Contains(err.Error(), "not-a-sum") {
		t.Fatalf("a bad sum: %v", err)
	}
}

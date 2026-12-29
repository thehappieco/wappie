// Package config loads configuration from the environment.
//
// Environment only, deliberately. The v1 server read a config.yaml that was
// tracked in git, and that file ended up holding a live api_key and a real
// media_signing_key_hex. A file that is convenient to edit is a file that gets
// committed. Secrets here arrive through the process environment and are never
// written back out, and String() redacts them so a debug log cannot leak one.
package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"whatserver2/internal/browserorigin"
)

type Config struct {
	BrowserOrigins browserorigin.Policy
	Env            Env
	HTTPAddr       string
	// CallsEnabled attaches the native WhatsApp calling adapter to each device.
	CallsEnabled bool
	// WADeviceName identifies new links in the phone's Linked devices list.
	// It is always wappie; the setting remains so old files keep loading.
	WADeviceName string
	// WADeviceNameObsolete holds a retired WS_WA_DEVICE_NAME value (whappie or
	// whappie cloud) that Load accepted and replaced with wappie, so the server
	// can say once at start that the setting can be removed. Empty otherwise.
	WADeviceNameObsolete string
	// MetricsAddr serves /metrics, /healthz and /readyz on a listener of
	// their own when set, so the public port carries only what clients need
	// and the probes stay on the private network. Empty keeps them on
	// HTTPAddr, which is right for a single-host deployment behind nothing.
	MetricsAddr string
	// TrustedProxies are the addresses whose X-Forwarded-For header names
	// the real client. Empty means the connection's own address is the
	// client, which is right for a server exposed directly and wrong behind
	// a reverse proxy — where every caller would then share one rate limit.
	TrustedProxies []netip.Prefix
	Postgres       Postgres
	Storage        Storage
	Web            Web
	Passkeys       Passkeys
	Signup         Signup
	// Platform is sign-in through an external identity provider (The Happie
	// Co's id. in the cloud); off unless WS_PLATFORM_ISSUER is set.
	Platform Platform
	// LoginDecoyKey keys the sign-in challenge answered for an address with
	// no account, so that answer cannot be computed from the address alone.
	// It has to persist: a decoy that changes on restart, while a real salt
	// never does, gives the answer away. Required in prod; without it a dev
	// server uses a key that lasts as long as the process.
	LoginDecoyKey []byte
	// MCP is the hosted assistant connector, off unless a reader runs here.
	MCP MCP
	Log Log
	// Deletion is how deleted numbers are kept and purged (decision 0038).
	Deletion Deletion
	// TokenStopRecord is the file, outside the database, of the operator's
	// token stops and lifts, which a restore of Wappie's database replays
	// (WS_TOKEN_STOP_RECORD): each line a selector, a time and whether it
	// was a lift. It must outlive the process and be in the host's backups.
	// Unset or empty is the default; spaces alone mean none.
	TokenStopRecord string
	// Contract is how this server reaches the platform's product contract
	// (decision 0040), off unless WS_CONTRACT_SOCKET (or, in development,
	// WS_CONTRACT_ADDR) is set.
	Contract Contract
	// NumberOfflineAlertAfter is how long a number this server should keep
	// connected stays not online before the operator is mailed
	// (WS_NUMBER_OFFLINE_ALERT_AFTER, whole minutes from 5m to 24h; 30m by
	// default). The mail needs WS_SECURITY_ALERT_EMAIL, a mail server and
	// the deletion ledger's directory, as the reader clock alerts do.
	NumberOfflineAlertAfter time.Duration
}

// DefaultNumberOfflineAlertAfter is NumberOfflineAlertAfter unless
// WS_NUMBER_OFFLINE_ALERT_AFTER says otherwise.
const DefaultNumberOfflineAlertAfter = 30 * time.Minute

// Deletion holds the deletion ledger's path and the purge's valve.
type Deletion struct {
	// Ledger is the append-only file, outside the database, of every
	// deletion, recovery, purge and move of a number, which a restore
	// replays (WS_DELETION_LEDGER). It must outlive the process and be in
	// the host's backups: on a self-hosted install, a persistent path.
	Ledger string
	// PurgeHold stops the 30-day purge of deleted numbers for an incident
	// (WS_DELETED_NUMBER_PURGE=hold); every pass then says how many are
	// due. It is never a way to keep a number past its 30 days.
	PurgeHold bool
}

// WALinkedDeviceName is the one name new WhatsApp links show on the phone
// (WS_WA_DEVICE_NAME). The wa package registers the same name.
const WALinkedDeviceName = "wappie"

// DefaultDeletionLedger is the ledger's path unless WS_DELETION_LEDGER says
// otherwise: the API unit's state directory.
const DefaultDeletionLedger = "/var/lib/wappie/deletion-ledger.jsonl"

// DefaultTokenStopRecord is the stop record's path unless
// WS_TOKEN_STOP_RECORD says otherwise: the API unit's state directory,
// beside the deletion ledger.
//
//nolint:gosec // G101: a path, not a credential
const DefaultTokenStopRecord = "/var/lib/wappie/token-stops.jsonl"

// Web is the browser client, served as files from disk.
//
// Not embedded in the binary. Embedding would make `go build` depend on a
// frontend toolchain being installed, and CI has no Node; serving from a
// directory keeps the two builds independent and lets the client be replaced
// without restarting the server.
type Web struct {
	// Dir holds the built client. Empty, or a directory that does not exist,
	// means the server runs headless and says so once at boot rather than
	// answering every request with a mystery 404.
	Dir             string
	ExternalServers bool
}

type Env string

const (
	EnvDev  Env = "dev"
	EnvProd Env = "prod"
)

func (e Env) IsProd() bool { return e == EnvProd }

type Postgres struct {
	// DSN carries credentials. Never log it directly; use RedactedDSN.
	DSN string

	// Three pools, sized for three very different workloads. The v1 server
	// ran a single SQLite connection (SetMaxOpenConns(1)) and a 10k-message
	// history sync would monopolise it, stalling live traffic and sends
	// alike. Separate pools make that impossible by construction.
	LiveConns    int32 // ingest and websocket fan-out: latency sensitive
	HistoryConns int32 // bulk backfill: throughput oriented, deliberately capped
	APIConns     int32 // REST handlers

	ConnMaxLifetime  time.Duration
	ConnMaxIdleTime  time.Duration
	StatementTimeout time.Duration
}

type Storage struct {
	// Configured reports whether object storage is usable. False is legal
	// until media exists; the server logs that media is disabled and carries
	// on.
	Configured bool

	Endpoint  string // empty means real AWS S3
	Region    string
	Bucket    string
	AccessKey string
	SecretKey string
	UseSSL    bool

	// MaxMediaBytes bounds one attachment.
	//
	// A ceiling is not optional. The length in a message is the sender's
	// claim, not a measured fact, and nothing stops a hostile one announcing
	// eight kilobytes and then serving until the disk is full.
	MaxMediaBytes int64
}

type Log struct {
	Level  string // debug | info | warn | error
	Format string // json | text
	// Wire includes whatsmeow's own debug output, which is every protocol
	// node in both directions — message bodies in the clear. Development
	// only; Load refuses it unless WS_ENV=dev is set: a log level is a knob somebody
	// turns during an incident and this one would put everybody's messages
	// into whatever collects the logs.
	Wire bool
}

// Load reads configuration from the environment and validates it.
//
// It returns every problem at once rather than the first: a misconfigured
// deployment should be fixable in one pass, not one restart per typo.
func Load() (Config, error) {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	env := Env(str("WS_ENV", string(EnvDev)))
	if env != EnvDev && env != EnvProd {
		bad("WS_ENV: want %q or %q, got %q", EnvDev, EnvProd, env)
	}

	cfg := Config{
		CallsEnabled:   boolean("WS_CALLS_ENABLED", true, &errs),
		WADeviceName:   strings.TrimSpace(str("WS_WA_DEVICE_NAME", WALinkedDeviceName)),
		Signup:         loadSignup(&errs),
		LoginDecoyKey:  hexKey("WS_LOGIN_DECOY_KEY_HEX", &errs),
		MCP:            loadMCP(&errs),
		Passkeys:       Passkeys{RPID: strings.TrimSpace(os.Getenv("WS_PASSKEY_RP_ID"))},
		Env:            env,
		HTTPAddr:       str("WS_HTTP_ADDR", ":8080"),
		MetricsAddr:    os.Getenv("WS_METRICS_ADDR"),
		TrustedProxies: prefixes("WS_TRUSTED_PROXIES", &errs),
		Postgres: Postgres{
			DSN:              os.Getenv("WS_POSTGRES_DSN"),
			LiveConns:        conns("WS_PG_LIVE_CONNS", 16, &errs),
			HistoryConns:     conns("WS_PG_HISTORY_CONNS", 4, &errs),
			APIConns:         conns("WS_PG_API_CONNS", 16, &errs),
			ConnMaxLifetime:  dur("WS_PG_CONN_MAX_LIFETIME", time.Hour, &errs),
			ConnMaxIdleTime:  dur("WS_PG_CONN_MAX_IDLE", 30*time.Minute, &errs),
			StatementTimeout: dur("WS_PG_STATEMENT_TIMEOUT", 30*time.Second, &errs),
		},
		Storage: Storage{
			Endpoint:  os.Getenv("WS_S3_ENDPOINT"),
			Region:    str("WS_S3_REGION", "us-east-1"),
			Bucket:    os.Getenv("WS_S3_BUCKET"),
			AccessKey: os.Getenv("WS_S3_ACCESS_KEY"),
			SecretKey: os.Getenv("WS_S3_SECRET_KEY"),
			UseSSL:    boolean("WS_S3_USE_SSL", true, &errs),
			// WhatsApp's own ceiling is 2 GB for documents; this default is
			// well under it because most deployments would rather refuse a
			// two gigabyte attachment than store one.
			MaxMediaBytes: bytes("WS_MEDIA_MAX_BYTES", 256<<20, &errs),
		},
		Web: Web{
			Dir:             str("WS_WEB_DIR", ""),
			ExternalServers: boolean("WS_WEB_EXTERNAL_SERVERS", false, &errs),
		},
		Log: Log{
			Level:  strings.ToLower(str("WS_LOG_LEVEL", "info")),
			Format: strings.ToLower(str("WS_LOG_FORMAT", defaultLogFormat(env))),
			Wire:   boolean("WS_LOG_WIRE", false, &errs),
		},
		Deletion:                Deletion{Ledger: strings.TrimSpace(str("WS_DELETION_LEDGER", DefaultDeletionLedger))},
		TokenStopRecord:         strings.TrimSpace(str("WS_TOKEN_STOP_RECORD", DefaultTokenStopRecord)),
		Contract:                loadContract(),
		NumberOfflineAlertAfter: dur("WS_NUMBER_OFFLINE_ALERT_AFTER", DefaultNumberOfflineAlertAfter, &errs),
	}
	if a := cfg.NumberOfflineAlertAfter; a < 5*time.Minute || a > 24*time.Hour || a%time.Minute != 0 {
		bad("WS_NUMBER_OFFLINE_ALERT_AFTER: want whole minutes from 5m to 24h, got %v", a)
	}
	switch purge := strings.ToLower(strings.TrimSpace(str("WS_DELETED_NUMBER_PURGE", "on"))); purge {
	case "on":
	case "hold":
		cfg.Deletion.PurgeHold = true
	default:
		bad("WS_DELETED_NUMBER_PURGE: want on or hold, got %q", purge)
	}
	switch cfg.WADeviceName {
	case WALinkedDeviceName:
	case "whappie", "whappie cloud":
		// The retired spellings, one of them still in deployed runtime files.
		// A config failure would stop the next release from starting there.
		cfg.WADeviceNameObsolete, cfg.WADeviceName = cfg.WADeviceName, WALinkedDeviceName
	default:
		bad("WS_WA_DEVICE_NAME: want %s (or leave it unset), got %q", WALinkedDeviceName, cfg.WADeviceName)
	}
	for _, origin := range strings.Split(os.Getenv("WS_PASSKEY_ORIGINS"), ",") {
		if origin = strings.TrimSpace(origin); origin != "" {
			cfg.Passkeys.Origins = append(cfg.Passkeys.Origins, origin)
		}
	}
	var originErr error
	cfg.BrowserOrigins, originErr = browserorigin.Parse(os.Getenv("WS_BROWSER_ORIGINS"), !env.IsProd())
	if originErr != nil {
		bad("WS_BROWSER_ORIGINS: %v", originErr)
	}
	if err := cfg.Passkeys.Validate(env.IsProd()); err != nil {
		errs = append(errs, err)
	}
	if err := cfg.Signup.Validate(env.IsProd()); err != nil {
		errs = append(errs, err)
	}
	cfg.Platform = loadPlatform(cfg.Signup.AppURL)
	if err := cfg.Platform.Validate(env.IsProd(), cfg.Signup.SMTP.Configured() && cfg.Signup.AppURL != ""); err != nil {
		errs = append(errs, err)
	}
	if err := cfg.MCP.Validate(env.IsProd()); err != nil {
		errs = append(errs, err)
	}
	if err := cfg.Contract.Validate(env.IsProd()); err != nil {
		errs = append(errs, err)
	}
	// Platform tokens come only through the contract, and read the
	// switches' default and deny list with the connector off too.
	if !cfg.MCP.Enabled && cfg.Contract.Configured() {
		if err := cfg.MCP.TokenSwitchesErr(); err != nil {
			errs = append(errs, err)
		}
	}

	if cfg.Postgres.DSN == "" {
		bad("WS_POSTGRES_DSN is required")
	} else if _, err := url.Parse(cfg.Postgres.DSN); err != nil {
		// Not the reason: url.Parse quotes the whole of it, password and all.
		bad("WS_POSTGRES_DSN is not a valid URL (a password's special characters must be percent-encoded)")
	}
	// Object storage is not required yet: media lands in phase 4 and nothing
	// reads this until then. Demanding credentials for an unimplemented
	// subsystem is friction with no safety benefit.
	//
	// It is all-or-nothing, though. A half-configured deployment — a bucket
	// with no credentials, say — is a mistake worth catching now rather than
	// at the first upload.
	switch n := countSet(cfg.Storage.Bucket, cfg.Storage.AccessKey, cfg.Storage.SecretKey); n {
	case 0:
		cfg.Storage.Configured = false
	case 3:
		cfg.Storage.Configured = true
	default:
		bad("object storage is half configured: set all of WS_S3_BUCKET, " +
			"WS_S3_ACCESS_KEY and WS_S3_SECRET_KEY, or none of them")
	}
	switch cfg.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		bad("WS_LOG_LEVEL: want debug|info|warn|error, got %q", cfg.Log.Level)
	}
	switch cfg.Log.Format {
	case "json", "text":
	default:
		bad("WS_LOG_FORMAT: want json|text, got %q", cfg.Log.Format)
	}

	// WS_ENV itself, not env: unset it means dev, and a server that nobody
	// configured is not one somebody develops on.
	if cfg.Log.Wire && os.Getenv("WS_ENV") != string(EnvDev) {
		bad("WS_LOG_WIRE: the WhatsApp wire log carries message plaintext " +
			"and is allowed only with WS_ENV=dev set")
	}

	// Production-only guards. These are the settings that are harmless in dev
	// and dangerous in prod, so they are checked rather than merely defaulted.
	if env.IsProd() {
		if cfg.Storage.Configured && !cfg.Storage.UseSSL && cfg.Storage.Endpoint != "" {
			bad("WS_S3_USE_SSL: refusing to talk to object storage in cleartext in prod")
		}
		if strings.Contains(cfg.Postgres.DSN, "sslmode=disable") {
			bad("WS_POSTGRES_DSN: sslmode=disable is not allowed in prod")
		}
		if len(cfg.LoginDecoyKey) == 0 {
			bad("WS_LOGIN_DECOY_KEY_HEX is required in prod: without it the sign-in " +
				"challenge for an address with no account changes on every restart, " +
				"which tells anyone watching across one that the address has none")
		}
	}

	if len(errs) > 0 {
		return Config{}, fmt.Errorf("config: %w", errors.Join(errs...))
	}
	return cfg, nil
}

func defaultLogFormat(e Env) string {
	if e.IsProd() {
		return "json"
	}
	return "text"
}

// RedactedDSN returns the Postgres DSN with the password replaced, for logs.
func (p Postgres) RedactedDSN() string {
	u, err := url.Parse(p.DSN)
	if err != nil || u.Scheme == "" || u.Opaque != "" {
		// Without a scheme it is the "host=… password=…" form.
		return "<unparseable>"
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "<unparseable>"
	}
	for name := range q {
		if strings.Contains(strings.ToLower(name), "password") {
			q.Set(name, "xxxxx")
			u.RawQuery = q.Encode()
		}
	}
	if u.User != nil {
		if _, hasPassword := u.User.Password(); hasPassword {
			u.User = url.UserPassword(u.User.Username(), "xxxxx")
		}
	}
	return u.String()
}

// String renders the configuration for startup logs with every secret removed.
func (c Config) String() string {
	return fmt.Sprintf(
		"env=%s http=%s postgres=%s pools=live:%d/history:%d/api:%d s3=%s/%s log=%s/%s %s %s",
		c.Env, c.HTTPAddr, c.Postgres.RedactedDSN(),
		c.Postgres.LiveConns, c.Postgres.HistoryConns, c.Postgres.APIConns,
		orDefault(c.Storage.Endpoint, "aws"), orDefault(c.Storage.Bucket, "unconfigured"),
		c.Log.Level, c.Log.Format, c.MCP, c.Platform,
	)
}

// countSet reports how many of the given values are non-empty.
func countSet(values ...string) int {
	n := 0
	for _, v := range values {
		if v != "" {
			n++
		}
	}
	return n
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func str(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

// maxConns bounds the pool sizes. The ceiling is not arbitrary: it keeps the
// value inside int32 so the conversion below cannot overflow, and a pool larger
// than this would exhaust Postgres max_connections long before it helped.
const maxConns = 10_000

// conns parses a pool size, validating the range so the int32 conversion is
// safe by construction instead of by assumption.
func conns(key string, def int32, errs *[]error) int32 {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %q is not a number", key, v))
		return def
	}
	if n < 1 || n > maxConns {
		*errs = append(*errs, fmt.Errorf("%s: must be between 1 and %d, got %d", key, maxConns, n))
		return def
	}
	// Safe by construction: n was just bounded to [1, maxConns].
	//nolint:gosec // G109: range checked immediately above
	return int32(n)
}

func dur(key string, def time.Duration, errs *[]error) time.Duration {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %q is not a duration (try 30s, 5m, 1h)", key, v))
		return def
	}
	if d <= 0 {
		*errs = append(*errs, fmt.Errorf("%s: must be positive, got %v", key, d))
		return def
	}
	return d
}

// bytes reads a byte count, accepting a plain number or a K/M/G suffix.
func bytes(key string, def int64, errs *[]error) int64 {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	mult := int64(1)
	switch last := raw[len(raw)-1]; last {
	case 'k', 'K':
		mult, raw = 1<<10, raw[:len(raw)-1]
	case 'm', 'M':
		mult, raw = 1<<20, raw[:len(raw)-1]
	case 'g', 'G':
		mult, raw = 1<<30, raw[:len(raw)-1]
	}
	n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || n <= 0 {
		*errs = append(*errs, fmt.Errorf("%s: want a positive byte count, "+
			"optionally suffixed K, M or G, got %q", key, os.Getenv(key)))
		return def
	}
	return n * mult
}

// prefixes reads a comma-separated list of addresses or CIDR blocks.
func prefixes(key string, errs *[]error) []netip.Prefix {
	var out []netip.Prefix
	for _, part := range strings.Split(os.Getenv(key), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if p, err := netip.ParsePrefix(part); err == nil {
			out = append(out, p)
			continue
		}
		addr, err := netip.ParseAddr(part)
		if err != nil {
			*errs = append(*errs, fmt.Errorf("%s: %q is not an address or a CIDR block", key, part))
			continue
		}
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out
}

// hexKey reads an optional 32-byte key written as hex.
func hexKey(key string, errs *[]error) []byte {
	v := os.Getenv(key)
	if v == "" {
		return nil
	}
	b, err := hex.DecodeString(v)
	if err != nil || len(b) != 32 {
		*errs = append(*errs, fmt.Errorf("%s must be a 32-byte hex key", key))
		return nil
	}
	return b
}

func boolean(key string, def bool, errs *[]error) bool {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %q is not a boolean", key, v))
		return def
	}
	return b
}

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/config"
	"whatserver2/internal/membership"
	"whatserver2/internal/migrate"
	"whatserver2/internal/pg"
	"whatserver2/internal/pgtest"
	"whatserver2/internal/store"
)

// statusRun is contract status --check's findings and exit status.
func statusRun(t *testing.T, c *store.Contract, cfg config.Contract) (string, []string, int) {
	t.Helper()
	return statusWith(t, c, cfg, closingTools{})
}

func statusWith(t *testing.T, c *store.Contract, cfg config.Contract, tools closingTools) (string, []string, int) {
	t.Helper()
	var out bytes.Buffer
	err := contractStatus(context.Background(), c, cfg, tools, true, &out)
	code := 0
	var exit exitError
	switch {
	case errors.As(err, &exit):
		code = exit.code
	case err != nil:
		t.Fatal(err)
	}
	var findings []string
	for _, line := range strings.Split(out.String(), "\n") {
		if f, ok := strings.CutPrefix(line, "finding: "); ok {
			findings = append(findings, f)
		}
	}
	if (code == 1) != (len(findings) > 0) {
		t.Fatalf("exit %d with %d findings:\n%s", code, len(findings), out.String())
	}
	return out.String(), findings, code
}

func has(findings []string, part string) bool {
	for _, f := range findings {
		if strings.Contains(f, part) {
			return true
		}
	}
	return false
}

// heldSub is a person linked to a sub, with no document: one the round
// would PUT.
func heldSub(t *testing.T, pool *pgxpool.Pool) (uuid.UUID, uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	user, sub := uuid.New(), uuid.New()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if err := pg.InTenantTx(ctx, pool, user.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO users (id, tenant_id, email, public_key, role, auth_source)
			VALUES ($1, $1, $2, $3, 'owner', 'platform')`, user, user.String()[:8]+"@example.com", key)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	execSQL(t, pool, `INSERT INTO platform_identities (sub, user_id, email, linked_from) VALUES ($1, $2, $3, 'legacy')`,
		sub, user, sub.String()[:8]+"@id.test")
	return user, sub
}

func execSQL(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// TB26's and the plan's 18 findings of contract status --check, each pinned
// at both sides of its bound with literals: the feed last read over 5
// minutes ago (the platform alerts at 10), an open platform workspace with
// no snapshot accepted for 60 minutes (it alerts at 90), with the class of
// its failing snapshots, a parked workspace while on, published_through
// over an hour old, a contract ERROR in the last day, a failed secret load,
// the server's fingerprints not the files', and a database that never
// observed beside an installed secret.
func TestContractStatusCheck(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	ctx := context.Background()
	c := store.NewContract(pool)
	dir := t.TempDir()
	old := defaultSealedSecret
	defaultSealedSecret = filepath.Join(dir, "absent", membership.SecretFileName)
	t.Cleanup(func() { defaultSealedSecret = old })

	// Before the first observe, with nothing installed: nothing.
	out, findings, _ := statusRun(t, c, config.Contract{})
	if len(findings) != 0 || !strings.Contains(out, "mode: off") || !strings.Contains(out, "transport: none") {
		t.Fatalf("a new installation:\n%s", out)
	}
	// A secret installed, where runtime.env says or where the installer
	// puts it, on a database that never observed: a restore from before B2.
	sealedDir := filepath.Join(dir, "sealed")
	if err := os.MkdirAll(sealedDir, 0o750); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(sealedDir, membership.SecretFileName)
	if err := os.WriteFile(secretFile, []byte("an envelope"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, findings, code := statusRun(t, c, config.Contract{SecretFile: secretFile}); code != 1 || !has(findings, "contract never observed but a secret is installed") {
		t.Fatalf("never observed, with the configured file: %v", findings)
	}
	defaultSealedSecret = secretFile
	if _, findings, _ := statusRun(t, c, config.Contract{}); !has(findings, "contract never observed but a secret is installed") {
		t.Fatalf("never observed, with the installer's file and no settings: %v", findings)
	}
	defaultSealedSecret = filepath.Join(dir, "absent", membership.SecretFileName)

	if _, err := c.SetMode(ctx, store.ContractObserve); err != nil {
		t.Fatal(err)
	}
	// Switched a day ago: every bound counts from its own time.
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '1 day'`)
	read := func(ago string) {
		execSQL(t, pool, `UPDATE contract_state SET feed_read_at = clock_timestamp() - $1::interval,
			published_through = clock_timestamp() - $1::interval`, ago)
	}
	read("4 minutes")
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 0 {
		t.Fatalf("observing, read 4 minutes ago: %v", findings)
	}
	read("6 minutes")
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 1 || !has(findings, "the feed was last read") {
		t.Fatalf("read 6 minutes ago: %v", findings)
	}
	// Never read: counted from the switch.
	execSQL(t, pool, `UPDATE contract_state SET feed_read_at = NULL, published_through = clock_timestamp(),
		mode_changed_at = clock_timestamp() - interval '4 minutes'`)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 0 {
		t.Fatalf("switched 4 minutes ago, never read: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '6 minutes'`)
	if _, findings, _ := statusRun(t, c, config.Contract{}); !has(findings, "the feed was last read never") {
		t.Fatalf("switched 6 minutes ago, never read: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '1 day'`)
	read("1 minute")
	execSQL(t, pool, `UPDATE contract_state SET published_through = clock_timestamp() - interval '59 minutes'`)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 0 {
		t.Fatalf("published_through 59 minutes old: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_state SET published_through = clock_timestamp() - interval '61 minutes'`)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 1 || !has(findings, "published_through is") {
		t.Fatalf("published_through 61 minutes old: %v", findings)
	}
	read("1 minute")

	// Back to observe after an off period: the read and published_through
	// left from before it count from the switch, while the leader starts.
	read("3 days")
	for _, mode := range []string{store.ContractOff, store.ContractObserve} {
		if _, err := c.SetMode(ctx, mode); err != nil {
			t.Fatal(err)
		}
	}
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '4 minutes'`)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 0 {
		t.Fatalf("observing again 4 minutes, last read 3 days ago: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '6 minutes'`)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 1 || !has(findings, "the feed was last read 72h") {
		t.Fatalf("observing again 6 minutes, last read 3 days ago: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '61 minutes'`)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 2 || !has(findings, "published_through is 72h") {
		t.Fatalf("observing again 61 minutes, last read 3 days ago: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '1 day'`)
	read("1 minute")

	// Held subs the round's PUTs keep failing for: 14 minutes, then 16.
	_, failing := heldSub(t, pool)
	execSQL(t, pool, `UPDATE contract_state SET round_error = 'refused:not_found', round_error_at = clock_timestamp() - interval '14 minutes'`)
	if out, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 0 || !strings.Contains(out, "round: PUTs failing since 14m") {
		t.Fatalf("PUTs failing for 14 minutes:\n%s", out)
	}
	execSQL(t, pool, `UPDATE contract_state SET round_error_at = clock_timestamp() - interval '16 minutes'`)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 1 ||
		!has(findings, "1 held subs not followed: their PUTs have failed since") || !has(findings, "(refused:not_found)") {
		t.Fatalf("PUTs failing for 16 minutes: %v", findings)
	}
	// Followed meanwhile (the run's end not yet recorded): nobody is left.
	gen := uuid.New()
	execSQL(t, pool, `UPDATE contract_state SET generation = $1`, gen)
	execSQL(t, pool, `INSERT INTO contract_accounts (sub, generation, version, status, doc) VALUES ($1, $2, 1, 'active', '{}')`, failing, gen)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 0 {
		t.Fatalf("every held sub followed: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_state SET round_error = NULL, round_error_at = NULL`)

	// The snapshots: named 59 minutes ago with none yet, then 61.
	ws, closed := uuid.New(), uuid.New()
	execSQL(t, pool, `INSERT INTO contract_workspaces (workspace_id, kind, named_at, status) VALUES
		($1, 'personal', clock_timestamp() - interval '59 minutes', 'open'), ($2, 'team', clock_timestamp() - interval '3 hours', 'closed')`, ws, closed)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 0 {
		t.Fatalf("named 59 minutes ago (and a closed team): %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_workspaces SET named_at = clock_timestamp() - interval '61 minutes' WHERE workspace_id = $1`, ws)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 1 || !has(findings, ws.String()) {
		t.Fatalf("named 61 minutes ago, no snapshot: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_workspaces SET snapshot_ok_at = clock_timestamp() - interval '59 minutes' WHERE workspace_id = $1`, ws)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 0 {
		t.Fatalf("a snapshot 59 minutes old: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_workspaces SET snapshot_ok_at = clock_timestamp() - interval '61 minutes' WHERE workspace_id = $1`, ws)
	if _, findings, _ := statusRun(t, c, config.Contract{}); !has(findings, ws.String()) {
		t.Fatalf("a snapshot 61 minutes old: %v", findings)
	}
	// Stale with its snapshots failing: the failure's class is named.
	execSQL(t, pool, `UPDATE contract_workspaces SET snapshot_error = 'unavailable:timeout', snapshot_tries = 9 WHERE workspace_id = $1`, ws)
	if out, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 1 || !has(findings, "the last one sent: unavailable:timeout") ||
		!strings.Contains(out, "snapshot_failing=unavailable:timeout tries=9") {
		t.Fatalf("a stale snapshot failing:\n%s", out)
	}
	execSQL(t, pool, `UPDATE contract_workspaces SET snapshot_ok_at = clock_timestamp(), snapshot_error = NULL, snapshot_tries = 0
		WHERE workspace_id = $1`, ws)

	// A parked workspace, whatever its status, from the moment it parks:
	// a day of not_found, or a snapshot refused as invalid, and a closed one.
	for _, park := range []struct{ id, class, nfs string }{
		{ws.String(), "refused:not_found", "clock_timestamp() - interval '25 hours'"},
		{closed.String(), "refused:invalid_request", "NULL"},
	} {
		execSQL(t, pool, `UPDATE contract_workspaces SET parked_at = clock_timestamp(), snapshot_error = $2,
			not_found_since = `+park.nfs+` WHERE workspace_id = $1`, park.id, park.class)
		out, findings, code := statusRun(t, c, config.Contract{})
		if code != 1 || len(findings) != 1 || !has(findings, "workspace "+park.id+" is parked since") || !has(findings, park.class) ||
			!strings.Contains(out, "parked=") {
			t.Fatalf("parked (%s):\n%s", park.class, out)
		}
		execSQL(t, pool, `UPDATE contract_workspaces SET parked_at = NULL, snapshot_error = NULL, not_found_since = NULL WHERE workspace_id = $1`, park.id)
	}
	// Off, a park is not the leader's to clear: nothing is sent while off.
	execSQL(t, pool, `UPDATE contract_workspaces SET parked_at = clock_timestamp() - interval '2 days',
		snapshot_error = 'refused:invalid_request' WHERE workspace_id = $1`, ws)
	if _, err := c.SetMode(ctx, store.ContractOff); err != nil {
		t.Fatal(err)
	}
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 0 {
		t.Fatalf("a park while off: %v", findings)
	}
	// Back to observe: the leader's start releases a park from before the
	// switch, which is told once the switch is 2 minutes old; one since the
	// switch at once.
	if _, err := c.SetMode(ctx, store.ContractObserve); err != nil {
		t.Fatal(err)
	}
	if _, findings, code := statusRun(t, c, config.Contract{}); code != 0 || len(findings) != 0 {
		t.Fatalf("right after the switch, a park from before it: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '1 minute'`)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 0 {
		t.Fatalf("a minute after the switch, a park from before it: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '3 minutes'`)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 1 || !has(findings, "workspace "+ws.String()+" is parked since") {
		t.Fatalf("3 minutes after the switch, a park from before it: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '1 minute'`)
	execSQL(t, pool, `UPDATE contract_workspaces SET parked_at = clock_timestamp() - interval '30 seconds' WHERE workspace_id = $1`, ws)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 1 || !has(findings, "workspace "+ws.String()+" is parked since") {
		t.Fatalf("a park since the switch: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '1 day'`)
	execSQL(t, pool, `UPDATE contract_workspaces SET parked_at = NULL, snapshot_error = NULL WHERE workspace_id = $1`, ws)

	// A contract ERROR the leader recorded: a day back.
	execSQL(t, pool, `UPDATE contract_state SET error_class = 'feed_silent', error_at = clock_timestamp() - interval '23 hours'`)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 1 || !has(findings, "a contract ERROR in the last day: feed_silent") {
		t.Fatalf("an ERROR 23 hours ago: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_state SET error_at = clock_timestamp() - interval '25 hours'`)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 0 {
		t.Fatalf("an ERROR 25 hours ago: %v", findings)
	}

	// The server's published load against the files.
	loaded := filepath.Join(dir, "contract-secrets.loaded")
	cfg := config.Contract{Addr: "127.0.0.1:8291", SecretFile: secretFile, LoadedFile: loaded, KMSKeyARN: "a-test-key"}
	fp := membership.Fingerprint([]byte("an envelope"))
	publish := func(current, step string) {
		l := membership.Loaded{PID: 7, Reloads: 1, Current: current, Other: "none", Error: step}
		if err := os.WriteFile(loaded, []byte(l.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, findings, _ := statusRun(t, c, cfg); len(findings) != 1 || !has(findings, "published no load") {
		t.Fatalf("a secret installed, nothing published: %v", findings)
	}
	publish(fp, "none")
	if out, findings, _ := statusRun(t, c, cfg); len(findings) != 0 || !strings.Contains(out, "current="+fp) {
		t.Fatalf("the files loaded:\n%s", out)
	}
	publish(fp, membership.StepMissing)
	if _, findings, _ := statusRun(t, c, cfg); len(findings) != 0 {
		t.Fatalf("a load that found no file is no failure: %v", findings)
	}
	publish(fp, membership.StepKMS)
	if _, findings, _ := statusRun(t, c, cfg); !has(findings, "failed at step kms") {
		t.Fatalf("a failed reload: %v", findings)
	}
	publish("0123456789ab", "none")
	if _, findings, _ := statusRun(t, c, cfg); !has(findings, "the server holds current=0123456789ab") {
		t.Fatalf("fingerprints that are not the files': %v", findings)
	}
}

// TB26's printing: contract mode says what each switch did, and the return
// to observe both of its counts; the same mode again changes nothing.
func TestContractModeCommand(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	c := store.NewContract(pool)
	ctx := context.Background()
	for _, step := range []struct{ mode, want string }{
		{"observe", "contract mode: off -> observe"},
		{"observe", "already observe; nothing changed"},
		{"off", "contract mode: observe -> off"},
		{"observe", "events held back for good: 0"},
	} {
		var out bytes.Buffer
		if err := contractMode(ctx, c, step.mode, func() error { return nil }, &out); err != nil || !strings.Contains(out.String(), step.want) {
			t.Fatalf("contract mode %s: %q %v", step.mode, out.String(), err)
		}
	}
	if err := contractModeCommand([]string{"sideways"}, &bytes.Buffer{}); !errors.As(err, &usageError{}) {
		t.Fatalf("an unknown mode: %v", err)
	}
}

// The switch to observe waits for a server that can take part (the
// whole-branch review): from off, a server not ready refuses it, exit 3,
// and nothing changes, events_from above all, which a mistaken observe at
// B1 would set for good (every new account refused platform_unavailable
// until 0051's down-step). At observe already, and to off, it asks nothing.
func TestContractModeObserveNeedsTheServer(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	c := store.NewContract(pool)
	ctx := context.Background()
	notReady := errors.New("contract mode observe: not ready: the test's")
	asked := 0
	refuse := func() error { asked++; return notReady }
	var out bytes.Buffer
	err := contractMode(ctx, c, store.ContractObserve, refuse, &out)
	var exit exitError
	if !errors.As(err, &exit) || exit.code != exitNotReady || !errors.Is(err, notReady) || asked != 1 || out.Len() != 0 {
		t.Fatalf("observe, not ready: %v (asked %d) %q", err, asked, out.String())
	}
	var mode string
	var from *time.Time
	if err := pool.QueryRow(ctx, `SELECT mode, events_from FROM contract_state`).Scan(&mode, &from); err != nil || mode != "off" || from != nil {
		t.Fatalf("after the refusal: mode %q, events_from %v, %v", mode, from, err)
	}
	if err := contractMode(ctx, c, store.ContractObserve, func() error { return nil }, &out); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{store.ContractObserve, store.ContractOff} {
		if err := contractMode(ctx, c, mode, refuse, &out); err != nil || asked != 1 {
			t.Fatalf("%s from observe: %v (asked %d)", mode, err, asked)
		}
	}
}

// What the server must have published before the switch: a transport,
// then a current secret, no error, under a process that runs.
func TestObserveReady(t *testing.T) {
	dir := t.TempDir()
	loaded := filepath.Join(dir, "contract-secrets.loaded")
	cfg := config.Contract{Socket: "/run/platform/contract.sock", LoadedFile: loaded}
	gone := exec.Command("true")
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	publish := func(pid int, current, failed string) {
		t.Helper()
		l := membership.Loaded{PID: pid, LoadedAt: time.Now(), Current: current, Other: "none", Error: failed}
		if err := os.WriteFile(loaded, []byte(l.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name    string
		cfg     config.Contract
		publish func()
		want    string
	}{
		{"no transport", config.Contract{LoadedFile: loaded}, func() { publish(os.Getpid(), "0123456789ab", "none") }, "no transport is configured"},
		{"nothing published", cfg, func() { _ = os.Remove(loaded) }, "the server published no secrets"},
		{"no secret installed", cfg, func() { publish(os.Getpid(), "none", membership.StepMissing) }, "the server holds no secret (current=none error=missing)"},
		{"a failed load", cfg, func() { publish(os.Getpid(), "none", membership.StepKMS) }, "the server holds no secret (current=none error=kms)"},
		{"a failed reload", cfg, func() { publish(os.Getpid(), "0123456789ab", membership.StepOpen) }, "error=open"},
		{"a server that stopped", cfg, func() { publish(gone.Process.Pid, "0123456789ab", "none") }, "is not running"},
		{"ready", cfg, func() { publish(os.Getpid(), "0123456789ab", "none") }, ""},
	} {
		c.publish()
		err := observeReady(c.cfg, running)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.HasPrefix(err.Error(), "contract mode observe: not ready: ") {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// contract diff prints each difference by its kind and ids, and the count.
func TestContractDiffCommand(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	c := store.NewContract(pool)
	ctx := context.Background()
	var team uuid.UUID
	if err := pool.QueryRow(ctx, `INSERT INTO tenants (name) VALUES ('Piloto A') RETURNING id`).Scan(&team); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := contractDiff(ctx, c, uuid.Nil, &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "unnamed_tenant workspace="+team.String()+"\n1 differences\n" {
		t.Fatalf("contract diff: %q", got)
	}
	if strings.Contains(out.String(), "Piloto") {
		t.Fatal("contract diff names a workspace")
	}
	out.Reset()
	if err := contractDiff(ctx, c, uuid.New(), &out); err != nil || out.String() != "0 differences\n" {
		t.Fatalf("--tenant of another: %q %v", out.String(), err)
	}
	if err := contractDiffCommand([]string{"--tenant", "nope"}, &out); err == nil || err.Error() != "contract diff: --tenant takes a workspace id" {
		t.Fatalf("--tenant takes an id: %v", err)
	}
}

// The events' findings of contract status --check (the plan's 4.13): a
// workspace's parked events while on, counted as a parked snapshot is (a
// park since the switch to the mode at once, one from before it once the
// switch is 2 minutes old), a queue with no verdict on its batches for
// over 60 minutes, counted from the later of its first failure and the
// switch, and, whatever the cause, events pending for over 60 minutes,
// counted from the later of the oldest one's writing and the switch, told
// once with the queue's own finding; with the status lines that name them.
func TestContractStatusEvents(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	ctx := context.Background()
	c := store.NewContract(pool)
	old := defaultSealedSecret
	defaultSealedSecret = filepath.Join(t.TempDir(), "absent", membership.SecretFileName)
	t.Cleanup(func() { defaultSealedSecret = old })
	if _, err := c.SetMode(ctx, store.ContractObserve); err != nil {
		t.Fatal(err)
	}
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '1 day',
		feed_read_at = clock_timestamp(), published_through = clock_timestamp()`)
	ws := uuid.New()
	execSQL(t, pool, `INSERT INTO tenants (id, name) VALUES ($1, 'Equipe')`, ws)
	execSQL(t, pool, `INSERT INTO contract_workspaces (workspace_id, kind, named_at, status, snapshot_ok_at)
		VALUES ($1, 'team', clock_timestamp() - interval '1 hour', 'open', clock_timestamp())`, ws)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 0 {
		t.Fatalf("a quiet queue: %v", findings)
	}
	parked := uuid.New()
	if err := pg.InTenantTx(ctx, pool, ws.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO item_events (event_id, tenant_id, type, item_id, dedupe_key, occurred_at, actor_kind,
			deleted_at, purge_after, parked_at, reject_code)
			VALUES ($1, $2, 'deleted', $3, $4, clock_timestamp(), 'person', clock_timestamp(), clock_timestamp() + interval '30 days',
			clock_timestamp() - interval '1 minute', 'conflict')`, parked, ws, uuid.New(), parked.String())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	told := func(what string, want bool) {
		t.Helper()
		out, findings, _ := statusRun(t, c, config.Contract{})
		if got := has(findings, "workspace "+ws.String()+" has 1 events parked") && has(findings, "(conflict)"); got != want || len(findings) > 1 {
			t.Fatalf("%s: %v, want the parked events told %v\n%s", what, findings, want, out)
		}
		if !strings.Contains(out, "events pending 0 parked 1") || !strings.Contains(out, "events_parked=conflict") {
			t.Fatalf("%s: the status lines:\n%s", what, out)
		}
	}
	told("a park since the switch", true)
	// The switch after the park: told once it is 2 minutes old.
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '30 seconds'`)
	told("30 seconds after the switch, a park from before it", false)
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '3 minutes'`)
	told("3 minutes after the switch, a park from before it", true)
	// A park since a switch 30 seconds ago: at once.
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '30 seconds'`)
	if err := pg.InTenantTx(ctx, pool, ws.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE item_events SET parked_at = clock_timestamp() - interval '10 seconds' WHERE event_id = $1`, parked)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	told("a park 10 seconds old, since a switch 30 seconds ago", true)
	// Off, nothing is sent: no finding.
	if _, err := c.SetMode(ctx, store.ContractOff); err != nil {
		t.Fatal(err)
	}
	told("off", false)
	if _, err := c.SetMode(ctx, store.ContractObserve); err != nil {
		t.Fatal(err)
	}
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '1 day', feed_read_at = clock_timestamp(),
		published_through = clock_timestamp()`)
	if err := pg.InTenantTx(ctx, pool, ws.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM item_events WHERE event_id = $1`, parked)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// A queue whose batches get no verdict: 59 minutes, then 61.
	execSQL(t, pool, `UPDATE contract_workspaces SET events_error = 'unavailable:timeout', events_error_at = clock_timestamp() - interval '59 minutes',
		events_tries = 9, events_due_at = clock_timestamp() + interval '1 hour', events_not_found_since = clock_timestamp() - interval '2 hours'
		WHERE workspace_id = $1`, ws)
	out, findings, _ := statusRun(t, c, config.Contract{})
	if len(findings) != 0 || !strings.Contains(out, "events_failing=unavailable:timeout since=") || !strings.Contains(out, "tries=9") ||
		!strings.Contains(out, "events_not_found_since=") {
		t.Fatalf("no verdict for 59 minutes: %v\n%s", findings, out)
	}
	execSQL(t, pool, `UPDATE contract_workspaces SET events_error_at = clock_timestamp() - interval '61 minutes' WHERE workspace_id = $1`, ws)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 1 ||
		!has(findings, "workspace "+ws.String()+"'s events have had no verdict for over 60 minutes") || !has(findings, "(unavailable:timeout)") {
		t.Fatalf("no verdict for 61 minutes: %v", findings)
	}
	// Counted from the switch, when it is later.
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '30 minutes'`)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 0 {
		t.Fatalf("no verdict for 61 minutes, switched 30 minutes ago: %v", findings)
	}

	// Events pending with no failure on the queue (a sender whose store
	// calls fail, or none at all): 59 minutes, then 61.
	execSQL(t, pool, `UPDATE contract_workspaces SET events_error = NULL, events_error_at = NULL, events_tries = 0, events_due_at = NULL,
		events_not_found_since = NULL, named_at = clock_timestamp() - interval '1 day' WHERE workspace_id = $1`, ws)
	execSQL(t, pool, `UPDATE contract_state SET events_from = clock_timestamp() - interval '1 day', mode_changed_at = clock_timestamp() - interval '1 day'`)
	pending := uuid.New()
	written := func(ago string) {
		t.Helper()
		pending := pending
		if ago == "0" {
			pending = uuid.New()
		}
		if err := pg.InTenantTx(ctx, pool, ws.String(), func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO item_events (event_id, tenant_id, type, item_id, dedupe_key, occurred_at, actor_kind,
				deleted_at, purge_after, created_at)
				VALUES ($1, $2, 'deleted', $3, $4, clock_timestamp() - $5::interval, 'person', clock_timestamp() - $5::interval,
				clock_timestamp() + interval '30 days', clock_timestamp() - $5::interval)
				ON CONFLICT (event_id) DO UPDATE SET created_at = excluded.created_at, occurred_at = excluded.occurred_at`,
				pending, ws, uuid.New(), pending.String(), ago)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	written("59 minutes")
	out, findings, _ = statusRun(t, c, config.Contract{})
	if len(findings) != 0 || !strings.Contains(out, "events pending 1 parked 0") || !strings.Contains(out, "events_pending_since=") {
		t.Fatalf("an event pending for 59 minutes: %v\n%s", findings, out)
	}
	// The oldest counts: a newer one beside it.
	written("61 minutes")
	written("0")
	backstop := "workspace " + ws.String() + " has 2 events pending for over 60 minutes"
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 1 || !has(findings, backstop) {
		t.Fatalf("an event pending for 61 minutes: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '30 minutes'`)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 0 {
		t.Fatalf("an event pending for 61 minutes, switched 30 minutes ago: %v", findings)
	}
	// The queue's own finding tells of them: not twice.
	execSQL(t, pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '1 day'`)
	execSQL(t, pool, `UPDATE contract_workspaces SET events_error = 'unavailable:timeout', events_error_at = clock_timestamp() - interval '61 minutes'
		WHERE workspace_id = $1`, ws)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 1 || has(findings, backstop) {
		t.Fatalf("pending, and no verdict for 61 minutes: %v", findings)
	}
	// Off, nothing is sent: no finding.
	if _, err := c.SetMode(ctx, store.ContractOff); err != nil {
		t.Fatal(err)
	}
	execSQL(t, pool, `UPDATE contract_workspaces SET events_error = NULL, events_error_at = NULL WHERE workspace_id = $1`, ws)
	if _, findings, _ := statusRun(t, c, config.Contract{}); len(findings) != 0 {
		t.Fatalf("pending while off: %v", findings)
	}
}

// contract status counts each local team's pending person invitations and
// says which are paused (the plan's DB6; B2b reads the count before the
// switch): a service invitation, a spent, revoked or expired one, and a
// personal workspace's count for nothing.
func TestContractStatusInvitations(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	c := store.NewContract(pool)
	old := defaultSealedSecret
	defaultSealedSecret = filepath.Join(t.TempDir(), membership.SecretFileName)
	t.Cleanup(func() { defaultSealedSecret = old })
	team, other := uuid.New(), uuid.New()
	execSQL(t, pool, `INSERT INTO tenants (id, name) VALUES ($1, 'TBFG'), ($2, 'Piloto A')`, team, other)
	invite := func(tenant uuid.UUID, role, extra string) {
		t.Helper()
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		execSQL(t, pool, `INSERT INTO invites (invite_id, tenant_id, role, expires_at) VALUES ($1, $2, $3, now() + interval '1 day')`, raw, tenant, role)
		if extra != "" {
			execSQL(t, pool, `UPDATE invites SET `+extra+` WHERE invite_id = $1`, raw)
		}
	}
	invite(team, "member", "")
	invite(team, "admin", "")
	invite(team, store.RoleService, "")
	invite(team, "member", "completed_at = now()")
	invite(team, "member", "revoked_at = now()")
	invite(team, "member", "expires_at = now() - interval '1 minute'")
	invite(other, "owner", "")
	// A personal workspace's, written past the store's own refusal.
	person, err := store.NewUsers(pool).Create(context.Background(), store.NewUser{TenantID: other, Email: "person@example.test", Role: "member", AuthKey: "test",
		KDFSalt: make([]byte, 16), KDFParams: store.DefaultKDFParams(), PublicKey: make([]byte, 32), WrappedUSK: []byte("wrapped")})
	if err != nil {
		t.Fatal(err)
	}
	var personal uuid.UUID
	if err := pool.QueryRow(context.Background(), `SELECT id FROM tenants WHERE personal_owner_id = $1`, person.ID).Scan(&personal); err != nil {
		t.Fatal(err)
	}
	invite(personal, "member", "")
	execSQL(t, pool, `INSERT INTO contract_workspaces (workspace_id, kind) VALUES ($1, 'team')`, team)
	out, _, _ := statusRun(t, c, config.Contract{})
	for _, want := range []string{
		"person invitations pending: 3 in 2 local teams",
		"  " + team.String() + " pending 2 paused (a platform team)",
		"  " + other.String() + " pending 1 open",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Fatalf("no %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, personal.String()) {
		t.Fatalf("a personal workspace is listed:\n%s", out)
	}
	// At enforce every one is refused, into a team no document names too.
	execSQL(t, pool, `UPDATE contract_state SET mode = 'enforce', events_from = clock_timestamp(), apply_read_generation = gen_random_uuid(),
		apply_read_at = clock_timestamp(), apply_read_by = 'test', apply_read_digest = sha256('test')`)
	out, _, _ = statusRun(t, c, config.Contract{})
	for _, want := range []string{
		"  " + team.String() + " pending 2 refused (managed elsewhere)",
		"  " + other.String() + " pending 1 refused (managed elsewhere)",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Fatalf("no %q in:\n%s", want, out)
		}
	}
}

// whatserverd invite says why a person invitation into a team a document
// names is refused, and that a service's still works (the plan's 4.12).
func TestInvitePausedInAPlatformTeam(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	commandEnv(t, pool, filepath.Join(t.TempDir(), "deletions.ledger"))
	var team uuid.UUID
	if err := pool.QueryRow(context.Background(), `INSERT INTO tenants (name) VALUES ('TBFG') RETURNING id`).Scan(&team); err != nil {
		t.Fatal(err)
	}
	execSQL(t, pool, `INSERT INTO contract_workspaces (workspace_id, kind) VALUES ($1, 'team')`, team)
	err := issueInvite([]string{"-tenant", team.String(), "-role", "member"})
	if err == nil || !strings.Contains(err.Error(), "this team's people join through The Happie Co; person invitations are paused here "+
		"until Wappie applies the platform's members") || !strings.Contains(err.Error(), "-role service") {
		t.Fatalf("a person's invitation: %v", err)
	}
	if err := issueInvite([]string{"-tenant", team.String(), "-role", store.RoleService}); err != nil {
		t.Fatalf("a service's invitation: %v", err)
	}
}

// quiet leaves w with nothing else to find: every other bound's time is now,
// and the last switch a day ago.
func (w *opWorld) quiet(t *testing.T) {
	t.Helper()
	old := defaultSealedSecret
	defaultSealedSecret = filepath.Join(t.TempDir(), membership.SecretFileName)
	t.Cleanup(func() { defaultSealedSecret = old })
	execSQL(t, w.pool, `UPDATE contract_state SET feed_read_at = clock_timestamp(), published_through = clock_timestamp(),
		mode_changed_at = clock_timestamp() - interval '1 day'`)
	execSQL(t, w.pool, `UPDATE contract_workspaces SET snapshot_ok_at = clock_timestamp()`)
}

// finds runs --check and wants exactly these findings, each by a part of it.
func (w *opWorld) finds(t *testing.T, what string, cfg config.Contract, want ...string) string {
	t.Helper()
	out, findings, _ := statusRun(t, w.c, cfg)
	if len(findings) != len(want) {
		t.Fatalf("%s: %q, want %q", what, findings, want)
	}
	for _, part := range want {
		if !has(findings, part) {
			t.Fatalf("%s: no %q in %q", what, part, findings)
		}
	}
	return out
}

// TestStatusNamesHoldsAndKeptServices: what a document held, kept and
// suspended, by ids and times; and with nothing of it, the same lines at
// zero and nothing found.
func TestStatusNamesHoldsAndKeptServices(t *testing.T) {
	w := newReader(t)
	w.quiet(t)
	out := w.finds(t, "observing, with no hold", config.Contract{})
	for _, line := range []string{"apply: no dry run read", "holds: 0 open; 0 not told to the platform", "kept services: 0",
		"suspended by a document: 0 accounts, 0 teams", "closings: 0 open (0 not confirmed, 0 waiting for approval, 0 approved), 0 forgotten and not unsubscribed, 0 cancelled"} {
		if !strings.Contains(out, line+"\n") {
			t.Fatalf("no %q in:\n%s", line, out)
		}
	}
	if strings.Contains(out, "applies pending") || strings.Contains(out, "parts held") {
		t.Fatalf("observing, what waits to be applied is said:\n%s", out)
	}

	kept, orphan := w.service(t, w.team), w.service(t, w.team)
	w.number(t, w.team, kept)
	w.number(t, w.team, orphan)
	execSQL(t, w.pool, `INSERT INTO contract_kept_services (tenant_id, user_id, sub) VALUES ($1, $2, $3)`, w.team, kept.user, w.p.sub)
	w.apiKey(t, w.team, w.owner.user, orphan.user)
	w.exec(t, w.team, `DELETE FROM workspace_memberships WHERE user_id = $1`, orphan.user)
	away := w.person(t)
	closed := w.opWorld.team(t, map[uuid.UUID]string{w.owner.user: "owner"})
	w.enforce(t)
	w.put(t, w.owner, "active", nil, opTeam{id: w.team, role: "owner"}, opTeam{id: closed, role: "owner", status: "closed"})
	w.put(t, w.p, "active", nil)
	disabled := w.now(t)
	w.put(t, away, "disabled", &disabled)
	for _, p := range []opPerson{w.owner, w.p, away} {
		w.apply(t, p)
	}
	h := w.hold(t)
	execSQL(t, w.pool, `UPDATE contract_holds SET opened_at = opened_at - interval '3 hours'`)
	execSQL(t, w.pool, `INSERT INTO contract_closings (sub) VALUES ($1)`, uuid.New())
	out, _, _ = statusRun(t, w.c, config.Contract{})
	for _, line := range []string{
		"mode: enforce (since ",
		"apply: dry run read for " + w.gen.String() + " at ", " by test\n",
		"applies pending: 0\n", "parts held: 0\n", "workspaces pending: 0\n",
		"orphan service accounts with a number's last key: 1\n",
		"  service workspace=" + w.team.String() + " user=" + orphan.user.String() + " numbers=1\n",
		"holds: 1 open, oldest 3h ago; 1 not told to the platform\n",
		"  hold " + h.String() + " workspace=" + w.team.String() + " for=strands opened=3h ago told=never\n",
		"kept services: 1\n",
		"  service workspace=" + w.team.String() + " user=" + kept.user.String() + " since ",
		"suspended by a document: 1 accounts, 1 teams\n",
		"closings: 1 open (1 not confirmed, 0 waiting for approval, 0 approved), 0 forgotten and not unsubscribed, 0 cancelled\n",
	} {
		if !strings.Contains(out, line) {
			t.Fatalf("no %q in:\n%s", line, out)
		}
	}
	for _, secret := range []string{"Vendas", "@", w.device.String()} {
		if strings.Contains(out, secret) {
			t.Fatalf("status says %q:\n%s", secret, out)
		}
	}
}

// TestCheckFindsHolds: an open hold, and one the platform was not told of,
// open or ended, each alone, in every mode.
func TestCheckFindsHolds(t *testing.T) {
	w, h := removedReader(t)
	w.quiet(t)
	const open, untold = "1 removals held, the oldest since ", "1 removals held or once held, not told to the platform"
	modes := func(what string, want ...string) {
		t.Helper()
		w.enforce(t)
		w.finds(t, what+" at enforce", config.Contract{}, want...)
		w.observe(t)
		w.finds(t, what+" at observe", config.Contract{}, want...)
		execSQL(t, w.pool, `UPDATE contract_state SET mode = 'off', events_paused_at = clock_timestamp()`)
		w.finds(t, what+" while off", config.Contract{}, want...)
		execSQL(t, w.pool, `UPDATE contract_state SET mode = 'observe', events_paused_at = NULL`)
	}
	modes("open, not told", open, untold)
	w.does(t, 0, words("holds told %s -by ana", h))
	modes("open, told", open)
	w.does(t, 0, words("holds lift %s -by ana", h))
	// The document still leaves the person out, which only enforce minds,
	// and nothing is pending.
	modes("ended, told")
	execSQL(t, w.pool, `UPDATE contract_holds SET told_at = NULL, told_by = NULL`)
	modes("ended, not told", untold)
}

// TestCheckFindsEach: each other finding of the memberships, alone, at both
// sides of its bound; those of enforce say nothing at observe.
func TestCheckFindsEach(t *testing.T) {
	w := newReader(t)
	w.quiet(t)
	w.enforce(t)
	for _, p := range []opPerson{w.owner, w.p} {
		w.apply(t, p)
	}
	none := config.Contract{}
	w.finds(t, "at enforce, all applied", none)
	// both wants a finding at enforce, and nothing at observe.
	both := func(what, want string) {
		t.Helper()
		w.finds(t, what, none, want)
		w.observe(t)
		w.finds(t, what+", at observe", none)
		w.enforce(t)
	}
	age := func(sql string, sub uuid.UUID, ago string) {
		t.Helper()
		execSQL(t, w.pool, `UPDATE contract_accounts SET `+sql+` WHERE sub = $1`, sub, ago)
	}

	// A document not applied, ten minutes after it was stored, or after the
	// switch if that was later.
	w.put(t, w.p, "active", nil, opTeam{id: w.team, role: "member"})
	const stored = `applied_at = clock_timestamp() - $2::interval`
	age(stored, w.p.sub, "9 minutes")
	if out := w.finds(t, "not applied for 9 minutes", none); !strings.Contains(out, "applies pending: 1, the oldest since ") {
		t.Fatalf("one pending:\n%s", out)
	}
	age(stored, w.p.sub, "11 minutes")
	both("not applied for 11 minutes", "1 documents not applied, the oldest stored ")
	w.finds(t, "with no failure", none, "(no failure recorded)")
	execSQL(t, w.pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '9 minutes'`)
	w.finds(t, "not applied for 11 minutes, 9 since the switch", none)
	execSQL(t, w.pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '1 day'`)
	if err := w.c.RecordError(context.Background(), store.ContractErrorApplyFailed); err != nil {
		t.Fatal(err)
	}
	w.finds(t, "and failing", none, "a contract ERROR in the last day: apply_failed", "1 documents not applied, the oldest stored ")
	if _, findings, _ := statusRun(t, w.c, none); !has(findings, "(apply_failed)") {
		t.Fatalf("the class: %q", findings)
	}
	execSQL(t, w.pool, `UPDATE contract_state SET error_at = NULL, error_class = NULL`)
	w.apply(t, w.p)
	w.finds(t, "applied", none)

	// A part of one that waits.
	const part = `apply_held = CASE WHEN $2 = '' THEN NULL ELSE 'no_tenant' END, apply_held_since = clock_timestamp() - nullif($2, '')::interval, applied_at = clock_timestamp()`
	age(part, w.p.sub, "9 minutes")
	if out := w.finds(t, "a part held for 9 minutes", none); !strings.Contains(out, "parts held: 1\n  sub="+w.p.sub.String()+" for=no_tenant since=") {
		t.Fatalf("the part:\n%s", out)
	}
	age(part, w.p.sub, "11 minutes")
	both("a part held for 11 minutes", "sub "+w.p.sub.String()+" has a part held since ")
	age(part, w.p.sub, "")
	w.finds(t, "nothing held", none)

	// An answer older than the stored document, in every mode; not one from
	// before the document came, nor one that may have crossed it, however
	// long ago.
	const behind = `answer_agrees = false, answer_version = version - 1, answer_at = clock_timestamp(), applied_at = clock_timestamp() - $2::interval`
	age(behind, w.p.sub, "9 minutes")
	w.finds(t, "nine minutes after the document", none)
	age(behind, w.p.sub, "11 minutes")
	w.finds(t, "eleven minutes after the document", none, "sub "+w.p.sub.String()+" answers version 1, older than the stored 2, since ")
	w.observe(t)
	w.finds(t, "behind, at observe", none, "older than the stored 2")
	w.enforce(t)
	age(`answer_at = applied_at - $2::interval`, w.p.sub, "1 second")
	w.finds(t, "answered before the document came", none)
	crossed := w.last[w.p.sub]
	w.put(t, w.p, "active", nil, opTeam{id: w.team, role: "member"})
	w.apply(t, w.p)
	if out := w.answer(t, crossed); out != store.ContractDocKept {
		t.Fatalf("the answer that crossed the document was %s", out)
	}
	age(`answer_at = answer_at - $2::interval, applied_at = applied_at - $2::interval`, w.p.sub, "3 days")
	if st, err := w.c.Status(context.Background()); err != nil || len(st.AnswersBehind) != 1 {
		t.Fatalf("the answer that crossed the document: %+v %v", st.AnswersBehind, err)
	}
	w.finds(t, "crossed the document days ago", none)
	w.observe(t)
	w.finds(t, "crossed the document days ago, at observe", none)
	w.enforce(t)
	age(`answer_agrees = true, answer_version = version, answer_at = clock_timestamp() - $2::interval`, w.p.sub, "0")

	// A generation confirmed whose dry run nobody read.
	execSQL(t, w.pool, `UPDATE contract_state SET apply_read_generation = gen_random_uuid()`)
	w.finds(t, "not read", none, "the generation was confirmed and its dry run not read: contract apply -dry-run, then -read")
	execSQL(t, w.pool, `UPDATE contract_state SET generation_confirmed = false`)
	w.finds(t, "not confirmed, and not read", none)
	execSQL(t, w.pool, `UPDATE contract_state SET generation_confirmed = true, apply_read_generation = generation`)

	// A team with no owner, unless it is closed.
	role := func(role string) {
		t.Helper()
		w.exec(t, w.team, `UPDATE workspace_memberships SET role = $2 WHERE user_id = $1`, w.owner.user, role)
	}
	role("admin")
	both("no owner", "team "+w.team.String()+" has no active owner")
	execSQL(t, w.pool, `UPDATE contract_workspaces SET status = 'closed' WHERE workspace_id = $1`, w.team)
	w.finds(t, "closed, with no owner", none)
	execSQL(t, w.pool, `UPDATE contract_workspaces SET status = 'open' WHERE workspace_id = $1`, w.team)
	role("owner")

	// A person with no platform account in two teams is one.
	other := w.opWorld.team(t, map[uuid.UUID]string{w.owner.user: "owner"})
	execSQL(t, w.pool, `INSERT INTO contract_workspaces (workspace_id, kind, snapshot_ok_at) VALUES ($1, 'team', clock_timestamp())`, other)
	local := uuid.New()
	w.account(t, local)
	for _, team := range []uuid.UUID{w.team, other} {
		w.exec(t, team, `INSERT INTO workspace_memberships (tenant_id, user_id, role) VALUES ($1, $2, 'member')`, team, local)
	}
	both("a person with no platform account", "1 people in teams have no platform account")
	for _, team := range []uuid.UUID{w.team, other} {
		w.exec(t, team, `DELETE FROM workspace_memberships WHERE user_id = $1`, local)
	}

	service := w.service(t, w.team)
	both("an unknown inviter", "1 service accounts have no known inviter")

	// Kept for its keys: a line, until a person has every one.
	device := w.number(t, w.team, service)
	execSQL(t, w.pool, `INSERT INTO contract_kept_services (tenant_id, user_id, sub) VALUES ($1, $2, $3)`, w.team, service.user, w.p.sub)
	w.finds(t, "kept, and needed", none)
	w.exec(t, w.team, `INSERT INTO device_key_grants (tenant_id, device_id, user_id, epoch, sealed_dsk) VALUES ($1, $2, $3, 1, 'x')`, w.team, device, w.owner.user)
	w.exec(t, w.team, `INSERT INTO device_permissions (tenant_id, device_id, user_id, can_read, can_send, can_manage) VALUES ($1, $2, $3, true, false, false)
			ON CONFLICT (tenant_id, device_id, user_id) DO UPDATE SET can_read = true`, w.team, device, w.owner.user)
	const canEnd = " keeps: have them open an old message, then contract services end"
	w.finds(t, "kept, and a person has every key", none, "a person holds every key kept service "+service.user.String()+canEnd)
	w.observe(t)
	w.finds(t, "the same, at observe", none, canEnd)
	execSQL(t, w.pool, `DELETE FROM contract_kept_services`)

	// A mode below the one the installation was last left at (23c).
	w.finds(t, "observing, none expected", none)
	expected := config.Contract{ExpectedMode: store.ContractEnforce}
	w.finds(t, "observing, enforce expected", expected, "the mode is observe, and WS_CONTRACT_EXPECTED_MODE says enforce")
	w.finds(t, "observing, off expected", config.Contract{ExpectedMode: store.ContractOff})
	execSQL(t, w.pool, `UPDATE contract_state SET mode = 'off', events_paused_at = clock_timestamp()`)
	w.finds(t, "off, off expected", config.Contract{ExpectedMode: store.ContractOff})
	for _, mode := range []string{store.ContractObserve, store.ContractEnforce} {
		w.finds(t, "off, "+mode+" expected", config.Contract{ExpectedMode: mode}, "the mode is off, and WS_CONTRACT_EXPECTED_MODE says "+mode)
	}
}

// TestCheckFindsAClosingNotApplied: a team closed at the platform and still
// open here is a finding, ten minutes after its document was stored or after
// the switch, with every document applied; a name that waits is a line.
func TestCheckFindsAClosingNotApplied(t *testing.T) {
	w := newReader(t)
	w.quiet(t)
	w.enforce(t)
	for _, p := range []opPerson{w.owner, w.p} {
		w.apply(t, p)
	}
	none := config.Contract{}
	// The person's apply alone: the team's own failed.
	w.put(t, w.p, "active", nil, opTeam{id: w.team, role: "member", status: "closed"})
	if _, err := w.c.ApplyAccount(context.Background(), w.p.sub); err != nil {
		t.Fatal(err)
	}
	stored := func(ago string) {
		t.Helper()
		execSQL(t, w.pool, `UPDATE contract_accounts SET applied_at = clock_timestamp() - $2::interval WHERE sub = $1`, w.p.sub, ago)
	}
	stored("9 minutes")
	if out := w.finds(t, "closed for 9 minutes", none); !strings.Contains(out, "applies pending: 0\n") {
		t.Fatalf("a document waits:\n%s", out)
	}
	stored("25 hours")
	closed := "team " + w.team.String() + " is closed at the platform and still open here, since "
	w.finds(t, "closed for a day", none, closed)
	execSQL(t, w.pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '9 minutes'`)
	w.finds(t, "closed for a day, 9 minutes since the switch", none)
	execSQL(t, w.pool, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '1 day'`)
	w.observe(t)
	w.finds(t, "closed for a day, at observe", none)
	w.enforce(t)
	// No stored document says the closing any more.
	w.put(t, w.p, "active", nil)
	w.apply(t, w.p)
	w.does(t, 0, words("holds told %s -by ana", w.hold(t)))
	execSQL(t, w.pool, `UPDATE contract_workspaces SET named_at = clock_timestamp() - interval '2 days' WHERE workspace_id = $1`, w.team)
	const held = "1 removals held, the oldest since "
	w.finds(t, "closed, and nobody lists it", none, closed, held)
	if _, err := w.c.ApplyWorkspace(context.Background(), w.team); err != nil {
		t.Fatal(err)
	}
	w.finds(t, "its closing applied", none, held)

	execSQL(t, w.pool, `UPDATE contract_workspaces SET wversion = wversion + 1, status = 'open' WHERE workspace_id = $1`, w.p.user)
	if out := w.finds(t, "another's name waits", none, held); strings.Contains(out, "workspaces pending: 0\n") {
		t.Fatalf("nothing waits:\n%s", out)
	}
}

// A part of the memberships' state that cannot be read is a finding, beside
// what the rest says.
func TestCheckFindsWhatItCannotRead(t *testing.T) {
	at := time.Now()
	st := store.ContractStatus{Now: at, HoldsOpen: 1, HoldsSince: &at}
	for _, m := range []membersStatus{{holdsErr: errors.New("x")}, {keptErr: errors.New("x")}, {peopleErr: errors.New("x")}} {
		if got := membersFindings(st, m); len(got) != 2 || !has(got, "the memberships' state could not be read: x") {
			t.Errorf("%+v: %q", m, got)
		}
		var out bytes.Buffer
		if membersLines(&lines{w: &out}, st, m); !strings.Contains(out.String(), "unreadable: x\n") {
			t.Errorf("%+v:\n%s", m, out.String())
		}
	}
}

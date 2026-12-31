package store_test

import (
	"context"
	"encoding/hex"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/store"
)

// whatserverd tokens retire-keys (step 7's plan, 7.1, 7.2 and 10.7).

// retireWorld is a workspace at observe with connections in it, where a
// test makes keys and service accounts, then turns tokens on.
type retireWorld struct {
	*ownWorld
}

func newRetireWorld(t *testing.T) *retireWorld {
	t.Helper()
	return &retireWorld{ownWorld: newOwnWorld(t)}
}

// tokensOn turns the token mode on, as contract tokens on leaves it.
func (w *retireWorld) tokensOn(t *testing.T) {
	t.Helper()
	w.exec(t, `UPDATE contract_token_state SET mode = 'on'`)
}

// key issues a key of the workspace by creator (nil for the command
// line's), unchecked, and returns its text.
func (w *retireWorld) key(t *testing.T, name string, scope store.KeyScope, creator, actsAs *uuid.UUID, devices []uuid.UUID, expires *time.Time) string {
	t.Helper()
	key, err := w.apiKeys.IssueActingAsForDevices(context.Background(), w.tenant.String(), name, scope, creator, actsAs, devices, expires)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return key
}

// legacy issues an old local MCP token as 0061's backfill found it: read,
// devices, no deadline, "MCP · …", acting as actsAs (or nothing), with
// origin legacy_mcp. A key issued in that shape since 0061 has origin
// rest, and is retired.
func (w *retireWorld) legacy(t *testing.T, name string, creator, actsAs *uuid.UUID, devices []uuid.UUID) string {
	t.Helper()
	key := w.key(t, name, store.ScopeRead, creator, actsAs, devices, nil)
	w.exec(t, `UPDATE api_keys SET origin = 'legacy_mcp' WHERE prefix = $1`, strings.SplitN(key, ".", 2)[0])
	return key
}

// standing is a standing service account of a program's, registered by the
// owner's invitation, that reads devices.
func (w *retireWorld) standing(t *testing.T, devices ...uuid.UUID) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	secret, _, err := w.users.NewMemberInvitation(ctx, w.tenant, w.owner, store.RoleService, "")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := w.users.SignupService(ctx, secret, "erp-"+hex.EncodeToString(randomBytes(t, 4)), randomBytes(t, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devices {
		w.reads(t, svc.ID, d)
	}
	return svc.ID
}

// assistants is a standing account made for an assistant (mcp-…).
func (w *retireWorld) assistants(t *testing.T, devices ...uuid.UUID) uuid.UUID {
	t.Helper()
	svc := w.serviceOf(t, false)
	for _, d := range devices {
		w.reads(t, svc, d)
	}
	return svc
}

// keyState is a key's revocation as the table holds it.
type keyState struct {
	revokedAt *time.Time
	reason    string
}

func (w *retireWorld) keyState(t *testing.T, key string) keyState {
	t.Helper()
	prefix, _, _ := strings.Cut(key, ".")
	var s keyState
	if err := w.pool.QueryRow(context.Background(), `SELECT revoked_at, coalesce(revoke_reason, '') FROM api_keys WHERE prefix = $1`, prefix).
		Scan(&s.revokedAt, &s.reason); err != nil {
		t.Fatal(err)
	}
	return s
}

// member reports whether user is still a member of the workspace.
func (w *retireWorld) member(t *testing.T, user uuid.UUID) bool {
	t.Helper()
	return w.count(t, `SELECT count(*) FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, w.tenant, user) == 1
}

// service is the retirement's line for user.
func service(t *testing.T, r store.KeyRetirement, user uuid.UUID) store.RetireService {
	t.Helper()
	for _, ws := range r.Workspaces {
		for _, s := range ws.Services {
			if s.UserID == user {
				return s
			}
		}
	}
	t.Fatalf("no line for service %s", user)
	return store.RetireService{}
}

// apply runs the retirement with the dry run's own count, and checks that
// the dry run said what it then did.
func (w *retireWorld) apply(t *testing.T) store.KeyRetirement {
	t.Helper()
	ctx := context.Background()
	plan, err := w.apiKeys.RetirePlan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done, err := w.apiKeys.Retire(ctx, plan.Revoke, "root")
	if err != nil {
		t.Fatal(err)
	}
	if done.Revoke != plan.Revoke || done.Removed != plan.Removed || done.Kept != plan.Kept || len(done.Workspaces) != len(plan.Workspaces) {
		t.Fatalf("the apply %+v is not its dry run %+v", done, plan)
	}
	for i := range plan.Workspaces {
		p, d := plan.Workspaces[i], done.Workspaces[i]
		if !slices.EqualFunc(p.Keys, d.Keys, func(a, b store.RetireKey) bool {
			return a.ID == b.ID && a.Retire == b.Retire && a.Keep == b.Keep && a.Class == b.Class
		}) ||
			!reflect.DeepEqual(p.Services, d.Services) {
			t.Fatalf("workspace %s: the apply did not do what the dry run said:\n%+v\n%+v", p.ID, p, d)
		}
	}
	return done
}

// TestRetireRevokesOnlyTheRESTKeys: one live key per class. A connection's
// key (metadata, content, AI, a connection token), a setup in flight and
// the old local MCP tokens (with an mcp-… service, with none, and one
// whose creator was deleted) are kept, and so is a key in either shape
// that was issued as rest, or one that acts as an assistant's account
// (the platform's rule of 2026-12-30: until then the first two were
// retired). A panel's key, a REST key acting as a standing service and the
// command line's key are revoked at the apply's time with platform_tokens.
// Keys already revoked or expired are untouched. The kept keys still
// authenticate on REST and the socket (VerifyClient), but the setup in
// flight, which works only through its connection.
func TestRetireRevokesOnlyTheRESTKeys(t *testing.T) {
	w := newRetireWorld(t)
	ctx := context.Background()
	device := w.shared
	devices := []uuid.UUID{device}
	in20 := time.Now().Add(20 * time.Minute)
	owner := &w.owner

	// The connections' keys, by their service or their prefix.
	conns := map[string]string{}
	for _, kind := range []string{store.KindMetadata, store.KindContent, store.KindAI} {
		id, _ := w.connect(t, w.owner, kind, device)
		conns[kind] = id
	}
	token := clientConsent(w.prepare(t, w.owner, store.KindMetadata, device), store.ClientToken, store.TrustUnknown)
	tok, err := w.conns.Create(ctx, w.tenant, w.owner, token)
	if err != nil {
		t.Fatal(err)
	}
	conns["token"] = tok.ID
	var connKeys []string
	rows, err := w.pool.Query(ctx, `SELECT k.prefix FROM mcp_connections c JOIN api_keys k ON k.id = c.api_key_id WHERE c.id::text = ANY ($1)`,
		[]string{conns[store.KindMetadata], conns[store.KindContent], conns[store.KindAI], conns["token"]})
	if err != nil {
		t.Fatal(err)
	}
	connKeys, err = pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(connKeys) != 4 {
		t.Fatalf("the connections' keys: %v %v", connKeys, err)
	}

	legacyService := w.assistants(t, device)
	erp := w.standing(t, device)
	kept := map[string]string{
		"a setup in flight":                      w.key(t, "MCP · Claude", store.ScopeRead, owner, nil, devices, &in20),
		"an old token with its mcp-… service":    w.legacy(t, "MCP · Claude", owner, &legacyService, devices),
		"an old token with no service":           w.legacy(t, "MCP · Cursor", owner, nil, devices),
		"an old token whose creator was deleted": w.legacy(t, "MCP · Desktop", owner, nil, devices),
		"a REST key acting as an assistant's":    w.key(t, "helper", store.ScopeSend, owner, &legacyService, nil, nil),
		"an old token's shape since 0061":        w.key(t, "MCP · script", store.ScopeRead, owner, nil, devices, nil),
		"a setup's shape as an assistant's":      w.key(t, "MCP · new", store.ScopeRead, owner, &legacyService, devices, &in20),
	}
	w.exec(t, `UPDATE api_keys SET created_by = NULL WHERE prefix = $1`, strings.SplitN(kept["an old token whose creator was deleted"], ".", 2)[0])
	retired := map[string]string{
		"a panel's full key":             w.key(t, "deploy bot", store.ScopeFull, owner, nil, nil, nil),
		"a REST key acting as a service": w.key(t, "erp", store.ScopeSend, owner, &erp, devices, nil),
		"the command line's key":         w.key(t, "cli", store.ScopeFull, nil, nil, nil, nil),
	}
	for name, want := range map[string]string{"an old token's shape since 0061": store.KeyClassLegacyMCP,
		"a setup's shape as an assistant's": store.KeyClassMCPSetup} {
		if origin, class := w.originOf(t, kept[name]); origin != store.OriginREST || class != want {
			t.Fatalf("%s: origin %q, class %q", name, origin, class)
		}
	}
	revoked := w.key(t, "old", store.ScopeFull, owner, nil, nil, nil)
	prefix, _, _ := strings.Cut(revoked, ".")
	if err := w.apiKeys.Revoke(ctx, w.tenant.String(), prefix); err != nil {
		t.Fatal(err)
	}
	soon := time.Now().Add(time.Hour)
	expired := w.key(t, "expired", store.ScopeFull, owner, nil, nil, &soon)
	w.exec(t, `UPDATE api_keys SET expires_at = clock_timestamp() - interval '1 minute' WHERE prefix = $1`, strings.SplitN(expired, ".", 2)[0])
	before := map[string]keyState{"revoked": w.keyState(t, revoked), "expired": w.keyState(t, expired)}

	w.tokensOn(t)
	done := w.apply(t)
	if done.Revoke != len(retired) {
		t.Fatalf("revoked %d keys, want %d", done.Revoke, len(retired))
	}
	for name, key := range retired {
		s := w.keyState(t, key)
		if s.revokedAt == nil || !s.revokedAt.Equal(done.AppliedAt) || s.reason != store.RevokeReasonPlatformTokens {
			t.Errorf("%s: %+v, want revoked at %v for platform_tokens", name, s, done.AppliedAt)
		}
		if _, err := w.apiKeys.VerifyClient(ctx, key); !errors.Is(err, store.ErrInvalidKey) {
			t.Errorf("%s still authenticates: %v", name, err)
		}
	}
	for name, key := range kept {
		if s := w.keyState(t, key); s.revokedAt != nil || s.reason != "" {
			t.Errorf("%s was revoked: %+v", name, s)
		}
		_, err := w.apiKeys.VerifyClient(ctx, key)
		if name == "a setup in flight" {
			if !errors.Is(err, store.ErrInvalidKey) {
				t.Errorf("a setup in flight works with no connection: %v", err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s no longer authenticates: %v", name, err)
		}
	}
	for _, p := range connKeys {
		var revokedAt *time.Time
		if err := w.pool.QueryRow(ctx, `SELECT revoked_at FROM api_keys WHERE prefix = $1`, p).Scan(&revokedAt); err != nil || revokedAt != nil {
			t.Errorf("a connection's key %s: %v %v", p, revokedAt, err)
		}
	}
	for name, s := range before {
		key := map[string]string{"revoked": revoked, "expired": expired}[name]
		if after := w.keyState(t, key); after.reason != "" || (s.revokedAt == nil) != (after.revokedAt == nil) ||
			s.revokedAt != nil && !s.revokedAt.Equal(*after.revokedAt) {
			t.Errorf("the %s key changed: %+v to %+v", name, s, after)
		}
	}
	// The old token's service is not the retirement's, as every key that
	// acts as it stays; erp, whose one key was retired, goes, as the owner
	// reads its number.
	if s := service(t, done, legacyService); s.Remove || s.Reason != store.KeptNoRetiredKey || !w.member(t, legacyService) {
		t.Errorf("the old token's service: %+v", s)
	}
	if s := service(t, done, erp); !s.Remove || w.member(t, erp) {
		t.Errorf("erp: %+v", s)
	}
	var row struct {
		revoked, removed, kept int
		by                     string
		keys                   int
	}
	if err := w.pool.QueryRow(ctx, `SELECT revoked, services_removed, services_kept, by, jsonb_array_length(report->'keys')
		FROM key_retirements WHERE applied_at = $1`, done.AppliedAt).Scan(&row.revoked, &row.removed, &row.kept, &row.by, &row.keys); err != nil {
		t.Fatal(err)
	}
	if row.revoked != len(retired) || row.removed != 1 || row.kept != 0 || row.by != "root" || row.keys != len(retired) {
		t.Fatalf("the record: %+v", row)
	}
	var counted int
	if err := w.pool.QueryRow(ctx, `SELECT count(*) FROM api_keys WHERE revoked_at = $1 AND revoke_reason = 'platform_tokens'`,
		done.AppliedAt).Scan(&counted); err != nil || counted != row.revoked {
		t.Fatalf("%d keys revoked at the apply's time, the record says %d: %v", counted, row.revoked, err)
	}
}

// retireCase is one standing service account with a retired key acting as
// it, on a number of its own.
type retireCase struct {
	service, number uuid.UUID
}

// retiring makes a standing service account that reads a new number and
// that a REST key acts as.
func (w *retireWorld) retiring(t *testing.T, label string) retireCase {
	t.Helper()
	c := retireCase{number: w.number(t, label)}
	c.service = w.standing(t, c.number)
	w.key(t, label, store.ScopeRead, &w.owner, &c.service, nil, nil)
	return c
}

// grantOnly gives user a grant on device at epoch 1, and takes the Read
// the grant's permission row starts with (0023) away.
func (w *retireWorld) grantOnly(t *testing.T, user, device uuid.UUID) {
	t.Helper()
	w.grantAt(t, device, user, 1)
	w.scoped(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE device_permissions SET can_read = false WHERE device_id = $1 AND user_id = $2`, device, user)
		return err
	})
}

// inScope runs sql in the workspace, failing unless it changed a row.
func (w *retireWorld) inScope(t *testing.T, sql string, args ...any) {
	t.Helper()
	w.scoped(t, func(tx pgx.Tx) error {
		tag, err := tx.Exec(context.Background(), sql, args...)
		if err == nil && tag.RowsAffected() == 0 {
			t.Fatalf("%s changed nothing", sql)
		}
		return err
	})
}

// noStranding counts what a removal must never make: item.stranded events
// and notices.
func (w *retireWorld) noStranding(t *testing.T) int {
	t.Helper()
	return w.count(t, `SELECT (SELECT count(*) FROM item_events WHERE type = 'stranded') + (SELECT count(*) FROM device_notices)`)
}

// TestRetireRemovesAStandingServiceOnlyWhenAHumanReaderRemains: a service
// a retired key acted as goes only where every number it holds a key of
// at an epoch not retired keeps another holder who is human (an active
// person with Read and no deadline). A sole holder is kept; one whose
// only grant is at a retired epoch goes; one with a human backup goes,
// with a history row; one whose only backup is another standing service,
// a disabled person, a person without Read or a connection's account is
// kept. A service kept at the first run goes at a later one once a human
// backup exists. Nothing is stranded, and no notice is raised.
func TestRetireRemovesAStandingServiceOnlyWhenAHumanReaderRemains(t *testing.T) {
	w := newRetireWorld(t)
	sole := w.retiring(t, "sole")
	retiredEpoch := w.retiring(t, "retired epoch")
	w.epochKey(t, retiredEpoch.number, 2)
	w.inScope(t, `UPDATE device_archive_keys SET retired_at = clock_timestamp() WHERE device_id = $1 AND epoch = 1`, retiredEpoch.number)
	backed := w.retiring(t, "backed")
	w.reads(t, w.owner, backed.number)

	byService := w.retiring(t, "by a service")
	w.standing(t, byService.number)
	byDisabled := w.retiring(t, "by a disabled person")
	disabled := w.person(t, "disabled", "member")
	w.reads(t, disabled, byDisabled.number)
	w.disableAccount(t, disabled)
	byNoRead := w.retiring(t, "by one without Read")
	noRead := w.person(t, "noread", "member")
	w.grantOnly(t, noRead, byNoRead.number)
	byConnection := w.retiring(t, "by a connection")
	// The owner consents, then loses the number's key: the connection's
	// account is its last other holder.
	w.reads(t, w.owner, byConnection.number)
	w.connect(t, w.owner, store.KindContent, byConnection.number)
	w.inScope(t, `DELETE FROM device_key_grants WHERE device_id = $1 AND user_id = $2`, byConnection.number, w.owner)
	later := w.retiring(t, "later")

	w.tokensOn(t)
	stranding := w.noStranding(t)
	first := w.apply(t)
	for name, c := range map[string]retireCase{"a sole holder": sole, "a service backup": byService, "a disabled backup": byDisabled,
		"a backup without Read": byNoRead, "a connection's account": byConnection, "later": later} {
		if s := service(t, first, c.service); s.Remove || s.Reason != store.KeptSoleReader || !w.member(t, c.service) {
			t.Errorf("%s: %+v, member %t", name, s, w.member(t, c.service))
		}
	}
	for name, c := range map[string]retireCase{"a retired epoch": retiredEpoch, "a human backup": backed} {
		if s := service(t, first, c.service); !s.Remove || w.member(t, c.service) {
			t.Errorf("%s: %+v", name, s)
		}
		if w.count(t, `SELECT count(*) FROM workspace_member_history WHERE tenant_id = $1 AND user_id = $2`, w.tenant, c.service) != 1 {
			t.Errorf("%s: no history row", name)
		}
		if w.count(t, `SELECT count(*) FROM device_key_grants WHERE user_id = $1`, c.service) != 0 {
			t.Errorf("%s: its grants stayed", name)
		}
	}
	if first.Removed != 2 || first.Kept != 6 {
		t.Fatalf("the first run removed %d and kept %d", first.Removed, first.Kept)
	}

	// Their keys stay with them: without one nothing reads the number.
	if first.Revoke != 2 {
		t.Fatalf("the first run revoked %d keys, want the two whose service went", first.Revoke)
	}

	// A human backup for later; the next run takes it and its key, and
	// leaves the rest.
	w.reads(t, w.owner, later.number)
	second := w.apply(t)
	if second.Revoke != 1 || second.Removed != 1 || service(t, second, later.service).Remove != true || w.member(t, later.service) {
		t.Fatalf("the second run: %+v", second)
	}
	if got := w.noStranding(t); got != stranding {
		t.Fatalf("the retirement stranded or noticed: %d, was %d", got, stranding)
	}
}

// retireKeyLine is the retirement's line for key.
func retireKeyLine(t *testing.T, r store.KeyRetirement, key string) store.RetireKey {
	t.Helper()
	prefix, _, _ := strings.Cut(key, ".")
	for _, ws := range r.Workspaces {
		for _, k := range ws.Keys {
			if k.Prefix == prefix {
				return k
			}
		}
	}
	t.Fatalf("no line for key %s", prefix)
	return store.RetireKey{}
}

// TestRetireKeepsWhatAnAssistantOrANumberCouldNeed (the platform's rule of
// 2026-12-30): each row a live assistant or a live number could need stays
// out with its reason, in the dry run and the apply; every other goes. Each
// row names what the owner knows: the workspace, the key, its numbers, the
// service and the creator, and never a phone number.
func TestRetireKeepsWhatAnAssistantOrANumberCouldNeed(t *testing.T) {
	w := newRetireWorld(t)
	ctx := context.Background()
	owner := &w.owner
	used := func(key string, ago time.Duration) string {
		w.exec(t, `UPDATE api_keys SET last_used_at = clock_timestamp() - make_interval(secs => $2) WHERE prefix = $1`,
			strings.SplitN(key, ".", 2)[0], ago.Seconds())
		return key
	}
	w.connect(t, w.owner, store.KindMetadata, w.shared)
	var connection string
	if err := w.pool.QueryRow(ctx, `SELECT k.prefix FROM mcp_connections c JOIN api_keys k ON k.id = c.api_key_id`).Scan(&connection); err != nil {
		t.Fatal(err)
	}
	in20 := time.Now().Add(20 * time.Minute)
	devices := []uuid.UUID{w.shared}
	assistants, program := w.assistants(t, w.shared), w.standing(t, w.shared)
	alone := w.number(t, "Suporte +55 11 91234-5678")
	last := w.standing(t, alone)

	cases := []struct{ name, key, keep string }{
		{"a connection's", connection, store.KeepConnection},
		{"a setup in flight", w.key(t, "MCP · Claude", store.ScopeRead, owner, nil, devices, &in20), store.KeepSetup},
		{"an old local token", w.legacy(t, "MCP · Claude", owner, &assistants, devices), store.KeepLocalAssistant},
		{"its shape, issued as rest", w.key(t, "MCP · Cursor", store.ScopeRead, owner, nil, devices, nil), store.KeepLocalAssistant},
		{"an assistant's name, another shape", w.key(t, "MCP · Desktop", store.ScopeFull, owner, nil, nil, nil), store.KeepAssistantName},
		{"an assistant's account", w.key(t, "helper", store.ScopeSend, owner, &assistants, nil, nil), store.KeepAssistantName},
		{"the last reader of a number", w.key(t, "suporte", store.ScopeSend, owner, &last, nil, nil), store.KeepLastReader},
		{"a read key in use", used(w.key(t, "bi", store.ScopeRead, owner, nil, nil, nil), 29*24*time.Hour), store.KeepReadInUse},
		{"a service's read key in use", used(w.key(t, "erp", store.ScopeRead, owner, &program, devices, nil), time.Hour), store.KeepReadInUse},
		{"a read key long unused", used(w.key(t, "old bi", store.ScopeRead, owner, nil, nil, nil), 31*24*time.Hour), ""},
		{"a read key never used", w.key(t, "spare", store.ScopeRead, owner, nil, nil, nil), ""},
		{"a full key in use", used(w.key(t, "bot", store.ScopeFull, owner, nil, nil, nil), time.Hour), ""},
		{"a program's sending key in use", used(w.key(t, "orders", store.ScopeSend, owner, &program, devices, nil), time.Hour), ""},
		{"the command line's", w.key(t, "cli", store.ScopeFull, nil, nil, nil, nil), ""},
	}
	w.inScope(t, `UPDATE users SET name = 'Ana' WHERE id = $1`, w.owner)
	w.tokensOn(t)
	plan, err := w.apiKeys.RetirePlan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done := w.apply(t)
	for _, c := range cases {
		for run, r := range map[string]store.KeyRetirement{"the dry run": plan, "the apply": done} {
			if k := retireKeyLine(t, r, c.key); k.Keep != c.keep || k.Retire != (c.keep == "") {
				t.Errorf("%s: %s: keep %q, retire %t; want %q", c.name, run, k.Keep, k.Retire, c.keep)
			}
		}
		if s := w.keyState(t, c.key); (s.revokedAt == nil) != (c.keep != "") {
			t.Errorf("%s: revoked at %v", c.name, s.revokedAt)
		}
	}
	// The number still has its reader, by a name with no phone number.
	s := service(t, plan, last)
	if s.Remove || s.Reason != store.KeptSoleReader || len(s.SoleReaderOf) != 1 || !w.member(t, last) {
		t.Fatalf("the last reader: %+v", s)
	}
	erp := retireKeyLine(t, plan, cases[8].key)
	if erp.AllNumbers || len(erp.Numbers) != 1 || erp.Numbers[0] == "" || !strings.HasPrefix(erp.CreatorName, "Ana <") || !strings.HasPrefix(erp.ActsAs, "erp-") {
		t.Errorf("the row's names: %+v", erp)
	}
	if strings.Contains(s.SoleReaderOf[0], "91234") {
		t.Errorf("a phone number in the list: %q", s.SoleReaderOf[0])
	}
}

// TestRetireKeepsAServiceASparedKeyActsAs: a service that a retired key
// and a spared one (an old local token) both act as is kept while the
// spared key lives, and a later run removes it once that key is revoked.
func TestRetireKeepsAServiceASparedKeyActsAs(t *testing.T) {
	w := newRetireWorld(t)
	ctx := context.Background()
	c := w.retiring(t, "both")
	w.reads(t, w.owner, c.number)
	legacy := w.legacy(t, "MCP · Claude", &w.owner, &c.service, []uuid.UUID{c.number})
	// A service no retired key acted as is never the retirement's.
	other := w.standing(t, w.shared)
	w.tokensOn(t)
	if s := service(t, w.apply(t), c.service); s.Remove || s.Reason != store.KeptSparedKey || !w.member(t, c.service) {
		t.Fatalf("with its spared key: %+v", s)
	}
	prefix, _, _ := strings.Cut(legacy, ".")
	if err := w.apiKeys.Revoke(ctx, w.tenant.String(), prefix); err != nil {
		t.Fatal(err)
	}
	if s := service(t, w.apply(t), c.service); !s.Remove || w.member(t, c.service) {
		t.Fatalf("its spared key revoked: %+v", s)
	}
	if s := service(t, w.apply(t), other); s.Remove || s.Reason != store.KeptNoRetiredKey {
		t.Fatalf("a service no retired key acted as: %+v", s)
	}
}

// TestRetireIsIdempotent: a second apply revokes nothing (its -confirm is
// 0), leaves the first's times, and is recorded.
func TestRetireIsIdempotent(t *testing.T) {
	w := newRetireWorld(t)
	ctx := context.Background()
	key := w.key(t, "deploy bot", store.ScopeFull, &w.owner, nil, nil, nil)
	w.tokensOn(t)
	first := w.apply(t)
	if first.Revoke != 1 {
		t.Fatalf("the first run revoked %d", first.Revoke)
	}
	if _, err := w.apiKeys.Retire(ctx, 1, "root"); !errors.As(err, new(*store.ErrRetireConfirm)) {
		t.Fatalf("a second run with the first's count: %v", err)
	}
	second := w.apply(t)
	if second.Revoke != 0 || second.Removed != 0 {
		t.Fatalf("the second run: %+v", second)
	}
	if s := w.keyState(t, key); s.revokedAt == nil || !s.revokedAt.Equal(first.AppliedAt) {
		t.Fatalf("the key after the second run: %+v", s)
	}
	if n := w.count(t, `SELECT count(*) FROM key_retirements`); n != 2 {
		t.Fatalf("%d records, want 2", n)
	}
}

// retireTables is what a retirement may write, row by row.
func (w *retireWorld) retireTables(ctx context.Context, t *testing.T) string {
	t.Helper()
	var out string
	inTenantTx(ctx, t, w.pool, w.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT concat_ws('|',
			(SELECT string_agg(concat_ws(',', prefix, revoked_at, revoke_reason), ';' ORDER BY prefix) FROM api_keys),
			(SELECT string_agg(concat_ws(',', user_id, role, status), ';' ORDER BY user_id) FROM workspace_memberships),
			(SELECT string_agg(concat_ws(',', device_id, user_id, epoch), ';' ORDER BY device_id, user_id, epoch) FROM device_key_grants),
			(SELECT string_agg(concat_ws(',', device_id, user_id), ';' ORDER BY device_id, user_id) FROM device_permissions),
			(SELECT count(*) FROM workspace_member_history), (SELECT count(*) FROM key_retirements))`).Scan(&out)
	})
	return out
}

// TestRetireDryRunWritesNothing: the dry run lists what the apply then
// does (apply checks that), and writes nothing, not even the record.
func TestRetireDryRunWritesNothing(t *testing.T) {
	w := newRetireWorld(t)
	ctx := context.Background()
	c := w.retiring(t, "backed")
	w.reads(t, w.owner, c.number)
	w.key(t, "deploy bot", store.ScopeFull, &w.owner, nil, nil, nil)
	w.tokensOn(t)
	before := w.retireTables(ctx, t)
	plan, err := w.apiKeys.RetirePlan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Revoke != 2 || plan.Removed != 1 || !plan.AppliedAt.IsZero() {
		t.Fatalf("the plan: %+v", plan)
	}
	if after := w.retireTables(ctx, t); after != before {
		t.Fatalf("the dry run wrote:\n%s\n%s", before, after)
	}
	w.apply(t)
}

// TestRetireRefusesWhileTokensAreOff: the dry run and the apply refuse
// with tokens off, and with the contract off (which turns tokens off),
// and write nothing; so does an apply whose -confirm is not the count.
func TestRetireRefusesWhileTokensAreOff(t *testing.T) {
	w := newRetireWorld(t)
	ctx := context.Background()
	w.key(t, "deploy bot", store.ScopeFull, &w.owner, nil, nil, nil)
	before := w.retireTables(ctx, t)
	refused := func(state string) {
		t.Helper()
		if _, err := w.apiKeys.RetirePlan(ctx); !errors.Is(err, store.ErrRetireNeedsTokens) {
			t.Errorf("%s: the dry run: %v", state, err)
		}
		if _, err := w.apiKeys.Retire(ctx, 1, "root"); !errors.Is(err, store.ErrRetireNeedsTokens) {
			t.Errorf("%s: the apply: %v", state, err)
		}
		if after := w.retireTables(ctx, t); after != before {
			t.Errorf("%s: something was written", state)
		}
	}
	refused("tokens off")
	w.tokensOn(t)
	if _, err := w.c.SetMode(ctx, store.ContractOff); err != nil {
		t.Fatal(err)
	}
	refused("the contract off")
	if _, err := w.c.SetMode(ctx, store.ContractObserve); err != nil {
		t.Fatal(err)
	}
	refused("the contract on again, tokens left off")
	w.tokensOn(t)
	var count *store.ErrRetireConfirm
	if _, err := w.apiKeys.Retire(ctx, 2, "root"); !errors.As(err, &count) || count.Confirm != 2 || count.Revoke != 1 {
		t.Fatalf("a wrong count: %v", err)
	}
	if after := w.retireTables(ctx, t); after != before {
		t.Fatal("a wrong count wrote")
	}
}

// TestRetireMakesTheSnapshotsDue: removing a service account deletes its
// grants and membership, whose dirty triggers wake the snapshot of its
// workspace; its number's other_backups shrink by the account.
func TestRetireMakesTheSnapshotsDue(t *testing.T) {
	w := newRetireWorld(t)
	ctx := context.Background()
	c := w.retiring(t, "backed")
	w.reads(t, w.owner, c.number)
	w.tokensOn(t)
	backups := func() int {
		t.Helper()
		snap, err := w.c.Snapshot(ctx, w.tenant)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range snap.Items {
			if it.ID == c.number {
				return it.OtherBackups
			}
		}
		t.Fatal("the number is not in the snapshot")
		return 0
	}
	before := backups()
	conn, err := w.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `LISTEN wappie_contract_dirty`); err != nil {
		t.Fatal(err)
	}
	if s := service(t, w.apply(t), c.service); !s.Remove {
		t.Fatalf("not removed: %+v", s)
	}
	if after := backups(); after != before-1 {
		t.Errorf("other_backups %d after the retirement, %d before", after, before)
	}
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for {
		n, err := conn.Conn().WaitForNotification(wait)
		if err != nil {
			t.Fatalf("no dirty notice for the workspace: %v", err)
		}
		if n.Payload == w.tenant.String() {
			return
		}
	}
}

// TestALaterRunRemovesTheAccountOfARevokedOldToken (12b's M2L and its
// Q30): an old local MCP token's standing account, which no REST key acted
// as, is not the retirement's while the token lives. Once the token is
// revoked (M2L revokes it with no revoke_reason) and while a number it
// reads has no other human holder, a run keeps the account and its report
// lists it; so a run after the token's deletion, 13 months on, still
// removes the account once such a holder exists.
func TestALaterRunRemovesTheAccountOfARevokedOldToken(t *testing.T) {
	w := newRetireWorld(t)
	ctx := context.Background()
	number := w.number(t, "legacy")
	account := w.standing(t, number)
	token := w.legacy(t, "MCP · Claude", &w.owner, &account, []uuid.UUID{number})
	w.tokensOn(t)
	if s := service(t, w.apply(t), account); s.Remove || s.Reason != store.KeptNoRetiredKey {
		t.Fatalf("with its token live: %+v", s)
	}
	prefix, _, _ := strings.Cut(token, ".")
	if err := w.apiKeys.Revoke(ctx, w.tenant.String(), prefix); err != nil {
		t.Fatal(err)
	}
	if s := service(t, w.apply(t), account); s.Remove || s.Reason != store.KeptSoleReader || !w.member(t, account) {
		t.Fatalf("its token revoked, no other human holder: %+v", s)
	}
	w.exec(t, `DELETE FROM api_keys WHERE prefix = $1`, prefix)
	if s := service(t, w.apply(t), account); s.Remove || s.Reason != store.KeptSoleReader {
		t.Fatalf("its token deleted: %+v", s)
	}
	w.reads(t, w.owner, number)
	if s := service(t, w.apply(t), account); !s.Remove || w.member(t, account) {
		t.Fatalf("a human holder now: %+v", s)
	}
}

// TestRetireKeepsAServiceKeptForItsKeys: a person's recovery leaves a
// service account that alone held a number's key as a kept one, and only an
// operator's command ends it. So no run of the retirement removes it, though
// another person has a row for the number now: that proves nothing.
func TestRetireKeepsAServiceKeptForItsKeys(t *testing.T) {
	w := newRetireWorld(t)
	c := w.retiring(t, "kept")
	w.reads(t, w.owner, c.number)
	w.exec(t, `INSERT INTO contract_kept_services (tenant_id, user_id, sub) VALUES ($1, $2, gen_random_uuid())`, w.tenant, c.service)
	w.tokensOn(t)
	for range 2 {
		if s := service(t, w.apply(t), c.service); s.Remove || s.Reason != store.KeptForItsKeys || !w.member(t, c.service) {
			t.Fatalf("the kept account: %+v", s)
		}
	}
}

// TestRetireHoldsTheModes (DB25 steps 1 and 2): the apply holds the
// contract's mode and the token mode until it commits. So a contract
// tokens off that commits during it never leaves keys revoked with tokens
// off: the apply waits for it, then refuses, and writes nothing.
func TestRetireHoldsTheModes(t *testing.T) {
	w := newRetireWorld(t)
	ctx := context.Background()
	key := w.key(t, "deploy bot", store.ScopeFull, &w.owner, nil, nil, nil)
	w.tokensOn(t)
	off, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer off.Rollback(ctx) //nolint:errcheck // committed below
	var pid int32
	if err := off.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err := off.Exec(ctx, `UPDATE contract_token_state SET mode = 'off'`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := w.apiKeys.Retire(ctx, 1, "root")
		done <- err
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var blocked bool
		if err := w.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, pid).
			Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the apply never waited for the token mode")
		}
		select {
		case err := <-done:
			t.Fatalf("the apply did not wait for the token mode: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err := off.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, store.ErrRetireNeedsTokens) {
		t.Fatalf("the apply after tokens went off: %v", err)
	}
	if s := w.keyState(t, key); s.revokedAt != nil {
		t.Fatalf("a key was revoked with tokens off: %+v", s)
	}
	if n := w.count(t, `SELECT count(*) FROM key_retirements`); n != 0 {
		t.Fatalf("%d retirements recorded", n)
	}
}

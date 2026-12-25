package store_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/migrate"
	"whatserver2/internal/pgtest"
	"whatserver2/internal/store"
)

// Applying the stored documents at enforce (DS61). Nothing puts the
// contract there yet but a test (store.EnforceModeForTest).

// applyWorld is a contract at enforce with a confirmed generation whose dry
// run was read.
type applyWorld struct {
	pool *pgxpool.Pool
	// backends are the pool's own sessions, told from other tests'.
	backends *pgtest.Backends
	c        *store.Contract
	gen      uuid.UUID
	ver      map[uuid.UUID]int64
	pns      int
	// last is each sub's last document, as put stored it.
	last map[uuid.UUID]store.ContractDoc
}

func newApplyWorld(t *testing.T) *applyWorld {
	t.Helper()
	backends := &pgtest.Backends{}
	pool := pgtest.FreshWith(t, migrate.Run, backends.Configure)
	w := &applyWorld{pool: pool, backends: backends, c: store.NewContract(pool), gen: uuid.New(), ver: map[uuid.UUID]int64{}, last: map[uuid.UUID]store.ContractDoc{}}
	w.exec(t, `UPDATE contract_state SET mode = 'observe', events_from = clock_timestamp(), generation = $1, generation_confirmed = true`, w.gen)
	store.EnforceModeForTest(t, pool)
	return w
}

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func (w *applyWorld) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := w.pool.Exec(context.Background(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// in runs fn in tenant's scope with deleted numbers visible.
func (w *applyWorld) in(t *testing.T, tenant uuid.UUID, fn func(pgx.Tx) error) {
	t.Helper()
	ctx := context.Background()
	inTenantTx(ctx, t, w.pool, tenant, func(tx pgx.Tx) error {
		return store.WithQuarantineForTest(ctx, tx, func() error { return fn(tx) })
	})
}

// count is one count(*) in tenant's scope.
func (w *applyWorld) count(t *testing.T, tenant uuid.UUID, q string, args ...any) int {
	t.Helper()
	var n int
	w.in(t, tenant, func(tx pgx.Tx) error { return tx.QueryRow(context.Background(), q, args...).Scan(&n) })
	return n
}

// applyPerson is a person Wappie holds: their account, sub and personal
// workspace (the platform's id).
type applyPerson struct{ user, sub, personal uuid.UUID }

func (w *applyWorld) person(t *testing.T) applyPerson {
	t.Helper()
	ctx := context.Background()
	p := applyPerson{user: uuid.New(), sub: uuid.New(), personal: uuid.New()}
	inTenantTx(ctx, t, w.pool, p.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO users (id, tenant_id, email, public_key, role, auth_source) VALUES ($1, $2, $3, $4, 'owner', 'platform')`,
			p.user, p.personal, p.user.String()[:8]+"@example.com", randBytes(t, 32))
		return err
	})
	w.exec(t, `INSERT INTO platform_identities (sub, user_id, email, linked_from) VALUES ($1, $2, $3, 'new')`,
		p.sub, p.user, p.sub.String()[:8]+"@id.test")
	return p
}

type applyMember struct {
	user         uuid.UUID
	role, status string
}

// team is Wappie's own team with these members.
func (w *applyWorld) team(t *testing.T, name string, members ...applyMember) uuid.UUID {
	t.Helper()
	id := uuid.New()
	w.exec(t, `INSERT INTO tenants (id, name) VALUES ($1, $2)`, id, name)
	w.join(t, id, members...)
	return id
}

func (w *applyWorld) join(t *testing.T, tenant uuid.UUID, members ...applyMember) {
	t.Helper()
	w.in(t, tenant, func(tx pgx.Tx) error {
		for _, m := range members {
			if m.status == "" {
				m.status = "active"
			}
			if _, err := tx.Exec(context.Background(), `INSERT INTO workspace_memberships (tenant_id, user_id, role, status) VALUES ($1, $2, $3, $4)`,
				tenant, m.user, m.role, m.status); err != nil {
				return err
			}
		}
		return nil
	})
}

// docTeam is a team a document lists.
type docTeam struct {
	id       uuid.UUID
	role     string
	status   string
	wversion int64
	name     *string
}

// docSpec is a document beside its teams.
type docSpec struct {
	status                    string
	disabled, sessions, creds *time.Time
	personal                  *uuid.UUID
	personalName              *string
	teams                     []docTeam
	noPersonal                bool
}

func strp(s string) *string { return &s }

// put stores sub's next document as an answer.
func (w *applyWorld) put(t *testing.T, p applyPerson, spec docSpec) store.ContractDoc {
	t.Helper()
	w.ver[p.sub]++
	if spec.status == "" {
		spec.status = "active"
	}
	personal := p.personal
	if spec.personal != nil {
		personal = *spec.personal
	}
	type ws struct {
		ID       string  `json:"id"`
		Kind     string  `json:"kind"`
		Role     string  `json:"role"`
		Status   string  `json:"status"`
		WVersion int64   `json:"wversion"`
		Name     *string `json:"name"`
	}
	d := store.ContractDoc{Sub: p.sub, Generation: w.gen, Version: w.ver[p.sub], Status: spec.status,
		DisabledAt: spec.disabled, SessionsRevokedAt: spec.sessions, CredentialsRevokedAt: spec.creds}
	var raw []ws
	if spec.status != "closed" {
		if !spec.noPersonal {
			d.Workspaces = append(d.Workspaces, store.ContractDocWorkspace{ID: personal, Kind: "personal", Role: "owner", Status: "open", WVersion: 1})
			raw = append(raw, ws{personal.String(), "personal", "owner", "open", 1, spec.personalName})
		}
		for _, team := range spec.teams {
			if team.status == "" {
				team.status = "open"
			}
			if team.wversion == 0 {
				team.wversion = 1
			}
			d.Workspaces = append(d.Workspaces, store.ContractDocWorkspace{ID: team.id, Kind: "team", Role: team.role, Status: team.status,
				WVersion: team.wversion})
			raw = append(raw, ws{team.id.String(), "team", team.role, team.status, team.wversion, team.name})
		}
	}
	if raw == nil {
		raw = []ws{}
	}
	d.Raw, _ = json.Marshal(map[string]any{"v": 1, "sub": p.sub.String(), "generation": w.gen.String(), "version": d.Version,
		"status": spec.status, "disabled_at": spec.disabled, "sessions_revoked_at": spec.sessions, "credentials_revoked_at": spec.creds,
		"workspaces": raw})
	if out := storeDocs(t, w.c, store.ContractAnswer, d); out[0] != store.ContractDocStored {
		t.Fatalf("the document of %s was %s", p.sub, out[0])
	}
	w.last[p.sub] = d
	return d
}

// apply runs sub's whole apply, as the leader's pass does: the teams, the
// workspaces ahead, then the account.
func (w *applyWorld) apply(t *testing.T, p applyPerson) store.ApplyResult {
	t.Helper()
	r, err := w.applyErr(context.Background(), p)
	if err != nil {
		t.Fatalf("apply %s: %v", p.sub, err)
	}
	return r
}

func (w *applyWorld) applyErr(ctx context.Context, p applyPerson) (store.ApplyResult, error) {
	if _, err := w.c.EnsureTeams(ctx, p.sub); err != nil {
		return store.ApplyResult{}, err
	}
	ids, err := w.c.PendingWorkspacesOf(ctx, p.sub)
	if err != nil {
		return store.ApplyResult{}, err
	}
	var spaces store.ApplyResult
	for _, id := range ids {
		r, err := w.c.ApplyWorkspace(ctx, id)
		if err != nil {
			return store.ApplyResult{}, err
		}
		spaces.Absorb(r)
	}
	out, err := w.c.ApplyAccount(ctx, p.sub)
	out.Absorb(spaces)
	return out, err
}

// membership is user's role and status in tenant, "" for none.
func (w *applyWorld) membership(t *testing.T, tenant, user uuid.UUID) (role, status string) {
	t.Helper()
	w.in(t, tenant, func(tx pgx.Tx) error {
		err := tx.QueryRow(context.Background(), `SELECT role, status FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`,
			tenant, user).Scan(&role, &status)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return role, status
}

// number is a linked number of tenant with its archive key at epoch 1.
func (w *applyWorld) number(t *testing.T, tenant uuid.UUID) uuid.UUID {
	t.Helper()
	w.pns++
	device := linkedNumber(t, w.pool, tenant, "Vendas", fmt.Sprintf("55110000%05d", w.pns), fmt.Sprintf("2000000%08d", w.pns))
	w.epoch(t, tenant, device, 1)
	return device
}

// epoch gives a number an archive key at n, its current one.
func (w *applyWorld) epoch(t *testing.T, tenant, device uuid.UUID, n int) {
	t.Helper()
	w.in(t, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(context.Background(), `INSERT INTO device_archive_keys (tenant_id, device_id, epoch, public_key)
			VALUES ($1, $2, $3, decode(repeat('ab', 32), 'hex'))`, tenant, device, n); err != nil {
			return err
		}
		_, err := tx.Exec(context.Background(), `UPDATE devices SET current_epoch = $2 WHERE id = $1`, device, n)
		return err
	})
}

// grant is a key envelope of device for user at epoch n, by random bytes.
func (w *applyWorld) grant(t *testing.T, tenant, device, user uuid.UUID, n int) {
	t.Helper()
	w.in(t, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO device_key_grants (tenant_id, device_id, user_id, epoch, sealed_dsk, granted_by)
			VALUES ($1, $2, $3, $4, $5, $3)`, tenant, device, user, n, randBytes(t, 48))
		return err
	})
}

// flags sets user's stored flags on device.
func (w *applyWorld) flags(t *testing.T, tenant, device, user uuid.UUID, read, send, manage bool) {
	t.Helper()
	w.in(t, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO device_permissions (tenant_id, device_id, user_id, can_read, can_send, can_manage)
			VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (tenant_id, device_id, user_id)
			DO UPDATE SET can_read = $4, can_send = $5, can_manage = $6`, tenant, device, user, read, send, manage)
		return err
	})
}

// reads gives user device's grant at epoch 1, and Read alone.
func (w *applyWorld) reads(t *testing.T, tenant, device, user uuid.UUID) {
	t.Helper()
	w.grant(t, tenant, device, user, 1)
	w.flags(t, tenant, device, user, true, false, false)
}

// session is a live session of user in tenant made at at, in family (a
// new one for Nil).
func (w *applyWorld) session(t *testing.T, user, tenant uuid.UUID, at time.Time, family uuid.UUID) uuid.UUID {
	t.Helper()
	if family == uuid.Nil {
		family = uuid.New()
	}
	var id uuid.UUID
	if err := w.pool.QueryRow(context.Background(), `INSERT INTO sessions (user_id, tenant_id, token_hash, expires_at, created_at, family_id)
		VALUES ($1, $2, $3, clock_timestamp() + interval '1 day', $4, $5) RETURNING id`, user, tenant, randBytes(t, 32), at, family).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func (w *applyWorld) revoked(t *testing.T, table string, id uuid.UUID) bool {
	t.Helper()
	var r bool
	if err := w.pool.QueryRow(context.Background(), `SELECT revoked_at IS NOT NULL FROM `+table+` WHERE id = $1`, id).Scan(&r); err != nil {
		t.Fatal(err)
	}
	return r
}

// key is a live API key of tenant made by user at at, acting as actsAs
// unless Nil.
func (w *applyWorld) key(t *testing.T, tenant, user, actsAs uuid.UUID, at time.Time) uuid.UUID {
	t.Helper()
	var by, as *uuid.UUID
	if user != uuid.Nil {
		by = &user
	}
	if actsAs != uuid.Nil {
		as = &actsAs
	}
	var id uuid.UUID
	if err := w.pool.QueryRow(context.Background(), `INSERT INTO api_keys (tenant_id, prefix, key_hash, name, created_by, acts_as, created_at)
		VALUES ($1, $2, 'x', 'k', $3, $4, $5) RETURNING id`, tenant, strings.ReplaceAll(uuid.NewString()[:8], "-", "0"), by, as, at).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// connection is a live MCP connection of tenant made by user at at, with
// its own key.
func (w *applyWorld) connection(t *testing.T, tenant, user uuid.UUID, at time.Time) uuid.UUID {
	t.Helper()
	k := w.key(t, tenant, user, uuid.Nil, at)
	var id uuid.UUID
	w.in(t, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `INSERT INTO mcp_connections (tenant_id, request_id, api_key_id, created_by, client_name, redirect_host,
			device_count, reader_kid, status, expires_at, created_at)
			VALUES ($1, $2, $3, $4, 'Claude', 'claude.ai', 1, '0123456789abcdef', 'active', clock_timestamp() + interval '1 day', $5) RETURNING id`,
			tenant, uuid.NewString(), k, user, at).Scan(&id)
	})
	return id
}

// keychain is a live AI keychain item of user in tenant made at at.
func (w *applyWorld) keychain(t *testing.T, tenant, user uuid.UUID, at time.Time) uuid.UUID {
	t.Helper()
	id := uuid.New()
	w.in(t, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO ai_keychain (id, tenant_id, user_id, provider, label, suffix, envelope, created_at)
			VALUES ($1, $2, $3, 'anthropic', 'Chave', 'abcd', '\x01', $4)`, id, tenant, user, at)
		return err
	})
	return id
}

// service is a standing service account of tenant that user invited at
// at.
func (w *applyWorld) service(t *testing.T, tenant, user uuid.UUID, at time.Time) uuid.UUID {
	t.Helper()
	id := uuid.New()
	w.in(t, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO users (id, tenant_id, email, public_key, role) VALUES ($1, $2, $3, $4, 'service')`,
			id, tenant, id.String()[:8]+"@service.test", randBytes(t, 32))
		return err
	})
	w.exec(t, `INSERT INTO invites (invite_id, tenant_id, role, created_by, expires_at, claimed_by, claimed_at, completed_at, created_at)
		VALUES ($1, $2, 'service', $3, $4::timestamptz + interval '1 day', $5, $4, $4, $4)`, randBytes(t, 32), tenant, user, at, id)
	w.exec(t, `INSERT INTO contract_service_inviters (tenant_id, user_id, invited_by, invited_at, known_by) VALUES ($1, $2, $3, $4, 'signup')`,
		tenant, id, user, at)
	return id
}

// markers is an account's applied markers.
func (w *applyWorld) markers(t *testing.T, sub uuid.UUID) (version *int64, held *string) {
	t.Helper()
	if err := w.pool.QueryRow(context.Background(), `SELECT applied_version, apply_held FROM contract_accounts WHERE sub = $1`, sub).
		Scan(&version, &held); err != nil {
		t.Fatal(err)
	}
	return version, held
}

// at is the database's clock moved by offset.
func (w *applyWorld) at(t *testing.T, offset string) time.Time { return dbClock(t, w.pool, offset) }

// checksum is every row an apply may write, each workspace's under its own
// scope, as one hash.
func (w *applyWorld) checksum(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	var b strings.Builder
	err := pgx.BeginTxFunc(ctx, w.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		agg := func(table string) error {
			var s string
			if err := tx.QueryRow(ctx, `SELECT coalesce(md5(string_agg(to_jsonb(x)::text, E'\n' ORDER BY to_jsonb(x)::text)), '') FROM `+table+` x`).
				Scan(&s); err != nil {
				return err
			}
			b.WriteString(table + " " + s + "\n")
			return nil
		}
		for _, table := range []string{"tenants", "sessions", "api_keys", "mcp_connections", "invites", "contract_accounts", "contract_workspaces",
			"contract_closings", "contract_kept_services", "contract_service_inviters", "contract_person_notices", "contract_holds", "contract_operator_acts", "contract_sections"} {
			if err := agg(table); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `SELECT id FROM tenants ORDER BY id`)
		if err != nil {
			return err
		}
		tenants, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return err
		}
		for _, id := range tenants {
			if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true), set_config('app.device_quarantine', 'on', true)`, id.String()); err != nil {
				return err
			}
			for _, table := range []string{"users", "workspace_memberships", "device_key_grants", "device_permissions", "ai_keychain",
				"workspace_member_history", "devices", "item_events", "device_notices",
				"contract_held_grants", "contract_held_permissions"} {
				if err := agg(table); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// stable is a checksum without the contract's own bookkeeping, which every
// pass writes (apply_last_at).
func stable(sum string) string {
	var out []string
	for _, line := range strings.Split(sum, "\n") {
		if !strings.HasPrefix(line, "contract_accounts ") {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

func kinds(r store.ApplyResult) []string {
	var out []string
	for _, a := range r.Actions {
		out = append(out, a.Kind)
	}
	return out
}

func has(r store.ApplyResult, kind string) bool {
	for _, a := range r.Actions {
		if a.Kind == kind {
			return true
		}
	}
	return false
}

// A membership the document lists and Wappie lacks is added with its role;
// the workspace's snapshot is due now and the markers say what applied.
func TestApplyAddsMembershipFromDocument(t *testing.T) {
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	d := w.put(t, p, docSpec{teams: []docTeam{{id: team, role: "admin"}}})
	w.exec(t, `UPDATE contract_workspaces SET snapshot_due_at = clock_timestamp() + interval '1 hour'`)
	r := w.apply(t, p)
	if !has(r, store.ApplyMemberAdded) || r.Counts.Added != 1 {
		t.Fatalf("the apply: %v", kinds(r))
	}
	if role, status := w.membership(t, team, p.user); role != "admin" || status != "active" {
		t.Fatalf("the membership: %s %s", role, status)
	}
	var due bool
	if err := w.pool.QueryRow(context.Background(), `SELECT snapshot_due_at <= clock_timestamp() FROM contract_workspaces WHERE workspace_id = $1`,
		team).Scan(&due); err != nil || !due {
		t.Fatalf("the snapshot is not due now: %v %v", due, err)
	}
	if v, held := w.markers(t, p.sub); v == nil || *v != d.Version || held != nil {
		t.Fatalf("the markers: %v %v", v, held)
	}
	if again := w.apply(t, p); again.Changed() {
		t.Fatalf("a second apply did %v", kinds(again))
	}
}

// A team the document names and Wappie lacks is created once, with the
// platform's id and name, kind team, no capacity row and no avatar, though
// two subs race to create it.
func TestApplyCreatesTeamFromDocument(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	a, b := w.person(t), w.person(t)
	team := uuid.New()
	w.put(t, a, docSpec{teams: []docTeam{{id: team, role: "owner", name: strp("Equipe Norte")}}})
	w.put(t, b, docSpec{teams: []docTeam{{id: team, role: "member", name: strp("Equipe Norte")}}})
	var wg sync.WaitGroup
	made := make([][]uuid.UUID, 2)
	errs := make([]error, 2)
	for i, p := range []applyPerson{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			made[i], errs[i] = w.c.EnsureTeams(ctx, p.sub)
		}()
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil || len(made[0])+len(made[1]) != 1 {
		t.Fatalf("the race: %v %v, created %v %v", errs[0], errs[1], made[0], made[1])
	}
	var name, kind, avatar, status string
	if err := w.pool.QueryRow(ctx, `SELECT name, kind, avatar, status FROM tenants WHERE id = $1`, team).Scan(&name, &kind, &avatar, &status); err != nil {
		t.Fatal(err)
	}
	if name != "Equipe Norte" || kind != "team" || avatar != "" || status != "active" {
		t.Fatalf("the team: %q %s %q %s", name, kind, avatar, status)
	}
	if n := w.count(t, team, `SELECT count(*) FROM workspace_capacity WHERE tenant_id = $1`, team); n != 0 {
		t.Fatalf("%d capacity rows", n)
	}
	w.apply(t, a)
	w.apply(t, b)
	if role, _ := w.membership(t, team, a.user); role != "owner" {
		t.Fatalf("a's membership: %q", role)
	}
	if role, _ := w.membership(t, team, b.user); role != "member" {
		t.Fatalf("b's membership: %q", role)
	}
}

// Another role: a demotion ends the person's sessions there and expires
// their pending invitations; the access version rises.
func TestApplyChangesRole(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "admin", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	w.put(t, p, docSpec{teams: []docTeam{{id: team, role: "member"}}})
	s := w.session(t, p.user, team, w.at(t, "-1 hour"), uuid.Nil)
	other := w.session(t, p.user, p.personal, w.at(t, "-1 hour"), uuid.Nil)
	w.exec(t, `INSERT INTO invites (invite_id, tenant_id, role, created_by, expires_at) VALUES ($1, $2, 'member', $3, clock_timestamp() + interval '7 days')`,
		randBytes(t, 32), team, p.user)
	var version int64
	w.in(t, team, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT access_version FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, team, p.user).Scan(&version)
	})
	r := w.apply(t, p)
	if !has(r, store.ApplyRoleChanged) {
		t.Fatalf("the apply: %v", kinds(r))
	}
	if role, _ := w.membership(t, team, p.user); role != "member" {
		t.Fatalf("the role: %s", role)
	}
	if !w.revoked(t, "sessions", s) || w.revoked(t, "sessions", other) {
		t.Fatalf("the sessions: in the team %v, elsewhere %v", w.revoked(t, "sessions", s), w.revoked(t, "sessions", other))
	}
	var pending int
	if err := w.pool.QueryRow(ctx, `SELECT count(*) FROM invites WHERE tenant_id = $1 AND created_by = $2 AND expires_at > now()`, team, p.user).
		Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("%d pending invitations, %v", pending, err)
	}
	var now int64
	w.in(t, team, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT access_version FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, team, p.user).Scan(&now)
	})
	if now <= version {
		t.Fatalf("the access version: %d, was %d", now, version)
	}
}

// A listed membership disabled here is set active, with nothing restored.
func TestApplyReenablesListedDisabledMembership(t *testing.T) {
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", "disabled"})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	w.put(t, p, docSpec{teams: []docTeam{{id: team, role: "member"}}})
	r := w.apply(t, p)
	if !has(r, store.ApplyMemberEnabled) {
		t.Fatalf("the apply: %v", kinds(r))
	}
	if _, status := w.membership(t, team, p.user); status != "active" {
		t.Fatalf("the status: %s", status)
	}
	if n := w.count(t, team, `SELECT count(*) FROM device_key_grants WHERE user_id = $1`, p.user) +
		w.count(t, team, `SELECT count(*) FROM device_permissions WHERE user_id = $1`, p.user); n != 0 {
		t.Fatalf("%d grants or permissions restored", n)
	}
}

// A loss has every effect of removeMember, and the person's keychain items
// there; other workspaces and other people's grants are untouched.
func TestApplyLossSharesRemoveMemberEffects(t *testing.T) {
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	kept := w.team(t, "Suporte", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	device := w.number(t, team)
	w.reads(t, team, device, owner.user)
	w.reads(t, team, device, p.user)
	past := w.at(t, "-1 hour")
	s := w.session(t, p.user, team, past, uuid.Nil)
	sKept := w.session(t, p.user, kept, past, uuid.Nil)
	k := w.key(t, team, p.user, uuid.Nil, past)
	kKept := w.key(t, kept, p.user, uuid.Nil, past)
	conn := w.connection(t, team, p.user, past)
	item := w.keychain(t, team, p.user, past)
	w.put(t, p, docSpec{})
	r := w.apply(t, p)
	if !has(r, store.ApplyMemberLost) || r.Counts.Lost != 1 {
		t.Fatalf("the apply: %v", kinds(r))
	}
	if role, _ := w.membership(t, team, p.user); role != "" {
		t.Fatalf("still a member: %s", role)
	}
	if role, _ := w.membership(t, kept, p.user); role != "member" {
		t.Fatalf("the other workspace's membership: %q", role)
	}
	if !w.revoked(t, "sessions", s) || w.revoked(t, "sessions", sKept) || !w.revoked(t, "api_keys", k) || w.revoked(t, "api_keys", kKept) {
		t.Fatal("sessions and keys: only the lost workspace's end")
	}
	var status, reason string
	if err := w.pool.QueryRow(context.Background(), `SELECT status, coalesce(revoke_reason, '') FROM mcp_connections WHERE id = $1`, conn).
		Scan(&status, &reason); err != nil || status != "revoked" || reason != store.ReasonMemberRemoved {
		t.Fatalf("the connection: %s %s %v", status, reason, err)
	}
	if n := w.count(t, team, `SELECT count(*) FROM ai_keychain WHERE id = $1 AND deleted_at IS NOT NULL AND envelope = '\x'`, item); n != 1 {
		t.Fatal("the keychain item is not emptied")
	}
	if n := w.count(t, team, `SELECT count(*) FROM workspace_member_history WHERE user_id = $1`, p.user); n != 1 {
		t.Fatalf("%d history rows", n)
	}
	if n := w.count(t, team, `SELECT count(*) FROM device_key_grants WHERE user_id = $1`, p.user); n != 0 {
		t.Fatalf("%d grants left", n)
	}
	if n := w.count(t, team, `SELECT count(*) FROM device_key_grants WHERE user_id = $1`, owner.user); n != 1 {
		t.Fatalf("the owner's grants: %d", n)
	}
}

// Service accounts and memberships with a deadline are never a person's
// loss.
func TestApplyLeavesServicesAndProvisional(t *testing.T) {
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	w.in(t, team, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO workspace_memberships (tenant_id, user_id, role, expires_at)
			VALUES ($1, $2, 'member', clock_timestamp() + interval '1 day')`, team, p.user)
		return err
	})
	svc := w.service(t, team, owner.user, w.at(t, "-1 hour"))
	w.put(t, p, docSpec{})
	r := w.apply(t, p)
	if has(r, store.ApplyMemberLost) {
		t.Fatalf("a deadline membership was lost: %v", kinds(r))
	}
	if role, _ := w.membership(t, team, p.user); role != "member" {
		t.Fatalf("the deadline membership: %q", role)
	}
	w.apply(t, owner)
	if role, _ := w.membership(t, team, svc); role != "service" {
		t.Fatalf("the service: %q", role)
	}
}

// Teams no document names, and people with no platform link, are never
// touched.
func TestApplyLeavesUnnamedTeamsAndNoSubPeople(t *testing.T) {
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	unnamed := w.team(t, "Piloto A", applyMember{p.user, "owner", ""})
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
	local := uuid.New()
	home := uuid.New()
	inTenantTx(context.Background(), t, w.pool, home, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO users (id, tenant_id, email, public_key, role, auth_source)
			VALUES ($1, $2, 'local@example.com', $3, 'owner', 'platform')`, local, home, randBytes(t, 32))
		return err
	})
	w.join(t, team, applyMember{local, "member", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	w.put(t, p, docSpec{})
	w.apply(t, p)
	w.apply(t, owner)
	if role, _ := w.membership(t, unnamed, p.user); role != "owner" {
		t.Fatalf("the unnamed team's membership: %q", role)
	}
	if role, _ := w.membership(t, team, local); role != "member" {
		t.Fatalf("the person with no sub: %q", role)
	}
}

// A team only a replaced document named is neither pending nor created:
// records stay, and a restart keeps them.
func TestApplyCreatesOnlyTeamsADocumentLists(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	a := w.person(t)
	gone := uuid.New()
	w.put(t, a, docSpec{teams: []docTeam{{id: gone, role: "owner", name: strp("Antiga")}}})
	w.put(t, a, docSpec{})
	_, workspaces, err := w.c.PendingApply(ctx, 10)
	if err != nil || slices.Contains(workspaces, gone) {
		t.Fatalf("a team no document lists is pending: %v %v", workspaces, err)
	}
	if r, err := w.c.ApplyWorkspace(ctx, gone); err != nil || has(r, store.ApplyTeamCreated) {
		t.Fatalf("the apply of a team no document lists: %v %v", kinds(r), err)
	}
	if made, err := w.c.EnsureTeams(ctx, a.sub); err != nil || len(made) != 0 {
		t.Fatalf("EnsureTeams: %v %v", made, err)
	}
	var exists bool
	if err := w.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1)`, gone).Scan(&exists); err != nil || exists {
		t.Fatalf("a team no document lists was created: %v %v", exists, err)
	}
}

// What a pass took and left pending is left out of what it asks for next,
// so a batch full of it hides nobody; and CountPendingApply counts the
// people whose document is not wholly applied, taken or not.
func TestPendingApplyLeavesOutWhatWasTried(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	var subs []uuid.UUID
	for range 3 {
		p := w.person(t)
		w.put(t, p, docSpec{teams: []docTeam{{id: uuid.New(), role: "owner", name: strp("Nova")}}})
		subs = append(subs, p.sub)
	}
	var tried []uuid.UUID
	var people, spaces int
	for {
		some, ahead, err := w.c.PendingApply(ctx, 1, tried...)
		if err != nil {
			t.Fatal(err)
		}
		if len(some)+len(ahead) == 0 {
			break
		}
		for _, id := range slices.Concat(some, ahead) {
			if slices.Contains(tried, id) {
				t.Fatalf("%s is listed again", id)
			}
		}
		people, spaces = people+len(some), spaces+len(ahead)
		tried = append(append(tried, some...), ahead...)
	}
	// A person's own workspace is recorded beside their team.
	if people != 3 || spaces != 6 {
		t.Fatalf("%d people and %d workspaces, want 3 and 6", people, spaces)
	}
	count := func(want int) {
		t.Helper()
		if n, err := w.c.CountPendingApply(ctx); err != nil || n != want {
			t.Fatalf("%d people pending, want %d: %v", n, want, err)
		}
	}
	count(3)
	if _, err := w.c.EnsureTeams(ctx, subs[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := w.c.ApplyAccount(ctx, subs[0]); err != nil {
		t.Fatal(err)
	}
	count(2)
}

// A closed team is suspended: access is refused and its numbers say
// team_closed; reopened, it is active again. A suspension the contract did
// not make is never lifted.
func TestApplyClosesAndReopensTeam(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	a := w.person(t)
	team := w.team(t, "Vendas", applyMember{a.user, "owner", ""})
	device := w.number(t, team)
	w.reads(t, team, device, a.user)
	w.put(t, a, docSpec{teams: []docTeam{{id: team, role: "owner", status: "closed", wversion: 2}}})
	r, err := w.c.ApplyWorkspace(ctx, team)
	if err != nil || !has(r, store.ApplyTeamClosed) {
		t.Fatalf("the closure: %v %v", kinds(r), err)
	}
	status := func() (tenant, applied string) {
		if err := w.pool.QueryRow(ctx, `SELECT t.status, coalesce(w.applied_status, '') FROM tenants t JOIN contract_workspaces w ON w.workspace_id = t.id
			WHERE t.id = $1`, team).Scan(&tenant, &applied); err != nil {
			t.Fatal(err)
		}
		return tenant, applied
	}
	if ts, as := status(); ts != "suspended" || as != "closed" {
		t.Fatalf("closed: %s %s", ts, as)
	}
	session := w.session(t, a.user, team, w.at(t, "-1 minute"), uuid.Nil)
	if _, _, err := store.NewUsers(w.pool).ConnectionAccess(ctx, team, a.user, session); err == nil {
		t.Fatal("ConnectionAccess in a closed team")
	}
	snap, err := w.c.Snapshot(ctx, team)
	if err != nil || len(snap.Items) != 1 || snap.Items[0].Reason != store.SnapshotTeamClosed {
		t.Fatalf("the snapshot: %+v %v", snap.Items, err)
	}
	w.put(t, a, docSpec{teams: []docTeam{{id: team, role: "owner", status: "open", wversion: 3}}})
	if r, err := w.c.ApplyWorkspace(ctx, team); err != nil || !has(r, store.ApplyTeamReopened) {
		t.Fatalf("the reopening: %v %v", kinds(r), err)
	}
	if ts, as := status(); ts != "active" || as != "open" {
		t.Fatalf("reopened: %s %s", ts, as)
	}
	// The operator's suspension stands.
	w.exec(t, `UPDATE tenants SET status = 'suspended' WHERE id = $1`, team)
	w.put(t, a, docSpec{teams: []docTeam{{id: team, role: "owner", status: "open", wversion: 4}}})
	if r, err := w.c.ApplyWorkspace(ctx, team); err != nil || has(r, store.ApplyTeamReopened) {
		t.Fatalf("an operator's suspension: %v %v", kinds(r), err)
	}
	if ts, _ := status(); ts != "suspended" {
		t.Fatalf("an operator's suspension was lifted: %s", ts)
	}
}

// A pass that fails mid-way leaves nothing and returns nothing (no
// connection it ended inside the rolled-back transaction, for a reader to
// be told of), and the next pass applies all.
func TestApplyResumesAfterCrash(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	owner, p := w.person(t), w.person(t)
	a := w.team(t, "A", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	b := w.team(t, "B", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: a, role: "owner"}, {id: b, role: "owner"}}})
	// One in each team: whichever loss comes first ends one, then fails.
	conns := []uuid.UUID{w.connection(t, a, p.user, w.at(t, "-1 hour")), w.connection(t, b, p.user, w.at(t, "-1 hour"))}
	w.put(t, p, docSpec{})
	store.SetApplyFaultForTest(t, 1)
	failed, err := w.c.ApplyAccount(ctx, p.sub)
	if err == nil {
		t.Fatal("the fault did not fail the apply")
	}
	if len(failed.Ended) != 0 || len(failed.Actions) != 0 || failed.Counts != (store.ApplyCounts{}) {
		t.Fatalf("a rolled-back apply returned %v, ended %v", kinds(failed), failed.Ended)
	}
	for _, conn := range conns {
		if w.revoked(t, "mcp_connections", conn) {
			t.Fatal("a rolled-back apply ended a connection")
		}
	}
	for _, ws := range []uuid.UUID{a, b} {
		if role, _ := w.membership(t, ws, p.user); role != "member" {
			t.Fatalf("a failed pass removed %s's membership", ws)
		}
	}
	if v, _ := w.markers(t, p.sub); v != nil {
		t.Fatalf("a failed pass wrote the markers: %v", *v)
	}
	store.SetApplyFaultForTest(t, 0)
	w.apply(t, p)
	for _, ws := range []uuid.UUID{a, b} {
		if role, _ := w.membership(t, ws, p.user); role != "" {
			t.Fatalf("the next pass left %s's membership", ws)
		}
	}
}

// Every entry point of the applies refuses at off and at observe, with
// nothing written; one that finds nothing to do refuses too.
func TestApplyRefusesBeforeEnforce(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	owner, p, idle := w.person(t), w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner", name: strp("Outro"), wversion: 2}, {id: uuid.New(), role: "owner"}}})
	w.put(t, p, docSpec{})
	w.put(t, idle, docSpec{})
	for _, mode := range []string{store.ContractOff, store.ContractObserve} {
		w.exec(t, `UPDATE contract_state SET mode = $1, events_paused_at = CASE WHEN $1 = 'off' THEN clock_timestamp() END`, mode)
		before := w.checksum(t)
		for name, call := range map[string]func() error{
			"ApplyAccount":                   func() error { _, err := w.c.ApplyAccount(ctx, p.sub); return err },
			"ApplyAccount of nobody":         func() error { _, err := w.c.ApplyAccount(ctx, uuid.New()); return err },
			"ApplyWorkspace":                 func() error { _, err := w.c.ApplyWorkspace(ctx, team); return err },
			"EnsureTeams":                    func() error { _, err := w.c.EnsureTeams(ctx, owner.sub); return err },
			"EnsureTeams, no team missing":   func() error { _, err := w.c.EnsureTeams(ctx, idle.sub); return err },
			"RecheckHolds, no hold to check": func() error { _, err := w.c.RecheckHolds(ctx, 10); return err },
			"SweepOrphanServices":            func() error { _, err := w.c.SweepOrphanServices(ctx); return err },
		} {
			if err := call(); !errors.Is(err, store.ErrApplyNeedsEnforce) {
				t.Errorf("%s at %s: %v", name, mode, err)
			}
		}
		if w.checksum(t) != before {
			t.Fatalf("an apply at %s wrote", mode)
		}
	}
}

// heldParts are what an apply left, by reason and workspace.
func heldParts(r store.ApplyResult) map[string]uuid.UUID {
	out := map[string]uuid.UUID{}
	for _, a := range r.Actions {
		if a.Kind == store.ApplyHeld {
			out[a.Reason] = a.Workspace
		}
	}
	return out
}

// A document whose personal workspace is another than the person's local
// one touches neither, says so, and the rest of it applies.
func TestApplyHoldsPersonalMismatch(t *testing.T) {
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
	other := uuid.New()
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	d := w.put(t, p, docSpec{personal: &other, teams: []docTeam{{id: team, role: "member"}}})
	r := w.apply(t, p)
	if len(heldParts(r)) != 1 || heldParts(r)[store.HeldPersonalMismatch] != other || r.Held != store.HeldPersonalMismatch {
		t.Fatalf("the apply: %v held %q", kinds(r), r.Held)
	}
	if role, _ := w.membership(t, team, p.user); role != "member" {
		t.Fatalf("the team beside it: %q", role)
	}
	if role, _ := w.membership(t, p.personal, p.user); role != "owner" {
		t.Fatalf("the local personal workspace: %q", role)
	}
	var made bool
	if err := w.pool.QueryRow(context.Background(), `SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1)`, other).Scan(&made); err != nil || made {
		t.Fatalf("the document's personal workspace was made: %v %v", made, err)
	}
	if v, held := w.markers(t, p.sub); v == nil || *v != d.Version || held == nil || *held != store.HeldPersonalMismatch {
		t.Fatalf("the markers: %v %v", v, held)
	}
	if needed, err := w.c.ApplyNeeded(context.Background(), p.sub); err != nil || !needed {
		t.Fatalf("what is held is still needed: %v %v", needed, err)
	}
}

func (w *applyWorld) tenant(t *testing.T, id uuid.UUID) (name, status string) {
	t.Helper()
	if err := w.pool.QueryRow(context.Background(), `SELECT name, status FROM tenants WHERE id = $1`, id).Scan(&name, &status); err != nil {
		t.Fatal(err)
	}
	return name, status
}

// A team's name is the one at the highest wversion of any document. A
// lower one never renames, a null one leaves the name, and a document of
// an older generation has no say after a restart.
func TestApplyRenamesTeamByWVersion(t *testing.T) {
	w := newApplyWorld(t)
	a, b := w.person(t), w.person(t)
	team := w.team(t, "Local", applyMember{a.user, "owner", ""}, applyMember{b.user, "member", ""})
	named := func(p applyPerson, role, name string, wversion int64) {
		d := docTeam{id: team, role: role, wversion: wversion}
		if name != "" {
			d.name = &name
		}
		w.put(t, p, docSpec{teams: []docTeam{d}})
	}
	want := func(step, name string, renamed bool) {
		t.Helper()
		r, err := w.c.ApplyWorkspace(context.Background(), team)
		if err != nil || has(r, store.ApplyTeamRenamed) != renamed {
			t.Fatalf("%s: %v %v", step, kinds(r), err)
		}
		if got, _ := w.tenant(t, team); got != name {
			t.Fatalf("%s: the name is %q, want %q", step, got, name)
		}
	}
	named(a, "owner", "Vendas", 5)
	want("a new name", "Vendas", true)
	named(b, "member", "Antiga", 3)
	want("a lower wversion", "Vendas", false)
	named(b, "member", "Norte", 6)
	want("a higher one of another document", "Norte", true)
	named(a, "owner", "", 7)
	want("a null name", "Norte", false)
	if _, err := w.c.ApplyAccount(context.Background(), a.sub); err != nil {
		t.Fatal(err)
	}

	// A restart: a's document comes again at a low wversion, b's not yet.
	w.exec(t, `UPDATE contract_state SET feed_cursor = 0`)
	next := uuid.New()
	if done, err := w.c.Restart(context.Background(), &w.gen, 0, &next, false); err != nil || !done {
		t.Fatalf("the restart: %v %v", done, err)
	}
	w.gen, w.ver = next, map[uuid.UUID]int64{}
	named(a, "owner", "Sul", 2)
	want("after a restart", "Sul", true)
}

// A name whose document is replaced before it is applied is not lost: the
// team waits for another document of that wversion, and an older one never
// renames it back.
func TestApplyRenameWaitsForItsDocument(t *testing.T) {
	w := newApplyWorld(t)
	a, b := w.person(t), w.person(t)
	team := w.team(t, "Velho", applyMember{a.user, "owner", ""}, applyMember{b.user, "owner", ""})
	says := func(p applyPerson, name string, wversion int64) {
		t.Helper()
		w.put(t, p, docSpec{teams: []docTeam{{id: team, role: "owner", wversion: wversion, name: &name}}})
	}
	want := func(step, name string, pending bool) {
		t.Helper()
		ctx := context.Background()
		if r, err := w.c.ApplyWorkspace(ctx, team); err != nil {
			t.Fatalf("%s: %v %v", step, kinds(r), err)
		}
		if got, _ := w.tenant(t, team); got != name {
			t.Fatalf("%s: the name is %q, want %q", step, got, name)
		}
		if _, ids, err := w.c.PendingApply(ctx, 10); err != nil || slices.Contains(ids, team) != pending {
			t.Fatalf("%s: pending %v %v", step, ids, err)
		}
	}
	says(a, "Velho", 1)
	says(b, "Velho", 1)
	want("the first documents", "Velho", false)
	says(a, "Novo", 2)
	w.put(t, a, docSpec{})
	want("the new name's document replaced", "Velho", true)
	says(b, "Novo", 2)
	want("another of its wversion", "Novo", false)
	// b's own is behind again, and the newer one is replaced once more.
	w.exec(t, `UPDATE contract_accounts SET doc = jsonb_set(jsonb_set(doc, '{workspaces,1,wversion}', '1'), '{workspaces,1,name}', '"Velho"') WHERE sub = $1`, b.sub)
	says(a, "Outro", 3)
	w.put(t, a, docSpec{})
	want("only an older document", "Novo", true)
	// With no document that lists it there is nothing to wait for.
	w.put(t, b, docSpec{})
	want("no document", "Novo", false)
}

// A personal workspace keeps the name the person gave it, whatever the
// document says or leaves out; its marker still moves, so it is not
// pending for ever.
func TestApplyNeverRenamesPersonal(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	for _, c := range []struct {
		name string
		doc  *string
	}{{"named", strp("Outro nome")}, {"null", nil}} {
		p := w.person(t)
		w.exec(t, `UPDATE tenants SET name = 'Casa' WHERE id = $1`, p.personal)
		w.put(t, p, docSpec{personalName: c.doc})
		r := w.apply(t, p)
		if len(r.Actions) != 0 {
			t.Fatalf("%s: %v", c.name, kinds(r))
		}
		if name, _ := w.tenant(t, p.personal); name != "Casa" {
			t.Fatalf("%s: the personal workspace is %q", c.name, name)
		}
		if needed, err := w.c.ApplyNeeded(ctx, p.sub); err != nil || needed {
			t.Fatalf("%s: still needed: %v %v", c.name, needed, err)
		}
	}
}

// The last owner's demotion is the platform's decision: it applies and
// opens no hold.
func TestApplyDemotingTheLastOwnerApplies(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
	w.put(t, p, docSpec{teams: []docTeam{{id: team, role: "member"}}})
	if r := w.apply(t, p); r.Held != "" || r.Counts.Roles != 1 {
		t.Fatalf("the apply: %v held %q", kinds(r), r.Held)
	}
	if role, status := w.membership(t, team, p.user); role != "member" || status != "active" {
		t.Fatalf("the membership: %s %s", role, status)
	}
	if holds, err := w.c.Holds(context.Background(), false); err != nil || len(holds) != 0 {
		t.Fatalf("a demotion opened %+v %v", holds, err)
	}
}

// A pass run again changes nothing: no event, notice, hold or snapshot
// due, also with the markers cleared and with a held removal.
func TestApplyIsIdempotent(t *testing.T) {
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
	lost := w.team(t, "Suporte", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	device := w.number(t, lost)
	w.reads(t, lost, device, p.user)
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}, {id: lost, role: "owner"}}})
	w.put(t, p, docSpec{teams: []docTeam{{id: team, role: "member"}, {id: uuid.New(), role: "owner", name: strp("Nova")}}})
	r := w.apply(t, p)
	if !has(r, store.ApplyMemberAdded) || !has(r, store.ApplyHoldOpened) {
		t.Fatalf("the first apply: %v", kinds(r))
	}
	sum := w.checksum(t)
	if r := w.apply(t, p); len(r.Actions) != 0 {
		t.Fatalf("the second apply: %v", kinds(r))
	}
	w.exec(t, `UPDATE contract_accounts SET applied_version = NULL, applied_generation = NULL`)
	if r := w.apply(t, p); len(r.Actions) != 0 {
		t.Fatalf("with the markers cleared: %v", kinds(r))
	}
	if stable(w.checksum(t)) != stable(sum) {
		t.Fatal("a pass run again changed a table")
	}
}

// Nothing is ever applied from an absence: a sub never answered, one whose
// document is of the generation before a restart, one Wappie does not
// hold, and a person who has a document while another has none.
func TestApplyNothingFromAnAbsence(t *testing.T) {
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	w.apply(t, owner)
	none := func(step string, p applyPerson) {
		t.Helper()
		before := w.checksum(t)
		r, err := w.applyErr(context.Background(), p)
		if err != nil || len(r.Actions) != 0 {
			t.Fatalf("%s: %v %v", step, kinds(r), err)
		}
		if needed, err := w.c.ApplyNeeded(context.Background(), p.sub); err != nil || needed {
			t.Fatalf("%s: needed %v %v", step, needed, err)
		}
		if w.checksum(t) != before {
			t.Fatalf("%s wrote", step)
		}
	}
	none("a sub never answered", p)
	none("a sub nobody holds", applyPerson{sub: uuid.New()})
	if _, err := w.c.Intend(context.Background(), p.sub); err != nil {
		t.Fatal(err)
	}
	none("a sub asked for and not answered", p)

	// This document removes the person; a restart makes it nobody's word.
	w.put(t, p, docSpec{})
	next := uuid.New()
	if done, err := w.c.Restart(context.Background(), &w.gen, 0, &next, false); err != nil || !done {
		t.Fatalf("the restart: %v %v", done, err)
	}
	store.EnforceModeForTest(t, w.pool)
	w.exec(t, `UPDATE contract_state SET generation_confirmed = true`)
	none("a document of the generation before", p)
	if role, _ := w.membership(t, team, p.user); role != "member" {
		t.Fatalf("the membership: %q", role)
	}
	if subs, _, err := w.c.PendingApply(context.Background(), 10); err != nil || len(subs) != 0 {
		t.Fatalf("pending after a restart: %v %v", subs, err)
	}
}

// A document stored before they were refused, with no personal workspace,
// two, or one that is not first, is no document: nobody is removed, and it
// is not pending for ever. A closed one needs none.
func TestDocumentWithoutPersonalIsRefused(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	owner := w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	personal := fmt.Sprintf(`{"id": "%s", "kind": "personal", "role": "owner"}`, uuid.New())
	listed := fmt.Sprintf(`{"id": "%s", "kind": "team", "role": "admin"}`, team)
	for name, workspaces := range map[string]string{
		"none": `[]`, "a team first": `[` + listed + `, ` + personal + `]`, "two": `[` + personal + `, ` + personal + `]`,
		"a team alone": `[` + listed + `]`,
	} {
		p := w.person(t)
		w.join(t, team, applyMember{p.user, "member", ""})
		w.put(t, p, docSpec{})
		w.exec(t, `UPDATE contract_accounts SET doc = jsonb_set(doc, '{workspaces}', $2::jsonb) WHERE sub = $1`, p.sub, workspaces)
		if r, err := w.applyErr(ctx, p); err != nil || len(r.Actions) != 0 {
			t.Fatalf("%s: %v %v", name, kinds(r), err)
		}
		if role, _ := w.membership(t, team, p.user); role != "member" {
			t.Fatalf("%s: the membership is %q", name, role)
		}
		needed, err := w.c.ApplyNeeded(ctx, p.sub)
		subs, _, perr := w.c.PendingApply(ctx, 100)
		if err != nil || perr != nil || needed || slices.Contains(subs, p.sub) {
			t.Fatalf("%s: needed %v, pending %v, %v %v", name, needed, subs, err, perr)
		}
	}
	p := w.person(t)
	w.join(t, team, applyMember{p.user, "member", ""})
	w.put(t, p, docSpec{status: "closed"})
	if r := w.apply(t, p); r.Counts.Lost != 1 {
		t.Fatalf("a closed account: %v", kinds(r))
	}
}

// A removal waits for no freshness: a document last vouched for long ago
// still applies.
func TestApplyStaleDocumentStillApplies(t *testing.T) {
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	w.put(t, p, docSpec{})
	w.exec(t, `UPDATE contract_accounts SET fresh_at = clock_timestamp() - interval '3 days'`)
	w.exec(t, `UPDATE contract_state SET published_through = clock_timestamp() - interval '3 days'`)
	if r := w.apply(t, p); r.Counts.Lost != 1 {
		t.Fatalf("the apply: %v", kinds(r))
	}
}

// lockRow holds a row FOR UPDATE in a transaction of its own until release
// is called or the test ends.
func (w *applyWorld) lockRow(t *testing.T, table, column string, ids ...uuid.UUID) (pid int, release func()) {
	t.Helper()
	ctx := context.Background()
	tx, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release = func() {
		once.Do(func() {
			if err := tx.Rollback(context.Background()); err != nil {
				t.Errorf("let go of %s: %v", table, err)
			}
		})
	}
	t.Cleanup(release)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM `+table+` WHERE `+column+` = ANY ($1) ORDER BY `+column+` FOR UPDATE`, ids); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pid, release
}

// ApplyNeeded says when an apply would find something, and never waits: not
// for the person's row, their workspaces' or contract_state's.
func TestApplyNeededAvoidsLocks(t *testing.T) {
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	w.put(t, p, docSpec{teams: []docTeam{{id: team, role: "member"}}})
	needed := func(step string, want bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if got, err := w.c.ApplyNeeded(ctx, p.sub); err != nil || got != want {
			t.Fatalf("%s: needed %v %v", step, got, err)
		}
	}
	needed("a document not applied", true)
	w.apply(t, p)
	w.apply(t, owner)
	_, one := w.lockRow(t, "tenants", "id", team, p.personal)
	_, two := w.lockRow(t, "contract_accounts", "sub", p.sub)
	_, three := w.lockRow(t, "contract_workspaces", "workspace_id", team)
	needed("everything applied", false)
	one()
	two()
	three()
	// Somebody else's document moved the team.
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner", wversion: 2, name: strp("Norte")}}})
	needed("a workspace ahead", true)
	w.apply(t, p)
	needed("the workspace applied", false)
	at := w.at(t, "-1 minute")
	w.put(t, p, docSpec{sessions: &at, teams: []docTeam{{id: team, role: "member", wversion: 2, name: strp("Norte")}}})
	needed("a revocation", true)
}

// An apply locks the workspaces it writes in and no other: with every
// other one's row held, the owner's personal workspace and a team that
// stays as it is included, it does not wait and leaves nothing.
func TestApplyLocksOnlyWhatItWrites(t *testing.T) {
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	same := w.team(t, "Igual", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}, {id: same, role: "owner"}}})
	w.put(t, p, docSpec{teams: []docTeam{{id: same, role: "member"}}})
	w.lockRow(t, "contract_workspaces", "workspace_id", p.personal, same)
	w.lockRow(t, "tenants", "id", p.personal, same)
	r, err := w.c.ApplyAccount(context.Background(), p.sub)
	if err != nil || r.Held != "" || r.Counts.Lost != 1 {
		t.Fatalf("the apply: %v held %q, %v", kinds(r), r.Held, err)
	}
}

// An apply that waits for a row held too long gives up with nothing
// written, and a document stored meanwhile waits under 3 seconds: a
// workspace's row is left within half a second, the person's own ends the
// apply at 2.
func TestApplyBusyFreesTheState(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	other := w.team(t, "Suporte", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}, {id: other, role: "owner"}}})
	w.put(t, p, docSpec{})
	for _, c := range []struct {
		name string
		hold func() (int, func())
		busy bool
		left string
	}{
		{"the person's row", func() (int, func()) { return w.lockRow(t, "contract_accounts", "sub", p.sub) }, true, ""},
		{"a workspace's row", func() (int, func()) { return w.lockRow(t, "tenants", "id", team) }, false, store.HeldWorkspaceBusy},
	} {
		pid, release := c.hold()
		type done struct {
			r   store.ApplyResult
			err error
		}
		applied := make(chan done, 1)
		go func() {
			r, err := w.c.ApplyAccount(ctx, p.sub)
			applied <- done{r, err}
		}()
		waitBlockedOn(t, w.pool, pid, 1)
		start := time.Now()
		w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}, {id: other, role: "owner"}}})
		if took := time.Since(start); took > 3*time.Second {
			t.Fatalf("%s: a document waited %s", c.name, took)
		}
		got := <-applied
		release()
		if errors.Is(got.err, store.ErrApplyBusy) != c.busy || !c.busy && got.err != nil || got.r.Held != c.left {
			t.Fatalf("%s: %v held %q, %v", c.name, kinds(got.r), got.r.Held, got.err)
		}
		if c.busy {
			if role, _ := w.membership(t, other, p.user); role != "member" {
				t.Fatal("a busy apply wrote")
			}
		}
	}
	// The team left goes with the next pass, at the version applied.
	if role, _ := w.membership(t, other, p.user); role != "" {
		t.Fatalf("the free team kept the person as %s", role)
	}
	if role, _ := w.membership(t, team, p.user); role != "member" {
		t.Fatalf("the busy team: %q", role)
	}
	if r := w.apply(t, p); r.Counts.Lost != 1 || r.Held != "" {
		t.Fatalf("the next pass: %v held %q", kinds(r), r.Held)
	}
}

// An apply holds contract_state shared to its commit: the way back and a
// new generation wait for it, and neither changes under it.
func TestApplyHoldsTheState(t *testing.T) {
	for _, how := range []string{"mode", "generation"} {
		t.Run(how, func(t *testing.T) {
			ctx := context.Background()
			w := newApplyWorld(t)
			owner, p := w.person(t), w.person(t)
			team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
			w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
			w.put(t, p, docSpec{})
			store.SetApplyLockTimeoutsForTest(t, 9*time.Second, 9*time.Second)
			next := uuid.New()
			change := func() error { _, err := w.c.SetMode(ctx, store.ContractObserve); return err }
			if how == "generation" {
				w.exec(t, `UPDATE contract_state SET feed_cursor = 0`)
				change = func() error {
					done, err := w.c.Restart(ctx, &w.gen, 0, &next, false)
					if err == nil && !done {
						err = errors.New("nothing restarted")
					}
					return err
				}
			}
			pid, release := w.lockRow(t, "tenants", "id", team)
			applied, changed := make(chan error, 1), make(chan error, 1)
			go func() { _, err := w.c.ApplyAccount(ctx, p.sub); applied <- err }()
			waitBlockedOn(t, w.pool, pid, 1)
			// The row itself is held, whatever else the change waits for.
			if _, err := w.pool.Exec(ctx, `SELECT 1 FROM contract_state FOR UPDATE NOWAIT`); sqlState(err) != "55P03" {
				t.Fatalf("the state is free while an apply runs: %v", err)
			}
			go func() { changed <- change() }()
			waitBlockedOn(t, w.pool, pid, 2)
			if s, err := w.c.State(ctx); err != nil || !s.Enforcing() || s.Generation == nil || *s.Generation != w.gen {
				t.Fatalf("the state changed under an apply: %+v %v", s, err)
			}
			release()
			if err := <-applied; err != nil {
				t.Fatalf("the apply: %v", err)
			}
			if err := <-changed; err != nil {
				t.Fatalf("the change: %v", err)
			}
			if s, err := w.c.State(ctx); err != nil || (how == "mode") == s.Enforcing() || (how == "generation") != (*s.Generation == next) {
				t.Fatalf("after both: %+v %v", s, err)
			}
			if role, _ := w.membership(t, team, p.user); role != "" {
				t.Fatalf("the apply left the person as %s", role)
			}
		})
	}
}

// The apply against every writer it meets, each in its own order: no
// deadlock escapes. An apply may be busy, and is run again by the next
// pass; the others must never fail.
func TestApplyLockOrder(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	other := w.team(t, "Suporte", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	robot := w.service(t, team, owner.user, w.at(t, "0 seconds"))
	device := w.number(t, team)
	w.reads(t, team, device, owner.user)
	w.reads(t, team, device, p.user)
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}, {id: other, role: "owner"}}})
	users := store.NewUsers(w.pool)
	var disabled *time.Time
	for round := range 12 {
		teams := []docTeam{{id: team, role: "admin"}}
		if round%2 == 1 {
			teams = append(teams, docTeam{id: other, role: "member"})
		}
		// Each round has something of theirs to end, by a recovery, a
		// suspension or a disable already lifted, and an orphan to sweep.
		for _, ws := range []uuid.UUID{p.personal, team} {
			w.session(t, p.user, ws, w.at(t, "0 seconds"), uuid.Nil)
			w.key(t, ws, p.user, uuid.Nil, w.at(t, "0 seconds"))
			w.keychain(t, ws, p.user, w.at(t, "0 seconds"))
			w.reads(t, team, device, w.service(t, team, p.user, w.at(t, "0 seconds")))
		}
		w.connection(t, team, p.user, w.at(t, "0 seconds"))
		orphan := w.service(t, team, owner.user, w.at(t, "0 seconds"))
		w.key(t, team, owner.user, orphan, w.at(t, "0 seconds"))
		w.in(t, team, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DELETE FROM workspace_memberships WHERE user_id = $1`, orphan)
			return err
		})
		// The console removes only service accounts at enforce.
		service := w.service(t, team, owner.user, w.at(t, "0 seconds"))
		w.reads(t, team, device, service)
		spec, at := docSpec{teams: teams, disabled: disabled}, w.at(t, "0 seconds")
		switch round % 4 {
		case 1:
			spec.creds, spec.sessions = &at, &at
		case 2:
			spec.status, disabled = "disabled", &at
		case 3:
			disabled = &at
		}
		spec.disabled = disabled
		w.put(t, p, spec)
		next := w.nextDoc(p, teams)
		calls := map[string]func() error{
			"ApplyAccount":   func() error { _, err := w.c.ApplyAccount(ctx, p.sub); return err },
			"the owner's":    func() error { _, err := w.c.ApplyAccount(ctx, owner.sub); return err },
			"ApplyWorkspace": func() error { _, err := w.c.ApplyWorkspace(ctx, team); return err },
			"RecheckHolds":   func() error { _, err := w.c.RecheckHolds(ctx, 10); return err },
			"SnapshotsDue":   func() error { return w.c.SnapshotsDue(ctx) },
			"SnapshotsDirty": func() error { return w.c.SnapshotsDirty(ctx, []uuid.UUID{team, other}, false, 0) },
			"StoreDocuments": func() error { _, err := w.c.StoreDocuments(ctx, store.ContractAnswer, next); return err },
			"StartSession": func() error {
				_, _, err := users.StartSession(ctx, store.User{ID: p.user, TenantID: p.personal}, "test")
				if errors.Is(err, store.ErrNoSession) {
					return nil // suspended
				}
				return err
			},
			"NewMemberInvitation": func() error {
				_, _, err := users.NewMemberInvitation(ctx, team, owner.user, store.RoleService, "")
				return err
			},
			"RemoveMember":        func() error { return users.RemoveMember(ctx, team, owner.user, service) },
			"SweepOrphanServices": func() error { _, err := w.c.SweepOrphanServices(ctx); return err },
			"KeptServices":        func() error { _, err := w.c.KeptServices(ctx); return err },
			"Housekeeping":        func() error { _, _, err := store.Housekeeping(ctx, w.pool, time.Hour); return err },
			"LiftSuspension": func() error {
				err := w.c.LiftSuspension(ctx, p.sub, "ana")
				if errors.Is(err, store.ErrNotSuspended) || errors.Is(err, store.ErrStillSuspended) {
					return nil
				}
				return err
			},
		}
		var wg sync.WaitGroup
		for name, call := range calls {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := call(); err != nil && (!errors.Is(err, store.ErrApplyBusy) || sqlState(err) == "40P01") {
					t.Errorf("round %d, %s: %v", round, name, err)
				}
			}()
		}
		wg.Wait()
		if t.Failed() {
			return
		}
	}
}

// nextDoc is put's document without storing it, at the next version.
func (w *applyWorld) nextDoc(p applyPerson, teams []docTeam) store.ContractDoc {
	w.ver[p.sub]++
	v := w.ver[p.sub]
	d := store.ContractDoc{Sub: p.sub, Generation: w.gen, Version: v, Status: "active",
		Workspaces: []store.ContractDocWorkspace{{ID: p.personal, Kind: "personal", Role: "owner", Status: "open", WVersion: 1}}}
	raw := []map[string]any{{"id": p.personal.String(), "kind": "personal", "role": "owner", "status": "open", "wversion": 1}}
	for _, team := range teams {
		d.Workspaces = append(d.Workspaces, store.ContractDocWorkspace{ID: team.id, Kind: "team", Role: team.role, Status: "open", WVersion: 1})
		raw = append(raw, map[string]any{"id": team.id.String(), "kind": "team", "role": team.role, "status": "open", "wversion": 1})
	}
	d.Raw, _ = json.Marshal(map[string]any{"v": 1, "sub": p.sub.String(), "generation": w.gen.String(), "version": v, "status": "active",
		"workspaces": raw})
	return d
}

// A plan of one person says what the run then does, action by action, and
// writes nothing.
func TestApplyPlanIsTheRun(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	owner, p := w.person(t), w.person(t)
	joined := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
	changed := w.team(t, "Suporte", applyMember{owner.user, "owner", ""}, applyMember{p.user, "admin", "disabled"})
	lost := w.team(t, "Piloto", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	device := w.number(t, lost)
	w.reads(t, lost, device, p.user)
	w.key(t, lost, p.user, uuid.Nil, w.at(t, "-1 hour"))
	w.session(t, p.user, lost, w.at(t, "-1 hour"), uuid.Nil)
	w.put(t, owner, docSpec{teams: []docTeam{{id: joined, role: "owner"}, {id: changed, role: "owner"}, {id: lost, role: "owner"}}})
	w.put(t, p, docSpec{teams: []docTeam{{id: joined, role: "member"}, {id: changed, role: "member"}}})
	before := w.checksum(t)
	plan, err := w.c.PlanForTest(ctx, p.sub)
	if err != nil {
		t.Fatal(err)
	}
	if w.checksum(t) != before {
		t.Fatal("a plan wrote")
	}
	run, err := w.c.ApplyAccount(ctx, p.sub)
	if err != nil {
		t.Fatal(err)
	}
	// The plan opens no hold, so it names none.
	var did []store.ApplyAction
	for _, a := range run.Actions {
		a.Hold = uuid.Nil
		if a.Kind != store.ApplyHoldOpened {
			did = append(did, a)
		}
	}
	if !slices.Equal(plan.Actions, did) || len(did) != 4 {
		t.Fatalf("the plan\n%+v\nthe run\n%+v", plan.Actions, did)
	}
	if l := did[len(did)-1]; l.Kind != store.ApplyMemberLost || l.Local != "member" || l.Reason != "strands" || l.Count != 1 ||
		l.Lost != (store.LossCounts{Sessions: 1, Keys: 1, Grants: 1, Permissions: 1}) {
		t.Fatalf("the loss: %+v", l)
	}
}

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/crypto/seal"
	"whatserver2/internal/mailer"
	"whatserver2/internal/membership"
	"whatserver2/internal/migrate"
	"whatserver2/internal/pg"
	"whatserver2/internal/pgtest"
	"whatserver2/internal/store"
	"whatserver2/internal/wa"
)

// The operator's commands (DS63), run as an operator runs them, on real
// keys: what they undo is checked by a person who signs in and opens an old
// message.

type opWorld struct {
	pool *pgxpool.Pool
	// backends are the pool's own sessions, told from other tests'.
	backends *pgtest.Backends
	c        *store.Contract
	gen      uuid.UUID
	ver      map[uuid.UUID]int64
	last     map[uuid.UUID]store.ContractDoc
	// messages are the old message of each number, sealed to its key.
	messages map[uuid.UUID][]byte
}

// newOpWorld is a contract at observe, its generation confirmed.
func newOpWorld(t *testing.T) *opWorld {
	t.Helper()
	backends := &pgtest.Backends{}
	pool := pgtest.FreshWith(t, migrate.Run, backends.Configure)
	w := &opWorld{pool: pool, backends: backends, c: store.NewContract(pool), gen: uuid.New(), ver: map[uuid.UUID]int64{}, last: map[uuid.UUID]store.ContractDoc{},
		messages: map[uuid.UUID][]byte{}}
	execSQL(t, pool, `UPDATE contract_state SET mode = 'observe', events_from = clock_timestamp(), generation = $1, generation_confirmed = true`, w.gen)
	return w
}

// enforce puts the contract at enforce by SQL, its dry run read, with
// nothing the command asks for (contract_mode_test.go).
func (w *opWorld) enforce(t *testing.T) {
	t.Helper()
	execSQL(t, w.pool, `UPDATE contract_state SET mode = 'enforce', apply_read_generation = generation, apply_read_at = clock_timestamp(),
		apply_read_by = 'test', apply_read_digest = sha256('test')`)
}

func (w *opWorld) observe(t *testing.T) {
	t.Helper()
	execSQL(t, w.pool, `UPDATE contract_state SET mode = 'observe'`)
}

func (w *opWorld) in(t *testing.T, tenant uuid.UUID, fn func(pgx.Tx) error) {
	t.Helper()
	if err := pg.InTenantTx(context.Background(), w.pool, tenant.String(), fn); err != nil {
		t.Fatal(err)
	}
}

func (w *opWorld) exec(t *testing.T, tenant uuid.UUID, sql string, args ...any) {
	t.Helper()
	w.in(t, tenant, func(tx pgx.Tx) error { _, err := tx.Exec(context.Background(), sql, args...); return err })
}

type opPerson struct {
	// user is their personal workspace's id too.
	user, sub uuid.UUID
	key       seal.PrivateKey
}

// account is a person's account and personal workspace, with a key pair of
// their own.
func (w *opWorld) account(t *testing.T, user uuid.UUID) seal.PrivateKey {
	t.Helper()
	pub, priv, err := seal.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	w.exec(t, user, `INSERT INTO users (id, tenant_id, email, public_key, role, auth_source) VALUES ($1, $1, $2, $3, 'owner', 'platform')`,
		user, user.String()[:8]+"@example.com", pub.Bytes())
	return priv
}

func (w *opWorld) person(t *testing.T) opPerson {
	t.Helper()
	p := opPerson{user: uuid.New(), sub: uuid.New()}
	p.key = w.account(t, p.user)
	execSQL(t, w.pool, `INSERT INTO platform_identities (sub, user_id, email, linked_from) VALUES ($1, $2, $3, 'legacy')`,
		p.sub, p.user, p.sub.String()[:8]+"@id.test")
	return p
}

func (w *opWorld) team(t *testing.T, members map[uuid.UUID]string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	execSQL(t, w.pool, `INSERT INTO tenants (id, name) VALUES ($1, 'Vendas')`, id)
	for user, role := range members {
		w.exec(t, id, `INSERT INTO workspace_memberships (tenant_id, user_id, role) VALUES ($1, $2, $3)`, id, user, role)
	}
	return id
}

// number is a number of team with an old message, whose key readers have.
func (w *opWorld) number(t *testing.T, team uuid.UUID, readers ...opPerson) uuid.UUID {
	t.Helper()
	dev, err := store.NewDevices(w.pool).Create(context.Background(), team.String(), "Vendas", wa.ModePassive)
	if err != nil {
		t.Fatal(err)
	}
	device := uuid.MustParse(dev.ID)
	pub, priv, err := seal.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if w.messages[device], err = seal.SealDirect(pub, seal.KindContentKey, team, device, 1, []byte("an old message")); err != nil {
		t.Fatal(err)
	}
	w.exec(t, team, `INSERT INTO device_archive_keys (tenant_id, device_id, epoch, public_key) VALUES ($1, $2, 1, $3)`, team, device, pub.Bytes())
	w.exec(t, team, `UPDATE devices SET current_epoch = 1 WHERE id = $1`, device)
	for _, p := range readers {
		raw, err := priv.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		to, err := p.key.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := seal.SealDirect(to, seal.KindDeviceGrant, team, seal.GrantRow(team, device, p.user, 1), 1, raw)
		if err != nil {
			t.Fatal(err)
		}
		w.exec(t, team, `INSERT INTO device_key_grants (tenant_id, device_id, user_id, epoch, sealed_dsk, granted_by) VALUES ($1, $2, $3, 1, $4, $3)`,
			team, device, p.user, sealed)
		w.exec(t, team, `INSERT INTO device_permissions (tenant_id, device_id, user_id, can_read, can_send, can_manage) VALUES ($1, $2, $3, true, false, false)
			ON CONFLICT (tenant_id, device_id, user_id) DO UPDATE SET can_read = true, can_send = false, can_manage = false`,
			team, device, p.user)
	}
	return device
}

// opens is why p cannot sign in to team and open the old message of device,
// nil when they can.
func (w *opWorld) opens(team, device uuid.UUID, p opPerson) error {
	ctx := context.Background()
	users := store.NewUsers(w.pool)
	user, err := users.PlatformAccount(ctx, p.user)
	if err != nil {
		return fmt.Errorf("the account: %w", err)
	}
	if user, err = users.PlatformSignIn(ctx, user); err != nil {
		return fmt.Errorf("the sign-in: %w", err)
	}
	token, first, err := users.StartPlatformSession(ctx, user, "test", time.Now(), time.Now())
	if err != nil {
		return fmt.Errorf("the session: %w", err)
	}
	if _, _, err := users.ActiveSession(ctx, token); err != nil {
		return fmt.Errorf("the session at work: %w", err)
	}
	user.TenantID = team
	if token, _, err = users.StartWorkspaceSession(ctx, user, "test", first); err != nil {
		return fmt.Errorf("the team's session: %w", err)
	}
	if _, _, err := users.ActiveSession(ctx, token); err != nil {
		return fmt.Errorf("the team's session at work: %w", err)
	}
	var read bool
	if err := pg.InTenantTx(ctx, w.pool, team.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_permissions WHERE device_id = $1 AND user_id = $2 AND can_read)`, device, p.user).Scan(&read)
	}); err != nil || !read {
		return fmt.Errorf("Read is %v: %w", read, err)
	}
	grants, err := store.NewKeys(w.pool).GrantsFor(ctx, team, p.user)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(grants, func(g store.Grant) bool { return g.DeviceID == device })
	if i < 0 {
		return errors.New("no key of the number")
	}
	raw, err := seal.OpenDirect(p.key, seal.KindDeviceGrant, team, seal.GrantRow(team, device, p.user, 1), grants[i].SealedDSK)
	if err != nil {
		return fmt.Errorf("the key: %w", err)
	}
	key, err := seal.ParsePrivateKey(raw)
	if err != nil {
		return err
	}
	if text, err := seal.OpenDirect(key, seal.KindContentKey, team, device, w.messages[device]); err != nil || string(text) != "an old message" {
		return fmt.Errorf("the old message: %q %w", text, err)
	}
	return nil
}

type opTeam struct {
	id     uuid.UUID
	role   string
	status string
}

// put stores p's next document, as an answer of the platform.
func (w *opWorld) put(t *testing.T, p opPerson, status string, disabled *time.Time, teams ...opTeam) {
	t.Helper()
	w.next(t, p, status, disabled, teams...)
	if out := w.answer(t, w.last[p.sub]); out != store.ContractDocStored {
		t.Fatalf("the document of %s was %s", p.sub, out)
	}
}

// next is p's next document at the platform, which has not come yet.
func (w *opWorld) next(t *testing.T, p opPerson, status string, disabled *time.Time, teams ...opTeam) {
	t.Helper()
	w.ver[p.sub]++
	d := store.ContractDoc{Sub: p.sub, Generation: w.gen, Version: w.ver[p.sub], Status: status, DisabledAt: disabled}
	raw := []map[string]any{}
	add := func(id uuid.UUID, kind, role, status string) {
		d.Workspaces = append(d.Workspaces, store.ContractDocWorkspace{ID: id, Kind: kind, Role: role, Status: status, WVersion: w.ver[p.sub]})
		raw = append(raw, map[string]any{"id": id, "kind": kind, "role": role, "status": status, "wversion": w.ver[p.sub], "name": nil})
	}
	if status != "closed" {
		add(p.user, "personal", "owner", "open")
		for _, team := range teams {
			if team.status == "" {
				team.status = "open"
			}
			add(team.id, "team", team.role, team.status)
		}
	}
	var err error
	if d.Raw, err = json.Marshal(map[string]any{"v": 1, "sub": p.sub, "generation": w.gen, "version": d.Version, "status": status, "disabled_at": disabled,
		"sessions_revoked_at": nil, "credentials_revoked_at": nil, "workspaces": raw}); err != nil {
		t.Fatal(err)
	}
	w.last[p.sub] = d
}

func (w *opWorld) answer(t *testing.T, d store.ContractDoc) store.ContractDocOutcome {
	t.Helper()
	out, err := w.c.StoreDocuments(context.Background(), store.ContractAnswer, d)
	if err != nil {
		t.Fatal(err)
	}
	return out[0]
}

// apply is the engine's apply of p's document.
func (w *opWorld) apply(t *testing.T, p opPerson) store.ApplyResult {
	t.Helper()
	ctx := context.Background()
	ids, err := w.c.PendingWorkspacesOf(ctx, p.sub)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if _, err := w.c.ApplyWorkspace(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	r, err := w.c.ApplyAccount(ctx, p.sub)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (w *opWorld) now(t *testing.T) time.Time {
	t.Helper()
	var at time.Time
	if err := w.pool.QueryRow(context.Background(), `SELECT clock_timestamp()`).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

func (w *opWorld) count(t *testing.T, tenant uuid.UUID, sql string, args ...any) (n int) {
	t.Helper()
	w.in(t, tenant, func(tx pgx.Tx) error { return tx.QueryRow(context.Background(), sql, args...).Scan(&n) })
	return n
}

// acts are the operator's acts recorded.
func (w *opWorld) acts(t *testing.T) []string {
	t.Helper()
	rows, err := w.pool.Query(context.Background(), `SELECT act || ' ' || operator FROM contract_operator_acts ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// state is every table a command may write, for a refusal to leave alone.
func (w *opWorld) state(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	var b strings.Builder
	agg := func(tx pgx.Tx, table string) error {
		var s string
		err := tx.QueryRow(ctx, `SELECT coalesce(md5(string_agg(x::text, E'\n' ORDER BY x::text)), '') FROM `+table+` x`).Scan(&s)
		b.WriteString(table + " " + s + "\n")
		return err
	}
	rows, err := w.pool.Query(ctx, `SELECT id FROM tenants ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	tenants, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range tenants {
		w.in(t, id, func(tx pgx.Tx) error {
			for _, table := range []string{"tenants", "users", "sessions", "api_keys", "workspace_memberships", "device_key_grants", "device_permissions",
				"devices", "item_events", "contract_holds", "contract_held_grants", "contract_held_permissions", "contract_kept_services",
				"contract_service_inviters", "contract_operator_acts", "contract_accounts", "contract_workspaces", "contract_state"} {
				if err := agg(tx, table); err != nil {
					return err
				}
			}
			return nil
		})
	}
	return b.String()
}

// exitStatus is the exit status main gives err.
func exitStatus(err error) int {
	var exit exitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, new(usageError)):
		return exitUsage
	case errors.As(err, &exit):
		return exit.code
	}
	return 1
}

// run runs whatserverd contract args, and returns all it says and its exit
// status.
func (w *opWorld) run(t *testing.T, args ...string) (string, int) {
	t.Helper()
	var out bytes.Buffer
	run, err := contractOperations[args[0]](args[1:])
	if err == nil {
		err = run(context.Background(), w.c, &out)
	}
	if err != nil {
		out.WriteString(err.Error() + "\n")
	}
	return out.String(), exitStatus(err)
}

// does runs a command that must exit with want and say each of parts.
func (w *opWorld) does(t *testing.T, want int, args []string, parts ...string) string {
	t.Helper()
	out, got := w.run(t, args...)
	if got != want {
		t.Fatalf("contract %s: exit %d, want %d:\n%s", strings.Join(args, " "), got, want, out)
	}
	for _, p := range parts {
		if !strings.Contains(out, p) {
			t.Fatalf("contract %s does not say %q:\n%s", strings.Join(args, " "), p, out)
		}
	}
	return out
}

// refuses is does with exit 3, and nothing changed.
func (w *opWorld) refuses(t *testing.T, args []string, parts ...string) {
	t.Helper()
	before := w.state(t)
	w.does(t, exitRefused, args, parts...)
	if w.state(t) != before {
		t.Fatalf("contract %s was refused and changed a row", strings.Join(args, " "))
	}
}

func words(format string, args ...any) []string { return strings.Fields(fmt.Sprintf(format, args...)) }

// session is a live session of p in tenant, and apiKey a live API key.
func (w *opWorld) session(t *testing.T, tenant uuid.UUID, p opPerson) {
	t.Helper()
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		t.Fatal(err)
	}
	execSQL(t, w.pool, `INSERT INTO sessions (user_id, tenant_id, token_hash, expires_at, family_id)
		VALUES ($1, $2, $3, clock_timestamp() + interval '1 day', gen_random_uuid())`, p.user, tenant, token)
}

func (w *opWorld) apiKey(t *testing.T, tenant, by, actsAs uuid.UUID) {
	t.Helper()
	var as *uuid.UUID
	if actsAs != uuid.Nil {
		as = &actsAs
	}
	execSQL(t, w.pool, `INSERT INTO api_keys (tenant_id, prefix, key_hash, name, created_by, acts_as) VALUES ($1, $2, 'x', 'k', $3, $4)`,
		tenant, uuid.NewString()[:8], by, as)
}

// service is a standing service account of tenant.
func (w *opWorld) service(t *testing.T, tenant uuid.UUID) opPerson {
	t.Helper()
	s := opPerson{user: uuid.New()}
	pub, priv, err := seal.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	s.key = priv
	w.exec(t, tenant, `INSERT INTO users (id, tenant_id, email, public_key, role) VALUES ($1, $2, $3, $4, 'service')`,
		s.user, tenant, s.user.String()[:8]+"@service.test", pub.Bytes())
	return s
}

// reader is a team of an owner and a member who alone reads its number,
// both with the platform's documents.
type reader struct {
	*opWorld
	owner, p     opPerson
	team, device uuid.UUID
}

func newReader(t *testing.T) *reader {
	t.Helper()
	w := &reader{opWorld: newOpWorld(t)}
	w.owner, w.p = w.person(t), w.person(t)
	w.team = w.opWorld.team(t, map[uuid.UUID]string{w.owner.user: "owner", w.p.user: "member"})
	w.device = w.number(t, w.team, w.p)
	w.put(t, w.owner, "active", nil, opTeam{id: w.team, role: "owner"})
	w.put(t, w.p, "active", nil, opTeam{id: w.team, role: "member"})
	return w
}

func (w *reader) hold(t *testing.T) uuid.UUID {
	t.Helper()
	holds, err := w.c.Holds(context.Background(), true)
	if err != nil || len(holds) != 1 {
		t.Fatalf("the holds: %+v %v", holds, err)
	}
	return holds[0].ID
}

// TestOperatorRemoveIsTheEnginesLoss: a removal by hand leaves the rows, the
// event and the hold that a document's leaves, but for whose it is.
func TestOperatorRemoveIsTheEnginesLoss(t *testing.T) {
	left := func(byHand bool) string {
		w := newReader(t)
		w.session(t, w.team, w.p)
		w.apiKey(t, w.team, w.p.user, uuid.Nil)
		if byHand {
			args := words("member remove -workspace %s -sub %s", w.team, w.p.sub)
			before := w.state(t)
			w.does(t, 0, append(args, "-dry-run"), fmt.Sprintf("member_lost sub=%s user=%s workspace=%s role=member held=strands stranded=1 sessions=1 "+
				"keys=1 connections=0 grants=1 permissions=1 keychain=0 invites=0", w.p.sub, w.p.user, w.team))
			if w.state(t) != before {
				t.Fatal("a dry run wrote")
			}
			execSQL(t, w.pool, `UPDATE contract_workspaces SET snapshot_due_at = clock_timestamp() + interval '1 day'`)
			out := w.does(t, 0, append(args, "-by", "ana"))
			var due int
			if err := w.pool.QueryRow(context.Background(), `SELECT count(*) FROM contract_workspaces WHERE workspace_id = $1 AND snapshot_due_at <= clock_timestamp()`,
				w.team).Scan(&due); err != nil || due != 1 {
				t.Fatalf("the team's snapshot is not due (%v)", err)
			}
			h := w.hold(t)
			if want := fmt.Sprintf("removed, held: hold %s for strands, 1 number\ntell the platform, then run: contract holds told %s -by ana\n", h, h); !strings.HasSuffix(out, want) {
				t.Fatalf("it says:\n%s", out)
			}
		} else {
			w.enforce(t)
			w.put(t, w.p, "active", nil)
			w.apply(t, w.p)
		}
		var b strings.Builder
		names := strings.NewReplacer(w.team.String(), "TEAM", w.p.user.String(), "USER", w.p.sub.String(), "SUB", w.device.String(), "DEVICE",
			w.hold(t).String(), "HOLD")
		w.in(t, w.team, func(tx pgx.Tx) error {
			for _, q := range []string{
				`SELECT 'member ' || user_id || role FROM workspace_memberships WHERE user_id = $1`,
				`SELECT 'session ' || (revoked_at IS NOT NULL) FROM sessions WHERE user_id = $1`,
				`SELECT 'key ' || (revoked_at IS NOT NULL) || coalesce(revoke_reason, '') FROM api_keys WHERE created_by = $1`,
				`SELECT 'grant ' || device_id FROM device_key_grants WHERE user_id = $1`,
				`SELECT 'flags ' || device_id FROM device_permissions WHERE user_id = $1`,
				`SELECT 'hold ' || workspace_id || user_id || sub || role || strands || last_owner || unsettled FROM contract_holds WHERE user_id = $1`,
				`SELECT 'held ' || g.device_id || g.epoch || p.can_read FROM contract_held_grants g JOIN contract_held_permissions p USING (hold_id, device_id)
					JOIN contract_holds h ON h.id = g.hold_id WHERE h.user_id = $1`,
				`SELECT 'event ' || (to_jsonb(e) - ARRAY['id', 'seq', 'event_id', 'dedupe_key', 'body'] - (SELECT array_agg(k) FROM jsonb_object_keys(to_jsonb(e)) k
					WHERE k LIKE '%_at'))::text FROM item_events e WHERE $1::uuid IS NOT NULL`,
			} {
				rows, err := tx.Query(context.Background(), q, w.p.user)
				if err != nil {
					return err
				}
				lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
				if err != nil {
					return err
				}
				slices.Sort(lines)
				b.WriteString(names.Replace(strings.Join(lines, "\n")) + "\n")
			}
			return nil
		})
		return b.String()
	}
	hand, document := left(true), left(false)
	if hand != document || !strings.Contains(hand, "session true") || !strings.Contains(hand, "held ") || !strings.Contains(hand, "event ") {
		t.Fatalf("by hand:\n%s\nby a document:\n%s", hand, document)
	}
}

func TestOperatorRemoveRefusals(t *testing.T) {
	w := newReader(t)
	svc := w.service(t, w.team)
	remove := func(who string, id uuid.UUID, in uuid.UUID) []string {
		return words("member remove -workspace %s -%s %s -by ana", in, who, id)
	}
	w.refuses(t, remove("sub", w.p.sub, w.p.user), "not a person's place in a team")
	w.refuses(t, remove("user", svc.user, w.team), "not a person's place in a team")
	w.refuses(t, remove("user", w.p.user, w.team), "use -sub")
	w.refuses(t, remove("sub", uuid.New(), w.team), "not a member")
	w.refuses(t, remove("sub", w.p.sub, uuid.New()), "not a member")
	// An account a connection names, whatever its role.
	w.exec(t, w.team, `WITH k AS (INSERT INTO api_keys (tenant_id, prefix, key_hash, name, created_by) VALUES ($1, 'aaaaaaaa', 'x', 'k', $3) RETURNING id)
		INSERT INTO mcp_connections (tenant_id, request_id, api_key_id, created_by, service_user_id, client_name, redirect_host, device_count, reader_kid, status, expires_at,
			kind, key_mode, consent_version, reader)
		SELECT $1, 'r', id, $3, $2, 'Claude', 'claude.ai', 1, '0123456789abcdef', 'active', clock_timestamp() + interval '1 day', 'content', 'ephemeral', 1, 'dev' FROM k`, w.team, w.p.user, w.owner.user)
	w.refuses(t, remove("sub", w.p.sub, w.team), "not a person's place in a team")
	w.exec(t, w.team, `DELETE FROM mcp_connections WHERE service_user_id = $1`, w.p.user)
	// Its row held by a move, or any other act.
	tx, err := w.pool.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(context.Background(), `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, w.team); err != nil {
		t.Fatal(err)
	}
	w.does(t, exitRefused, remove("sub", w.p.sub, w.team), "busy; try again in a minute")
	if err := tx.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	w.enforce(t)
	w.refuses(t, remove("sub", w.p.sub, w.team), "at enforce the platform removes them on Members")
	if got := w.acts(t); len(got) != 0 {
		t.Fatalf("refusals recorded: %v", got)
	}
	if err := w.opens(w.team, w.device, w.p); err != nil {
		t.Fatalf("after the refusals: %v", err)
	}
}

// TestOperatorLiftsAWrongRemoval: back at observe, a lifted hold gives the
// person their place, their flags and the key that opens the old message.
func TestOperatorLiftsAWrongRemoval(t *testing.T) {
	w := newReader(t)
	w.enforce(t)
	w.put(t, w.p, "active", nil)
	w.apply(t, w.p)
	if err := w.opens(w.team, w.device, w.p); err == nil {
		t.Fatal("removed, they still read")
	}
	h := w.hold(t)
	w.refuses(t, words("holds lift %s -by ana", h), "the document still removes them; go back to observe, or ask the platform")
	w.observe(t)
	w.does(t, 0, words("holds told %s -by ana", h), "told of hold "+h.String())
	w.does(t, 0, words("holds told %s -by bruno", h), "already told")
	out := w.does(t, 0, words("holds"), fmt.Sprintf("hold %s workspace=%s sub=%s user=%s role=member for=strands numbers=1 grants=1 saved_ai_keys=0 opened=", h, w.team, w.p.sub, w.p.user),
		" by=document told=", " answered=", fmt.Sprintf("  %s unreadable", w.device))
	if strings.Contains(out, "=never") {
		t.Fatalf("told and answered:\n%s", out)
	}
	if !strings.HasSuffix(out, "\n"+mailer.HoldRemovedAnyway+"\n") || strings.Count(out, mailer.HoldRemovedAnyway) != 1 {
		t.Fatalf("an owner may have confirmed it:\n%s", out)
	}
	w.does(t, 0, words("holds lift %s -by ana", h), h.String(), w.p.user.String(), "sessions, API keys and assistants do not come back", "the dry run lists them as lost")
	if err := w.opens(w.team, w.device, w.p); err != nil {
		t.Fatalf("after the lift: %v", err)
	}
	w.refuses(t, words("holds lift %s -by ana", h), "this hold ended already")
	if out := w.does(t, 0, words("holds")); out != "" {
		t.Fatalf("open holds:\n%s", out)
	}
	if out := w.does(t, 0, words("holds -all"), h.String(), " as=returned"); strings.Contains(out, mailer.HoldRemovedAnyway) {
		t.Fatalf("no hold is open:\n%s", out)
	}
	if got := w.acts(t); !slices.Equal(got, []string{"hold_told ana", "hold_lift ana"}) {
		t.Fatalf("the acts: %v", got)
	}
}

func TestOperatorLiftsAWrongDisable(t *testing.T) {
	w := newReader(t)
	w.enforce(t)
	at := w.now(t)
	w.put(t, w.p, "disabled", &at, opTeam{id: w.team, role: "member"})
	w.apply(t, w.p)
	if err := w.opens(w.team, w.device, w.p); err == nil {
		t.Fatal("disabled, they still sign in")
	}
	w.observe(t)
	lift := words("account lift -sub %s -by ana", w.p.sub)
	out := w.does(t, 0, lift, "lifted: account sub="+w.p.sub.String(), "sessions, API keys and assistants do not come back")
	if strings.Contains(out, "lacks the disable") {
		t.Fatalf("the document says disabled:\n%s", out)
	}
	if err := w.opens(w.team, w.device, w.p); err != nil {
		t.Fatalf("after the lift: %v", err)
	}
	w.does(t, 0, lift, "already active")
	if got := w.acts(t); !slices.Equal(got, []string{"account_lift ana"}) {
		t.Fatalf("the acts: %v", got)
	}
}

func TestOperatorLiftsAWrongTeamClosure(t *testing.T) {
	w := newReader(t)
	w.enforce(t)
	w.put(t, w.p, "active", nil, opTeam{id: w.team, role: "member", status: "closed"})
	w.apply(t, w.p)
	if err := w.opens(w.team, w.device, w.p); err == nil {
		t.Fatal("in a closed team, they still read")
	}
	w.observe(t)
	lift := words("team lift -workspace %s -by ana", w.team)
	w.does(t, 0, lift, "lifted: team workspace="+w.team.String())
	if err := w.opens(w.team, w.device, w.p); err != nil {
		t.Fatalf("after the lift: %v", err)
	}
	w.does(t, 0, lift, "already active")
}

// TestOperatorRefusedOverTheDocument: at enforce no lift goes over what the
// platform's document says now.
func TestOperatorRefusedOverTheDocument(t *testing.T) {
	w := newReader(t)
	other := w.person(t)
	w.exec(t, w.team, `INSERT INTO workspace_memberships (tenant_id, user_id, role) VALUES ($1, $2, 'member')`, w.team, other.user)
	w.enforce(t)
	at := w.now(t)
	w.put(t, w.p, "active", nil)
	w.apply(t, w.p)
	w.put(t, w.owner, "disabled", &at, opTeam{id: w.team, role: "owner", status: "closed"})
	w.apply(t, w.owner)
	w.put(t, other, "closed", &at)
	w.apply(t, other)
	w.refuses(t, words("holds lift %s -by ana", w.hold(t)), "the document still removes them")
	w.refuses(t, words("account lift -sub %s -by ana", w.owner.sub), "still says disabled or closed")
	w.refuses(t, words("account lift -sub %s -by ana", other.sub), "contract closings cancel "+other.sub.String())
	w.refuses(t, words("team lift -workspace %s -by ana", w.team), "the platform still says closed")
}

// TestOperatorLiftsAnUnprovenEnable: a document that says active without
// the disable Wappie saw is lifted at enforce, with the warning, and no
// later pass suspends them again.
func TestOperatorLiftsAnUnprovenEnable(t *testing.T) {
	w := newReader(t)
	w.enforce(t)
	at := w.now(t)
	w.put(t, w.p, "disabled", &at, opTeam{id: w.team, role: "member"})
	w.apply(t, w.p)
	w.put(t, w.p, "active", nil, opTeam{id: w.team, role: "member"})
	if r := w.apply(t, w.p); r.Held != store.HeldEnableUnproven {
		t.Fatalf("the enable: held %q", r.Held)
	}
	w.does(t, 0, words("account lift -sub %s -by ana", w.p.sub),
		"the platform's document lacks the disable we saw at "+stamp(at)+"; ask the platform before relying on this")
	for range 2 {
		execSQL(t, w.pool, `UPDATE contract_accounts SET applied_version = NULL`)
		w.apply(t, w.p)
		if err := w.opens(w.team, w.device, w.p); err != nil {
			t.Fatalf("after a pass: %v", err)
		}
	}
}

// downStep is version's down-step, from its migration's header.
func downStep(t *testing.T, version int) string {
	t.Helper()
	ms, err := migrate.Load()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(ms, func(m migrate.Migration) bool { return m.Version == version })
	var out []string
	for line := range strings.SplitSeq(ms[i].SQL, "\n") {
		text, ok := strings.CutPrefix(line, "--      ")
		if ok && (len(out) > 0 || strings.TrimSpace(text) == "BEGIN;") {
			out = append(out, text)
		}
		if strings.TrimSpace(text) == "COMMIT;" {
			break
		}
	}
	return strings.Join(out, "\n")
}

// TestOperatorAdoptFreesTheDownStep: a suspension taken over as the
// operator's is lifted by no document, and no longer stops 0057's
// down-step.
func TestOperatorAdoptFreesTheDownStep(t *testing.T) {
	w := newReader(t)
	adoptAccount, adoptTeam := words("account adopt -sub %s -by ana", w.owner.sub), words("team adopt -workspace %s -by ana", w.team)
	w.refuses(t, adoptAccount, "not disabled by a document")
	w.refuses(t, adoptTeam, "not suspended by a document")
	w.enforce(t)
	at := w.now(t)
	w.put(t, w.owner, "disabled", &at, opTeam{id: w.team, role: "owner", status: "closed"})
	w.apply(t, w.owner)
	w.observe(t)
	execSQL(t, w.pool, downStep(t, 61))
	execSQL(t, w.pool, downStep(t, 60))
	execSQL(t, w.pool, downStep(t, 59))
	execSQL(t, w.pool, downStep(t, 58))
	migrateDown := func() error {
		conn, err := w.pool.Acquire(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
		_, err = conn.Exec(context.Background(), downStep(t, 57))
		if err != nil {
			if _, rerr := conn.Exec(context.Background(), `ROLLBACK`); rerr != nil {
				t.Fatal(rerr)
			}
		}
		return err
	}
	if err := migrateDown(); err == nil || !strings.Contains(err.Error(), "an account is suspended by a document") {
		t.Fatalf("the down-step: %v", err)
	}
	w.does(t, 0, adoptAccount, "adopted: account sub="+w.owner.sub.String())
	if err := migrateDown(); err == nil || !strings.Contains(err.Error(), "a team is suspended by a document") {
		t.Fatalf("the down-step: %v", err)
	}
	w.does(t, 0, adoptTeam, "adopted: team workspace="+w.team.String())
	w.enforce(t)
	w.put(t, w.owner, "active", &at, opTeam{id: w.team, role: "owner"})
	r := w.apply(t, w.owner)
	var account, team string
	w.in(t, w.owner.user, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT u.status, t.status FROM users u, tenants t WHERE u.id = $1 AND t.id = $2`, w.owner.user, w.team).Scan(&account, &team)
	})
	if account != "disabled" || team != "suspended" {
		t.Fatalf("a document lifted what the operator took over: account %s, team %s (%+v)", account, team, r.Actions)
	}
	w.observe(t)
	if err := migrateDown(); err != nil {
		t.Fatalf("the down-step, once both are the operator's: %v", err)
	}
}

// TestOperatorRemovesAnUnlinkedMember: a person with no sub is removed in
// any mode, and never when that would need a hold.
func TestOperatorRemovesAnUnlinkedMember(t *testing.T) {
	w := newReader(t)
	free, reads := opPerson{user: uuid.New()}, opPerson{user: uuid.New()}
	for _, p := range []*opPerson{&free, &reads} {
		p.key = w.account(t, p.user)
		w.exec(t, w.team, `INSERT INTO workspace_memberships (tenant_id, user_id, role) VALUES ($1, $2, 'member')`, w.team, p.user)
	}
	w.number(t, w.team, reads)
	w.enforce(t)
	remove := func(p opPerson) []string {
		return words("member remove -workspace %s -user %s -by ana", w.team, p.user)
	}
	w.does(t, 0, remove(free), "member_lost sub=none user="+free.user.String(), "\nremoved\n")
	w.refuses(t, remove(reads), "give another person the key, or the team another owner, first")
	w.refuses(t, append(remove(reads)[:6], "-dry-run"), "give another person the key")
	if got := w.count(t, w.team, `SELECT count(*) FROM workspace_memberships WHERE user_id = ANY ($1)`, []uuid.UUID{free.user, reads.user}); got != 1 {
		t.Fatalf("%d of the two stay", got)
	}
	if got := w.acts(t); !slices.Equal(got, []string{"member_remove ana"}) {
		t.Fatalf("the acts: %v", got)
	}
}

// TestOperatorEndsAKeptService: a service account kept for its keys goes
// only once a person has every one, and then with them; the inviter of a
// standing one is said by hand.
func TestOperatorEndsAKeptService(t *testing.T) {
	w := newReader(t)
	kept, standing := w.service(t, w.team), w.service(t, w.team)
	device := w.number(t, w.team, kept)
	execSQL(t, w.pool, `INSERT INTO contract_kept_services (tenant_id, user_id, sub, kept_at) VALUES ($1, $2, $3, clock_timestamp() - interval '3 hours')`,
		w.team, kept.user, w.p.sub)
	w.apiKey(t, w.team, w.owner.user, standing.user)
	w.does(t, 0, words("services"), fmt.Sprintf("kept workspace=%s user=%s sub=%s kept=3h ago numbers=1 still needed", w.team, kept.user, w.p.sub),
		fmt.Sprintf("inviter_unknown workspace=%s user=%s keys=1", w.team, standing.user))

	end := words("services end -workspace %s -user %s", w.team, kept.user)
	confirmed := append(slices.Clone(end), "-confirmed", "-by", "ana")
	w.refuses(t, confirmed, "has no active person with that key")
	w.refuses(t, words("services inviter -workspace %s -user %s -none -by ana", w.team, kept.user), "not a standing service account")
	w.refuses(t, words("services end -workspace %s -user %s -confirmed -by ana", w.team, standing.user), "not a kept service account")
	w.exec(t, w.team, `INSERT INTO device_key_grants (tenant_id, device_id, user_id, epoch, sealed_dsk) VALUES ($1, $2, $3, 1, 'x')`, w.team, device, w.owner.user)
	w.exec(t, w.team, `INSERT INTO device_permissions (tenant_id, device_id, user_id, can_read, can_send, can_manage) VALUES ($1, $2, $3, true, false, false)
			ON CONFLICT (tenant_id, device_id, user_id) DO UPDATE SET can_read = true, can_send = false, can_manage = false`,
		w.team, device, w.owner.user)
	// Its person forgotten since, it is kept for nobody.
	execSQL(t, w.pool, `UPDATE contract_kept_services SET sub = $1`, uuid.Nil)
	w.does(t, 0, words("services"), "a person holds every key it keeps", "sub=forgotten")
	w.refuses(t, end, "goes for good", device.String(), "open an old message of each", "-confirmed -by NAME")
	w.does(t, 0, confirmed, "ended: service account workspace="+w.team.String())
	if n := w.count(t, w.team, `SELECT (SELECT count(*) FROM device_key_grants WHERE user_id = $1) + (SELECT count(*) FROM workspace_memberships WHERE user_id = $1)`,
		kept.user); n != 0 {
		t.Fatalf("%d rows of it stay", n)
	}

	inviter := words("services inviter -workspace %s -user %s", w.team, standing.user)
	w.refuses(t, append(slices.Clone(inviter), "-sub", uuid.NewString(), "-by", "ana"), "no such person")
	w.refuses(t, words("services inviter -workspace %s -user %s -none -by ana", w.team, w.p.user), "not a standing service account")
	w.does(t, 0, append(slices.Clone(inviter), "-sub", w.p.sub.String(), "-by", "ana"), "sub="+w.p.sub.String())
	if n := w.count(t, w.team, `SELECT count(*) FROM contract_service_inviters i JOIN users u ON u.id = i.user_id WHERE i.user_id = $1 AND i.invited_by = $2
		AND i.known_by = 'operator' AND i.invited_at = u.created_at - interval '7 days'`, standing.user, w.p.user); n != 1 {
		t.Fatal("the inviter is not recorded")
	}
	w.does(t, 0, append(slices.Clone(inviter), "-none", "-by", "ana"), "the operator")
	if n := w.count(t, w.team, `SELECT count(*) FROM contract_service_inviters WHERE user_id = $1 AND invited_by IS NULL`, standing.user); n != 1 {
		t.Fatal("the operator as the inviter is not recorded")
	}
	if out := w.does(t, 0, words("services")); out != "" {
		t.Fatalf("left:\n%s", out)
	}
}

// answering calls answer with each mode notice this test's commands send,
// as the leader hears them, until the test ends.
func (w *opWorld) answering(t *testing.T, answer func(payload string)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	conn, err := w.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `LISTEN `+store.ContractModeChannel); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			n, err := conn.Conn().WaitForNotification(ctx)
			if err != nil {
				return
			}
			if w.backends.Has(n.PID) {
				answer(n.Payload)
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = conn.Hijack().Close(context.Background()) //nolint:errcheck // a test's listener
	})
}

// removedReader is a reader whose removal is held, back at observe.
func removedReader(t *testing.T) (*reader, uuid.UUID) {
	t.Helper()
	w := newReader(t)
	w.enforce(t)
	w.put(t, w.p, "active", nil)
	w.apply(t, w.p)
	return w, w.hold(t)
}

// TestOperatorReleaseWithoutAnAnswer: a release deletes only once the
// platform answered anew that the person is out, and the operator said how
// many numbers nobody will read.
func TestOperatorReleaseWithoutAnAnswer(t *testing.T) {
	old := releaseAnswerWait
	t.Cleanup(func() { releaseAnswerWait = old })
	releaseAnswerWait = 300 * time.Millisecond
	w, h := removedReader(t)
	w.exec(t, w.team, `INSERT INTO ai_keychain (id, tenant_id, user_id, provider, label, suffix, envelope)
		VALUES ($1, $2, $3, 'anthropic', 'Chave', 'abcd', '\x01')`, uuid.New(), w.team, w.p.user)
	w.does(t, 0, words("holds"), " grants=1 saved_ai_keys=1 opened=")
	w.refuses(t, words("holds release %s", h), "deletes 1 keys of 1 number and 1 saved AI keys for good; nothing undoes it", w.device.String(), "its capture stops", fmt.Sprintf("contract holds release %s -unreadable 1 -by NAME", h))
	release := words("holds release %s -unreadable 1 -by ana", h)
	// Nobody asks the platform, or it is silent.
	w.refuses(t, release, "no fresh answer from the platform; the hold stays")

	releaseAnswerWait = 20 * time.Second
	out, listed := w.last[w.p.sub], w.last[w.p.sub]
	listed.Workspaces = append(slices.Clone(listed.Workspaces), store.ContractDocWorkspace{ID: w.team, Kind: "team", Role: "member", Status: "open", WVersion: 1})
	listed.Version--
	docs := make(chan store.ContractDoc, 1)
	w.answering(t, func(payload string) {
		if payload != membership.AskFor(w.p.sub) {
			return
		}
		if _, err := w.c.StoreDocuments(context.Background(), store.ContractAnswer, <-docs); err != nil {
			t.Error(err)
		}
	})
	docs <- listed
	w.does(t, exitRefused, release, "the platform now answers something else; the hold stays")
	docs <- out
	w.does(t, exitRefused, words("holds release %s -unreadable 0 -by ana", h), "1 number would become unreadable, not 0; the hold stays")
	if n := w.count(t, w.team, `SELECT count(*) FROM contract_held_grants`); n != 1 || len(w.acts(t)) != 0 {
		t.Fatalf("refused, %d held keys and the acts %v", n, w.acts(t))
	}
	docs <- out
	w.does(t, 0, release, "released hold "+h.String(), w.device.String()+" capture stopped")
	if n := w.count(t, w.team, `SELECT count(*) FROM contract_held_grants`); n != 0 {
		t.Fatalf("%d held keys after the release", n)
	}
	if n := w.count(t, w.team, `SELECT count(*) FROM ai_keychain WHERE deleted_at IS NULL OR envelope <> '\x'`); n != 0 {
		t.Fatalf("%d saved AI keys after the release", n)
	}
	if got := w.acts(t); !slices.Equal(got, []string{"hold_release ana"}) {
		t.Fatalf("the acts: %v", got)
	}
	w.refuses(t, release, "this hold ended already")
}

// TestOperatorReleaseOutlivesTheClosing: over 13 months after a closing the
// platform answers nothing more, and the release of a hold of its emptied
// account goes on without it.
func TestOperatorReleaseOutlivesTheClosing(t *testing.T) {
	old := releaseAnswerWait
	t.Cleanup(func() { releaseAnswerWait = old })
	releaseAnswerWait = 300 * time.Millisecond
	w, h := removedReader(t)
	release := words("holds release %s -unreadable 1 -by ana", h)
	w.exec(t, w.p.user, `DELETE FROM tenants WHERE id = $1`, w.p.user)
	w.exec(t, w.p.user, `UPDATE users SET email = 'closed-' || id || '@invalid', status = 'disabled' WHERE id = $1`, w.p.user)
	execSQL(t, w.pool, `UPDATE contract_accounts SET status = 'closed', generation = NULL, version = NULL, answer_at = NULL, answer_version = NULL,
		answer_agrees = NULL WHERE sub = $1`, w.p.sub)
	execSQL(t, w.pool, `UPDATE contract_holds SET opened_at = opened_at - interval '14 months'`)
	execSQL(t, w.pool, `INSERT INTO contract_closings (sub, user_id, seen_at, confirmed_at, purge_due_at, approved_at, approved_by)
		SELECT $1, $2, at, at, at, at, 'ana' FROM (SELECT clock_timestamp() - interval '12 months' AS at) q`, w.p.sub, w.p.user)
	w.refuses(t, release, "no fresh answer from the platform; the hold stays")
	execSQL(t, w.pool, `UPDATE contract_closings SET seen_at = seen_at - interval '32 days'`)
	w.does(t, 0, release, "released hold "+h.String())
}

// operatorLines are command lines that write, each by nobody yet.
func operatorLines(w *reader, h uuid.UUID) []string {
	return []string{
		fmt.Sprintf("member remove -workspace %s -sub %s", w.team, w.p.sub),
		fmt.Sprintf("holds told %s", h),
		fmt.Sprintf("holds lift %s", h),
		fmt.Sprintf("holds release %s -unreadable 1", h),
		fmt.Sprintf("account lift -sub %s", w.p.sub),
		fmt.Sprintf("account adopt -sub %s", w.p.sub),
		fmt.Sprintf("team lift -workspace %s", w.team),
		fmt.Sprintf("team adopt -workspace %s", w.team),
		fmt.Sprintf("services end -workspace %s -user %s -confirmed", w.team, w.p.user),
		fmt.Sprintf("services inviter -workspace %s -user %s -none", w.team, w.p.user),
		"apply -read " + strings.Repeat("0a", 32),
	}
}

// TestOperatorActsAreRecorded: each command that changed something has one
// row with its ids, a refusal none; and no command takes an address, or
// nobody, for the operator's name.
func TestOperatorActsAreRecorded(t *testing.T) {
	w, h := removedReader(t)
	before := w.state(t)
	for _, line := range operatorLines(w, h) {
		for _, by := range []string{"", " -by ana@example.com", " -by Ana", " -by " + strings.Repeat("a", 41)} {
			w.does(t, exitUsage, strings.Fields(line+by), "-by NAME is needed")
		}
	}
	if w.state(t) != before {
		t.Fatal("a command with no operator changed a row")
	}
	w.observe(t)
	w.does(t, 0, words("holds told %s -by ana.b-1", h))
	w.does(t, 0, words("holds lift %s -by ana.b-1", h))
	w.does(t, 0, words("member remove -workspace %s -sub %s -by ana.b-1", w.team, w.p.sub))
	w.does(t, exitRefused, words("account adopt -sub %s -by ana.b-1", w.p.sub))
	rows, err := w.pool.Query(context.Background(), `SELECT act || ' ' || operator || ' ' || mode || ' ' || (sub = $1) || (user_id = $2) || (workspace_id = $3) || (hold_id IS NOT NULL)
		FROM contract_operator_acts ORDER BY id`, w.p.sub, w.p.user, w.team)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"hold_told ana.b-1 observe truetruetruetrue", "hold_lift ana.b-1 observe truetruetruetrue",
		"member_remove ana.b-1 observe truetruetruetrue"}; !slices.Equal(got, want) {
		t.Fatalf("the acts: %v", got)
	}
}

// TestOperatorWorksWithTheServerStopped: with the database alone, no
// socket, secret or server, every command but a release does its work.
func TestOperatorWorksWithTheServerStopped(t *testing.T) {
	w, h := removedReader(t)
	w.observe(t)
	commandEnv(t, w.pool, filepath.Join(t.TempDir(), "ledger"))
	for _, name := range []string{"WS_CONTRACT_URL", "WS_CONTRACT_SOCKET", "WS_CONTRACT_SECRET_FILE", "WS_CONTRACT_LOADED_FILE"} {
		t.Setenv(name, "")
	}
	for _, line := range []string{"apply -dry-run", "apply -dry-run -sub " + w.p.sub.String(), "holds", "holds -all", "services",
		fmt.Sprintf("holds told %s -by ana", h), fmt.Sprintf("holds lift %s -by ana", h),
		fmt.Sprintf("member remove -workspace %s -sub %s -dry-run", w.team, w.p.sub),
		fmt.Sprintf("member remove -workspace %s -sub %s -by ana", w.team, w.p.sub),
		fmt.Sprintf("account lift -sub %s -by ana", w.p.sub), fmt.Sprintf("team lift -workspace %s -by ana", w.team),
	} {
		var out bytes.Buffer
		if err := contractCommand(strings.Fields(line), &out); err != nil {
			t.Fatalf("contract %s: %v\n%s", line, err, out.String())
		}
	}
}

// TestOperatorExitCodes: 2 for a line no command takes, with no database
// touched, 3 for a refusal with nothing changed, 1 for a failure.
func TestOperatorExitCodes(t *testing.T) {
	id := uuid.NewString()
	for _, line := range []string{
		"apply", "apply -dry-run -read " + strings.Repeat("0a", 32), "apply -dry-run -by ana", "apply -read 0a -by ana", "apply -dry-run extra",
		"apply -read " + strings.Repeat("0a", 32) + " -sub " + id + " -by ana", "apply -digest x",
		"ask -wait 0s", "ask everyone", "ask -wait soon",
		"holds sideways " + id, "holds told", "holds told x -by ana", "holds release " + id + " -unreadable -2 -by ana", "holds lift " + id + " -unreadable 1 -by ana", "holds -open",
		"member", "member add", "member remove -sub " + id + " -by ana", "member remove -workspace " + id + " -by ana",
		"member remove -workspace " + id + " -sub " + id + " -user " + id + " -by ana", "member remove -workspace " + id + " -sub x -by ana",
		"account", "account close -sub " + id, "account lift -by ana", "account lift -sub 00000000-0000-0000-0000-000000000000 -by ana",
		"team", "team lift -sub " + id + " -by ana", "services sideways", "services end -workspace " + id + " -by ana",
		"services inviter -workspace " + id + " -user " + id + " -by ana", "services inviter -workspace " + id + " -user " + id + " -none -sub " + id + " -by ana",
	} {
		args := strings.Fields(line)
		if _, err := contractOperations[args[0]](args[1:]); exitStatus(err) != exitUsage {
			t.Errorf("contract %s: %v, exit %d", line, err, exitStatus(err))
		}
	}
	w := newReader(t)
	for _, line := range []string{
		"apply -read " + strings.Repeat("0a", 32) + " -by ana", "apply -dry-run -sub " + id,
		"holds told " + id + " -by ana", "holds lift " + id + " -by ana", "holds release " + id, "holds release " + id + " -unreadable 0 -by ana",
		"account lift -sub " + id + " -by ana", "account adopt -sub " + id + " -by ana",
		"team lift -workspace " + id + " -by ana", "team adopt -workspace " + id + " -by ana",
		"services end -workspace " + id + " -user " + id, "services end -workspace " + id + " -user " + id + " -confirmed -by ana",
		"services inviter -workspace " + id + " -user " + id + " -none -by ana",
	} {
		w.refuses(t, strings.Fields(line))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, line := range []string{"apply -dry-run", "ask", "holds", "services", "account lift -sub " + id + " -by ana"} {
		args := strings.Fields(line)
		run, err := contractOperations[args[0]](args[1:])
		if err != nil {
			t.Fatal(err)
		}
		if err := run(ctx, w.c, &bytes.Buffer{}); exitStatus(err) != 1 {
			t.Errorf("contract %s that fails: %v, exit %d", line, err, exitStatus(err))
		}
	}
}

// lineID is an id as a line prints it.
var lineID = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f-]{27}`)

package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/thehappieco/kit/profiles/wappie"

	"whatserver2/internal/crypto/seal"
	"whatserver2/internal/migrate"
	"whatserver2/internal/pg"
	"whatserver2/internal/pgtest"
	"whatserver2/internal/wa"
)

// The pieces the membership contract's apply shares with the console: a
// member's removal, who a number would be left with, who invited a service
// account, and the rereads that let nothing start from a session or an
// account that ended a moment before.

// lossWorld is a team with an owner, and a second workspace.
type lossWorld struct {
	pool              *pgxpool.Pool
	users             *Users
	keys              *Keys
	apiKeys           *APIKeys
	conns             *MCPConnections
	tenant, elsewhere uuid.UUID
	owner             uuid.UUID
}

func newLossWorld(t *testing.T) *lossWorld {
	t.Helper()
	pool := pgtest.Fresh(t, migrate.Run)
	w := &lossWorld{pool: pool, users: NewUsers(pool), keys: NewKeys(pool), apiKeys: NewAPIKeys(pool), conns: NewMCPConnections(pool)}
	for _, id := range []*uuid.UUID{&w.tenant, &w.elsewhere} {
		if err := pool.QueryRow(context.Background(), `INSERT INTO tenants (name) VALUES ('team') RETURNING id`).Scan(id); err != nil {
			t.Fatal(err)
		}
	}
	w.owner = w.person(t, w.tenant, "owner").ID
	return w
}

func (w *lossWorld) person(t *testing.T, tenant uuid.UUID, role string) User {
	t.Helper()
	u, err := w.users.Create(context.Background(), NewUser{TenantID: tenant, Email: role + "-" + uuid.NewString()[:8] + "@acme.test", Role: role,
		AuthKey: "test", KDFSalt: make([]byte, 16), KDFParams: DefaultKDFParams(), PublicKey: make([]byte, 32), WrappedUSK: []byte("wrapped")})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// service signs a service account up through an invitation of actor's.
func (w *lossWorld) service(t *testing.T, actor uuid.UUID, provisional bool) (uuid.UUID, Invitation) {
	t.Helper()
	ctx := context.Background()
	var secret string
	var inv Invitation
	var err error
	if provisional {
		secret, inv, err = w.users.NewProvisionalServiceInvitation(ctx, w.tenant, actor)
	} else {
		secret, inv, err = w.users.NewMemberInvitation(ctx, w.tenant, actor, RoleService, "")
	}
	if err != nil {
		t.Fatal(err)
	}
	u, err := w.users.SignupService(ctx, secret, "svc-"+uuid.NewString()[:8], make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return u.ID, inv
}

// number is a number with epochs archive keys.
func (w *lossWorld) number(t *testing.T, epochs int) uuid.UUID {
	t.Helper()
	d, err := NewDevices(w.pool).Create(context.Background(), w.tenant.String(), "n", wa.ModePassive)
	if err != nil {
		t.Fatal(err)
	}
	device := uuid.MustParse(d.ID)
	for e := 1; e <= epochs; e++ {
		pub, _, err := seal.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		if err := w.keys.CreateArchiveKey(context.Background(), w.tenant, device, uint16(e), pub); err != nil {
			t.Fatal(err)
		}
	}
	return device
}

// holds gives user the number's key at epoch, with Read or not.
func (w *lossWorld) holds(t *testing.T, user, device uuid.UUID, epoch int, read bool) {
	t.Helper()
	w.exec(t, `INSERT INTO device_key_grants (tenant_id, device_id, user_id, epoch, sealed_dsk, granted_by) VALUES ($1, $2, $3, $4, 'grant', $5)`,
		w.tenant, device, user, epoch, w.owner)
	w.exec(t, `INSERT INTO device_permissions (tenant_id, device_id, user_id, can_read) VALUES ($1, $2, $3, $4)
		ON CONFLICT (tenant_id, device_id, user_id) DO UPDATE SET can_read = excluded.can_read, can_send = false`, w.tenant, device, user, read)
}

// in runs fn in a transaction of the team, deleted numbers visible.
func (w *lossWorld) in(t *testing.T, fn func(ctx context.Context, tx pgx.Tx) error) {
	t.Helper()
	ctx := context.Background()
	if err := pg.InTenantTx(ctx, w.pool, w.tenant.String(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.device_quarantine', 'on', true)`); err != nil {
			return err
		}
		return fn(ctx, tx)
	}); err != nil {
		t.Fatal(err)
	}
}

// exec changes one row of the team or more.
func (w *lossWorld) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	w.in(t, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, sql, args...)
		if err == nil && tag.RowsAffected() == 0 {
			err = errors.New("no row")
		}
		if err != nil {
			err = fmt.Errorf("%s: %w", sql, err)
		}
		return err
	})
}

func (w *lossWorld) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	w.in(t, func(ctx context.Context, tx pgx.Tx) error { return tx.QueryRow(ctx, sql, args...).Scan(&n) })
	return n
}

// connect is a live connection actor consents to: a content one with its
// own service account when service is set.
func (w *lossWorld) connect(t *testing.T, actor, device uuid.UUID, reader string, content bool) (id string, service uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	in20 := time.Now().Add(20 * time.Minute)
	in := CreateMCPConnection{RequestID: uuid.NewString(), ClientName: "Claude", RedirectHost: "claude.ai", DeviceCount: 1,
		ReaderKID: "0123456789abcdef", ExpiresAt: time.Now().Add(30 * 24 * time.Hour)}
	var actsAs *uuid.UUID
	if content {
		service, _ = w.service(t, actor, true)
		w.holds(t, service, device, 1, true)
		actsAs = &service
		in.Reader, in.Kind, in.ServiceUserID = reader, KindContent, service
		in.KeyMode, in.ConsentVersion, in.ReaderPublicKey = KeyModeEphemeral, ContentConsentVersion, make([]byte, 32)
	}
	key, err := w.apiKeys.IssueActingAsForDevices(ctx, w.tenant.String(), "assistant", ScopeRead, &actor, actsAs, []uuid.UUID{device}, &in20)
	if err != nil {
		t.Fatal(err)
	}
	in.KeyPrefix, _, _ = strings.Cut(key, ".")
	conn, err := w.conns.Create(ctx, w.tenant, actor, in)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.conns.Activate(ctx, reader, conn.ID); err != nil {
		t.Fatal(err)
	}
	return conn.ID, service
}

// oldRemoval is removeMember's effects as they stood before
// removeMembershipTx was taken out of it, the oracle it must agree with.
func oldRemoval(ctx context.Context, tx pgx.Tx, tenant, target uuid.UUID, email string) error {
	if err := oldEndConnections(ctx, tx, tenant, target, true); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO workspace_member_history(tenant_id,user_id,email) VALUES($1,$2,$3)
		ON CONFLICT(tenant_id,user_id) DO UPDATE SET email=excluded.email,removed_at=now()`, tenant, target, email); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE tenant_id=$1 AND user_id=$2 AND revoked_at IS NULL`, tenant, target); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE invites SET revoked_at=now() WHERE tenant_id=$1
		AND (created_by=$2 OR email=$3) AND completed_at IS NULL AND revoked_at IS NULL`, tenant, target, email); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE api_keys SET revoked_at=now() WHERE tenant_id=$1
		AND (acts_as=$2 OR created_by=$2) AND revoked_at IS NULL`, tenant, target); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM device_key_grants WHERE tenant_id=$1 AND user_id=$2`, tenant, target); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM workspace_memberships WHERE tenant_id=$1 AND user_id=$2`, tenant, target)
	return err
}

// oldEndConnections is endConnectionsOfMemberTx as it stood before it
// returned what it ended.
func oldEndConnections(ctx context.Context, tx pgx.Tx, tenant, member uuid.UUID, removed bool) error {
	rows, err := tx.Query(ctx, `SELECT id::text, service_user_id IS NOT DISTINCT FROM $2 FROM mcp_connections
		WHERE tenant_id=$1 AND status IN ('pending','active','reseal') AND (service_user_id=$2 OR created_by=$2)
		ORDER BY id`, tenant, member)
	if err != nil {
		return err
	}
	type target struct {
		id        string
		asService bool
	}
	targets, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (target, error) {
		var c target
		return c, row.Scan(&c.id, &c.asService)
	})
	if err != nil {
		return err
	}
	for _, c := range targets {
		reason := ReasonMemberDisabled
		switch {
		case c.asService && removed:
			reason = ReasonServiceRemoved
		case c.asService:
			reason = ReasonServiceDisabled
		case removed:
			reason = ReasonMemberRemoved
		}
		if _, err := endMCPConnectionTx(ctx, tx, tenant, c.id, statusRevoked, reason); err != nil {
			return err
		}
	}
	return nil
}

// tableRows is every row of every table as tx sees them with row security
// off, the transaction's own time written NOW. The caller rolls back.
func tableRows(ctx context.Context, t *testing.T, tx pgx.Tx) map[string][]string {
	t.Helper()
	var now string
	if err := tx.QueryRow(ctx, `SELECT to_jsonb(now()) #>> '{}'`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query(ctx, `SELECT relname::text FROM pg_class WHERE relnamespace = current_schema()::regnamespace AND relkind = 'r' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, table := range tables {
		// table is a name out of pg_class, never input.
		if _, err := tx.Exec(ctx, `ALTER TABLE `+table+` DISABLE ROW LEVEL SECURITY`); err != nil {
			t.Fatal(err)
		}
		rows, err := tx.Query(ctx, `SELECT replace(to_jsonb(r)::text, $1, 'NOW') FROM `+table+` r ORDER BY 1`, now)
		if err != nil {
			t.Fatal(err)
		}
		if out[table], err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// TestRemoveMembershipSameRows: removeMembershipTx, and the list it ends,
// leave every table as the removal it was taken out of did, for a person
// and for a service account, and return the connections they ended. The
// same for a suspension's list.
func TestRemoveMembershipSameRows(t *testing.T) {
	ctx := context.Background()
	w := newLossWorld(t)
	device := w.number(t, 1)
	w.holds(t, w.owner, device, 1, true)
	leaver, colleague := w.person(t, w.tenant, "admin"), w.person(t, w.tenant, "admin")
	for _, u := range []User{leaver, colleague} {
		w.holds(t, u.ID, device, 1, true)
		for range 2 {
			if _, _, err := w.users.StartSession(ctx, u, "test"); err != nil {
				t.Fatal(err)
			}
		}
		// Pending invitations of theirs, and a used one.
		if _, _, err := w.users.NewMemberInvitation(ctx, w.tenant, u.ID, "member", ""); err != nil {
			t.Fatal(err)
		}
		standing, _ := w.service(t, u.ID, false)
		if _, err := w.apiKeys.IssueActingAs(ctx, w.tenant.String(), "integration", ScopeFull, &u.ID, &standing); err != nil {
			t.Fatal(err)
		}
		w.exec(t, `INSERT INTO reader_preferences (tenant_id, user_id, device_id) VALUES ($1, $2, $3)`, w.tenant, u.ID, device)
	}
	// An invitation the owner made to the leaver's address, and one to
	// somebody else's.
	w.exec(t, `INSERT INTO invites (invite_id, tenant_id, role, created_by, expires_at, email)
		VALUES (sha256('one'), $1, 'member', $2, now() + interval '1 day', $3),
		       (sha256('two'), $1, 'member', $2, now() + interval '1 day', 'other@acme.test')`, w.tenant, w.owner, leaver.Email)
	// The leaver is also in another workspace, with a session there.
	if err := pg.InTenantTx(ctx, w.pool, w.elsewhere.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO workspace_memberships (tenant_id, user_id, role) VALUES ($1, $2, 'member')`, w.elsewhere, leaver.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	there := leaver
	there.TenantID = w.elsewhere
	if _, _, err := w.users.StartSession(ctx, there, "test"); err != nil {
		t.Fatal(err)
	}
	metadata, _ := w.connect(t, leaver.ID, device, HostedReader, false)
	content, service := w.connect(t, leaver.ID, device, "enclave", true)
	ended, _ := w.connect(t, leaver.ID, device, HostedReader, false)
	if _, err := w.conns.Revoke(ctx, w.tenant, w.owner, ended); err != nil {
		t.Fatal(err)
	}
	w.connect(t, colleague.ID, device, "enclave", true)

	run := func(act func(tx pgx.Tx) error) map[string][]string {
		t.Helper()
		tx, err := w.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }() // the next act starts from the same rows
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true), set_config('app.device_quarantine', 'on', true)`, w.tenant.String()); err != nil {
			t.Fatal(err)
		}
		if err := act(tx); err != nil {
			t.Fatal(err)
		}
		return tableRows(ctx, t, tx)
	}
	untouched := run(func(pgx.Tx) error { return nil })
	both := []EndedConnection{{ID: metadata, Reader: HostedReader}, {ID: content, Reader: "enclave"}}
	var serviceEmail string
	w.in(t, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, service).Scan(&serviceEmail)
	})

	for _, tc := range []struct {
		name      string
		old       func(tx pgx.Tx) error
		new       func(tx pgx.Tx) ([]EndedConnection, error)
		want      []EndedConnection
		touched   []string
		otherwise []string
	}{
		{"a person removed",
			func(tx pgx.Tx) error { return oldRemoval(ctx, tx, w.tenant, leaver.ID, leaver.Email) },
			func(tx pgx.Tx) ([]EndedConnection, error) {
				return removeMembershipTx(ctx, tx, w.tenant, leaver.ID, leaver.Email)
			}, both,
			[]string{"api_keys", "device_key_grants", "device_permissions", "invites", "mcp_connections", "reader_preferences", "sessions",
				"workspace_member_history", "workspace_memberships"}, []string{"users", "devices"}},
		{"a connection's service account removed",
			func(tx pgx.Tx) error { return oldRemoval(ctx, tx, w.tenant, service, serviceEmail) },
			func(tx pgx.Tx) ([]EndedConnection, error) {
				return removeMembershipTx(ctx, tx, w.tenant, service, serviceEmail)
			}, both[1:],
			[]string{"api_keys", "device_key_grants", "device_permissions", "mcp_connections", "workspace_member_history", "workspace_memberships"},
			[]string{"sessions", "invites"}},
		{"a person suspended",
			func(tx pgx.Tx) error { return oldEndConnections(ctx, tx, w.tenant, leaver.ID, false) },
			func(tx pgx.Tx) ([]EndedConnection, error) {
				return endConnectionsOfMemberListTx(ctx, tx, w.tenant, leaver.ID, false)
			}, both,
			[]string{"api_keys", "mcp_connections"}, []string{"sessions", "invites"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := run(tc.old)
			var got []EndedConnection
			after := run(func(tx pgx.Tx) (err error) { got, err = tc.new(tx); return err })
			if !slices.Equal(got, tc.want) {
				t.Errorf("ended %+v, want %+v", got, tc.want)
			}
			if len(before) != len(after) || len(before) < 50 {
				t.Fatalf("%d tables, then %d", len(before), len(after))
			}
			for table, rows := range before {
				if !slices.Equal(rows, after[table]) {
					t.Errorf("%s:\n%s\nnot\n%s", table, strings.Join(after[table], "\n"), strings.Join(rows, "\n"))
				}
			}
			// The comparison is of removals that did their work.
			for _, table := range tc.touched {
				if slices.Equal(after[table], untouched[table]) {
					t.Errorf("%s was not touched", table)
				}
			}
			for _, table := range tc.otherwise {
				if !slices.Equal(after[table], untouched[table]) {
					t.Errorf("%s was touched", table)
				}
			}
		})
	}
}

// TestHumanStranded: what a person's or a service account's loss leaves
// with no person. A disabled member's keys count as anyone's; only an
// active person with Read, in a membership with no deadline, is a backup;
// two services never cover each other; a retired epoch needs nobody.
func TestHumanStranded(t *testing.T) {
	w := newLossWorld(t)
	stranded := func(t *testing.T, user uuid.UUID, gone ...uuid.UUID) []uuid.UUID {
		t.Helper()
		var out []uuid.UUID
		w.in(t, func(ctx context.Context, tx pgx.Tx) (err error) {
			out, err = humanStrandedTx(ctx, tx, w.tenant, user, gone)
			if err != nil {
				return err
			}
			kept, err := everyGrantKeepsAHumanHolderTx(ctx, tx, w.tenant, user)
			if err == nil && len(gone) == 0 && kept != (len(out) == 0) {
				err = fmt.Errorf("everyGrantKeepsAHumanHolderTx says %v of %v", kept, out)
			}
			return err
		})
		return out
	}
	want := func(t *testing.T, got []uuid.UUID, devices ...uuid.UUID) {
		t.Helper()
		slices.SortFunc(devices, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
		if !slices.Equal(got, devices) {
			t.Fatalf("stranded %v, want %v", got, devices)
		}
	}

	t.Run("a disabled member", func(t *testing.T) {
		alone, shared := w.number(t, 1), w.number(t, 1)
		person, backup := w.person(t, w.tenant, "member").ID, w.person(t, w.tenant, "member").ID
		w.holds(t, person, alone, 1, true)
		w.holds(t, person, shared, 1, true)
		w.holds(t, backup, shared, 1, true)
		want(t, stranded(t, person), alone)
		// Their membership, then their account, disabled: still theirs.
		w.exec(t, `UPDATE workspace_memberships SET status = 'disabled' WHERE tenant_id = $1 AND user_id = $2`, w.tenant, person)
		want(t, stranded(t, person), alone)
		w.exec(t, `UPDATE users SET status = 'disabled' WHERE id = $1`, person)
		want(t, stranded(t, person), alone)
		// And a disabled person is nobody's backup.
		want(t, stranded(t, backup), shared)
	})
	t.Run("who is a backup", func(t *testing.T) {
		device := w.number(t, 1)
		person, backup := w.person(t, w.tenant, "member").ID, w.person(t, w.tenant, "member").ID
		w.holds(t, person, device, 1, true)
		w.holds(t, backup, device, 1, true)
		want(t, stranded(t, person))
		want(t, stranded(t, person, backup), device)
		want(t, stranded(t, person, w.owner))
		for _, change := range [][2]string{
			{`UPDATE workspace_memberships SET expires_at = now() + interval '1 day' WHERE tenant_id = $1 AND user_id = $2`,
				`UPDATE workspace_memberships SET expires_at = NULL WHERE tenant_id = $1 AND user_id = $2`},
			{`UPDATE workspace_memberships SET status = 'disabled' WHERE tenant_id = $1 AND user_id = $2`,
				`UPDATE workspace_memberships SET status = 'active' WHERE tenant_id = $1 AND user_id = $2`},
			{`UPDATE users SET status = 'disabled' WHERE tenant_id = $1 AND id = $2`,
				`UPDATE users SET status = 'active' WHERE tenant_id = $1 AND id = $2`},
			{`UPDATE device_permissions SET can_read = false WHERE tenant_id = $1 AND user_id = $2`,
				`UPDATE device_permissions SET can_read = true WHERE tenant_id = $1 AND user_id = $2`},
		} {
			w.exec(t, change[0], w.tenant, backup)
			want(t, stranded(t, person), device)
			w.exec(t, change[1], w.tenant, backup)
			want(t, stranded(t, person))
		}
		// A deleted number not purged yet counts.
		w.exec(t, `UPDATE devices SET deleted_at = now(), purge_after = now() + interval '30 days', paused = true WHERE id = $1`, device)
		want(t, stranded(t, person, backup), device)
	})
	t.Run("two services", func(t *testing.T) {
		device := w.number(t, 1)
		first, _ := w.service(t, w.owner, false)
		second, _ := w.service(t, w.owner, false)
		w.holds(t, first, device, 1, true)
		w.holds(t, second, device, 1, true)
		want(t, stranded(t, first), device)
		want(t, stranded(t, second), device)
		person := w.person(t, w.tenant, "member").ID
		w.holds(t, person, device, 1, true)
		want(t, stranded(t, first))
		want(t, stranded(t, person), device)
	})
	t.Run("a retired epoch", func(t *testing.T) {
		device := w.number(t, 2)
		person, backup := w.person(t, w.tenant, "member").ID, w.person(t, w.tenant, "member").ID
		w.holds(t, person, device, 1, true)
		w.holds(t, person, device, 2, true)
		w.holds(t, backup, device, 2, true)
		want(t, stranded(t, person), device)
		w.exec(t, `UPDATE device_archive_keys SET retired_at = now() WHERE device_id = $1 AND epoch = 1`, device)
		want(t, stranded(t, person))
	})
	t.Run("another owner", func(t *testing.T) {
		other := func(except ...uuid.UUID) (yes bool) {
			t.Helper()
			w.in(t, func(ctx context.Context, tx pgx.Tx) (err error) {
				yes, err = otherActiveOwnerTx(ctx, tx, w.tenant, except)
				return err
			})
			return yes
		}
		second := w.person(t, w.tenant, "owner").ID
		if !other() || !other(w.owner) || !other(second) || other(w.owner, second) {
			t.Fatal("two active owners")
		}
		w.exec(t, `UPDATE users SET status = 'disabled' WHERE id = $1`, second)
		if other(w.owner) || !other(second) {
			t.Fatal("an owner whose account is disabled counts")
		}
	})
}

// TestSignupServiceInviter: a standing service account's sign-up keeps who
// invited it and when they did; the operator's invitation names nobody; a
// consent's provisional account leaves no record.
func TestSignupServiceInviter(t *testing.T) {
	ctx := context.Background()
	w := newLossWorld(t)
	type record struct {
		by      *uuid.UUID
		at      time.Time
		knownBy string
	}
	recorded := func(service uuid.UUID) []record {
		t.Helper()
		var out []record
		w.in(t, func(ctx context.Context, tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT invited_by, invited_at, known_by FROM contract_service_inviters WHERE tenant_id = $1 AND user_id = $2`, w.tenant, service)
			if err != nil {
				return err
			}
			out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (record, error) {
				var r record
				return r, row.Scan(&r.by, &r.at, &r.knownBy)
			})
			return err
		})
		return out
	}
	// Made an hour before it is used, so the two moments differ.
	invited := func(byOperator bool) (uuid.UUID, time.Time) {
		t.Helper()
		secret, inv, err := w.users.NewMemberInvitation(ctx, w.tenant, w.owner, RoleService, "")
		if err != nil {
			t.Fatal(err)
		}
		var at time.Time
		if err := w.pool.QueryRow(ctx, `UPDATE invites SET created_at = created_at - interval '1 hour',
			created_by = CASE WHEN $2 THEN NULL ELSE created_by END WHERE id = $1 RETURNING created_at`, inv.ID, byOperator).Scan(&at); err != nil {
			t.Fatal(err)
		}
		u, err := w.users.SignupService(ctx, secret, "svc-"+uuid.NewString()[:8], make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		return u.ID, at
	}
	service, at := invited(false)
	if got := recorded(service); len(got) != 1 || got[0].by == nil || *got[0].by != w.owner || !got[0].at.Equal(at) || got[0].knownBy != "signup" {
		t.Errorf("an owner's service: %+v", got)
	}
	service, at = invited(true)
	if got := recorded(service); len(got) != 1 || got[0].by != nil || !got[0].at.Equal(at) || got[0].knownBy != "signup" {
		t.Errorf("the operator's service: %+v", got)
	}
	provisional, _ := w.service(t, w.owner, true)
	if got := recorded(provisional); len(got) != 0 {
		t.Errorf("a consent's service: %+v", got)
	}
}

// credentialAct is an act that makes a credential for a person.
type credentialAct struct {
	name string
	run  func(session uuid.UUID) error
}

// credentialActs is every such act of actor's, an owner who reads device.
// Each succeeds at least once: the key the connection takes and the
// invitation to regenerate are made here.
func (w *lossWorld) credentialActs(t *testing.T, actor, device uuid.UUID) []credentialAct {
	t.Helper()
	ctx := context.Background()
	in20 := time.Now().Add(20 * time.Minute)
	key, err := w.apiKeys.IssueActingAsForDevices(ctx, w.tenant.String(), "assistant", ScopeRead, &actor, nil, []uuid.UUID{device}, &in20)
	if err != nil {
		t.Fatal(err)
	}
	prefix, _, _ := strings.Cut(key, ".")
	_, pending, err := w.users.NewMemberInvitation(ctx, w.tenant, actor, RoleService, "")
	if err != nil {
		t.Fatal(err)
	}
	return []credentialAct{
		{"an API key", func(s uuid.UUID) error {
			_, err := w.apiKeys.IssueInSession(ctx, w.tenant.String(), "key", ScopeRead, actor, s, nil, nil, nil)
			return err
		}},
		{"a connection", func(s uuid.UUID) error {
			_, err := w.conns.CreateInSession(ctx, w.tenant, actor, s, CreateMCPConnection{RequestID: uuid.NewString(), KeyPrefix: prefix, ClientName: "Claude",
				RedirectHost: "claude.ai", DeviceCount: 1, ReaderKID: "0123456789abcdef", ExpiresAt: time.Now().Add(24 * time.Hour)})
			return err
		}},
		{"a saved AI key", func(s uuid.UUID) error {
			_, err := NewAI(w.pool).AddKeychainItemInSession(ctx, w.tenant, actor, s, AIKeychainItem{ID: uuid.New(), Provider: "google", Label: "key",
				Suffix: "a1B2", Envelope: append([]byte("WKC1"), make([]byte, 60)...)})
			return err
		}},
		{"a service invitation", func(s uuid.UUID) error {
			_, _, err := w.users.NewMemberInvitationInSession(ctx, w.tenant, actor, s, RoleService, "")
			return err
		}},
		{"a person's invitation", func(s uuid.UUID) error {
			_, _, err := w.users.NewMemberInvitationInSession(ctx, w.tenant, actor, s, "member", "")
			return err
		}},
		{"a provisional invitation", func(s uuid.UUID) error {
			_, _, err := w.users.NewProvisionalServiceInvitationInSession(ctx, w.tenant, actor, s)
			return err
		}},
		{"a regenerated invitation", func(s uuid.UUID) error {
			_, _, err := w.users.RegenerateInvitation(ctx, w.tenant, actor, s, pending.ID, false)
			return err
		}},
	}
}

// session signs u in and is the session's id.
func (w *lossWorld) session(t *testing.T, u User) uuid.UUID {
	t.Helper()
	_, s, err := w.users.StartSession(context.Background(), u, "test")
	if err != nil {
		t.Fatal(err)
	}
	return s.ID
}

// TestCredentialNeedsItsSession: each act that makes a credential writes
// nothing with no session, or once its session has ended, expired, or is
// another person's or another workspace's; nor when it ends while the act
// waits for the workspace's row, as an apply ends it. It works while the
// session is live. The operator's paths pass none and work.
func TestCredentialNeedsItsSession(t *testing.T) {
	ctx := context.Background()
	w := newLossWorld(t)
	device := w.number(t, 1)
	w.holds(t, w.owner, device, 1, true)
	owner, err := w.users.Get(ctx, w.tenant, w.owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.InTenantTx(ctx, w.pool, w.elsewhere.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO workspace_memberships (tenant_id, user_id, role) VALUES ($1, $2, 'owner')`, w.elsewhere, w.owner)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	there := owner
	there.TenantID = w.elsewhere
	live, ended, expired := w.session(t, owner), w.session(t, owner), w.session(t, owner)
	if _, err := w.pool.Exec(ctx, `UPDATE sessions SET revoked_at = now() WHERE id = $1`, ended); err != nil {
		t.Fatal(err)
	}
	if _, err := w.pool.Exec(ctx, `UPDATE sessions SET created_at = now() - interval '2 days', expires_at = now() - interval '1 second' WHERE id = $1`, expired); err != nil {
		t.Fatal(err)
	}
	dead := map[string]uuid.UUID{"ended": ended, "expired": expired, "somebody else's": w.session(t, w.person(t, w.tenant, "admin")),
		"another workspace's": w.session(t, there), "unknown": uuid.New(), "that is none": uuid.Nil}
	written := func() [5]int {
		t.Helper()
		var n [5]int
		for i, table := range []string{"api_keys", "mcp_connections", "ai_keychain", "invites"} {
			n[i] = w.count(t, `SELECT count(*) FROM `+table)
		}
		n[4] = w.count(t, `SELECT count(*) FROM invites WHERE revoked_at IS NOT NULL`)
		return n
	}
	for _, act := range w.credentialActs(t, w.owner, device) {
		t.Run(act.name, func(t *testing.T) {
			ctx := context.Background()
			before := written()
			for name, session := range dead {
				if err := act.run(session); !errors.Is(err, ErrNoSession) {
					t.Errorf("a session %s: %v", name, err)
				}
			}
			// Live when the act starts, and ended by whoever holds the
			// workspace's row while the act waits for it.
			ending := w.session(t, owner)
			hold, err := w.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = hold.Rollback(ctx) }()
			if _, err := hold.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, w.tenant); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- act.run(ending) }()
			until(t, "the act to wait on the workspace", func() bool { return blocking(t, w.pool, hold.Conn().PgConn().PID()) })
			if _, err := hold.Exec(ctx, `UPDATE sessions SET revoked_at = now() WHERE id = $1`, ending); err != nil {
				t.Fatal(err)
			}
			if err := hold.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, ErrNoSession) {
				t.Errorf("a session ended under the workspace's row: %v", err)
			}
			if after := written(); after != before {
				t.Errorf("rows %v became %v", before, after)
			}
			if err := act.run(live); err != nil {
				t.Errorf("a live session: %v", err)
			}
		})
	}
	t.Run("the operator's paths", func(t *testing.T) {
		if _, err := w.apiKeys.IssueActingAs(ctx, w.tenant.String(), "operator", ScopeFull, nil, nil); err != nil {
			t.Error(err)
		}
		if _, _, err := w.users.NewMemberInvitation(ctx, w.tenant, w.owner, RoleService, ""); err != nil {
			t.Error(err)
		}
	})
}

// TestCredentialMeetsAccountLink: the link of an account to the provider
// holds the account's row and then ends its sessions. A credential made
// meanwhile has read its session and waits for that row, which its
// created_by refers to: it must hold nothing the link waits for, or the two
// deadlock.
func TestCredentialMeetsAccountLink(t *testing.T) {
	w := newLossWorld(t)
	device := w.number(t, 1)
	other := w.person(t, w.tenant, "member")
	for i := range w.credentialActs(t, w.reader(t, device).ID, device) {
		// A person links once, so each act has its own.
		person := w.reader(t, device)
		act := w.credentialActs(t, person.ID, device)[i]
		t.Run(act.name, func(t *testing.T) {
			ctx := context.Background()
			session := w.session(t, person)
			sub, key, wrap := uuid.New(), make([]byte, 32), make([]byte, wappie.PlatformWrapLen)
			wrap[0] = wappie.PlatformWrapHeader
			if _, _, err := NewPlatformPins(w.pool).InsertPin(ctx, sub.String(), "wappie:1", key); err != nil {
				t.Fatal(err)
			}
			ticket, err := w.users.CreatePlatformTicket(ctx, PlatformTicket{Kind: TicketNew, Sub: sub, ProductKeyID: "wappie:1", ProductKey: key, Email: person.Email})
			if err != nil {
				t.Fatal(err)
			}
			// Another link of the same sub, never committed, holds this one
			// between the account's row and its sessions.
			hold, err := w.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = hold.Rollback(ctx) }()
			if _, err := hold.Exec(ctx, `INSERT INTO platform_identities (sub, user_id, email, linked_from) VALUES ($1, $2, $3, 'legacy')`,
				sub, other.ID, other.Email); err != nil {
				t.Fatal(err)
			}
			linked := make(chan error, 1)
			go func() {
				_, _, err := w.users.LinkLegacy(ctx, LegacyLink{Ticket: ticket, Proof: LegacyProof{Email: person.Email, Secret: "test"}, Wrap: wrap})
				linked <- err
			}()
			var link int32
			until(t, "the link to wait on the other", func() bool {
				err := w.pool.QueryRow(ctx, `SELECT pid FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid))`, int32(hold.Conn().PgConn().PID())).Scan(&link)
				if err != nil && !errors.Is(err, pgx.ErrNoRows) {
					t.Fatal(err)
				}
				return err == nil
			})
			done := make(chan error, 1)
			go func() { done <- act.run(session) }()
			until(t, "the act to wait on the link", func() bool { return blocking(t, w.pool, uint32(link)) })
			if err := hold.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-linked; err != nil {
				t.Errorf("the link: %v", err)
			}
			if err := <-done; err != nil {
				t.Errorf("the act: %v", err)
			}
		})
	}
}

// reader is a new owner who holds device's key.
func (w *lossWorld) reader(t *testing.T, device uuid.UUID) User {
	t.Helper()
	u := w.person(t, w.tenant, "owner")
	w.holds(t, u.ID, device, 1, true)
	return u
}

// TestSignInMeetsSuspension: a sign-in that read an active account before a
// suspension committed leaves no live session, whichever comes first.
func TestSignInMeetsSuspension(t *testing.T) {
	ctx := context.Background()
	w := newLossWorld(t)
	person := w.person(t, w.tenant, "member")
	// They are in another workspace too, whose sign-in must read the same
	// account; and an account may sign in with no workspace at all.
	if err := pg.InTenantTx(ctx, w.pool, w.elsewhere.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO workspace_memberships (tenant_id, user_id, role) VALUES ($1, $2, 'member')`, w.elsewhere, person.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	in := func(tenant uuid.UUID) User { u := person; u.TenantID = tenant; return u }
	live := func() int {
		t.Helper()
		return w.count(t, `SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL`, person.ID)
	}
	status := func(tx pgx.Tx, status string) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, w.tenant.String()); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE users SET status = $2 WHERE id = $1`, person.ID, status)
		if err == nil && tag.RowsAffected() != 1 {
			err = errors.New("no such account")
		}
		return err
	}
	signIn := func(u User) chan error {
		done := make(chan error, 1)
		go func() {
			_, _, err := w.users.StartSession(ctx, u, "test")
			done <- err
		}()
		return done
	}

	for name, tenant := range map[string]uuid.UUID{"at home": w.tenant, "elsewhere": w.elsewhere} {
		t.Run("the suspension first, "+name, func(t *testing.T) {
			ctx := context.Background()
			if _, _, err := w.users.StartSession(ctx, in(tenant), "test"); err != nil {
				t.Fatalf("an active account: %v", err)
			}
			w.exec(t, `UPDATE sessions SET revoked_at = now() WHERE user_id = $1`, person.ID)
			// The workspace's row holds the sign-in after its first read.
			hold, err := w.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = hold.Rollback(ctx) }()
			if _, err := hold.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, tenant); err != nil {
				t.Fatal(err)
			}
			done := signIn(in(tenant))
			until(t, "the sign-in to wait on the workspace", func() bool { return blocking(t, w.pool, hold.Conn().PgConn().PID()) })
			if err := status(hold, "disabled"); err != nil {
				t.Fatal(err)
			}
			if err := hold.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, ErrNoSession) {
				t.Errorf("the sign-in: %v", err)
			}
			if n := live(); n != 0 {
				t.Errorf("%d live sessions", n)
			}
			w.exec(t, `UPDATE users SET status = 'active' WHERE id = $1`, person.ID)
		})
	}

	t.Run("the sign-in first", func(t *testing.T) {
		ctx := context.Background()
		_, source, err := w.users.StartSession(ctx, in(w.tenant), "test")
		if err != nil {
			t.Fatal(err)
		}
		// The source session's row holds the switch after its second read.
		hold, err := w.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = hold.Rollback(ctx) }()
		if _, err := hold.Exec(ctx, `SELECT 1 FROM sessions WHERE id = $1 FOR UPDATE`, source.ID); err != nil {
			t.Fatal(err)
		}
		switched := make(chan error, 1)
		go func() {
			_, _, err := w.users.StartWorkspaceSession(ctx, in(w.elsewhere), "test", source)
			switched <- err
		}()
		until(t, "the switch to wait on its source", func() bool { return blocking(t, w.pool, hold.Conn().PgConn().PID()) })
		// The suspension holds no lock the switch waits on: it takes the
		// account's row, which the switch has read, and then ends sessions.
		conn, err := w.pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
		suspended := make(chan error, 1)
		go func() {
			suspended <- pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
				if err := status(tx, "disabled"); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, person.ID)
				return err
			})
		}()
		until(t, "the suspension to wait on the switch", func() bool { return blocked(t, w.pool, conn.Conn().PgConn().PID()) })
		if err := hold.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(<-switched, <-suspended); err != nil {
			t.Fatal(err)
		}
		if n, all := live(), w.count(t, `SELECT count(*) FROM sessions WHERE user_id = $1 AND tenant_id = $2`, person.ID, w.elsewhere); n != 0 || all == 0 {
			t.Errorf("%d live sessions, %d in the other workspace", n, all)
		}
		w.exec(t, `UPDATE users SET status = 'active' WHERE id = $1`, person.ID)
	})

	t.Run("no workspace", func(t *testing.T) {
		if _, _, err := w.users.StartSession(ctx, in(uuid.Nil), "test"); err != nil {
			t.Errorf("an active account: %v", err)
		}
	})
}

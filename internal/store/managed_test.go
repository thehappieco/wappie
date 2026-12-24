package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/migrate"
	"whatserver2/internal/pg"
	"whatserver2/internal/pgtest"
	"whatserver2/internal/store"
)

// managedTeam is a team with an owner, a member and a pending invitation.
type managedTeam struct {
	id            uuid.UUID
	owner, member store.User
	code          string
	invite        uuid.UUID
}

func newManagedTeam(t *testing.T, pool *pgxpool.Pool, u *store.Users, tag string) managedTeam {
	t.Helper()
	ctx := context.Background()
	var out managedTeam
	if err := pool.QueryRow(ctx, `INSERT INTO tenants (name) VALUES ($1) RETURNING id`, tag).Scan(&out.id); err != nil {
		t.Fatal(err)
	}
	person := func(name, role string) store.User {
		p, err := u.Create(ctx, store.NewUser{TenantID: out.id, Email: name + "-" + tag + "@managed.test", Role: role, AuthKey: "proof",
			KDFSalt: make([]byte, 16), KDFParams: store.DefaultKDFParams(), PublicKey: make([]byte, 32), WrappedUSK: []byte("wrapped")})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	out.owner, out.member = person("owner", "owner"), person("member", "member")
	var err error
	var inv store.Invitation
	out.code, inv, err = u.NewMemberInvitation(ctx, out.id, out.owner.ID, "member", "")
	if err != nil {
		t.Fatal(err)
	}
	out.invite = inv.ID
	return out
}

// An act that waits for the workspace while the contract goes to enforce is
// refused once it gets it: it reads the mode under the workspace's lock,
// not before. So no act begun at observe commits after the switch's first
// pass over that workspace.
func TestManagedIsReadUnderTheWorkspacesLock(t *testing.T) {
	backends := &pgtest.Backends{}
	pool := pgtest.FreshWith(t, migrate.Run, backends.Configure)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	u, c := store.NewUsers(pool), store.NewContract(pool)
	if err := u.SetInviteEncryptionKey(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	named, other := newManagedTeam(t, pool, u, "named"), newManagedTeam(t, pool, u, "other")
	if _, err := pool.Exec(ctx, `INSERT INTO contract_workspaces (workspace_id, kind) VALUES ($1, 'team')`, named.id); err != nil {
		t.Fatal(err)
	}
	session, _, err := u.StartSession(ctx, other.owner, "test")
	if err != nil {
		t.Fatal(err)
	}
	live, err := u.Session(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetMode(ctx, store.ContractObserve); err != nil {
		t.Fatal(err)
	}
	for _, act := range []struct {
		name string
		team managedTeam
		run  func() error
	}{
		{"a role", named, func() error { return u.UpdateMember(ctx, named.id, named.owner.ID, named.member.ID, "admin", "active") }},
		{"a disable", named, func() error {
			return u.UpdateMember(ctx, named.id, named.owner.ID, named.member.ID, "member", "disabled")
		}},
		{"a removal", named, func() error { return u.RemoveMember(ctx, named.id, named.owner.ID, named.member.ID) }},
		{"a name", named, func() error {
			_, err := u.UpdateWorkspaceProfile(ctx, named.id, named.owner.ID, "Renamed", "")
			return err
		}},
		{"an invitation", other, func() error {
			_, _, err := u.NewMemberInvitation(ctx, other.id, other.owner.ID, "member", "")
			return err
		}},
		{"a reveal", other, func() error {
			_, err := u.RevealInvitation(ctx, other.id, other.owner.ID, other.invite)
			return err
		}},
		{"a regeneration", other, func() error {
			_, _, err := u.RegenerateInvitation(ctx, other.id, other.owner.ID, live.ID, other.invite, false)
			return err
		}},
		{"an acceptance", other, func() error {
			_, err := u.AcceptWorkspaceInvite(ctx, named.member, other.code)
			return err
		}},
	} {
		t.Run(act.name, func(t *testing.T) {
			done := make(chan error, 1)
			err := pg.InTx(ctx, pool, func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, act.team.id); err != nil {
					return err
				}
				go func() { done <- act.run() }()
				for {
					if waiting, err := backends.Waiting(ctx, pool); err != nil {
						return err
					} else if waiting {
						break
					}
				}
				enforceMode(t, pool) //nolint:contextcheck // a test helper, with a context of its own
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, store.ErrManagedElsewhere) {
				t.Fatalf("begun at observe, given the workspace at enforce: %v, want ErrManagedElsewhere", err)
			}
			if _, err := c.SetMode(ctx, store.ContractObserve); err != nil {
				t.Fatal(err)
			}
		})
	}
	// Nothing was written or spent: at observe every act still works.
	if err := u.UpdateMember(ctx, named.id, named.owner.ID, named.member.ID, "member", "active"); err != nil {
		t.Fatalf("the member as before: %v", err)
	}
	if code, err := u.RevealInvitation(ctx, other.id, other.owner.ID, other.invite); err != nil || code != other.code {
		t.Fatalf("the invitation as before: %v", err)
	}
	if _, err := u.AcceptWorkspaceInvite(ctx, named.member, other.code); err != nil {
		t.Fatalf("the code as before: %v", err)
	}
}

// The strand override decides again under the lock what its route decided
// before the step-up, for a person and for a service account.
func TestManagedStrandOverride(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	ctx := context.Background()
	u := store.NewUsers(pool)
	team := newManagedTeam(t, pool, u, "named")
	svc, err := u.CreateService(ctx, team.id, "erp", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	managed := func(want bool) {
		t.Helper()
		if got, err := u.MembersManaged(ctx, team.id); err != nil || got != want {
			t.Fatalf("managed %v %v, want %v", got, err, want)
		}
	}
	managed(false)
	enforceMode(t, pool)
	managed(false)
	if _, err := pool.Exec(ctx, `INSERT INTO contract_workspaces (workspace_id, kind) VALUES ($1, 'team')`, team.id); err != nil {
		t.Fatal(err)
	}
	managed(true)
	for name, run := range map[string]func() error{
		"a person's disable": func() error {
			return u.UpdateMemberStrandDeleted(ctx, team.id, team.owner.ID, team.member.ID, "member", "disabled")
		},
		"a person's removal": func() error { return u.RemoveMemberStrandDeleted(ctx, team.id, team.owner.ID, team.member.ID) },
		"a service's disable": func() error {
			return u.UpdateMemberStrandDeleted(ctx, team.id, team.owner.ID, svc.ID, store.RoleService, "disabled")
		},
		"a service's removal": func() error { return u.RemoveMemberStrandDeleted(ctx, team.id, team.owner.ID, svc.ID) },
	} {
		if err := run(); !errors.Is(err, store.ErrManagedElsewhere) {
			t.Errorf("%s with the override: %v, want ErrManagedElsewhere", name, err)
		}
	}
	if err := u.RemoveMember(ctx, team.id, team.owner.ID, svc.ID); err != nil {
		t.Fatalf("a service's plain removal: %v", err)
	}
}

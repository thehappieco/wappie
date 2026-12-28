package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/store"
)

// The address of a person who left a team goes 13 months after they last
// left it (the owner's decision of 2026-12-26): from then on nothing in the
// team names them, not even by the account they still have.

// Either side of the period, on the database's calendar.
const (
	insidePeriod  = `clock_timestamp() - interval '13 months' + interval '1 hour'`
	outsidePeriod = `clock_timestamp() - interval '13 months' - interval '1 minute'`
)

// leftAt says when user left the workspace.
func (w *delWorld) leftAt(t *testing.T, user uuid.UUID, when string) {
	t.Helper()
	w.execOne(t, `UPDATE workspace_member_history SET removed_at = `+when+` WHERE tenant_id = $1 AND user_id = $2`, w.tenant, user)
}

func (w *delWorld) remove(t *testing.T, user uuid.UUID) {
	t.Helper()
	if err := w.users.RemoveMember(context.Background(), w.tenant, w.owner, user); err != nil {
		t.Fatal(err)
	}
}

func (w *delWorld) emailOf(t *testing.T, user uuid.UUID) string {
	t.Helper()
	u, err := w.users.LoginIdentity(context.Background(), user)
	if err != nil {
		t.Fatal(err)
	}
	return u.Email
}

// comeBack invites user again, and they accept.
func (w *delWorld) comeBack(t *testing.T, user uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	u, err := w.users.LoginIdentity(ctx, user)
	if err != nil {
		t.Fatal(err)
	}
	invite, err := w.users.InviteMember(ctx, w.tenant, w.owner, "admin", u.Email)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.users.AcceptWorkspaceInvite(ctx, u, invite); err != nil {
		t.Fatal(err)
	}
}

func (w *delWorld) forget(t *testing.T, want int64) {
	t.Helper()
	c, err := store.DeletionHousekeeping(context.Background(), w.pool, w.tenant)
	if err != nil || c.FormerMembers != want {
		t.Fatalf("the housekeeping deleted %d addresses, want %d (%v)", c.FormerMembers, want, err)
	}
}

func (w *delWorld) listedKey(t *testing.T, name string) store.APIKeyInfo {
	t.Helper()
	listed, err := w.apiKeys.List(context.Background(), w.tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range listed {
		if k.Name == name {
			return k
		}
	}
	t.Fatalf("no key named %q in %+v", name, listed)
	return store.APIKeyInfo{}
}

func (w *delWorld) grantedBy(t *testing.T, device uuid.UUID) string {
	t.Helper()
	readers, err := w.keys.Readers(context.Background(), w.tenant, device)
	if err != nil || len(readers) != 1 {
		t.Fatalf("the readers: %+v %v", readers, err)
	}
	return readers[0].GrantedBy
}

func (w *delWorld) raisedBy(t *testing.T, device uuid.UUID) string {
	t.Helper()
	for _, n := range w.notices(t, w.owner) {
		if n.DeviceID == device {
			if n.RaisedByName == nil {
				return ""
			}
			return *n.RaisedByName
		}
	}
	t.Fatal("the owner has no notice about the number")
	return ""
}

// traces makes user, an admin, leave their name in each list that says who
// did something: a key, a grant they gave the owner and a pause the owner
// was told of.
func (w *delWorld) traces(t *testing.T, user uuid.UUID) (keyName string, device uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	device = w.number(t, "Vendas")
	w.reads(t, w.owner, device)
	w.execOne(t, `UPDATE device_key_grants SET granted_by = $3 WHERE device_id = $1 AND user_id = $2`, device, w.owner, user)
	keyName = "key-" + uuid.NewString()[:6]
	if _, err := w.apiKeys.IssueActingAs(ctx, w.tenant.String(), keyName, store.ScopeRead, &user, nil); err != nil {
		t.Fatal(err)
	}
	w.pause(t, device, store.PauseActor{User: user})
	return keyName, device
}

func (w *delWorld) wantNamed(t *testing.T, step, key string, device uuid.UUID, name string, former bool) {
	t.Helper()
	k := w.listedKey(t, key)
	if k.CreatedBy != name || k.CreatedByFormer != former {
		t.Fatalf("%s: the key's creator is %q, former %v; want %q, %v", step, k.CreatedBy, k.CreatedByFormer, name, former)
	}
	if by := w.grantedBy(t, device); by != name {
		t.Fatalf("%s: the grant is by %q, want %q", step, by, name)
	}
	if by := w.raisedBy(t, device); by != name {
		t.Fatalf("%s: the notice is by %q, want %q", step, by, name)
	}
}

// The person's home is the team (an account made there), so the workspace
// can still see their account: their current address must not come back in
// the place of the one deleted, nor replace the one kept.
func TestFormerMemberIsForgottenAfter13Months(t *testing.T) {
	w := newDelWorld(t)
	ctx := context.Background()
	ana := w.person(t, "ana", "admin")
	address := w.emailOf(t, ana)
	key, device := w.traces(t, ana)
	w.wantNamed(t, "a member", key, device, address, false)

	w.remove(t, ana)
	if w.count(t, `SELECT count(*) FROM users WHERE id = $1`, ana) != 1 {
		t.Fatal("the workspace no longer sees the account whose home it is: this test proves nothing")
	}
	// The history's address, told apart from the account's.
	w.execOne(t, `UPDATE workspace_member_history SET email = 'kept@acme.test' WHERE tenant_id = $1 AND user_id = $2`, w.tenant, ana)
	w.wantNamed(t, "just left", key, device, "kept@acme.test", true)

	// Another workspace's history is its own housekeeping's.
	other := uuid.MustParse(newTenant(t, w.pool, "other"))
	inTenantTx(ctx, t, w.pool, other, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO workspace_member_history (tenant_id, user_id, email, removed_at) VALUES ($1, $2, 'other@acme.test', `+outsidePeriod+`)`, other, ana)
		return err
	})

	w.leftAt(t, ana, insidePeriod)
	w.forget(t, 0)
	w.wantNamed(t, "13 months less an hour", key, device, "kept@acme.test", true)

	w.leftAt(t, ana, outsidePeriod)
	w.forget(t, 1)
	w.wantNamed(t, "13 months", key, device, "", true)

	var left int
	inTenantTx(ctx, t, w.pool, other, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM workspace_member_history`).Scan(&left)
	})
	if left != 1 {
		t.Fatalf("the other workspace keeps %d addresses, want 1", left)
	}
}

// A person who is a member again is shown as the member they are, before
// and after the old address goes; one who leaves again counts from then.
func TestReturnedMemberKeepsTheirName(t *testing.T) {
	w := newDelWorld(t)
	ana := w.person(t, "ana", "admin")
	address := w.emailOf(t, ana)
	key, device := w.traces(t, ana)
	w.remove(t, ana)
	w.execOne(t, `UPDATE workspace_member_history SET email = 'old@acme.test' WHERE tenant_id = $1 AND user_id = $2`, w.tenant, ana)
	w.comeBack(t, ana)
	w.wantNamed(t, "a member again", key, device, address, false)
	w.leftAt(t, ana, outsidePeriod)

	// Leaving again, before the old row went: the 13 months start over.
	w.remove(t, ana)
	w.forget(t, 0)
	w.wantNamed(t, "left again", key, device, address, true)

	// Back once more, and the old address goes while they are a member.
	w.comeBack(t, ana)
	w.leftAt(t, ana, outsidePeriod)
	w.forget(t, 1)
	w.wantNamed(t, "a member, the old address gone", key, device, address, false)

	// A disabled member is still in the member directory.
	if err := w.users.UpdateMember(context.Background(), w.tenant, w.owner, ana, "admin", "disabled"); err != nil {
		t.Fatal(err)
	}
	w.wantNamed(t, "disabled", key, device, address, false)
}

// A service account's address is the name an administrator gave it, not a
// person's: a key that acted as one goes on saying which. A key from the
// command line has no creator, former or not.
func TestRemovedServiceAccountKeepsItsName(t *testing.T) {
	w := newDelWorld(t)
	ctx := context.Background()
	service, err := w.users.CreateService(ctx, w.tenant, "erp", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.apiKeys.IssueActingAs(ctx, w.tenant.String(), "erp key", store.ScopeRead, nil, &service.ID); err != nil {
		t.Fatal(err)
	}
	w.remove(t, service.ID)
	want := func(step string) {
		t.Helper()
		if k := w.listedKey(t, "erp key"); k.ActsAs != "erp" || k.CreatedBy != "" || k.CreatedByFormer {
			t.Fatalf("%s: the key = %+v", step, k)
		}
	}
	want("removed")
	w.leftAt(t, service.ID, outsidePeriod)
	w.forget(t, 1)
	want("13 months on")
}

// An assistant's row says who connected it by the same rule.
func TestFormerMembersAssistantConnection(t *testing.T) {
	f := newMCPFixture(t)
	ctx := context.Background()
	admin, _ := transferOwner(t, f.archive, "admin")
	f.ownerReads(ctx, t, admin, f.device)
	in := time.Now().Add(20 * time.Minute)
	key, err := f.keys.IssueActingAsForDevices(ctx, f.tenant.String(), "MCP", store.ScopeRead, &admin, nil, []uuid.UUID{f.device}, &in)
	if err != nil {
		t.Fatal(err)
	}
	prefix, _, _ := strings.Cut(key, ".")
	if _, err := f.conns.Create(ctx, f.tenant, admin, consent(prefix)); err != nil {
		t.Fatal(err)
	}
	w := &delWorld{pool: f.pool, tenant: f.tenant, users: f.users, owner: f.owner}
	address := w.emailOf(t, admin)
	want := func(step, email string) {
		t.Helper()
		listed, err := f.conns.List(ctx, f.tenant)
		if err != nil || len(listed) != 1 || listed[0].CreatedByEmail != email {
			t.Fatalf("%s: %+v %v, want %q", step, listed, err, email)
		}
	}
	want("a member", address)
	w.remove(t, admin)
	want("just left", address)
	w.leftAt(t, admin, insidePeriod)
	w.forget(t, 0)
	want("13 months less an hour", address)
	w.leftAt(t, admin, outsidePeriod)
	w.forget(t, 1)
	want("13 months", "")
}

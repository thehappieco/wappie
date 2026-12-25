package store_test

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
	kc "github.com/thehappieco/kit/contract"
	"go.mau.fi/whatsmeow/types"

	"whatserver2/internal/store"
	"whatserver2/internal/wa"
)

// A removal the documents ask for against what else runs on the workspace.
// Each case puts the two in one order: a third transaction holds the
// workspace's row, the first queues for it, then the others behind it, and
// it lets go.

// inOrder runs first and then each of the others, all of them waiting for
// workspace's row together, and returns their errors in that order.
func inOrder(t *testing.T, pool *pgxpool.Pool, workspace uuid.UUID, first func() error, then ...func() error) []error {
	t.Helper()
	return inOrderBehind(t, pool, uuid.Nil, `SELECT pg_backend_pid() FROM tenants WHERE id = $1 FOR UPDATE`, workspace, first, then...)
}

// inOrderBehind is inOrder behind the row that the query locks for id, read
// in workspace's scope.
func inOrderBehind(t *testing.T, pool *pgxpool.Pool, workspace uuid.UUID, query string, id uuid.UUID, first func() error, then ...func() error) []error {
	t.Helper()
	ctx := context.Background()
	store.SetApplyLockTimeoutsForTest(t, 8*time.Second, 8*time.Second)
	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback(ctx) //nolint:errcheck // let go below
	var pid int
	if _, err := holder.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, workspace.String()); err != nil {
		t.Fatal(err)
	}
	if err := holder.QueryRow(ctx, query, id).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	type ended struct {
		i   int
		err error
	}
	done := make(chan ended, 1+len(then))
	for i, call := range append([]func() error{first}, then...) {
		go func() { done <- ended{i, call()} }()
		waitBlockedOn(t, pool, pid, i+1)
	}
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	errs := make([]error, 1+len(then))
	for range errs {
		e := <-done
		errs[e.i] = e.err
	}
	return errs
}

func (w *applyWorld) applying(p applyPerson) func() error {
	return func() error {
		_, err := w.c.ApplyAccount(context.Background(), p.sub)
		return err
	}
}

// An owner's move of their team's number against their removal: whichever
// is first is whole. A removed owner moves nothing, and a number that left
// leaves no key in the hold.
func TestLossRacesMove(t *testing.T) {
	for _, moveFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("move first %v", moveFirst), func(t *testing.T) {
			w := newApplyWorld(t)
			ctx := context.Background()
			devices := store.NewDevices(w.pool)
			p := w.person(t)
			team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
			device := w.number(t, team)
			w.reads(t, team, device, p.user)
			if err := devices.SetPaused(ctx, team.String(), device.String(), true); err != nil {
				t.Fatal(err)
			}
			w.put(t, p, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
			w.put(t, p, docSpec{})
			move := func() error { _, err := devices.TransferPersonal(ctx, team, p.user, device, p.personal); return err }
			held := func() (n int) {
				if holds, err := w.c.Holds(context.Background(), true); err != nil || len(holds) != 1 || !holds[0].LastOwner {
					t.Fatalf("the holds: %+v %v", holds, err)
				}
				return w.count(t, team, `SELECT count(*) FROM contract_held_grants WHERE device_id = $1`, device)
			}
			if moveFirst {
				errs := inOrder(t, w.pool, team, move, w.applying(p))
				if errs[0] != nil || errs[1] != nil {
					t.Fatalf("the move %v, the apply %v", errs[0], errs[1])
				}
				if n := held(); n != 0 {
					t.Fatal("a held key was left behind")
				}
				if n := w.count(t, p.personal, `SELECT count(*) FROM devices WHERE id = $1`, device); n != 1 {
					t.Fatal("the number did not move")
				}
				return
			}
			errs := inOrder(t, w.pool, team, w.applying(p), move)
			if errs[0] != nil || errs[1] == nil {
				t.Fatalf("the apply %v, a removed owner's move %v", errs[0], errs[1])
			}
			if n := held(); n != 1 {
				t.Fatal("the key is not held")
			}
			if n := w.count(t, team, `SELECT count(*) FROM devices WHERE id = $1`, device); n != 1 {
				t.Fatal("a removed owner moved the number")
			}
		})
	}
}

// A move that runs holds its two workspaces' rows for as long as it takes.
// The loss waits for the next pass there, and the account's other team
// does not: neither when the move is seen before a lock is asked for, nor
// when it starts while the apply waits for the row.
func TestLossWaitsForARunningMove(t *testing.T) {
	for _, c := range []struct {
		name string
		late bool
		// role is the document's in the team, "" for a removal.
		role string
	}{{"running", false, ""}, {"starts late", true, ""}, {"starts late, another role", true, "admin"}} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			w := newApplyWorld(t)
			devices := store.NewDevices(w.pool)
			owner, p := w.person(t), w.person(t)
			team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
			other := w.team(t, "Suporte", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
			device := w.number(t, team)
			w.reads(t, team, device, p.user)
			w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}, {id: other, role: "owner"}}})
			spec := docSpec{}
			if c.role != "" {
				spec.teams = []docTeam{{id: team, role: c.role}}
			}
			d := w.put(t, p, spec)
			var out store.ApplyResult
			apply := func() error {
				var err error
				out, err = w.c.ApplyAccount(ctx, p.sub)
				return err
			}
			var release func()
			var err error
			if c.late {
				store.SetApplyLockTimeoutsForTest(t, 10*time.Second, 10*time.Second)
				pid, letGo := w.lockRow(t, "tenants", "id", team)
				done := make(chan error, 1)
				go func() { done <- apply() }()
				waitBlockedOn(t, w.pool, pid, 1)
				if release, err = devices.HoldMove(ctx, team, device); err != nil {
					t.Fatal(err)
				}
				letGo()
				err = <-done
			} else {
				if release, err = devices.HoldMove(ctx, team, device); err != nil {
					t.Fatal(err)
				}
				// The rows are held to the end: an apply that asks for the
				// team's gives up on it and says busy.
				w.lockRow(t, "tenants", "id", team, owner.personal)
				err = apply()
			}
			defer release()
			if err != nil || out.Held != store.HeldWorkspaceMoving || out.Counts.Lost != 1 {
				t.Fatalf("the apply: %v held %q, %v", kinds(out), out.Held, err)
			}
			if role, _ := w.membership(t, team, p.user); role != "member" {
				t.Fatalf("the moving team: %q", role)
			}
			if role, _ := w.membership(t, other, p.user); role != "" {
				t.Fatalf("the other team waited: %q", role)
			}
			if v, held := w.markers(t, p.sub); v == nil || *v != d.Version || held == nil || *held != store.HeldWorkspaceMoving {
				t.Fatalf("the markers: %v %v", v, held)
			}
			if !c.late {
				return
			}
			release()
			if subs, _, err := w.c.PendingApply(ctx, 10); err != nil || !slices.Contains(subs, p.sub) {
				t.Fatalf("what waits is not pending: %v %v", subs, err)
			}
			if r := w.apply(t, p); r.Held != "" || !r.Changed() {
				t.Fatalf("after the move: %v held %q", kinds(r), r.Held)
			}
			if role, _ := w.membership(t, team, p.user); role != c.role {
				t.Fatalf("after the move: %q", role)
			}
		})
	}
}

// A workspace whose row another transaction keeps, with no move, is left
// as busy; the rest applies, and the next pass finishes it.
func TestApplyLeavesABusyWorkspace(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "admin", ""})
	other := w.team(t, "Suporte", applyMember{owner.user, "owner", ""}, applyMember{p.user, "admin", ""})
	joined := w.team(t, "Norte", applyMember{owner.user, "owner", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}, {id: other, role: "owner"}, {id: joined, role: "owner"}}})
	d := w.put(t, p, docSpec{teams: []docTeam{{id: team, role: "member"}, {id: joined, role: "member"}}})
	_, release := w.lockRow(t, "tenants", "id", team)
	r, err := w.c.ApplyAccount(ctx, p.sub)
	if err != nil || r.Held != store.HeldWorkspaceBusy || r.Counts.Added != 1 || r.Counts.Lost != 1 || r.Counts.Roles != 0 ||
		heldParts(r)[store.HeldWorkspaceBusy] != team {
		t.Fatalf("the apply: %v held %q, %v", kinds(r), r.Held, err)
	}
	if v, held := w.markers(t, p.sub); v == nil || *v != d.Version || held == nil || *held != store.HeldWorkspaceBusy {
		t.Fatalf("the markers: %v %v", v, held)
	}
	if role, _ := w.membership(t, team, p.user); role != "admin" {
		t.Fatalf("the busy team: %q", role)
	}
	if _, err := w.c.ApplyWorkspace(ctx, team); !errors.Is(err, store.ErrApplyBusy) {
		t.Fatalf("the busy workspace's own apply: %v", err)
	}
	release()
	if r := w.apply(t, p); r.Held != "" || r.Counts.Roles != 1 {
		t.Fatalf("the next pass: %v held %q", kinds(r), r.Held)
	}
	if _, held := w.markers(t, p.sub); held != nil {
		t.Fatalf("still held: %s", *held)
	}
}

// The short wait is a workspace's alone: after it, the apply waits for the
// person's row as long as for any other lock.
func TestApplyWaitsForThePerson(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	w.put(t, p, docSpec{})
	store.SetApplyLockTimeoutsForTest(t, 50*time.Millisecond, 20*time.Second)
	holder, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback(ctx) //nolint:errcheck // let go below
	var pid int
	if _, err := holder.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, p.personal.String()); err != nil {
		t.Fatal(err)
	}
	if err := holder.QueryRow(ctx, `SELECT pg_backend_pid() FROM users WHERE id = $1 FOR UPDATE`, p.user).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.applying(p)() }()
	deadline := time.Now().Add(20 * time.Second)
	for waited := false; !waited; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the apply never waited for the person past a workspace's limit")
		}
		if err := w.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid))
			AND query_start < clock_timestamp() - interval '300 milliseconds')`, pid).Scan(&waited); err != nil {
			t.Fatal(err)
		}
	}
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("the apply: %v", err)
	}
	if role, _ := w.membership(t, team, p.user); role != "" {
		t.Fatalf("still in as %s", role)
	}
}

// minting is every way a session of p's in team makes a credential, by
// name in order.
func (w *applyWorld) minting(t *testing.T, team uuid.UUID, p applyPerson) (names []string, calls []func() error) {
	t.Helper()
	ctx := context.Background()
	users, keys := store.NewUsers(w.pool), store.NewAPIKeys(w.pool)
	_, session, err := users.StartSession(ctx, store.User{ID: p.user, TenantID: team}, "test")
	if err != nil {
		t.Fatal(err)
	}
	device, until := w.number(t, team), time.Now().Add(10*time.Minute)
	w.reads(t, team, device, p.user)
	issue := func() (string, error) {
		return keys.IssueInSession(ctx, team.String(), "key", store.ScopeRead, p.user, session.ID, nil, []uuid.UUID{device}, &until)
	}
	secret, err := issue()
	if err != nil {
		t.Fatal(err)
	}
	add := func(name string, call func() error) { names, calls = append(names, name), append(calls, call) }
	add("an API key", func() error { _, err := issue(); return err })
	add("a connection", func() error {
		_, err := store.NewMCPConnections(w.pool).CreateInSession(ctx, team, p.user, session.ID, store.CreateMCPConnection{
			RequestID: uuid.NewString(), KeyPrefix: strings.Split(secret, ".")[0], ClientName: "Claude", RedirectHost: "claude.ai", DeviceCount: 1,
			ReaderKID: "0123456789abcdef", ExpiresAt: time.Now().Add(24 * time.Hour)})
		return err
	})
	add("a saved AI key", func() error {
		_, err := store.NewAI(w.pool).AddKeychainItemInSession(ctx, team, p.user, session.ID, store.AIKeychainItem{ID: uuid.New(),
			Provider: "google", Label: "key", Suffix: "a1B2", Envelope: append([]byte("WKC1"), make([]byte, 60)...)})
		return err
	})
	add("a service invitation", func() error {
		_, _, err := users.NewMemberInvitationInSession(ctx, team, p.user, session.ID, store.RoleService, "")
		return err
	})
	return names, calls
}

// minted counts what of minting still works in team.
func (w *applyWorld) minted(t *testing.T, team uuid.UUID) (keys, connections, keychain, invites int) {
	t.Helper()
	w.in(t, team, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM api_keys WHERE tenant_id = $1 AND revoked_at IS NULL),
			(SELECT count(*) FROM mcp_connections WHERE tenant_id = $1 AND status <> 'revoked'), (SELECT count(*) FROM ai_keychain WHERE deleted_at IS NULL),
			(SELECT count(*) FROM invites WHERE tenant_id = $1 AND revoked_at IS NULL AND completed_at IS NULL)`, team).
			Scan(&keys, &connections, &keychain, &invites)
	})
	return keys, connections, keychain, invites
}

// What a session makes while its person's removal, recovery or suspension
// is applied: the act waits for the workspace and finds its session ended,
// or is first and what it made ends with the rest. A suspension, a lifted
// disable and a held removal leave the saved AI keys, which only their
// person uses.
func TestLossRacesMinting(t *testing.T) {
	for _, c := range []struct {
		name string
		spec func(at *time.Time, team docTeam) docSpec
		// items: the saved AI keys end too.
		items bool
	}{
		{"a removal", func(*time.Time, docTeam) docSpec { return docSpec{} }, true},
		{"a held removal", func(*time.Time, docTeam) docSpec { return docSpec{} }, false},
		{"a recovery", func(at *time.Time, team docTeam) docSpec {
			return docSpec{creds: at, sessions: at, teams: []docTeam{team}}
		}, true},
		{"a suspension", func(at *time.Time, team docTeam) docSpec {
			return docSpec{status: "disabled", disabled: at, teams: []docTeam{team}}
		}, false},
		{"a disable lifted", func(at *time.Time, team docTeam) docSpec { return docSpec{disabled: at, teams: []docTeam{team}} }, false},
	} {
		for _, actsFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, acts first %v", c.name, actsFirst), func(t *testing.T) {
				w := newApplyWorld(t)
				owner, p := w.person(t), w.person(t)
				team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "admin", ""})
				w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
				names, calls := w.minting(t, team, p)
				if c.name == "a removal" {
					// Another reader, so nothing holds it.
					var device uuid.UUID
					w.in(t, team, func(tx pgx.Tx) error {
						return tx.QueryRow(context.Background(), `SELECT id FROM devices WHERE tenant_id = $1`, team).Scan(&device)
					})
					w.reads(t, team, device, owner.user)
				}
				at := w.at(t, "0 seconds")
				w.put(t, p, c.spec(&at, docTeam{id: team, role: "admin"}))
				var errs []error
				if actsFirst {
					errs = inOrder(t, w.pool, team, calls[0], append(calls[1:], w.applying(p))...)
					errs = append(errs[len(errs)-1:], errs[:len(errs)-1]...)
				} else {
					errs = inOrder(t, w.pool, team, w.applying(p), calls...)
				}
				if errs[0] != nil {
					t.Fatal(errs[0])
				}
				for i, err := range errs[1:] {
					if actsFirst && err != nil || !actsFirst && !errors.Is(err, store.ErrNoSession) && !errors.Is(err, store.ErrMembershipForbidden) {
						t.Errorf("%s: %v", names[i], err)
					}
				}
				keys, conns, items, invites := w.minted(t, team)
				want := 0
				if actsFirst && !c.items {
					want = 1
				}
				if keys != 0 || conns != 0 || invites != 0 || items != want {
					t.Fatalf("left: %d keys, %d connections, %d saved AI keys (want %d), %d invitations", keys, conns, items, want, invites)
				}
			})
		}
	}
}

// A workspace the apply could not have: the person's sessions and keys end
// there all the same, and an act that saw its session alive just before is
// ended by the next pass, which adds to the same notice.
func TestRecoveryInABusyWorkspace(t *testing.T) {
	for _, how := range []string{"busy", "moving"} {
		t.Run(how, func(t *testing.T) {
			w := newApplyWorld(t)
			ctx := context.Background()
			p := w.person(t)
			team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
			before := w.at(t, "-2 hours")
			s, k := w.session(t, p.user, team, before, uuid.Nil), w.key(t, team, p.user, uuid.Nil, before)
			conn, svc, device := w.connection(t, team, p.user, before), w.service(t, team, p.user, before), w.number(t, team)
			w.keychain(t, team, p.user, before)
			at := w.at(t, "-1 hour")
			w.put(t, p, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
			w.apply(t, p)
			w.put(t, p, docSpec{creds: &at, sessions: &at, teams: []docTeam{{id: team, role: "owner"}}})
			// The act: it has the workspace's row, and its session was alive.
			act, err := w.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer act.Rollback(ctx) //nolint:errcheck // committed below
			if _, err := act.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR SHARE`, team); err != nil {
				t.Fatal(err)
			}
			held, release := store.HeldWorkspaceBusy, func() {}
			if how == "moving" {
				held = store.HeldWorkspaceMoving
				if release, err = store.NewDevices(w.pool).HoldMove(ctx, team, device); err != nil {
					t.Fatal(err)
				}
				defer release()
			}
			r := w.apply(t, p)
			if r.Held != held || !w.revoked(t, "sessions", s) || !w.revoked(t, "api_keys", k) || !w.revoked(t, "api_keys", w.connectionKey(t, conn)) {
				t.Fatalf("the first pass: %v held %q", kinds(r), r.Held)
			}
			if w.revoked(t, "mcp_connections", conn) || r.Counts.Connections != 0 {
				t.Fatal("a connection ended without its workspace")
			}
			if n := w.notices(t, p); len(n) != 1 || n[0].Counts != (store.RecoveryCounts{Sessions: 1, APIKeys: 1}) {
				t.Fatalf("the notice: %+v", n)
			}
			if d := w.wouldStop(t, p); d == nil {
				t.Fatal("what waits is no difference")
			}
			// The next pass waits for the act again.
			if r := w.apply(t, p); r.Held != held {
				t.Fatalf("the second pass: %v held %q", kinds(r), r.Held)
			}
			var late uuid.UUID
			if err := act.QueryRow(ctx, `INSERT INTO api_keys (tenant_id, prefix, key_hash, created_by) VALUES ($1, $2, 'x', $3) RETURNING id`,
				team, uuid.NewString()[:8], p.user).Scan(&late); err != nil {
				t.Fatal(err)
			}
			if err := act.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			release()
			if subs, _, err := w.c.PendingApply(ctx, 10); err != nil || !slices.Contains(subs, p.sub) {
				t.Fatalf("what waits is not pending: %v %v", subs, err)
			}
			if r := w.apply(t, p); r.Held != "" || r.Counts.Connections != 1 {
				t.Fatalf("the last pass: %v held %q", kinds(r), r.Held)
			}
			if role, _ := w.membership(t, team, svc); role != "" || !w.revoked(t, "api_keys", late) || !w.revoked(t, "mcp_connections", conn) {
				t.Fatal("something outlived the last pass")
			}
			want := store.RecoveryCounts{Sessions: 1, APIKeys: 2, Assistants: 1, AIProviderKeys: 1, ServiceAccounts: 1}
			if n := w.notices(t, p); len(n) != 1 || n[0].Counts != want || n[0].Version != 2 {
				t.Fatalf("the notice after: %+v", n)
			}
			if r := w.apply(t, p); len(r.Actions) != 0 {
				t.Fatalf("a pass more: %v", kinds(r))
			}
		})
	}
}

// The person's own move, which really runs: it has written their API keys
// there and keeps those rows, and at its end their own row, to its commit.
// A suspension or a recovery takes the rest at once, and the keys with the
// pass after the move.
func TestApplyWhileTheirMoveRuns(t *testing.T) {
	for _, c := range []struct {
		name            string
		assistant, late bool
		recovery        bool
	}{
		{name: "a suspension, a restricted key"},
		{name: "a suspension, an assistant", assistant: true},
		{name: "a suspension, the move's end", late: true},
		{name: "a recovery, a restricted key", recovery: true},
		{name: "a recovery, an assistant", assistant: true, recovery: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			w := newApplyWorld(t)
			devices := store.NewDevices(w.pool)
			p := w.person(t)
			team, other := w.team(t, "Vendas", applyMember{p.user, "owner", ""}), w.team(t, "Suporte", applyMember{p.user, "owner", ""})
			device, before := w.number(t, team), w.at(t, "-2 hours")
			w.reads(t, team, device, p.user)
			if err := devices.SetPaused(ctx, team.String(), device.String(), true); err != nil {
				t.Fatal(err)
			}
			s := w.session(t, p.user, team, before, uuid.Nil)
			free, elsewhere := w.key(t, team, p.user, uuid.Nil, before), w.key(t, other, p.user, uuid.Nil, before)
			var busy uuid.UUID
			if c.assistant {
				busy = w.connectionKey(t, w.connection(t, team, p.user, before))
			} else {
				busy = w.key(t, team, p.user, uuid.Nil, before)
			}
			w.exec(t, `INSERT INTO api_key_devices (api_key_id, device_id) VALUES ($1, $2)`, busy, device)
			teams, at := []docTeam{{id: team, role: "owner"}, {id: other, role: "owner"}}, w.at(t, "-1 hour")
			w.put(t, p, docSpec{teams: teams})
			w.apply(t, p)
			spec := docSpec{status: "disabled", disabled: &at, teams: teams}
			if c.recovery {
				spec = docSpec{creds: &at, sessions: &at, teams: teams}
			}
			w.put(t, p, spec)

			release, err := devices.HoldMove(ctx, team, device)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			// What stops the move once it has written: its number's grant or,
			// at its end, a trigger of this test's.
			stop, err := w.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer stop.Rollback(ctx) //nolint:errcheck // let go below
			if c.late {
				w.exec(t, `CREATE FUNCTION wait_at_the_end() RETURNS trigger LANGUAGE plpgsql AS $$
					BEGIN PERFORM pg_advisory_xact_lock(570057, hashtext(current_schema())); RETURN NEW; END $$`)
				w.exec(t, `CREATE TRIGGER wait_at_the_end AFTER INSERT ON device_transfers FOR EACH ROW EXECUTE FUNCTION wait_at_the_end()`)
			}
			var pid int
			if _, err := stop.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, team.String()); err != nil {
				t.Fatal(err)
			}
			hold := `SELECT pg_backend_pid() FROM device_key_grants WHERE device_id = $1 FOR SHARE`
			if c.late {
				hold = `SELECT pg_backend_pid() FROM (SELECT $1::uuid, pg_advisory_xact_lock(570057, hashtext(current_schema()))) q`
			}
			if err := stop.QueryRow(ctx, hold, device).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			moved := make(chan error, 1)
			go func() { _, err := devices.TransferPersonal(ctx, team, p.user, device, p.personal); moved <- err }()
			waitBlockedOn(t, w.pool, pid, 1)

			status, last := "disabled", int64(1)
			if c.recovery {
				status = "active"
			}
			for i := range 2 {
				r, err := w.c.ApplyAccount(ctx, p.sub)
				if err != nil || r.Held != store.HeldWorkspaceMoving {
					t.Fatalf("pass %d: %v held %q, %v", i, kinds(r), r.Held, err)
				}
				if got, _ := w.account(t, p); got != status || !w.revoked(t, "sessions", s) || !w.revoked(t, "api_keys", elsewhere) || !w.revoked(t, "api_keys", free) {
					t.Fatalf("pass %d: the account is %s, or something of theirs waits for the move", i, got)
				}
				if w.revoked(t, "api_keys", busy) {
					t.Fatalf("pass %d: the move does not hold the key", i)
				}
				if want := map[int]int64{0: 2, 1: 0}[i]; r.Counts.Keys != want {
					t.Fatalf("pass %d: %d keys ended, want %d", i, r.Counts.Keys, want)
				}
			}
			if c.recovery {
				if n := w.notices(t, p); len(n) != 1 || n[0].Counts != (store.RecoveryCounts{Sessions: 1, APIKeys: 2}) {
					t.Fatalf("the notice: %+v", n)
				}
			}
			if err := stop.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-moved; err != nil {
				t.Fatalf("the move: %v", err)
			}
			release()
			if subs, _, err := w.c.PendingApply(ctx, 10); err != nil || !slices.Contains(subs, p.sub) {
				t.Fatalf("what waits is not pending: %v %v", subs, err)
			}
			if c.assistant {
				last = 0 // the move ended it
			}
			if r := w.apply(t, p); r.Held != "" || r.Counts.Keys != last || !w.revoked(t, "api_keys", busy) {
				t.Fatalf("after the move: %v held %q", kinds(r), r.Held)
			}
			if r := w.apply(t, p); len(r.Actions) != 0 {
				t.Fatalf("a pass more: %v", kinds(r))
			}
		})
	}
}

// The same with nothing in the workspace but the session: the apply does
// not call the recovery done while an act may still be making something,
// with a session from before it or one whose sign-in it overtook.
func TestRecoveryWaitsForAnActItCannotSee(t *testing.T) {
	for _, overtaken := range []bool{false, true} {
		t.Run(fmt.Sprintf("overtaken %v", overtaken), func(t *testing.T) { recoveryWaitsForAnAct(t, overtaken) })
	}
}

func recoveryWaitsForAnAct(t *testing.T, overtaken bool) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
	began := w.at(t, "-2 hours")
	if overtaken {
		began = w.at(t, "-30 minutes")
	}
	s := w.session(t, p.user, team, began, uuid.Nil)
	if overtaken {
		w.exec(t, `UPDATE sessions SET verified_at = $2 WHERE id = $1`, s, w.at(t, "-2 hours"))
	}
	at := w.at(t, "-1 hour")
	w.put(t, p, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	w.apply(t, p)
	w.put(t, p, docSpec{creds: &at, sessions: &at, teams: []docTeam{{id: team, role: "owner"}}})
	act, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer act.Rollback(ctx) //nolint:errcheck // committed below
	var made uuid.UUID
	if _, err := act.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR SHARE`, team); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if r := w.apply(t, p); r.Held != store.HeldWorkspaceBusy || !w.revoked(t, "sessions", s) {
			t.Fatalf("with the act running: %v held %q", kinds(r), r.Held)
		}
	}
	if err := act.QueryRow(ctx, `INSERT INTO api_keys (tenant_id, prefix, key_hash, created_by) VALUES ($1, $2, 'x', $3) RETURNING id`,
		team, uuid.NewString()[:8], p.user).Scan(&made); err != nil {
		t.Fatal(err)
	}
	if err := act.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if r := w.apply(t, p); r.Held != "" || !w.revoked(t, "api_keys", made) {
		t.Fatalf("after the act: %v held %q", kinds(r), r.Held)
	}
}

// A sign-in against the suspension: behind it, it is refused; before it,
// its session ends with the rest.
func TestSuspensionRacesSignIn(t *testing.T) {
	for _, signInFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("sign-in first %v", signInFirst), func(t *testing.T) {
			w := newApplyWorld(t)
			ctx := context.Background()
			users := store.NewUsers(w.pool)
			p := w.person(t)
			at := w.at(t, "0 seconds")
			w.put(t, p, docSpec{status: "disabled", disabled: &at})
			signIn := func() error {
				_, _, err := users.StartPlatformSession(ctx, store.User{ID: p.user, TenantID: p.personal}, "test", time.Now(), time.Now())
				return err
			}
			first, second := w.applying(p), signIn
			if signInFirst {
				first, second = second, first
			}
			errs := inOrderBehind(t, w.pool, p.personal, `SELECT pg_backend_pid() FROM users WHERE id = $1 FOR UPDATE`, p.user, first, second)
			if errs[0] != nil || !signInFirst && !errors.Is(errs[1], store.ErrNoSession) || signInFirst && errs[1] != nil {
				t.Fatalf("%v", errs)
			}
			var live int
			if err := w.pool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL`, p.user).Scan(&live); err != nil || live != 0 {
				t.Fatalf("%d sessions live %v", live, err)
			}
		})
	}
}

// A code from before a recovery redeemed while the recovery is applied: the
// code is refused, or the account it made goes.
func TestRecoveryRacesARedemption(t *testing.T) {
	for _, codeFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("code first %v", codeFirst), func(t *testing.T) {
			w := newApplyWorld(t)
			ctx := context.Background()
			users := store.NewUsers(w.pool)
			p := w.person(t)
			team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
			secret, _, err := users.NewMemberInvitation(ctx, team, p.user, store.RoleService, "")
			if err != nil {
				t.Fatal(err)
			}
			at := w.at(t, "0 seconds")
			w.put(t, p, docSpec{creds: &at, teams: []docTeam{{id: team, role: "owner"}}})
			redeem := func() error { _, err := users.SignupService(ctx, secret, "robot", make([]byte, 32)); return err }
			first, second := w.applying(p), redeem
			if codeFirst {
				first, second = second, first
			}
			errs := inOrder(t, w.pool, team, first, second)
			if errs[0] != nil || (errs[1] == nil) != codeFirst {
				t.Fatalf("%v", errs)
			}
			if n := w.count(t, team, `SELECT count(*) FROM workspace_memberships WHERE role = 'service'`); n != 0 {
				t.Fatal("the code let a service account in")
			}
		})
	}
}

// An invitation into a team the platform does not have (any other's are
// paused already), accepted at observe while an operator's removal of the
// person runs or after it: the hold refuses it, it is not spent, and it
// works once the hold ended. At enforce it is the platform's, held or not.
func TestLossRacesAnInvitation(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	users := store.NewUsers(w.pool)
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Piloto", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	w.reads(t, team, w.number(t, team), p.user)
	w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
	secret, err := users.CreateInvite(ctx, team, "admin", "", &owner.user, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	accept := func() error {
		_, err := users.AcceptWorkspaceInvite(ctx, store.User{ID: p.user, TenantID: p.personal, Email: "ana@example.com", Role: "member"}, secret)
		return err
	}
	remove := func() error { _, err := w.c.RemoveByOperatorForTest(ctx, team, p.user, p.sub, "ana"); return err }
	errs := inOrder(t, w.pool, team, remove, accept)
	if errs[0] != nil || !errors.Is(errs[1], store.ErrMembershipHeld) {
		t.Fatalf("the removal %v, the invitation %v", errs[0], errs[1])
	}
	if err := accept(); !errors.Is(err, store.ErrMembershipHeld) {
		t.Fatalf("the invitation after: %v", err)
	}
	if role, _ := w.membership(t, team, p.user); role != "" {
		t.Fatalf("an invitation brought them in as %s", role)
	}
	holds, err := w.c.Holds(ctx, true)
	if err != nil || len(holds) != 1 {
		t.Fatalf("the holds: %+v %v", holds, err)
	}
	w.exec(t, `UPDATE contract_state SET mode = 'enforce'`)
	if err := accept(); !errors.Is(err, store.ErrManagedElsewhere) {
		t.Fatalf("the invitation at enforce: %v", err)
	}
	w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
	if _, err := w.c.LiftHold(ctx, holds[0].ID, "ana"); err != nil {
		t.Fatalf("a lift in a team no document names: %v", err)
	}
	if err := accept(); !errors.Is(err, store.ErrInviteInvalid) {
		t.Fatalf("the invitation of somebody who is in: %v", err)
	}
	w.in(t, team, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM workspace_memberships WHERE user_id = $1`, p.user)
		return err
	})
	if err := accept(); err != nil {
		t.Fatalf("the invitation was spent by the refusal: %v", err)
	}
}

// leaves replaces sub's document with one that names no team.
func (w *actWorld) leaves(t *testing.T, user, sub uuid.UUID) {
	t.Helper()
	w.execOne(t, `UPDATE contract_accounts SET version = version + 1, doc = jsonb_set(doc, '{workspaces}', jsonb_build_array(jsonb_build_object(
		'id', (SELECT id FROM tenants WHERE personal_owner_id = $2), 'kind', 'personal', 'role', 'owner', 'status', 'open', 'wversion', 1)))
		|| '{"status": "active"}' WHERE sub = $1`, sub, user)
}

// A removed admin's scan never attaches the new link, started by their
// socket or by a command, in whichever process it runs; and the caller is
// told to cancel the command's.
func TestLossRacesRelink(t *testing.T) {
	for _, how := range []string{"socket", "command"} {
		t.Run(how, func(t *testing.T) {
			ctx := context.Background()
			w := newRelinkWorld(t)
			enforceMode(t, w.pool)
			seen := w.seen(t, w.item)
			seen.Actor = w.user
			linked := wa.Identity{PN: types.JID{User: w.id.PN.User, Server: w.id.PN.Server, Device: 9}, LID: w.id.LID}
			attach := func() error { _, err := w.devices.AttachRelink(ctx, w.tenant, w.item, seen, linked); return err }
			if how == "command" {
				run, _ := w.inProgress(t)
				w.execOne(t, `UPDATE contract_commands SET target = jsonb_build_object('item', $2::text) WHERE id = $1`, run.ID, w.item.String())
				attach = func() error {
					_, _, err := w.c.AttachRelinkCommand(ctx, run, w.item, seen, linked)
					return err
				}
			}
			w.leaves(t, w.user, w.sub)
			var out store.ApplyResult
			errs := inOrder(t, w.pool, w.tenant, func() error {
				var err error
				out, err = w.c.ApplyAccount(ctx, w.sub)
				return err
			}, attach)
			if errs[0] != nil || out.Counts.Lost != 1 {
				t.Fatalf("the apply: %v %v", kinds(out), errs[0])
			}
			if how == "command" && !slices.Contains(out.Losses[0].Relinks, w.item) {
				t.Fatalf("the relinks to cancel: %v", out.Losses[0].Relinks)
			}
			if errs[1] == nil {
				t.Fatal("a removed admin's scan was attached")
			}
			if n := w.count(t, `SELECT count(*) FROM devices WHERE id = $1 AND status = 'logged_out'`, w.item); n != 1 {
				t.Fatal("the number took the new link")
			}
		})
	}
}

// A command by the person being removed: applied first, it is done and
// they go after; behind the removal, it is refused. Never a deadlock.
func TestLossRacesCommand(t *testing.T) {
	for _, actFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("command first %v", actFirst), func(t *testing.T) {
			ctx := context.Background()
			w := newActWorld(t)
			enforceMode(t, w.pool)
			user, sub := w.actor(t, "admin", "admin")
			device := w.number(t, "Vendas")
			before := "Vendas"
			run := w.command(t, kc.OpItemRename, user, sub)
			var act store.ContractAct
			rename := func() error {
				var err error
				act, err = w.c.RunRename(ctx, run, device, &before, "Vendas SP")
				return err
			}
			apply := func() error { _, err := w.c.ApplyAccount(ctx, sub); return err }
			w.leaves(t, user, sub)
			var errs []error
			if actFirst {
				errs = inOrder(t, w.pool, w.tenant, rename, apply)
			} else {
				errs = inOrder(t, w.pool, w.tenant, apply, rename)
			}
			if errs[0] != nil || errs[1] != nil {
				t.Fatalf("%v", errs)
			}
			ran := act.Result.Outcome == store.CommandRan
			var label string
			w.scoped(t, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `SELECT label FROM devices WHERE id = $1`, device).Scan(&label)
			})
			if ran != (label == "Vendas SP") || !actFirst && ran {
				t.Fatalf("the act: %+v, the label %q", act.Result, label)
			}
			if n := w.count(t, `SELECT count(*) FROM workspace_memberships WHERE user_id = $1`, user); n != 0 {
				t.Fatal("the person is still in")
			}
		})
	}
}

// Another person's grant against the removal: given or taken, whichever is
// first, the number never ends with nobody and no hold.
func TestLossRacesPutGrant(t *testing.T) {
	for _, c := range []struct {
		name       string
		take       bool
		grantFirst bool
		strands    int
		ok         bool
	}{
		{"given first", false, true, 0, true},
		{"given after", false, false, 1, true},
		{"taken first", true, true, 1, true},
		{"taken after", true, false, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			w := newHeldWorld(t)
			keys := store.NewKeys(w.pool)
			fingerprint, err := keys.ArchiveKeyFingerprintAt(ctx, w.team, w.device, 1)
			if err != nil {
				t.Fatal(err)
			}
			w.flags(t, w.team, w.device, w.owner.user, true, false, false)
			change := func() error {
				return keys.PutGrant(ctx, store.Grant{TenantID: w.team, DeviceID: w.device, UserID: w.owner.user, Epoch: 1,
					SealedDSK: []byte("sealed"), Fingerprint: fingerprint}, &w.owner.user)
			}
			if c.take {
				if err := change(); err != nil {
					t.Fatal(err)
				}
				change = func() error { return keys.RevokeGrant(ctx, w.team, w.owner.user, w.device, w.owner.user) }
			}
			w.lists(t, w.p, "")
			var changed, applied error
			if c.grantFirst {
				errs := inOrder(t, w.pool, w.team, change, w.applying(w.p))
				changed, applied = errs[0], errs[1]
			} else {
				errs := inOrder(t, w.pool, w.team, w.applying(w.p), change)
				applied, changed = errs[0], errs[1]
			}
			if applied != nil || (changed == nil) != c.ok {
				t.Fatalf("the apply %v, the grant %v", applied, changed)
			}
			holds := w.open(t)
			if len(holds) != c.strands || c.strands > 0 && holds[0].Strands != c.strands {
				t.Fatalf("the holds: %+v", holds)
			}
		})
	}
}

// The purge of the number they alone read against the removal: no held key
// is left without its number, and neither fails.
func TestLossRacesPurge(t *testing.T) {
	for _, purgeFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("purge first %v", purgeFirst), func(t *testing.T) {
			ctx := context.Background()
			w := newHeldWorld(t)
			w.deleteNumber(t, w.team, w.device)
			w.lists(t, w.p, "")
			purge := func() error {
				res, err := store.PurgeDevice(ctx, w.pool, w.team, w.device, nil, store.PurgeOptions{Now: true})
				if err == nil && !res.Final {
					err = fmt.Errorf("not final: %+v", res)
				}
				return err
			}
			var errs []error
			if purgeFirst {
				errs = inOrder(t, w.pool, w.team, purge, w.applying(w.p))
			} else {
				errs = inOrder(t, w.pool, w.team, w.applying(w.p), purge)
			}
			if errs[0] != nil || errs[1] != nil {
				t.Fatalf("%v", errs)
			}
			if n := w.count(t, w.team, `SELECT (SELECT count(*) FROM contract_held_grants) + (SELECT count(*) FROM contract_held_permissions)
				+ (SELECT count(*) FROM devices)`); n != 0 {
				t.Fatalf("%d rows outlived the purge", n)
			}
			w.recheck(t)
			if open := w.open(t); len(open) != 0 {
				t.Fatalf("a hold with nothing to keep: %+v", open)
			}
		})
	}
}

// Snapshots taken while a person goes and comes back show them with their
// key or not at all.
func TestLossRacesSnapshot(t *testing.T) {
	w := newHeldWorld(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	bad := make(chan string, 1)
	taken := make(chan int, 1)
	go func() {
		n := 0
		defer func() { taken <- n }()
		for ctx.Err() == nil {
			s, err := w.c.Snapshot(ctx, w.team)
			if err != nil {
				if ctx.Err() == nil {
					bad <- err.Error()
				}
				return
			}
			n++
			for _, p := range s.Items[0].People {
				if p.Sub == w.p.sub && (!p.HoldsKey || !p.Read) {
					bad <- fmt.Sprintf("half a person: %+v", p)
					return
				}
			}
		}
	}()
	for range 10 {
		w.removed(t, w.p)
		w.lists(t, w.p, "member")
		w.apply(t, w.p)
	}
	stop()
	n := <-taken
	select {
	case why := <-bad:
		t.Fatal(why)
	default:
	}
	if n == 0 {
		t.Fatal("no snapshot was taken")
	}
}

// Two owners removed at the same moment: the second finds itself the last,
// so the team is never left with none and no hold.
func TestTwoOwnersRemovedTogether(t *testing.T) {
	w := newApplyWorld(t)
	a, b := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{a.user, "owner", ""}, applyMember{b.user, "owner", ""})
	device := w.number(t, team)
	w.reads(t, team, device, a.user)
	w.reads(t, team, device, b.user)
	w.put(t, a, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	w.put(t, a, docSpec{})
	w.put(t, b, docSpec{})
	for i, err := range inOrder(t, w.pool, team, w.applying(a), w.applying(b)) {
		if err != nil {
			t.Fatalf("apply %d: %v", i, err)
		}
	}
	holds, err := w.c.Holds(context.Background(), true)
	if err != nil || len(holds) != 1 || holds[0].Sub != b.sub || !holds[0].LastOwner || holds[0].Strands != 1 {
		t.Fatalf("the holds: %+v %v", holds, err)
	}
	if n := w.count(t, team, `SELECT count(*) FROM workspace_memberships`); n != 0 {
		t.Fatalf("%d still in", n)
	}
	if rows := eventsOf(t, w.pool, team, device, "stranded"); len(rows) != 1 || !strings.HasSuffix(rows[0].DedupeKey, holds[0].ID.String()) {
		t.Fatalf("the events: %+v", rows)
	}
}

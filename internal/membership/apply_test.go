package membership

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/membership/membershiptest"
	"whatserver2/internal/pg"
	"whatserver2/internal/store"
)

// What the process does around the store's apply (apply.go, apply_work.go;
// DS61). What an apply writes is the store's own to test.

// fakeApplier stands in for the store's apply, answering what a test sets.
type fakeApplier struct {
	workspaces          []uuid.UUID
	workspace, account  store.ApplyResult
	workspaceErr, error error
	// then, when set, runs once the account is applied.
	then func()
}

func (f *fakeApplier) EnsureTeams(context.Context, uuid.UUID) ([]uuid.UUID, error) { return nil, nil }

func (f *fakeApplier) PendingWorkspacesOf(context.Context, uuid.UUID) ([]uuid.UUID, error) {
	return f.workspaces, nil
}

func (f *fakeApplier) ApplyWorkspace(context.Context, uuid.UUID) (store.ApplyResult, error) {
	return f.workspace, f.workspaceErr
}

func (f *fakeApplier) ApplyAccount(context.Context, uuid.UUID) (store.ApplyResult, error) {
	if f.then != nil {
		f.then()
	}
	return f.account, f.error
}

// told records what an apply told its process, in order: the relinks
// cancelled, the sockets woken, and, beside the apply, the readers told.
type told struct {
	mu   sync.Mutex
	said []string
}

func (r *told) add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.said = append(r.said, s)
}

func (r *told) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.said)
}

func (r *told) TellRevoked(ctx context.Context, reader, id string) {
	if ctx.Err() != nil {
		id += ", its context ended"
	}
	r.add("reader " + reader + "/" + id)
}
func (r *told) RevalidateAccess()            { r.add("sockets") }
func (r *told) Cancel(device uuid.UUID) bool { r.add("relink " + device.String()); return true }

func (r *told) of(m *Members) { m.Readers, m.Sockets, m.Relinks = r, r, r }

// wants waits until exactly these were told, in this order.
func (r *told) wants(t *testing.T, want ...string) {
	t.Helper()
	eventually(t, soon, fmt.Sprintf("told %v", want), func() bool { return len(r.all()) >= len(want) })
	if got := r.all(); !slices.Equal(got, want) {
		t.Fatalf("told %v, want %v", got, want)
	}
}

// An apply that ended things cancels the relinks, wakes this process's
// sockets, once, then has each connection's reader told, though whoever
// waited for the apply is gone; one that changed nothing tells nobody. A
// refusal before enforce is no failure in the log.
func TestMembersApplyTellsEndedReaders(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	sub, device, rec := uuid.New(), uuid.New(), &told{}
	fake := &fakeApplier{account: store.ApplyResult{Sub: sub, Version: 3,
		Actions: []store.ApplyAction{{Kind: store.ApplyMemberLost, Workspace: uuid.New()}},
		Losses:  []store.MembershipLoss{{Relinks: []uuid.UUID{device}}},
		Ended:   []store.EndedConnection{{ID: "c1", Reader: "hosted"}, {ID: "c2", Reader: "enclave"}},
		Counts:  store.ApplyCounts{Lost: 1, Connections: 2}}}
	m := w.members
	m.applier = fake
	rec.of(m)
	if _, err := m.Apply(ctx, sub); err != nil {
		t.Fatal(err)
	}
	want := []string{"relink " + device.String(), "sockets", "reader hosted/c1", "reader enclave/c2"}
	rec.wants(t, want...)
	if len(w.logs.Lines("contract apply: applied", "sub="+sub.String(), "lost=1")) != 1 {
		t.Fatalf("the log:\n%s", w.logs)
	}
	left, leave := context.WithCancel(ctx)
	fake.then = leave
	if _, err := m.Apply(left, sub); err != nil {
		t.Fatal(err)
	}
	rec.wants(t, append(want, want...)...)
	fake.account, fake.then = store.ApplyResult{Sub: sub, Version: 3}, nil
	if _, err := m.Apply(ctx, sub); err != nil || len(rec.all()) != 8 {
		t.Fatalf("an apply that changed nothing told %v, %v", rec.all(), err)
	}
	fake.error = store.ErrApplyNeedsEnforce
	if _, err := m.Apply(ctx, sub); !errors.Is(err, store.ErrApplyNeedsEnforce) {
		t.Fatalf("before enforce: %v", err)
	}
	if len(w.logs.Lines("contract apply: failed")) != 0 {
		t.Fatalf("a refusal before enforce was logged as a failure:\n%s", w.logs)
	}
}

// A part that failed rolled back: whatever its result lists, nobody is told
// of it. What committed before it is told, though the apply as a whole
// failed.
func TestMembersApplyFailedTellsNobody(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	sub, rec := uuid.New(), &told{}
	lost := func(id string) store.ApplyResult {
		return store.ApplyResult{Sub: sub, Version: 3, Actions: []store.ApplyAction{{Kind: store.ApplyMemberLost, Workspace: uuid.New()}},
			Losses: []store.MembershipLoss{{Relinks: []uuid.UUID{uuid.New()}}},
			Ended:  []store.EndedConnection{{ID: id, Reader: "hosted"}}, Counts: store.ApplyCounts{Lost: 1, Connections: 1}}
	}
	fake := &fakeApplier{account: lost("rolled-back"), error: errors.New("rolled back")}
	m := w.members
	m.applier = fake
	rec.of(m)
	if _, err := m.Apply(ctx, sub); err == nil {
		t.Fatal("a failed apply returned no error")
	}
	if len(rec.all()) != 0 || len(w.logs.Lines("mcp connection revoked"))+len(w.logs.Lines("contract apply: applied")) != 0 {
		t.Fatalf("a rolled-back apply told %v:\n%s", rec.all(), w.logs)
	}
	if len(w.logs.Lines("level=WARN", "contract apply: failed", "class=other")) != 1 {
		t.Fatalf("the failure's log:\n%s", w.logs)
	}
	fake.workspaces, fake.workspace = []uuid.UUID{uuid.New()}, lost("committed")
	fake.workspace.Losses = nil
	if _, err := m.Apply(ctx, sub); err == nil {
		t.Fatal("a failed apply returned no error")
	}
	rec.wants(t, "sockets", "reader hosted/committed")
}

// The apply's log lines carry ids, codes and counts only (DB22), and a part
// that waits is said once for as long as its reason stays.
func TestApplyLogsIdsOnly(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	sub := uuid.New()
	fake := &fakeApplier{account: store.ApplyResult{Sub: sub, Version: 2, Held: store.HeldWorkspaceMoving, OperatorDisable: true,
		Actions: []store.ApplyAction{{Kind: store.ApplyMemberLost, Sub: sub, User: uuid.New(), Workspace: uuid.New(), Count: 1}},
		Ended:   []store.EndedConnection{{ID: uuid.NewString(), Reader: "hosted"}}, Counts: store.ApplyCounts{Lost: 1, Keys: 3}}}
	m := w.members
	m.applier = fake
	waits := func(want int) {
		t.Helper()
		if _, err := m.Apply(ctx, sub); err != nil {
			t.Fatal(err)
		}
		if n := len(w.logs.Lines("contract apply: a part waits", "sub="+sub.String())); n != want {
			t.Fatalf("%d lines of a part that waits, want %d:\n%s", n, want, w.logs)
		}
	}
	waits(1)
	waits(1)
	fake.account.Held = store.HeldWorkspaceBusy
	waits(2)
	fake.account.Held = ""
	waits(2)
	fake.account.Held = store.HeldWorkspaceBusy
	waits(3)
	fake.error = errors.New("a failure that names Vendas and ana@example.com")
	_, _ = m.Apply(ctx, sub) //nolint:errcheck // its log is what is read
	for line := range strings.SplitSeq(w.logs.String(), "\n") {
		if strings.Contains(line, "@") || strings.Contains(line, "Vendas") {
			t.Errorf("a log line names someone: %s", line)
		}
	}
	for _, want := range []string{"contract apply: applied", "contract apply: operator disable stands", "contract apply: failed"} {
		if len(w.logs.Lines(want, "sub="+sub.String())) == 0 {
			t.Errorf("no %q line:\n%s", want, w.logs)
		}
	}
}

// role is user's role in tenant, "" for no active member.
func (w *world) role(t *testing.T, tenant, user uuid.UUID) string {
	t.Helper()
	var role string
	if err := pg.InTenantTx(context.Background(), w.pool, tenant.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT coalesce((SELECT role FROM workspace_memberships
			WHERE tenant_id = $1 AND user_id = $2 AND status = 'active'), '')`, tenant, user).Scan(&role)
	}); err != nil {
		t.Fatal(err)
	}
	return role
}

// appliedVersion is sub's applied version, 0 for none.
func (w *world) appliedVersion(t *testing.T, sub uuid.UUID) int64 {
	t.Helper()
	var v int64
	if err := w.pool.QueryRow(context.Background(), `SELECT coalesce((SELECT applied_version FROM contract_accounts WHERE sub = $1), 0)`, sub).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// failFor makes every apply of sub fail, until the returned function.
func (w *world) failFor(t *testing.T, sub uuid.UUID) (lift func()) {
	t.Helper()
	ctx := context.Background()
	w.exec(ctx, t, `CREATE FUNCTION apply_boom() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		RAISE EXCEPTION 'boom'; END $$`)
	w.exec(ctx, t, `CREATE TRIGGER apply_boom BEFORE UPDATE OF applied_version ON contract_accounts
		FOR EACH ROW WHEN (NEW.sub = '`+sub.String()+`') EXECUTE FUNCTION apply_boom()`)
	return func() { w.exec(ctx, t, `DROP TRIGGER apply_boom ON contract_accounts`) }
}

// lockWorkspace holds the rows of ws and of people whose home it is, as a
// long change of them does, until release.
func (w *world) lockWorkspace(t *testing.T, ws uuid.UUID) (release func()) {
	t.Helper()
	ctx := context.Background()
	tx, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	release = func() { _ = tx.Rollback(ctx) } //nolint:errcheck // once more is no error a test minds
	t.Cleanup(release)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, ws); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, ws.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE tenant_id = $1 FOR UPDATE`, ws); err != nil {
		t.Fatal(err)
	}
	return release
}

func (w *eventWorld) must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// EDGES 10's 8 and 9. At observe nothing applies: not a feed page, a
// sign-in, a GET, a step-up or the leader's loop. The switch starts the
// loop with no restart, a page stored after it is applied long before
// ApplyEvery, and the way back stops it.
func TestObserveNeverApplies(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	logs := &membershiptest.Logs{}
	rec := &told{}
	rec.of(w.members)
	l := w.leader(w.members, logs, lockKey(t))
	l.ApplyEvery = time.Hour
	run(t, l)
	w.nextPage(t)
	w.must(t, w.fake.SetRole(w.team.String(), w.secondSub.String(), kc.RoleAdmin))
	want := w.version(t, w.secondSub)
	eventually(t, soon, "the page's document", func() bool { return w.version(t, w.secondSub) > want })
	w.must(t, w.members.SignIn(ctx, w.secondSub))
	w.staleBy(ctx, t, w.secondSub, "2 hours")
	w.members.Refresh(ctx, w.secondSub)
	w.members.SignedUp(ctx, w.secondSub)
	if _, err := w.members.RequireFresh(ctx, "message.send", w.team, Party{User: w.second, How: Always}); err != nil {
		t.Fatal(err)
	}
	w.members.wakeApply()
	if err := w.members.ApplyPending(ctx); err != nil {
		t.Fatal(err)
	}
	w.nextPage(t)
	untouched := func(when, role string) {
		t.Helper()
		if got := w.role(t, w.team, w.second); got != role {
			t.Fatalf("%s: the role is %q, want %q", when, got, role)
		}
		if n := len(w.logs.Lines("contract apply")); when == "at observe" && (n != 0 || w.appliedVersion(t, w.secondSub) != 0 || len(rec.all()) != 0) {
			t.Fatalf("%s: applied %d, told %v\n%s", when, w.appliedVersion(t, w.secondSub), rec.all(), w.logs)
		}
	}
	untouched("at observe", "member")

	w.enforce(t)
	eventually(t, soon, "the switch's first pass", func() bool { return w.role(t, w.team, w.second) == "admin" })
	w.must(t, w.fake.SetRole(w.team.String(), w.secondSub.String(), kc.RoleMember))
	eventually(t, soon, "the page's own pass", func() bool { return w.role(t, w.team, w.second) == "member" })
	if len(rec.all()) == 0 {
		t.Fatal("no socket was woken")
	}

	w.observe(t)
	// Past the pass the way back itself wakes: ApplyPending reads the mode.
	was := w.version(t, w.secondSub)
	w.must(t, w.fake.SetRole(w.team.String(), w.secondSub.String(), kc.RoleAdmin))
	eventually(t, soon, "the page after the way back", func() bool { return w.version(t, w.secondSub) > was })
	w.nextPage(t)
	untouched("after the way back", "member")
}

// EDGES 10's 8, the lock: an apply that waits for a workspace another change
// holds keeps neither the feed nor the others of its pass, and is done once
// the change ends.
func TestFeedGoesOnBesideABlockedApply(t *testing.T) {
	w := newEventWorld(t)
	other, otherSub, _ := w.heldAtHome(t)
	team, err := w.fake.AddTeam("Suporte", otherSub.String())
	w.must(t, err)
	free := uuid.MustParse(team)
	w.enforceApplied(t)
	release := w.lockWorkspace(t, w.team)
	logs := &membershiptest.Logs{}
	l := w.leader(w.members, logs, lockKey(t))
	l.ApplyEvery = 50 * time.Millisecond
	run(t, l)
	w.must(t, w.fake.RemoveMember(w.team.String(), w.secondSub.String()))
	eventually(t, soon, "the apply meets the lock", func() bool {
		return len(w.logs.Lines("contract apply: a part waits", w.secondSub.String(), store.HeldWorkspaceBusy))+
			len(w.logs.Lines("contract apply: another change is in the way")) > 0
	})
	w.nextPage(t)
	w.must(t, w.fake.SetRole(team, w.secondSub.String(), kc.RoleMember))
	eventually(t, soon, "another team's change, beside the lock", func() bool {
		return w.role(t, free, other) == "owner" && w.role(t, free, w.second) == "member"
	})
	if got := w.role(t, w.team, w.second); got != "member" {
		t.Fatalf("the locked team was applied: %q", got)
	}
	release()
	eventually(t, soon, "the removal, once the lock is gone", func() bool { return w.role(t, w.team, w.second) == "" })
	if w.state(t).ErrorClass == store.ContractErrorApplyFailed {
		t.Fatal("a short wait was recorded as an ERROR")
	}
}

// EDGES 10's 10: one person whose apply always fails keeps nobody else
// from theirs, is one ERROR once it has lasted ApplyLate, recorded for
// contract status --check, and is applied when it can be.
func TestPassGoesOnAfterAFailure(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	w.enforceApplied(t)
	w.must(t, w.fake.RemoveMember(w.team.String(), w.secondSub.String()))
	third, thirdSub, _ := w.heldAtHome(t)
	w.must(t, w.fake.SetRole(w.team.String(), thirdSub.String(), kc.RoleMember))
	for _, sub := range []uuid.UUID{w.secondSub, thirdSub} {
		if _, err := w.members.subscribe(ctx, sub, true); err != nil {
			t.Fatal(err)
		}
	}
	lift := w.failFor(t, w.secondSub)
	pass := &applyPass{m: w.members, late: time.Hour}
	for range 2 {
		w.must(t, pass.run(ctx))
	}
	if w.role(t, w.team, third) != "member" || w.role(t, w.team, w.second) != "member" {
		t.Fatalf("the others' and the failing one's: %q %q", w.role(t, w.team, third), w.role(t, w.team, w.second))
	}
	if n := len(w.logs.Lines("level=WARN", "contract apply: failed", w.secondSub.String(), "class=sqlstate_P0001")); n != 2 {
		t.Fatalf("%d lines of two failures:\n%s", n, w.logs)
	}
	if w.state(t).ErrorClass != "" || len(w.logs.Lines("level=ERROR")) != 0 {
		t.Fatalf("an ERROR before it is late:\n%s", w.logs)
	}
	pass.late = 0
	for range 2 {
		w.must(t, pass.run(ctx))
	}
	if n := len(w.logs.Lines("level=ERROR", "contract apply: keeps failing", w.secondSub.String())); n != 1 || w.state(t).ErrorClass != store.ContractErrorApplyFailed {
		t.Fatalf("%d ERRORs, recorded %q:\n%s", n, w.state(t).ErrorClass, w.logs)
	}
	if strings.Contains(w.logs.String(), "boom") {
		t.Fatal("a database error's message is in the log")
	}
	lift()
	w.must(t, pass.run(ctx))
	if w.role(t, w.team, w.second) != "" || len(pass.failing) != 0 {
		t.Fatalf("once it can be applied: %q, %v", w.role(t, w.team, w.second), pass.failing)
	}
}

// EDGES 10's 11: the leader's lock lost in the middle of a pass. The other
// process ends the pass's work, and each connection's reader is told once.
func TestPassSurvivesTheLeadersLoss(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	w.enforceApplied(t)
	w.credentials(t, w.team, w.second, dbNow(t, w.pool, "0"))
	w.must(t, w.fake.RemoveMember(w.team.String(), w.secondSub.String()))
	if _, err := w.members.subscribe(ctx, w.secondSub, true); err != nil {
		t.Fatal(err)
	}
	release := w.lockWorkspace(t, w.team)
	key, rec := lockKey(t), &told{}
	var logs []*membershiptest.Logs
	for range 2 {
		lg := &membershiptest.Logs{}
		m := &Members{Client: w.members.Client, Contract: w.contract, Log: lg.Logger(), ModeCache: -1, Pace: time.Millisecond}
		rec.of(m)
		l := w.leader(m, lg, key)
		l.ApplyEvery = 50 * time.Millisecond
		run(t, l)
		logs = append(logs, lg)
	}
	waits := func(lg *membershiptest.Logs) bool {
		return len(lg.Lines("contract apply: a part waits"))+len(lg.Lines("contract apply: another change is in the way")) > 0
	}
	eventually(t, soon, "a pass meets the lock", func() bool { return waits(logs[0]) || waits(logs[1]) })
	old, other := logs[0], logs[1]
	if waits(other) {
		old, other = other, old
	}
	w.exec(ctx, t, `SELECT pg_terminate_backend($1)`, w.lockHolder(t, key))
	eventually(t, soon, "the other's pass", func() bool { return waits(other) })
	release()
	eventually(t, soon, "the removal", func() bool { return w.role(t, w.team, w.second) == "" })
	eventually(t, soon, "the reader told", func() bool { return len(rec.all()) >= 2 })
	eventually(t, soon, "nothing left", func() bool {
		subs, workspaces, err := w.contract.PendingApply(ctx, 10)
		return err == nil && len(subs)+len(workspaces) == 0
	})
	readers := slices.DeleteFunc(rec.all(), func(s string) bool { return !strings.HasPrefix(s, "reader ") })
	if n := len(old.Lines("contract apply: applied", "lost=1")) + len(other.Lines("contract apply: applied", "lost=1")); n != 1 || len(readers) != 1 {
		t.Fatalf("the removal was applied %d times, the readers told %v\nold:\n%s\nother:\n%s", n, readers, old, other)
	}
}

// Section 5's table at enforce: what a returning person's sign-in answers,
// with a document and with none. Off asks nothing, and observe refuses
// nothing.
func TestSignInAtEnforce(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(t *testing.T, w *eventWorld)
		want error
		// reason is the log line's.
		reason string
	}{
		{"active", func(*testing.T, *eventWorld) {}, nil, ""},
		{"disabled", func(t *testing.T, w *eventWorld) { w.must(t, w.fake.Disable(w.secondSub.String(), time.Now())) }, ErrAccountNotActive, "account_disabled"},
		{"closed", func(t *testing.T, w *eventWorld) { w.must(t, w.fake.CloseAccount(w.secondSub.String())) }, ErrAccountNotActive, "account_closed"},
		{"disabled, and its apply fails", func(t *testing.T, w *eventWorld) {
			w.must(t, w.fake.Disable(w.secondSub.String(), time.Now()))
			w.failFor(t, w.secondSub)
		}, ErrAccountNotActive, "account_disabled"},
		{"not applied", func(t *testing.T, w *eventWorld) {
			w.must(t, w.fake.RemoveMember(w.team.String(), w.secondSub.String()))
			w.failFor(t, w.secondSub)
		}, ErrMembershipsUnconfirmed, "not_applied"},
		{"its team is busy", func(t *testing.T, w *eventWorld) {
			w.must(t, w.fake.RemoveMember(w.team.String(), w.secondSub.String()))
			w.lockWorkspace(t, w.team)
		}, ErrMembershipsUnconfirmed, "not_applied"},
		{"no document, vouched", func(_ *testing.T, w *eventWorld) { w.fake.SetDown(true) }, nil, ""},
		{"no document, vouched, last disabled", func(t *testing.T, w *eventWorld) {
			w.exec(context.Background(), t, `UPDATE contract_accounts SET status = 'disabled', doc = jsonb_set(doc, '{status}', '"disabled"') WHERE sub = $1`, w.secondSub)
			w.fake.SetDown(true)
		}, ErrAccountNotActive, "account_disabled"},
		{"no document, not vouched", func(t *testing.T, w *eventWorld) {
			w.staleBy(context.Background(), t, w.secondSub, "2 hours")
			w.fake.SetDown(true)
		}, ErrMembershipsUnconfirmed, "stale"},
		{"never followed, and no answer", func(t *testing.T, w *eventWorld) {
			w.exec(context.Background(), t, `DELETE FROM contract_accounts WHERE sub = $1`, w.secondSub)
			w.fake.SetDown(true)
		}, ErrMembershipsUnconfirmed, "stale"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newEventWorld(t)
			ctx := context.Background()
			w.enforceApplied(t)
			// The feed's last page vouches for everyone followed.
			w.exec(ctx, t, `UPDATE contract_state SET published_through = clock_timestamp()`)
			c.set(t, w)
			if err := w.members.SignIn(ctx, w.secondSub); !errors.Is(err, c.want) || (err != nil) != (c.want != nil) {
				t.Fatalf("the sign-in: %v, want %v\n%s", err, c.want, w.logs)
			}
			lines := w.logs.Lines("contract: sign-in refused", w.secondSub.String())
			if (len(lines) == 1) != (c.want != nil) || c.want != nil && !strings.Contains(lines[0], "reason="+c.reason) {
				t.Fatalf("the lines %v, want reason %q", lines, c.reason)
			}
			w.observe(t)
			if err := w.members.SignIn(ctx, w.secondSub); err != nil {
				t.Fatalf("the same at observe: %v", err)
			}
			w.exec(ctx, t, `UPDATE contract_state SET mode = 'off', events_paused_at = clock_timestamp()`)
			puts := w.fake.Count("subscribe")
			if err := w.members.SignIn(ctx, w.secondSub); err != nil || w.fake.Count("subscribe") != puts {
				t.Fatalf("the same at off: %v, %d calls", err, w.fake.Count("subscribe")-puts)
			}
		})
	}
}

// EDGES 10's 12: a maintenance start stores documents and applies none. An
// owner whose document changes nothing signs in, a person whose document
// takes a team away is refused until a normal start's pass applied it.
func TestMaintenanceAppliesNothing(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	w.enforceApplied(t)
	w.members.NoApply = true
	w.must(t, w.fake.RemoveMember(w.team.String(), w.secondSub.String()))
	if err := w.members.SignIn(ctx, w.sub); err != nil {
		t.Fatalf("an owner whose document changes nothing: %v\n%s", err, w.logs)
	}
	stored := w.version(t, w.secondSub)
	if err := w.members.SignIn(ctx, w.secondSub); !errors.Is(err, ErrMembershipsUnconfirmed) {
		t.Fatalf("a person removed: %v", err)
	}
	if w.version(t, w.secondSub) <= stored || w.role(t, w.team, w.second) != "member" {
		t.Fatalf("stored %d, was %d; the role %q", w.version(t, w.secondSub), stored, w.role(t, w.team, w.second))
	}
	if len(w.logs.Lines("contract apply: a document waits for the end of this maintenance start", w.secondSub.String())) != 1 {
		t.Fatalf("the log:\n%s", w.logs)
	}
	normal := &Members{Client: w.members.Client, Contract: w.contract, Log: w.logs.Logger(), ModeCache: -1, Pace: time.Millisecond}
	run(t, w.leader(normal, w.logs, lockKey(t)))
	eventually(t, soon, "the next normal start's pass", func() bool { return w.role(t, w.team, w.second) == "" })
	if err := normal.SignIn(ctx, w.secondSub); err != nil {
		t.Fatalf("after it: %v", err)
	}
}

// EDGES 10's 13 and 29. A person with nothing pending signs in, and their
// send goes on, while another change holds their team's row: no lock is
// waited for. One the team's document removes is refused for as long as a
// number is moving out of it, and is out once the move ended.
func TestSignInBesideAMove(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	w.enforceApplied(t)
	var home uuid.UUID
	w.must(t, w.pool.QueryRow(ctx, `SELECT id FROM tenants WHERE personal_owner_id = $1`, w.second).Scan(&home))
	unlock, unlockHome := w.lockWorkspace(t, w.team), w.lockWorkspace(t, home)
	if err := w.members.SignIn(ctx, w.secondSub); err != nil {
		t.Fatalf("nothing pending, the team's row held: %v\n%s", err, w.logs)
	}
	if _, err := w.members.RequireFresh(ctx, "message.send", w.team, Party{User: w.second, How: Always}); err != nil {
		t.Fatalf("a send, the team's row held: %v", err)
	}
	unlock()
	unlockHome()

	move, err := store.NewDevices(w.pool).HoldMove(ctx, w.team, w.device)
	w.must(t, err)
	defer move()
	w.must(t, w.fake.RemoveMember(w.team.String(), w.secondSub.String()))
	if err := w.members.SignIn(ctx, w.secondSub); !errors.Is(err, ErrMembershipsUnconfirmed) || w.role(t, w.team, w.second) != "member" {
		t.Fatalf("while a number moves: %v, the role %q", err, w.role(t, w.team, w.second))
	}
	w.staleBy(ctx, t, w.secondSub, "2 hours")
	v, err := w.members.RequireFresh(ctx, "message.send", w.team, Party{User: w.second, How: IfStale})
	if !errors.Is(err, ErrMembershipsUnconfirmed) || v.Reasons[w.second] != "not_applied" {
		t.Fatalf("a send while a number moves: %+v %v", v, err)
	}
	move()
	// The refusal is not repeated to the acts after it, as a silence is.
	w.staleBy(ctx, t, w.secondSub, "2 hours")
	if v, _ := w.members.RequireFresh(ctx, "message.send", w.team, Party{User: w.second, How: IfStale}); v.Reasons[w.second] == "not_applied" || w.role(t, w.team, w.second) != "" {
		t.Fatalf("a send after the move: %+v, the role %q", v, w.role(t, w.team, w.second))
	}
	if err := w.members.SignIn(ctx, w.secondSub); err != nil || w.role(t, w.team, w.second) != "" {
		t.Fatalf("after the move: %v, the role %q\n%s", err, w.role(t, w.team, w.second), w.logs)
	}
}

// The same for whom nothing changes: a team of theirs has a new name to
// apply, and a number is moving out of it. Their sign-in and their send go
// on, at the first switch too, when nothing was ever applied. A team that is
// closing is still open to them until that is applied, so it refuses.
func TestATeamsOwnChangeRefusesNobody(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	hold := func() (release func()) {
		t.Helper()
		release, err := store.NewDevices(w.pool).HoldMove(ctx, w.team, w.device)
		w.must(t, err)
		t.Cleanup(release)
		return release
	}
	goesOn := func(when string) {
		t.Helper()
		if err := w.members.SignIn(ctx, w.sub); err != nil {
			t.Fatalf("%s: the owner's sign-in: %v\n%s", when, err, w.logs)
		}
		if v, err := w.members.RequireFresh(ctx, "message.send", w.team, Party{User: w.owner, How: Always}); err != nil {
			t.Fatalf("%s: the owner's send: %v %v\n%s", when, v.Reasons, err, w.logs)
		}
	}
	pending := func(when string, want bool) {
		t.Helper()
		if _, workspaces, err := w.contract.PendingApply(ctx, 10); err != nil || slices.Contains(workspaces, w.team) != want {
			t.Fatalf("%s: the team pending: %v %v, want %v", when, workspaces, err, want)
		}
	}
	move := hold()
	w.enforce(t)
	goesOn("the first switch")
	pending("the first switch", true)
	move()
	w.must(t, w.members.ApplyPending(ctx))
	pending("applied", false)

	move = hold()
	w.must(t, w.fake.RenameTeam(w.team.String(), "Outro nome"))
	goesOn("a new name")
	pending("a new name", true)
	w.must(t, w.fake.CloseTeam(w.team.String()))
	if err := w.members.SignIn(ctx, w.sub); !errors.Is(err, ErrMembershipsUnconfirmed) {
		t.Fatalf("a team that is closing: %v\n%s", err, w.logs)
	}
	move()
	if err := w.members.SignIn(ctx, w.sub); err != nil {
		t.Fatalf("once it is closed: %v\n%s", err, w.logs)
	}
	pending("closed", false)
}

// orphan is an API key acting as a service account of tenant with no
// membership left there.
func (w *world) orphan(t *testing.T, tenant, by uuid.UUID) (key uuid.UUID) {
	t.Helper()
	ctx, service := context.Background(), uuid.New()
	if err := pg.InTenantTx(ctx, w.pool, tenant.String(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO users (id, tenant_id, email, public_key, role) VALUES ($1, $2, $3, $4, 'service')`,
			service, tenant, service.String()[:8]+"@service.test", random(t, 32)); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO api_keys (tenant_id, prefix, key_hash, created_by, acts_as) VALUES ($1, $2, 'x', $3, $4) RETURNING id`,
			tenant, uuid.NewString()[:8], by, service).Scan(&key); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, tenant, service)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return key
}

func (w *world) keyRevoked(t *testing.T, key uuid.UUID) bool {
	t.Helper()
	var revoked bool
	if err := w.pool.QueryRow(context.Background(), `SELECT revoked_at IS NOT NULL FROM api_keys WHERE id = $1`, key).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	return revoked
}

// A pass's last steps (ENGINE 9's 3 and 4): a hold that is due ends, which
// wakes the sockets, and an orphan service account's key goes at the
// leader's first pass, then not before the hour.
func TestPassEndsHoldsAndSweepsOrphans(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	w.enforceApplied(t)
	w.exec(ctx, t, `UPDATE contract_state SET generation_confirmed = true, apply_read_generation = generation`)
	third, sub, _ := w.heldAtHome(t)
	w.must(t, w.members.ApplyPending(ctx))
	held := uuid.New()
	w.exec(ctx, t, `INSERT INTO contract_holds (id, workspace_id, user_id, sub, role, opened_by, operator, unsettled)
		VALUES ($1, $2, $3, $4, 'member', 'operator', 'ana', true)`, held, w.team, third, sub)
	first, rec := w.orphan(t, w.team, w.owner), &told{}
	rec.of(w.members)
	// Without the sweep, so the hold alone can wake the sockets.
	w.must(t, (&applyPass{m: w.members, late: time.Hour, sweepAt: time.Now().Add(time.Hour)}).run(ctx))
	var as string
	w.must(t, w.pool.QueryRow(ctx, `SELECT coalesce(closed_as, '') FROM contract_holds WHERE id = $1`, held).Scan(&as))
	if as != string(store.HoldGone) || !slices.Contains(rec.all(), "sockets") {
		t.Fatalf("the hold ended as %q, told %v\n%s", as, rec.all(), w.logs)
	}
	pass := &applyPass{m: w.members, late: time.Hour}
	w.must(t, pass.run(ctx))
	if !w.keyRevoked(t, first) {
		t.Fatalf("the first pass swept no orphan:\n%s", w.logs)
	}
	second := w.orphan(t, w.team, w.owner)
	w.must(t, pass.run(ctx))
	if w.keyRevoked(t, second) {
		t.Fatal("the next pass swept again within the hour")
	}
	pass.sweepAt = time.Now()
	w.must(t, pass.run(ctx))
	if !w.keyRevoked(t, second) {
		t.Fatal("an hour later the pass swept nothing")
	}
}

// A document that comes by no feed page wakes the pass too: the round's, an
// ask's, and the one of a sub subscribed again. ApplyEvery is an hour.
func TestEveryStoredDocumentWakesThePass(t *testing.T) {
	for name, store := range map[string]func(ctx context.Context, w *eventWorld, l *Leader, sub uuid.UUID) error{
		"the round": func(ctx context.Context, w *eventWorld, _ *Leader, sub uuid.UUID) error {
			if _, err := w.pool.Exec(ctx, `DELETE FROM contract_accounts WHERE sub = $1`, sub); err != nil {
				return err
			}
			_, err := w.members.Round(ctx)
			return err
		},
		"an ask": func(ctx context.Context, _ *eventWorld, l *Leader, sub uuid.UUID) error {
			a := newAsked()
			go l.asks(ctx, a)
			a.notice(AskFor(sub))
			return nil
		},
		"a sub subscribed again": func(ctx context.Context, w *eventWorld, _ *Leader, sub uuid.UUID) error {
			w.members.resubscribe(ctx, sub)
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newEventWorld(t)
			ctx, cancel := context.WithCancel(context.Background())
			w.enforceApplied(t)
			// The sweep is a pass's last step: once it is done the loop looks
			// at nothing more until it is woken.
			last := w.orphan(t, w.team, w.owner)
			l := w.leader(w.members, w.logs, lockKey(t))
			l.ApplyEvery = time.Hour
			done := make(chan struct{})
			go func() {
				defer close(done)
				l.applies(ctx)
			}()
			t.Cleanup(func() {
				cancel()
				<-done
			})
			eventually(t, soon, "the first pass's end", func() bool { return w.keyRevoked(t, last) })
			w.must(t, w.fake.SetRole(w.team.String(), w.secondSub.String(), kc.RoleAdmin))
			w.must(t, store(ctx, w, l, w.secondSub))
			eventually(t, soon, "the document's own pass", func() bool { return w.role(t, w.team, w.second) == "admin" })
		})
	}
}

// A step-up's document is applied at enforce: the person is out of the team
// it no longer lists.
func TestRefreshAppliesAtEnforce(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	w.enforceApplied(t)
	w.must(t, w.fake.RemoveMember(w.team.String(), w.secondSub.String()))
	w.staleBy(ctx, t, w.secondSub, "2 hours")
	w.members.Refresh(ctx, w.secondSub)
	if got := w.role(t, w.team, w.second); got != "" {
		t.Fatalf("after the step-up the role is %q\n%s", got, w.logs)
	}
}

// silentReader answers nothing until the telling's context ends or the test
// does.
type silentReader struct {
	mu            sync.Mutex
	asked, waited int
	end           chan struct{}
}

func (r *silentReader) TellRevoked(ctx context.Context, _, _ string) {
	r.mu.Lock()
	r.asked++
	r.mu.Unlock()
	select {
	case <-ctx.Done():
	case <-r.end:
	}
	r.mu.Lock()
	r.waited++
	r.mu.Unlock()
}

func (r *silentReader) counts() (asked, waited int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.asked, r.waited
}

// A reader that does not answer holds nobody: both people of a pass are out
// and the pass is over before the first telling returns.
func TestASilentReaderHoldsNoPass(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	w.enforceApplied(t)
	third, thirdSub, _ := w.heldAtHome(t)
	w.must(t, w.fake.SetRole(w.team.String(), thirdSub.String(), kc.RoleMember))
	stored := func(sub uuid.UUID) {
		t.Helper()
		if _, err := w.members.subscribe(ctx, sub, true); err != nil {
			t.Fatal(err)
		}
	}
	stored(thirdSub)
	w.must(t, w.members.ApplyPending(ctx))
	for user, sub := range map[uuid.UUID]uuid.UUID{w.second: w.secondSub, third: thirdSub} {
		w.credentials(t, w.team, user, dbNow(t, w.pool, "0"))
		w.must(t, w.fake.RemoveMember(w.team.String(), sub.String()))
		stored(sub)
	}
	reader := &silentReader{end: make(chan struct{})}
	t.Cleanup(func() { close(reader.end) })
	// Only the test ends a telling.
	w.members.Readers, w.members.Bound = reader, time.Hour
	over := make(chan error, 1)
	go func() { over <- w.members.ApplyPending(ctx) }()
	select {
	case err := <-over:
		w.must(t, err)
	case <-time.After(soon):
		t.Fatalf("the pass waits for the reader:\n%s", w.logs)
	}
	if a, b := w.role(t, w.team, w.second), w.role(t, w.team, third); a != "" || b != "" {
		t.Fatalf("still in the team: %q %q\n%s", a, b, w.logs)
	}
	eventually(t, soon, "both tellings begun", func() bool { asked, _ := reader.counts(); return asked == 2 })
	if _, waited := reader.counts(); waited != 0 {
		t.Fatalf("%d tellings returned", waited)
	}
}

// countingApplier is the store's apply, keeping what it was asked, in
// order.
type countingApplier struct {
	*store.Contract
	workspaces, accounts []uuid.UUID
}

func (c *countingApplier) ApplyWorkspace(ctx context.Context, id uuid.UUID) (store.ApplyResult, error) {
	c.workspaces = append(c.workspaces, id)
	return c.Contract.ApplyWorkspace(ctx, id)
}

func (c *countingApplier) ApplyAccount(ctx context.Context, sub uuid.UUID) (store.ApplyResult, error) {
	c.accounts = append(c.accounts, sub)
	return c.Contract.ApplyAccount(ctx, sub)
}

// A pass tries a team that is busy once, in each pass, not again for each of
// its people, who are applied all the same and are no failures. A person who
// failed goes after the others of the next pass.
func TestPassTakesWhatFailedLastAndOnce(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	w.enforceApplied(t)
	other, err := w.fake.AddTeam("Livre", w.sub.String())
	w.must(t, err)
	stored := func(role string) {
		t.Helper()
		w.must(t, w.fake.SetRole(other, w.secondSub.String(), role))
		w.exec(ctx, t, `UPDATE contract_accounts SET applied_version = applied_version - 1 WHERE sub = $1`, w.sub)
		for _, sub := range []uuid.UUID{w.sub, w.secondSub} {
			if _, err := w.members.subscribe(ctx, sub, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	engine := &countingApplier{Contract: w.contract}
	w.members.applier = engine
	pass := &applyPass{m: w.members}
	run := func(when string) {
		t.Helper()
		engine.workspaces, engine.accounts = nil, nil
		w.must(t, pass.run(ctx))
		tries := 0
		for _, id := range engine.workspaces {
			if id == w.team {
				tries++
			}
		}
		if tries != 1 || len(engine.accounts) != 2 {
			t.Fatalf("%s: the busy team tried %d times, the people %v", when, tries, engine.accounts)
		}
	}
	w.exec(ctx, t, `UPDATE contract_workspaces SET wversion = wversion + 1 WHERE workspace_id = $1`, w.team)
	release := w.lockWorkspace(t, w.team)
	for i, role := range []string{kc.RoleMember, kc.RoleAdmin} {
		stored(role)
		when := fmt.Sprintf("pass %d", i+1)
		run(when)
		if len(pass.failing) != 1 || pass.failing[applyItem{itemWorkspace, w.team}] == nil {
			t.Fatalf("%s: failing %v, want the team alone", when, pass.failing)
		}
		if got := w.role(t, uuid.MustParse(other), w.second); got != role {
			t.Fatalf("%s: the role in the other team is %q, want %q\n%s", when, got, role, w.logs)
		}
	}
	if n := len(w.logs.Lines("level=ERROR", "contract apply: keeps failing")); n != 1 {
		t.Fatalf("%d ERRORs of one busy team:\n%s", n, w.logs)
	}
	release()

	// The one that fails has waited longest, and is the first of a pass.
	w.exec(ctx, t, `UPDATE contract_accounts SET apply_last_at = NULL WHERE sub = $1`, w.secondSub)
	lift := w.failFor(t, w.secondSub)
	for i, want := range [][]uuid.UUID{{w.secondSub, w.sub}, {w.sub, w.secondSub}} {
		stored(kc.RoleMember)
		run(fmt.Sprintf("failing person, pass %d", i+1))
		if !slices.Equal(engine.accounts, want) {
			t.Fatalf("pass %d took %v, want %v", i+1, engine.accounts, want)
		}
		w.exec(ctx, t, `UPDATE contract_workspaces SET wversion = wversion + 1 WHERE workspace_id = $1`, w.team)
	}
	lift()
}

// A pass that cannot go on is one ERROR once that has lasted ApplyLate,
// recorded as an item's is, and the first pass that ends clears it.
func TestAPassThatCannotGoOnIsAnError(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	w.enforceApplied(t)
	w.exec(ctx, t, `ALTER TABLE contract_workspaces RENAME COLUMN applied_wversion TO applied_wversion_away`)
	pass := &applyPass{m: w.members, late: time.Hour}
	fails := func(errs int) {
		t.Helper()
		if err := pass.run(ctx); err == nil {
			t.Fatal("the pass went on")
		}
		if n := len(w.logs.Lines("level=ERROR", "contract apply: keeps failing", "what=pass")); n != errs {
			t.Fatalf("%d ERRORs, want %d:\n%s", n, errs, w.logs)
		}
	}
	fails(0)
	if w.state(t).ErrorClass != "" {
		t.Fatal("an ERROR recorded before it is late")
	}
	pass.late = 0
	fails(1)
	fails(1)
	if got := w.state(t).ErrorClass; got != store.ContractErrorApplyFailed {
		t.Fatalf("recorded %q", got)
	}
	w.exec(ctx, t, `ALTER TABLE contract_workspaces RENAME COLUMN applied_wversion_away TO applied_wversion`)
	w.must(t, pass.run(ctx))
	if len(pass.failing) != 0 {
		t.Fatalf("still failing: %v", pass.failing)
	}

	// Nor does the loop go on when the contract's state cannot be read: the
	// same ERROR, for a leader that last read enforce.
	l := w.leader(w.members, w.logs, lockKey(t))
	l.ApplyEvery, l.ApplyLate = 20*time.Millisecond, time.Millisecond
	loop, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	last := w.orphan(t, w.team, w.owner)
	go func() {
		defer close(done)
		l.applies(loop)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	eventually(t, soon, "a pass", func() bool { return w.keyRevoked(t, last) })
	w.exec(ctx, t, `ALTER TABLE contract_state RENAME COLUMN mode TO mode_away`)
	eventually(t, soon, "the ERROR of a state unread", func() bool {
		return len(w.logs.Lines("level=ERROR", "contract apply: keeps failing", "what=pass")) == 2
	})
	w.exec(ctx, t, `ALTER TABLE contract_state RENAME COLUMN mode_away TO mode`)
}

// EDGES 10's 26: a new account whose first document has a team is in it
// once SignedUp returns.
func TestSignedUpAppliesTheFirstDocument(t *testing.T) {
	w := newEventWorld(t)
	w.enforceApplied(t)
	third, sub, _ := w.heldAtHome(t)
	w.must(t, w.fake.SetRole(w.team.String(), sub.String(), kc.RoleMember))
	if _, err := w.members.subscribe(context.Background(), sub, true); err != nil {
		t.Fatal(err)
	}
	if got := w.role(t, w.team, third); got != "" {
		t.Fatalf("before it: %q", got)
	}
	w.members.SignedUp(context.Background(), sub)
	if got := w.role(t, w.team, third); got != "member" {
		t.Fatalf("after it: %q\n%s", got, w.logs)
	}
}

// EDGES 10's 13, the executor's half: at enforce R2 judges a command on
// what is applied. A document stored and not applied, a part waiting for a
// move or a busy workspace, and a return not settled are behind; a removal
// that is held is applied. At observe the stored version alone counts.
func TestCommandsWaitForTheApply(t *testing.T) {
	w := newFlagsWorld(t)
	ctx := context.Background()
	on := w.executorOf(t, store.SettingsOn, &membershiptest.Logs{})
	w.enforceApplied(t)
	raise := func(what, code string) {
		t.Helper()
		w.sql(t, w.team, `UPDATE device_permissions SET can_send = false WHERE device_id = $1 AND user_id = $2`, w.device, w.member)
		w.judge(t, what, on, w.flags(t, kc.OpItemFlagsRaise, w.team, w.device, w.memberSub, `["read"]`, `["read","send"]`), code)
	}
	raise("applied", "")
	for held, code := range map[string]string{store.HeldWorkspaceMoving: kc.CodeMembershipsBehind, store.HeldWorkspaceBusy: kc.CodeMembershipsBehind,
		store.HeldReturnUnsettled: kc.CodeMembershipsBehind, store.HeldEnableUnproven: ""} {
		w.exec(ctx, t, `UPDATE contract_accounts SET apply_held = $2, apply_held_since = clock_timestamp() WHERE sub = $1`, w.memberSub, held)
		raise("held, "+held, code)
		if code != "" {
			w.observe(t)
			raise("observe, "+held, "")
			w.enforce(t)
		}
	}
	w.exec(ctx, t, `UPDATE contract_accounts SET apply_held = NULL, apply_held_since = NULL, applied_version = applied_version - 1 WHERE sub = $1`, w.memberSub)
	raise("stored and not applied", kc.CodeMembershipsBehind)
	w.observe(t)
	raise("stored and not applied, at observe", "")
}

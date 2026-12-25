package store_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/store"
)

// The switch to enforce and the reading of a dry run (contract_switch.go).

// newSwitchWorld is a team whose member the documents remove, at observe
// with all the switch asks for.
func newSwitchWorld(t *testing.T) *heldWorld {
	t.Helper()
	w := newHeldWorld(t)
	w.lists(t, w.p, "")
	w.observing(t)
	return w
}

func (w *applyWorld) mode(t *testing.T) string {
	t.Helper()
	s, err := w.c.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s.Mode
}

// refused checks that err refuses for exactly want, with the plan only for
// another digest.
func refused(t *testing.T, err error, want ...string) *store.EnforceRefusal {
	t.Helper()
	var not *store.EnforceRefusal
	if !errors.Is(err, store.ErrEnforceNotReady) || !errors.As(err, &not) || !slices.Equal(not.Reasons, want) {
		t.Fatalf("refused with %v, want %v", err, want)
	}
	if (not.Plan != nil) != slices.Equal(want, []string{store.EnforceAnotherPlan}) {
		t.Fatalf("%v with the plan %v", want, not.Plan)
	}
	return not
}

// TestSwitchGate: each thing the switch asks for, missing alone, refuses it
// with its own reason, and nothing changes. All of them are said at once.
func TestSwitchGate(t *testing.T) {
	w := newSwitchWorld(t)
	ctx := context.Background()
	digest := w.plan(t).Digest()
	ready := func() {
		w.exec(t, `UPDATE contract_accounts SET answer_agrees = true, generation = (SELECT generation FROM contract_state)`)
		w.exec(t, `UPDATE contract_state SET generation_confirmed = true, mode = 'observe', events_paused_at = NULL`)
		w.observing(t)
	}
	for _, c := range []struct{ reason, sql string }{
		{store.EnforceMode, `UPDATE contract_state SET mode = 'off', events_paused_at = clock_timestamp()`},
		{store.EnforceUnconfirmed, `UPDATE contract_state SET generation_confirmed = false`},
		{store.EnforceRoundNotDone, `UPDATE contract_state SET round_generation = gen_random_uuid()`},
		{store.EnforceRoundNotDone, `UPDATE contract_state SET round_generation = NULL`},
		{store.EnforceFeedStale, `UPDATE contract_state SET feed_read_at = clock_timestamp() - interval '601 seconds'`},
		{store.EnforceFeedStale, `UPDATE contract_state SET published_through = clock_timestamp() - interval '601 seconds'`},
		{store.EnforceFeedStale, `UPDATE contract_state SET published_through = NULL`},
		{store.EnforceFeedError, `UPDATE contract_state SET feed_error = 'gap', feed_error_at = clock_timestamp()`},
		{store.EnforceRoundError, `UPDATE contract_state SET round_error = 'gap', round_error_at = clock_timestamp()`},
		{store.EnforcePersonMissing, `UPDATE contract_accounts SET generation = gen_random_uuid() WHERE sub = (SELECT min(sub::text)::uuid FROM contract_accounts)`},
		{store.EnforcePersonStale, `UPDATE contract_accounts SET answer_at = clock_timestamp() - interval '61 minutes' WHERE sub = (SELECT min(sub::text)::uuid FROM contract_accounts)`},
		{store.EnforcePersonBehind, `UPDATE contract_accounts SET answer_agrees = false WHERE sub = (SELECT min(sub::text)::uuid FROM contract_accounts)`},
		{store.EnforceErrorSinceAsk, `UPDATE contract_state SET error_at = clock_timestamp(), error_class = 'gap'`},
	} {
		ready()
		w.exec(t, c.sql)
		sum, mode := w.checksum(t), w.mode(t)
		_, err := w.c.SwitchToEnforce(ctx, digest, "ana")
		refused(t, err, c.reason)
		if w.checksum(t) != sum || w.mode(t) != mode {
			t.Fatalf("%s: a refused switch wrote", c.reason)
		}
	}
	// A person linked since, whom nobody asked about.
	ready()
	w.person(t)
	_, err := w.c.SwitchToEnforce(ctx, digest, "ana")
	refused(t, err, store.EnforcePersonMissing, store.EnforcePersonStale)
	if _, err := w.c.SwitchToEnforce(ctx, digest, ""); err == nil || w.mode(t) != store.ContractObserve {
		t.Fatalf("with nobody's name: %v", err)
	}
	if n := w.acts(t); len(n) != 0 {
		t.Fatalf("refusals recorded: %v", n)
	}
}

// TestSwitchRefusesAnotherDigest: a row changed after the dry run was read
// refuses the switch, which says the new lines.
func TestSwitchRefusesAnotherDigest(t *testing.T) {
	w := newSwitchWorld(t)
	ctx := context.Background()
	digest := w.plan(t).Digest()
	w.session(t, w.p.user, w.team, w.at(t, "-1 minute"), uuid.Nil)
	_, err := w.c.SwitchToEnforce(ctx, digest, "ana")
	not := refused(t, err, store.EnforceAnotherPlan)
	if !strings.Contains(strings.Join(not.Plan.Lines(), "\n"), "sessions=1 ") || w.mode(t) != store.ContractObserve {
		t.Fatalf("the new lines: %v", not.Plan.Lines())
	}
	if out, err := w.c.SwitchToEnforce(ctx, not.Plan.Digest(), "ana"); err != nil || !out.Changed || out.From != store.ContractObserve {
		t.Fatalf("with the new digest: %+v %v", out, err)
	}
	// Already there, whatever the digest.
	if out, err := w.c.SwitchToEnforce(ctx, digest, "ana"); err != nil || out.Changed {
		t.Fatalf("again: %+v %v", out, err)
	}
	if got := w.acts(t); !slices.Equal(got, []string{"mode_enforce enforce ana"}) {
		t.Fatalf("the acts: %v", got)
	}
}

// TestSwitchSeesADocumentStoredWhileItWaits: the switch waits for a
// document being stored, and its plan has it: what it changed, and what it
// names for the first time, which no row the switch writes would show.
func TestSwitchSeesADocumentStoredWhileItWaits(t *testing.T) {
	for _, c := range []struct{ name, sql, line string }{
		{"a person's status", `UPDATE contract_accounts SET doc = jsonb_set(doc, '{status}', '"disabled"'), disabled_at = clock_timestamp()
			WHERE sub = $1 AND $2::uuid IS NOT NULL`, store.ApplyAccountSuspended},
		{"a team", `INSERT INTO contract_workspaces (workspace_id, kind, wversion, status) SELECT $2, 'team', 1, 'open' WHERE $1::uuid IS NOT NULL`,
			store.PlanTeamOwnerless},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newSwitchWorld(t)
			ctx := context.Background()
			empty := w.applyWorld.team(t, "Piloto")
			digest := w.plan(t).Digest()
			// As a document's transaction: it holds the state's row, and
			// writes.
			tx, err := w.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx) //nolint:errcheck // committed below
			var pid int
			if err := tx.QueryRow(ctx, `SELECT pg_backend_pid() FROM contract_state FOR SHARE`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, c.sql, w.owner.sub, empty); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := w.c.SwitchToEnforce(ctx, digest, "ana")
				done <- err
			}()
			waitBlockedOn(t, w.pool, pid, 1)
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case err = <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("the switch never ended")
			}
			not := refused(t, err, store.EnforceAnotherPlan)
			if !slices.ContainsFunc(not.Plan.Lines(), func(l string) bool { return strings.HasPrefix(l, c.line) }) {
				t.Fatalf("the plan lacks what was stored meanwhile: %v", not.Plan.Lines())
			}
		})
	}
}

// TestSwitchRefusesAPersonBehind: a platform that answers a lower version
// than the one stored, as one restored does, refuses the switch however
// fresh that answer is.
func TestSwitchRefusesAPersonBehind(t *testing.T) {
	w := newSwitchWorld(t)
	lower := w.last[w.p.sub]
	w.lists(t, w.p, "")
	w.observing(t)
	digest := w.plan(t).Digest()
	storeDocs(t, w.c, store.ContractAnswer, lower)
	_, err := w.c.SwitchToEnforce(context.Background(), digest, "ana")
	refused(t, err, store.EnforcePersonBehind)
	w.answers(t, w.p)
	if _, err := w.c.SwitchToEnforce(context.Background(), digest, "ana"); err != nil {
		t.Fatalf("once it answers what is stored: %v", err)
	}
}

// TestSwitchUnderAMove: neither the switch nor a reading takes a plan that
// leaves out a removal because a number of the team is moving.
func TestSwitchUnderAMove(t *testing.T) {
	for _, reading := range []bool{false, true} {
		t.Run(map[bool]string{false: "the switch", true: "the reading"}[reading], func(t *testing.T) {
			w := newHeldWorld(t)
			ctx := context.Background()
			accept := func(digest [32]byte) error { _, err := w.c.SwitchToEnforce(ctx, digest, "ana"); return err }
			w.reads(t, w.team, w.device, w.owner.user)
			w.lists(t, w.p, "")
			if reading {
				w.settle(t, "unread")
				accept = func(digest [32]byte) error { return w.c.MarkPlanRead(ctx, digest, "ana") }
			} else {
				w.observing(t)
			}
			before := w.plan(t)
			release, err := store.NewDevices(w.pool).HoldMove(ctx, w.team, w.device)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			not := refused(t, accept(before.Digest()), store.EnforceAnotherPlan)
			if err := accept(not.Plan.Digest()); err != nil {
				t.Fatal(err)
			}
			release()
			want := planned(before)
			if len(want) != 1 || !strings.HasPrefix(want[0], store.ApplyMemberLost) || !slices.Contains(not.Plan.Lines(), want[0]) {
				t.Fatalf("read under the move: %v, want %v in it", not.Plan.Lines(), want)
			}
			if got := w.firstPass(t); !slices.Equal(got, want) {
				t.Fatalf("after the move: %v, want what was read: %v", got, want)
			}
		})
	}
}

// TestSwitchMeetsAnotherWrite: a row the switch writes, changed after its
// snapshot by what does not take the state's row, makes it start again.
func TestSwitchMeetsAnotherWrite(t *testing.T) {
	w := newSwitchWorld(t)
	ctx := context.Background()
	digest := w.plan(t).Digest()
	tx, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // committed below
	var pid int
	if err := tx.QueryRow(ctx, `UPDATE contract_accounts SET apply_last_at = clock_timestamp() WHERE sub = $1 RETURNING pg_backend_pid()`, w.p.sub).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := w.c.SwitchToEnforce(ctx, digest, "ana"); done <- err }()
	waitBlockedOn(t, w.pool, pid, 1)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the switch never ended")
	}
	if err != nil || w.mode(t) != store.ContractEnforce {
		t.Fatalf("the switch: %v", err)
	}
}

// wakes checks that do tells the contract's loops at its commit.
func (w *applyWorld) wakes(t *testing.T, do func() error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := w.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Hijack().Close(context.Background()) }() //nolint:errcheck // a test's listener
	if _, err := conn.Exec(ctx, `LISTEN `+store.ContractModeChannel); err != nil {
		t.Fatal(err)
	}
	if err := do(); err != nil {
		t.Fatal(err)
	}
	if err := w.backends.Notice(ctx, conn.Conn(), store.ContractModeChannel, "mode"); err != nil {
		t.Fatalf("nothing woke the leader: %v", err)
	}
}

// everything is every table's rows as one hash each, by table.
func (w *applyWorld) everything(t *testing.T) map[string]string {
	t.Helper()
	ctx := context.Background()
	rows, err := w.pool.Query(ctx, `SELECT c.relname FROM pg_class c WHERE c.relkind = 'r' AND c.relnamespace = current_schema()::regnamespace`)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, table := range tables {
		var sum string
		if err := w.pool.QueryRow(ctx, `SELECT coalesce(md5(string_agg(x::text, E'\n' ORDER BY x::text)), '') FROM `+
			pgx.Identifier{table}.Sanitize()+` x`).Scan(&sum); err != nil {
			t.Fatal(err)
		}
		out[table] = sum
	}
	return out
}

// TestSwitchTouchesNothingElse: the switch writes the mode and the reading,
// clears the markers, and records its act. The times applied stay, or a
// second switch would end again what came after them; so do the events, the
// settings, the assistants and the entitlements.
func TestSwitchTouchesNothingElse(t *testing.T) {
	w := newSwitchWorld(t)
	ctx := context.Background()
	at := w.at(t, "-1 hour")
	store.EnforceModeForTest(t, w.pool)
	w.put(t, w.owner, docSpec{sessions: &at, creds: &at, teams: []docTeam{{id: w.team, role: "owner"}}})
	w.apply(t, w.owner)
	w.observing(t)
	state := func() string {
		var s string
		if err := w.pool.QueryRow(ctx, `SELECT (to_jsonb(s) - ARRAY['mode', 'mode_changed_at', 'updated_at', 'apply_read_generation',
			'apply_read_at', 'apply_read_by', 'apply_read_digest'])::text FROM contract_state s`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	accounts := func() string {
		var s string
		if err := w.pool.QueryRow(ctx, `SELECT string_agg((to_jsonb(a) - ARRAY['applied_generation', 'applied_version', 'apply_last_at'])::text, '|' ORDER BY sub)
			FROM contract_accounts a`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before, stateBefore, accountsBefore := w.everything(t), state(), accounts()
	sum := w.checksum(t)
	plan := w.plan(t)
	if _, err := w.c.SwitchToEnforce(ctx, plan.Digest(), "ana"); err != nil {
		t.Fatal(err)
	}
	after := w.everything(t)
	for table, was := range before {
		writes := slices.Contains([]string{"contract_state", "contract_accounts", "contract_workspaces", "contract_operator_acts"}, table)
		if !writes && after[table] != was {
			t.Errorf("the switch wrote %s", table)
		}
	}
	if state() != stateBefore || accounts() != accountsBefore {
		t.Fatalf("the state or an account changed beside the mode and the markers:\n%s\n%s\n%s\n%s", stateBefore, state(), accountsBefore, accounts())
	}
	for _, line := range strings.Split(sum, "\n") {
		if table, _, _ := strings.Cut(line, " "); !strings.HasPrefix(table, "contract_") && !strings.Contains(w.checksum(t), line) {
			t.Errorf("the switch wrote %s", table)
		}
	}
	var marked int
	if err := w.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM contract_accounts WHERE applied_generation IS NOT NULL OR applied_version IS NOT NULL
			OR apply_last_at IS NOT NULL) + (SELECT count(*) FROM contract_workspaces WHERE applied_wversion IS NOT NULL)`).Scan(&marked); err != nil || marked != 0 {
		t.Fatalf("%d markers stay (%v)", marked, err)
	}
	var read bool
	digest := plan.Digest()
	if err := w.pool.QueryRow(ctx, `SELECT s.apply_read_generation = s.generation AND s.apply_read_by = 'ana' AND s.apply_read_digest = $1
		AND a.digest = $1 FROM contract_state s, contract_operator_acts a`, digest[:]).Scan(&read); err != nil || !read {
		t.Fatalf("the reading is not recorded: %v", err)
	}
}

// TestSwitchAppliesNothing: the switch itself removes nobody; the pass
// does.
func TestSwitchAppliesNothing(t *testing.T) {
	w := newSwitchWorld(t)
	w.wakes(t, func() error {
		_, err := w.c.SwitchToEnforce(context.Background(), w.plan(t).Digest(), "ana")
		return err
	})
	if role, status := w.membership(t, w.team, w.p.user); role != "member" || status != "active" || len(w.open(t)) != 0 {
		t.Fatalf("the switch changed a membership: %q %q", role, status)
	}
	w.firstPass(t)
	if role, _ := w.membership(t, w.team, w.p.user); role != "" {
		t.Fatalf("the pass left them in as %s", role)
	}
}

// TestReadAfterRestore: a new generation's dry run is read only at
// enforce, once it is confirmed, everyone is in it, and its digest is the
// one read. From then on a held person it lists comes back.
func TestReadAfterRestore(t *testing.T) {
	w := newHeldWorld(t)
	ctx := context.Background()
	h, _ := w.removed(t, w.p)
	// The platform restored from before the removal.
	w.gen = uuid.New()
	w.exec(t, `UPDATE contract_state SET generation = $1, generation_confirmed = false`, w.gen)
	old := w.plan(t).Digest()
	refuse := func(digest [32]byte, want ...string) {
		t.Helper()
		sum := w.checksum(t)
		refused(t, w.c.MarkPlanRead(context.Background(), digest, "ana"), want...)
		var read bool
		if err := w.pool.QueryRow(context.Background(), `SELECT apply_read_generation = generation FROM contract_state`).Scan(&read); err != nil || read || w.checksum(t) != sum {
			t.Fatalf("a refused reading was recorded (%v)", err)
		}
	}
	refuse(old, store.EnforceUnconfirmed, store.EnforcePersonMissing)
	w.lists(t, w.owner, "owner")
	w.lists(t, w.p, "member")
	refuse(w.plan(t).Digest(), store.EnforceUnconfirmed)
	w.exec(t, `UPDATE contract_state SET generation_confirmed = true`)
	refuse(old, store.EnforceAnotherPlan)
	w.apply(t, w.p)
	if len(w.open(t)) != 1 {
		t.Fatal("back before the reading")
	}
	w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
	refuse(w.plan(t).Digest(), store.EnforceMode)
	w.exec(t, `UPDATE contract_state SET mode = 'enforce'`)
	plan := w.plan(t)
	w.wakes(t, func() error { return w.c.MarkPlanRead(ctx, plan.Digest(), "ana") })
	if role, _ := w.membership(t, w.team, w.p.user); role != "" || len(w.open(t)) != 1 {
		t.Fatal("the reading itself applied")
	}
	w.firstPass(t)
	if role, _ := w.membership(t, w.team, w.p.user); role != "member" || len(w.open(t)) != 0 {
		t.Fatalf("after the reading: %q, hold %s", role, h.ID)
	}
	if got := w.acts(t); !slices.Equal(got, []string{"plan_read enforce ana"}) {
		t.Fatalf("the acts: %v", got)
	}
}

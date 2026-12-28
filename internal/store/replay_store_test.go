package store_test

import (
	"context"
	"errors"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/ledger"
	"whatserver2/internal/store"
)

// The rule of replay_history_test.go through the real store: the copies of
// generated histories put into a database, the real replay over them, the
// janitor's purge, what people do next, and a second restore over the
// ledger's new lines.

// storeNumber is a history's number in the database.
type storeNumber struct {
	r      store.RestoreForTest
	id     uuid.UUID
	tenant uuid.UUID
	person applyPerson
	truth  store.NumberForTest
}

type storeHistories struct {
	*applyWorld
	devices *store.Devices
	// home is the workspace of a person with no closing, closing that of one
	// with an open closing, and team a team both own.
	home, closing applyPerson
	team          uuid.UUID
	numbers       []*storeNumber
	pn            map[uuid.UUID]string
}

// put makes n the database's number, whole or as a purge left it; one purged
// from the copy was never there.
func (w *storeHistories) put(t *testing.T, n *storeNumber, c store.NumberForTest) {
	t.Helper()
	if c.Gone {
		return
	}
	w.in(t, n.tenant, func(tx pgx.Tx) error {
		ctx := context.Background()
		if _, err := tx.Exec(ctx, `INSERT INTO devices (id, tenant_id, label, pn, status) VALUES ($1, $2, 'Vendas', $3, 'online') ON CONFLICT (id) DO NOTHING`,
			n.id, n.tenant, w.pn[n.id]); err != nil {
			return err
		}
		var by *uuid.UUID
		if c.ByPerson {
			by = &n.person.user
		}
		var at, until *time.Time
		if !c.Live() {
			at, until = &c.DeletedAt, &c.PurgeAfter
		}
		_, err := tx.Exec(ctx, `UPDATE devices SET deleted_at = $2, purge_after = $3, deleted_by = $4, paused = $2::timestamptz IS NOT NULL,
			pause_cause = CASE WHEN $2::timestamptz IS NOT NULL THEN 'deletion' END,
			purge_started_at = CASE WHEN $5 THEN clock_timestamp() END WHERE id = $1`, n.id, at, until, by, c.Started)
		return err
	})
}

// read is the number as the database has it.
func (w *storeHistories) read(t *testing.T, n *storeNumber) store.NumberForTest {
	t.Helper()
	out := store.NumberForTest{Team: n.tenant == w.team, Closing: n.tenant == w.closing.personal}
	w.in(t, n.tenant, func(tx pgx.Tx) error {
		var at, until *time.Time
		err := tx.QueryRow(context.Background(), `SELECT deleted_at, purge_after, deleted_by IS NOT NULL, purge_started_at IS NOT NULL FROM devices WHERE id = $1`,
			n.id).Scan(&at, &until, &out.ByPerson, &out.Started)
		if errors.Is(err, pgx.ErrNoRows) {
			out.Gone = true
			return nil
		}
		if at != nil {
			out.DeletedAt, out.PurgeAfter = *at, *until
		}
		return err
	})
	return out
}

// restore replays lines over the copies: without -leave-excluded it refuses
// exactly for the numbers that need it, and changes nothing.
func (w *storeHistories) restore(t *testing.T, lines []ledger.Line, needs func(*storeNumber) bool) store.ReplayReport {
	t.Helper()
	ctx := context.Background()
	opts := store.ReplayOptions{SnapshotTime: w.at(t, "-90 days"), LedgerAddsNothing: true}
	r, err := store.ReplayLedger(ctx, w.pool, lines, opts)
	for _, n := range w.numbers {
		refused := slices.ContainsFunc(r.Refusals, func(s string) bool { return strings.Contains(s, n.id.String()) })
		if needs != nil && refused != needs(n) {
			t.Fatalf("refused %v without -leave-excluded: %s", refused, n.r)
		}
		n.r.NeedsLeave = refused
		if refused {
			opts.LeaveExcluded = append(opts.LeaveExcluded, n.id)
		}
	}
	if len(opts.LeaveExcluded) == 0 || !errors.Is(err, store.ErrReplayRefused) || len(r.Changes) != 0 {
		t.Fatalf("without -leave-excluded: %v\n%s", err, r)
	}
	if r, err = store.ReplayLedger(ctx, w.pool, lines, opts); err != nil {
		t.Fatalf("the replay: %v\n%s", err, r)
	}
	return r
}

// holds checks the rule on every number, which the report names if deleted.
func (w *storeHistories) holds(t *testing.T, what string, r store.ReplayReport) {
	t.Helper()
	now, report := w.at(t, "0 seconds"), r.String()
	for _, n := range w.numbers {
		after := w.read(t, n)
		check := n.r
		check.Truth, check.Now = n.truth, now.Add(-time.Minute)
		var line string
		for l := range strings.Lines(report) {
			if strings.Contains(l, n.id.String()) {
				line += l
			}
		}
		named := strings.Contains(line, n.id.String()+" in "+n.tenant.String()+" deleted "+after.DeletedAt.UTC().Format(time.RFC3339))
		if broken := check.Broken(after, named, strings.Contains(line, "its purge had started")); broken != "" {
			t.Errorf("%s: %s: truth %+v, after %+v\n%s", what, broken, n.truth, after, n.r)
		}
		// due in the report is what the first pass purges, no more and no less.
		if due := strings.Contains(line, ", due: "); due != after.Due(now) {
			t.Errorf("%s: due in the report %v: after %+v: %s\n%s", what, due, after, line, n.r)
		}
	}
}

// janitor purges what is due, as a pass does, and takes no number that was
// live in truth or could be recovered.
func (w *storeHistories) janitor(t *testing.T, what string) {
	t.Helper()
	ctx := context.Background()
	for _, tenant := range []uuid.UUID{w.team, w.home.personal, w.closing.personal} {
		due, _, _, err := w.devices.DueDeletions(ctx, tenant, 1000)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range due {
			if res, err := store.PurgeDevice(ctx, w.pool, tenant, d.DeviceID, nil, store.PurgeOptions{}); err != nil || !res.Final {
				t.Fatalf("%s: the purge: %+v %v", what, res, err)
			}
		}
	}
	for _, n := range w.numbers {
		if (n.truth.Live() || n.truth.PurgeAfter.After(w.at(t, "0 seconds"))) && !n.truth.Started && !n.r.Copy.Gone && !n.r.GivenUp() && w.read(t, n).Gone {
			t.Errorf("%s: a number was purged that was live, or could be recovered: %s", what, n.r)
		}
	}
}

// storeHistoriesEach is how many histories the store gets of each kind.
const storeHistoriesEach = 4

func TestReplayRuleOnTheStore(t *testing.T) {
	w := &storeHistories{applyWorld: newApplyWorld(t), pn: map[uuid.UUID]string{}}
	ctx := context.Background()
	w.devices = store.NewDevices(w.pool)
	w.home, w.closing = w.person(t), w.person(t)
	w.team = w.applyWorld.team(t, "Vendas", applyMember{user: w.home.user, role: "owner"}, applyMember{user: w.closing.user, role: "owner"})
	open := func() {
		w.exec(t, `DELETE FROM contract_closings`)
		w.exec(t, `INSERT INTO contract_closings (sub, user_id, personal_workspace, seen_at, confirmed_at, purge_due_at, approved_at, approved_by)
			VALUES ($1, $2, $3, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp(), 'Operador')`,
			w.closing.sub, w.closing.user, w.closing.personal)
	}
	open()

	// The last restores of the histories, a few of each kind, moved to the
	// database's clock.
	now, kinds := w.at(t, "0 seconds"), map[string]int{}
	var lines []ledger.Line
	for seed := range uint64(4000) {
		restores := store.ReplayHistoryForTest(1<<32 + seed)
		if len(restores) == 0 {
			continue
		}
		r := restores[len(restores)-1]
		if kinds[r.Kind()] == storeHistoriesEach {
			continue
		}
		kinds[r.Kind()]++
		shift := now.Sub(r.Now)
		move := func(at time.Time) time.Time {
			if at.IsZero() || at.Equal(store.ClosingHoldDate) {
				return at
			}
			return at.Add(shift)
		}
		for _, c := range []*store.NumberForTest{&r.Copy, &r.Truth, &r.After} {
			c.DeletedAt, c.PurgeAfter = move(c.DeletedAt), move(c.PurgeAfter)
		}
		home := w.home
		if r.Copy.Closing {
			home = w.closing
		}
		n := &storeNumber{r: r, id: r.Device, tenant: home.personal, person: home, truth: r.Truth}
		if r.Copy.Team {
			n.tenant = w.team
		}
		workspaces := map[uuid.UUID]uuid.UUID{store.HistoryTeamForTest: w.team, store.HistoryHomeForTest: home.personal}
		seen := map[uuid.UUID]bool{}
		for _, l := range r.Lines {
			if seen[l.EventID] {
				continue
			}
			seen[l.EventID] = true
			l.WorkspaceID, l.OccurredAt = workspaces[l.WorkspaceID], move(l.OccurredAt)
			for _, at := range []**time.Time{&l.DeletedAt, &l.PurgeAfter} {
				if *at != nil {
					moved := move(**at)
					*at = &moved
				}
			}
			if l.ToWorkspaceID != nil {
				l.ToWorkspaceID = &home.personal
			}
			if l.DeletedBy != nil {
				l.DeletedBy = &home.user
			}
			lines = append(lines, l)
		}
		w.numbers = append(w.numbers, n)
		w.pn[n.id] = "55110001" + n.id.String()[:8] + "@s.whatsapp.net"
		w.put(t, n, r.Copy)
	}

	if len(kinds) < 20 {
		t.Errorf("only %d kinds of restore: %v", len(kinds), kinds)
	}
	t.Logf("%d numbers of %d kinds", len(w.numbers), len(kinds))
	report := w.restore(t, lines, func(n *storeNumber) bool { return n.r.NeedsLeave })
	w.holds(t, "the first restore", report)
	// The model of the replay that TestReplayRule runs on is the real one.
	for _, n := range w.numbers {
		// The ledger's word on one left deleted that is live there, but by a
		// deletion that the ledger lacks, is in the report.
		live := n.r.LedgerLive() && (n.r.Action == store.ReplayLeftExcluded || n.r.Action == store.ReplayStaysExcluded || n.r.Copy.Gone)
		for l := range strings.Lines(report.String()) {
			if strings.Contains(l, n.id.String()) && strings.Contains(l, "the ledger has it LIVE") != live {
				t.Errorf("live in the ledger %v: %s", live, l)
			}
		}
		got, want := w.read(t, n), n.r.After
		near := func(a, b time.Time) bool { return a.Sub(b).Abs() < time.Minute || !a.After(now) && !b.After(now) }
		if got.Gone && want.Gone {
			continue
		}
		if got.Gone != want.Gone || got.Live() != want.Live() || got.Held() != want.Held() || got.Started != want.Started || got.ByPerson != want.ByPerson ||
			!near(got.DeletedAt, want.DeletedAt) || !near(got.PurgeAfter, want.PurgeAfter) {
			t.Errorf("the store has %+v, the model %+v: %s", got, want, n.r)
		}
		n.truth.Unledgered = want.Unledgered
	}
	w.janitor(t, "after the first restore")

	// What people do then, each act or nothing, by the store's own rules.
	rnd := rand.New(rand.NewPCG(7, 131)) //nolint:gosec // a fixed seed is the point
	did := map[string]int{}
	for _, n := range w.numbers {
		is := w.read(t, n)
		if is.Gone {
			continue
		}
		owner := n.person.user
		var err error
		act := []string{"nothing", "recover", "purge now", "-now", "recover"}[rnd.IntN(5)]
		if is.Live() && act != "nothing" {
			act = "delete"
		}
		switch act {
		case "delete":
			_, err = w.devices.Quarantine(ctx, n.tenant, owner, n.id, nil)
		case "recover":
			_, err = w.devices.Recover(ctx, n.tenant, owner, n.id)
		case "purge now":
			_, err = w.devices.PurgeNow(ctx, n.tenant, owner, n.id, nil)
		case "-now":
			_, err = store.PurgeDevice(ctx, w.pool, n.tenant, n.id, nil, store.PurgeOptions{Now: true})
		}
		if err == nil {
			did[act]++
		}
	}
	unledgered := map[uuid.UUID]time.Time{}
	for _, n := range w.numbers {
		if n.truth.Unledgered {
			unledgered[n.id] = w.read(t, n).DeletedAt
		}
		n.truth = store.NumberForTest{Gone: true}
	}
	w.janitor(t, "after the acts")
	for _, act := range []string{"delete", "recover", "purge now", "-now"} {
		if did[act] == 0 {
			t.Errorf("no number for %q: %v", act, did)
		}
	}

	// The second restore, of the first copies or of ones from after it.
	path := filepath.Join(t.TempDir(), "deletion-ledger.jsonl")
	for _, tenant := range []uuid.UUID{w.team, w.home.personal, w.closing.personal} {
		if _, err := store.ExportLedger(ctx, w.pool, tenant, &ledger.File{Path: path}); err != nil {
			t.Fatal(err)
		}
	}
	lines = append(lines, readLedger(t, path)...)
	for i, n := range w.numbers {
		n.truth = w.read(t, n)
		if at, ok := unledgered[n.id]; ok && n.truth.DeletedAt.Equal(at) {
			n.truth.Unledgered = true
		}
		if i%2 == 0 || n.truth.Gone {
			w.put(t, n, n.r.Copy)
		}
		n.r.Copy, n.r.Lost = w.read(t, n), false
	}
	for _, tenant := range []uuid.UUID{w.team, w.home.personal, w.closing.personal} {
		w.in(t, tenant, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, `DELETE FROM item_events`); return err })
	}
	open()
	w.holds(t, "the second restore", w.restore(t, lines, nil))
	w.janitor(t, "after the second restore")
}

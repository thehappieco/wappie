package membership

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"
	"github.com/thehappieco/kit/contract/contracttest"

	"whatserver2/internal/blob"
	"whatserver2/internal/ledger"
	"whatserver2/internal/membership/membershiptest"
	"whatserver2/internal/store"
)

// closingBucket is a bucket of these keys, or one that cannot be read, that
// counts its looks.
type closingBucket struct {
	mu    sync.Mutex
	keys  []string
	err   error
	looks int
	// before, when set, runs in each look.
	before func()
}

func (b *closingBucket) List(_ context.Context, prefix, _ string, fn func(blob.ObjectInfo) error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.looks++
	if b.before != nil {
		b.before()
	}
	for _, k := range b.keys {
		if strings.HasPrefix(k, prefix) {
			if err := fn(blob.ObjectInfo{Key: k}); err != nil {
				return err
			}
		}
	}
	return b.err
}

func (b *closingBucket) set(err error, keys ...string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.err, b.keys = err, keys
}

func (b *closingBucket) looked() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.looks
}

// closingWorld is an eventWorld at enforce with one more person, who has two
// numbers of their own and closes their account.
type closingWorld struct {
	*eventWorld
	person, who, own uuid.UUID
	numbers          []uuid.UUID
	files            *closingBucket
	ledger           *ledger.File
	mu               sync.Mutex
	exported         []uuid.UUID
}

func newClosingWorld(t *testing.T) *closingWorld {
	t.Helper()
	w := &closingWorld{eventWorld: newEventWorld(t), files: &closingBucket{},
		ledger: &ledger.File{Path: filepath.Join(t.TempDir(), "ledger.jsonl")}}
	w.person, w.who, w.own = w.heldAtHome(t)
	for n := range 2 {
		d := w.number(t, w.own, "Pessoal", 10+n, w.person)
		w.inWorkspace(t, w.own, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `UPDATE devices SET last_connected_at = clock_timestamp() WHERE id = $1`, d)
			return err
		})
		w.numbers = append(w.numbers, d)
	}
	if err := w.members.SignIn(context.Background(), w.who); err != nil {
		t.Fatal(err)
	}
	w.enforce(t)
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(strings.Join(w.logs.Lines("contract closing"), "\n"))
		}
	})
	return w
}

// closingLeader is a leader whose closings go on at once, and ask as cfg
// says.
func (w *closingWorld) closingLeader(m *Members, logs *membershiptest.Logs, key string, cfg ClosingsConfig) *Leader {
	l := w.leader(m, logs, key)
	cfg.Every, cfg.Files = 20*time.Millisecond, w.files
	cfg.EndMin, cfg.EndMax = or(cfg.EndMin, 20*time.Millisecond), or(cfg.EndMax, 100*time.Millisecond)
	cfg.AskEvery, cfg.AskMax = or(cfg.AskEvery, 20*time.Millisecond), or(cfg.AskMax, 100*time.Millisecond)
	m.Ledger = func(ctx context.Context, ws uuid.UUID) {
		if _, err := store.ExportLedger(ctx, w.pool, ws, w.ledger); err != nil {
			w.logs.Logger().Error("the ledger", "error", err)
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		w.exported = append(w.exported, ws)
	}
	l.Closings, l.ApplyEvery = cfg, 50*time.Millisecond
	return l
}

func (w *closingWorld) closes(t *testing.T) {
	t.Helper()
	if err := w.fake.CloseAccount(w.who.String()); err != nil {
		t.Fatal(err)
	}
}

// closing is the person's closing, open or not, and whether there is one.
func (w *closingWorld) closing(t *testing.T) (store.ClosingRow, bool) {
	t.Helper()
	list, err := w.contract.Closings(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(list.Closings, func(r store.ClosingRow) bool { return r.Sub == w.who })
	if i < 0 {
		return store.ClosingRow{}, false
	}
	return list.Closings[i], true
}

func (w *closingWorld) comesTo(t *testing.T, state store.ClosingState) store.ClosingRow {
	t.Helper()
	var r store.ClosingRow
	eventually(t, soon, "the closing to be "+string(state), func() bool {
		r, _ = w.closing(t)
		return r.State == state
	})
	return r
}

// approves approves the closing on its last day but one, which makes its
// purges due.
func (w *closingWorld) approves(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	w.exec(ctx, t, `UPDATE contract_closings SET seen_at = seen_at - interval '29 days', confirmed_at = confirmed_at - interval '29 days',
		purge_due_at = purge_due_at - interval '29 days'`)
	var err error
	eventually(t, soon, "the approval", func() bool {
		_, _, err = w.contract.ApproveClosing(ctx, w.who, store.ClosingApproval{By: "test", Numbers: len(w.numbers)})
		return !errors.Is(err, store.ErrApplyBusy)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (w *closingWorld) purges(t *testing.T) {
	t.Helper()
	for _, d := range w.numbers {
		if r, err := store.PurgeDevice(context.Background(), w.pool, w.own, d, nil, store.PurgeOptions{}); err != nil || !r.Final {
			t.Fatalf("the purge of %s: %+v %v", d, r, err)
		}
	}
}

// here is what is left of the person: their account, their personal
// workspace and its numbers, deleted ones too.
func (w *closingWorld) here(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	var identity, home bool
	var numbers int
	if err := w.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM platform_identities WHERE sub = $1), EXISTS (SELECT 1 FROM tenants WHERE id = $2)`,
		w.who, w.own).Scan(&identity, &home); err != nil {
		t.Fatal(err)
	}
	w.inWorkspace(t, w.own, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.device_quarantine', 'on', true)`); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM devices`).Scan(&numbers)
	})
	return fmt.Sprintf("account=%v home=%v numbers=%d", identity, home, numbers)
}

const allHere, allGone = "account=true home=true numbers=2", "account=false home=false numbers=0"

// status is a person's account's.
func (w *world) status(t *testing.T, home, user uuid.UUID) (s string) {
	t.Helper()
	w.inWorkspace(t, home, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT status FROM users WHERE id = $1`, user).Scan(&s)
	})
	return s
}

// TestClosingLoopTakesItToTheEnd: a closed account is asked about again, its
// numbers are deleted, held back, and it waits; no time brings it further.
// Approved, it waits for the purges, and then the person goes, whom the
// sweep unsubscribes. Nobody else loses anything.
func TestClosingLoopTakesItToTheEnd(t *testing.T) {
	w := newClosingWorld(t)
	l := w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{AskIdle: 20 * time.Millisecond})
	l.SweepEvery = 50 * time.Millisecond
	run(t, l)
	w.closes(t)
	r := w.comesTo(t, store.ClosingWaiting)
	if r.Numbers != 2 || r.Live != 0 || w.here(t) != allHere {
		t.Fatalf("confirmed: %+v, %s", r, w.here(t))
	}
	w.mu.Lock()
	if !slices.Equal(w.exported, []uuid.UUID{w.own, w.own}) {
		t.Fatalf("the ledger: %v", w.exported)
	}
	w.mu.Unlock()
	w.exec(context.Background(), t, `UPDATE contract_closings SET seen_at = seen_at - interval '60 days', confirmed_at = confirmed_at - interval '60 days',
		purge_due_at = purge_due_at - interval '60 days'`)
	asks := w.fake.Count(contracttest.CallAccount)
	eventually(t, soon, "more asks", func() bool { return w.fake.Count(contracttest.CallAccount) > asks+3 })
	if r, _ := w.closing(t); r.State != store.ClosingWaiting || w.files.looked() != 0 || w.here(t) != allHere {
		t.Fatalf("with no approval: %+v, %d looks, %s", r, w.files.looked(), w.here(t))
	}

	w.approves(t)
	asks = w.fake.Count(contracttest.CallAccount)
	eventually(t, soon, "more asks", func() bool { return w.fake.Count(contracttest.CallAccount) > asks+3 })
	if w.files.looked() != 0 || w.here(t) != allHere {
		t.Fatalf("before the purges: %d looks, %s", w.files.looked(), w.here(t))
	}
	w.purges(t)
	w.comesTo(t, store.ClosingForgotten)
	if w.here(t) != allGone || !w.following(w.who) {
		t.Fatalf("forgotten: %s, following %v", w.here(t), w.following(w.who))
	}
	w.age(context.Background(), t, w.who, OrphanAfter+time.Minute)
	w.comesTo(t, store.ClosingDone)
	if w.following(w.who) || w.role(t, w.team, w.second) != "member" || w.status(t, w.home, w.owner) != "active" {
		t.Fatal("still followed, or somebody else lost something")
	}
	if n := w.logs.Lines("level=ERROR"); len(n) != 0 {
		t.Fatalf("%v", n)
	}
}

// TestClosingOfAPersonWithNoNumber: with nothing to purge, the approval and
// its date are all that keeps the person, and each does.
func TestClosingOfAPersonWithNoNumber(t *testing.T) {
	w := newClosingWorld(t)
	ctx := context.Background()
	w.inWorkspace(t, w.own, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, `DELETE FROM devices`); return err })
	w.numbers = nil
	run(t, w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{AskIdle: 20 * time.Millisecond}))
	w.closes(t)
	w.comesTo(t, store.ClosingWaiting)
	stays := func(what string) {
		t.Helper()
		asks := w.fake.Count(contracttest.CallAccount)
		eventually(t, soon, "more asks", func() bool { return w.fake.Count(contracttest.CallAccount) > asks+3 })
		if here := w.here(t); here != "account=true home=true numbers=0" || w.files.looked() != 0 {
			t.Fatalf("%s: %s, %d looks", what, here, w.files.looked())
		}
	}
	stays("with no approval")
	if _, _, err := w.contract.ApproveClosing(ctx, w.who, store.ClosingApproval{By: "test"}); err != nil {
		t.Fatal(err)
	}
	stays("before its date")
	w.exec(ctx, t, `UPDATE contract_closings SET seen_at = seen_at - interval '29 days', purge_due_at = purge_due_at - interval '29 days',
		confirmed_at = confirmed_at - interval '29 days', approved_at = approved_at - interval '29 days'`)
	w.comesTo(t, store.ClosingForgotten)
	if w.here(t) != allGone {
		t.Fatalf("forgotten: %s", w.here(t))
	}
}

// TestSlowPlatformDoesNotDelayASuspension: while the ask about a closing
// has no answer, another person's disable is applied.
func TestSlowPlatformDoesNotDelayASuspension(t *testing.T) {
	w := newClosingWorld(t)
	hang, asked := make(chan struct{}), make(chan struct{}, 100)
	release := sync.OnceFunc(func() { close(hang) })
	t.Cleanup(release)
	w.fake.Before(contracttest.CallAccount, func(sub string) {
		if sub == w.who.String() {
			asked <- struct{}{}
			<-hang
		}
	})
	run(t, w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{}))
	w.closes(t)
	select {
	case <-asked:
	case <-time.After(soon):
		t.Fatal("the closing is not asked about")
	}
	if err := w.fake.Disable(w.secondSub.String(), time.Now()); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, "the suspension", func() bool {
		var n int
		if err := w.pool.QueryRow(context.Background(), `SELECT count(*) FROM contract_accounts WHERE sub = $1 AND applied_disabled_at IS NOT NULL`, w.secondSub).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	})
	if w.fake.InFlight(contracttest.CallAccount) == 0 {
		t.Fatal("the ask had its answer")
	}
	if r, _ := w.closing(t); r.State != store.ClosingSeen || r.Live != 2 {
		t.Fatalf("with no answer: %+v", r)
	}
	release()
	w.comesTo(t, store.ClosingWaiting)
}

// TestLatePersonIsFollowedAgain: a person forgotten and unsubscribed whose
// late sign-in subscribes to them again is refused, and unsubscribed again;
// and a forgotten closing nobody marked as unsubscribed is marked.
func TestLatePersonIsFollowedAgain(t *testing.T) {
	w := newClosingWorld(t)
	ctx := context.Background()
	l := w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{})
	l.SweepEvery = 50 * time.Millisecond
	run(t, l)
	w.closes(t)
	w.comesTo(t, store.ClosingWaiting)
	w.approves(t)
	w.purges(t)
	w.comesTo(t, store.ClosingForgotten)
	w.age(ctx, t, w.who, OrphanAfter+time.Minute)
	w.comesTo(t, store.ClosingDone)

	if err := w.members.SignIn(ctx, w.who); err == nil {
		t.Fatal("a person forgotten signs in")
	}
	if !w.following(w.who) || w.here(t) != allGone {
		t.Fatalf("the late sign-in: following %v, %s", w.following(w.who), w.here(t))
	}
	w.age(ctx, t, w.who, OrphanAfter+time.Minute)
	eventually(t, soon, "the second unsubscribe", func() bool {
		exists, _, _ := w.row(ctx, t, w.who)
		return !exists && !w.following(w.who)
	})

	w.exec(ctx, t, `UPDATE contract_closings SET unsubscribed_at = NULL`)
	w.comesTo(t, store.ClosingDone)
	eventually(t, soon, "the repair's line", func() bool {
		return len(w.logs.Lines("contract closing: marked as unsubscribed", "closings=1")) == 1
	})
}

// TestTwoLeadersOneClosing: two processes that both take the closing, as
// when one lost the lock and does not know it yet, do each thing once.
func TestTwoLeadersOneClosing(t *testing.T) {
	w := newClosingWorld(t)
	run(t, w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{}))
	logs := &membershiptest.Logs{}
	other := &Members{Client: w.members.Client, Contract: w.contract, Log: logs.Logger(), ModeCache: -1, Pace: time.Millisecond}
	run(t, w.closingLeader(other, logs, lockKey(t), ClosingsConfig{}))
	w.closes(t)
	w.comesTo(t, store.ClosingWaiting)
	w.approves(t)
	w.purges(t)
	w.comesTo(t, store.ClosingForgotten)
	var deleted int
	for _, d := range w.numbers {
		for _, l := range []*membershiptest.Logs{w.logs, logs} {
			deleted += len(l.Lines("contract closing: a number is deleted", d.String()))
		}
	}
	if deleted != 2 || w.here(t) != allGone {
		t.Fatalf("%d deletions of two numbers, %s", deleted, w.here(t))
	}
	for _, l := range []*membershiptest.Logs{w.logs, logs} {
		if e := l.Lines("level=ERROR"); len(e) != 0 {
			t.Fatalf("%v", e)
		}
	}
}

// TestMaintenanceMovesNoClosing: a maintenance start asks nothing about a
// closing and moves none, nor marks one that ended; the next normal start
// does.
func TestMaintenanceMovesNoClosing(t *testing.T) {
	w := newClosingWorld(t)
	ctx := context.Background()
	stop := run(t, w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{Every: time.Hour, AskEvery: time.Hour, AskIdle: time.Hour, AskMax: time.Hour}))
	w.fake.RefuseAlways(contracttest.CallAccount, kc.CodeUnavailable)
	w.closes(t)
	w.comesTo(t, store.ClosingSeen)
	stop()
	w.fake.RefuseAlways(contracttest.CallAccount, "")
	w.exec(ctx, t, `INSERT INTO contract_closings (sub, seen_at, confirmed_at, purge_due_at, approved_at, approved_by, forgotten_at)
		SELECT $1, n, n, n, n, 'test', n FROM (SELECT clock_timestamp()) q(n)`, uuid.New())
	left := func() (n int) {
		if err := w.pool.QueryRow(ctx, `SELECT count(*) FROM contract_closings WHERE forgotten_at IS NOT NULL AND unsubscribed_at IS NULL`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	m := &Members{Client: w.members.Client, Contract: w.contract, Log: w.logs.Logger(), ModeCache: -1, Pace: time.Millisecond, NoApply: true}
	asks := w.fake.Count(contracttest.CallAccount)
	stop = run(t, w.closingLeader(m, w.logs, lockKey(t), ClosingsConfig{}))
	time.Sleep(time.Second)
	if r, _ := w.closing(t); r.State != store.ClosingSeen || r.Live != 2 || left() != 1 || w.fake.Count(contracttest.CallAccount) != asks {
		t.Fatalf("in a maintenance start: %+v, %d unmarked, %d asks", r, left(), w.fake.Count(contracttest.CallAccount)-asks)
	}
	stop()
	run(t, w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{}))
	w.comesTo(t, store.ClosingWaiting)
	if left() != 0 {
		t.Fatal("the one that ended is not marked")
	}
}

// TestObserveMovesNoClosing: back at observe nothing of a closing goes on,
// and it does again at enforce.
func TestObserveMovesNoClosing(t *testing.T) {
	w := newClosingWorld(t)
	w.fake.RefuseAlways(contracttest.CallAccount, kc.CodeUnavailable)
	run(t, w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{}))
	w.closes(t)
	w.comesTo(t, store.ClosingSeen)
	w.observe(t)
	time.Sleep(200 * time.Millisecond)
	w.fake.RefuseAlways(contracttest.CallAccount, "")
	asks := w.fake.Count(contracttest.CallAccount)
	time.Sleep(500 * time.Millisecond)
	if r, _ := w.closing(t); r.State != store.ClosingSeen || r.Live != 2 || w.fake.Count(contracttest.CallAccount) != asks {
		t.Fatalf("at observe: %+v, %d asks", r, w.fake.Count(contracttest.CallAccount)-asks)
	}
	w.enforce(t)
	w.comesTo(t, store.ClosingWaiting)
}

// TestClosingTheBucketHides: a bucket that cannot be read, or that holds a
// file no row names, keeps the person, however often it is looked at; no
// file is deleted for it, and the next clean look goes on. The last ask
// comes after the look.
func TestClosingTheBucketHides(t *testing.T) {
	w := newClosingWorld(t)
	w.files.set(errors.New("the bucket's own words"))
	run(t, w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{}))
	w.closes(t)
	w.comesTo(t, store.ClosingWaiting)
	w.approves(t)
	w.purges(t)
	eventually(t, soon, "three looks", func() bool { return w.files.looked() > 2 })
	gone := "account=true home=true numbers=0"
	if r, _ := w.closing(t); r.State != store.ClosingApproved || w.here(t) != gone {
		t.Fatalf("with no bucket: %+v, %s", r, w.here(t))
	}
	if lines := w.logs.Lines("contract closing: a step does not go on", "class=files"); len(lines) != 1 || strings.Contains(w.logs.String(), "own words") {
		t.Fatalf("the log: %v", lines)
	}
	w.files.set(nil, w.own.String()+"/a")
	looks := w.files.looked()
	eventually(t, soon, "three more looks", func() bool { return w.files.looked() > looks+2 })
	if r, _ := w.closing(t); r.State != store.ClosingApproved || w.here(t) != gone {
		t.Fatalf("with a file left: %+v, %s", r, w.here(t))
	}
	if n := len(w.logs.Lines("contract closing: the person is not forgotten yet", "files_left")); n != 1 {
		t.Fatalf("said %d times", n)
	}
	var last int
	w.files.mu.Lock()
	w.files.before = func() { last = w.fake.Count(contracttest.CallAccount) }
	w.files.mu.Unlock()
	w.files.set(nil)
	w.comesTo(t, store.ClosingForgotten)
	w.files.mu.Lock()
	defer w.files.mu.Unlock()
	if w.fake.Count(contracttest.CallAccount) <= last {
		t.Fatal("the platform is not asked after the last look")
	}
}

// TestClosingOfAHeldPerson: while a hold elsewhere needs the account, only
// it is left, and stays. Over 13 months later the platform knows the person
// no more; the hold's end still lets them go.
func TestClosingOfAHeldPerson(t *testing.T) {
	w := newClosingWorld(t)
	ctx := context.Background()
	if err := w.fake.SetRole(w.team.String(), w.who.String(), kc.RoleMember); err != nil {
		t.Fatal(err)
	}
	w.inWorkspace(t, w.team, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO workspace_memberships (tenant_id, user_id, role) VALUES ($1, $2, 'member')`, w.team, w.person)
		return err
	})
	w.number(t, w.team, "Suporte", 20, w.person)
	if err := w.members.SignIn(ctx, w.who); err != nil {
		t.Fatal(err)
	}
	run(t, w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{AskIdle: 20 * time.Millisecond}))
	w.closes(t)
	w.comesTo(t, store.ClosingWaiting)
	w.approves(t)
	w.purges(t)
	w.comesTo(t, store.ClosingHeld)
	left := "account=true home=false numbers=0"
	looks := w.files.looked()
	eventually(t, soon, "three more looks", func() bool { return w.files.looked() > looks+2 })
	if r, _ := w.closing(t); r.State != store.ClosingHeld || w.here(t) != left {
		t.Fatalf("held: %+v, %s", r, w.here(t))
	}
	if n := len(w.logs.Lines("contract closing: the person is not forgotten yet", "hold_open")); n != 1 {
		t.Fatalf("said %d times", n)
	}

	w.fake.RefuseAlways(contracttest.CallAccount, kc.CodeNotFound)
	w.fake.RefuseAlways(contracttest.CallSubscribe, kc.CodeNotFound)
	w.exec(ctx, t, `UPDATE contract_closings SET seen_at = seen_at - interval '14 months', confirmed_at = confirmed_at - interval '14 months',
		purge_due_at = purge_due_at - interval '14 months', approved_at = approved_at - interval '14 months'`)
	w.exec(ctx, t, `UPDATE contract_holds SET opened_at = opened_at - interval '16 months'`)
	holds, err := w.contract.Holds(ctx, true)
	if err != nil || len(holds) != 1 {
		t.Fatalf("the holds: %+v %v", holds, err)
	}
	eventually(t, soon, "the platform to know them no more", func() bool {
		outlived, err := w.contract.HoldOutlived(ctx, holds[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		return outlived
	})
	if w.here(t) != left {
		t.Fatalf("not known at the platform: %s", w.here(t))
	}
	if _, err := w.contract.ReleaseHold(ctx, holds[0].ID, "test", 1); err != nil {
		t.Fatal(err)
	}
	w.comesTo(t, store.ClosingForgotten)
	if w.here(t) != allGone {
		t.Fatalf("after the hold: %s", w.here(t))
	}
}

// TestClosingContradicted: the platform says the account is not closed while
// the stored document does, as a restored platform may. No number goes, one
// ERROR is recorded, and the document that ends it ends the closing.
func TestClosingContradicted(t *testing.T) {
	w := newClosingWorld(t)
	ctx := context.Background()
	w.members.ApplyPending(ctx)
	var gen uuid.UUID
	var version int64
	if err := w.pool.QueryRow(ctx, `SELECT generation, version FROM contract_accounts WHERE sub = $1`, w.who).Scan(&gen, &version); err != nil {
		t.Fatal(err)
	}
	if out, err := w.contract.StoreDocuments(ctx, store.ContractAnswer, store.ContractDoc{Sub: w.who, Generation: gen, Version: version + 1, Status: kc.AccountClosed,
		Raw: fmt.Appendf(nil, `{"sub":%q,"generation":%q,"version":%d,"status":"closed","workspaces":[]}`, w.who, gen, version+1)}); err != nil || out[0] != store.ContractDocStored {
		t.Fatalf("%v %v", out, err)
	}
	run(t, w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{}))
	eventually(t, soon, "the ERROR", func() bool {
		return len(w.logs.Lines("level=ERROR", "contract closing: the platform does not say again")) > 0
	})
	asks := w.fake.Count(contracttest.CallAccount)
	eventually(t, soon, "more asks", func() bool { return w.fake.Count(contracttest.CallAccount) > asks+3 })
	if r, ok := w.closing(t); !ok || r.ConfirmedAt != nil || r.Live != 2 {
		t.Fatalf("contradicted: %+v %v", r, ok)
	}
	if n := len(w.logs.Lines("level=ERROR", "contract closing")); n != 1 {
		t.Fatalf("%d ERROR lines", n)
	}
	var class string
	if err := w.pool.QueryRow(ctx, `SELECT error_class FROM contract_state`).Scan(&class); err != nil || class != store.ContractErrorClosingContradicted {
		t.Fatalf("recorded: %q %v", class, err)
	}
	// Two changes at the platform go past the stored version.
	for range 2 {
		if err := w.fake.Disable(w.who.String(), time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := w.fake.Enable(w.who.String()); err != nil {
			t.Fatal(err)
		}
		w.members.SignIn(ctx, w.who)
	}
	eventually(t, soon, "the closing to end", func() bool {
		r, ok := w.closing(t)
		return !ok || r.State == store.ClosingCancelled || r.CanceledAt != nil
	})
	if w.here(t) != allHere {
		t.Fatalf("after it: %s", w.here(t))
	}
	eventually(t, soon, "the account back", func() bool { return w.status(t, w.own, w.person) == "active" })
}

// TestClosingWaitsForTheApply: a closing whose document is not wholly
// applied asks and deletes nothing, and one closing that fails keeps no
// other.
func TestClosingWaitsForTheApply(t *testing.T) {
	w := newClosingWorld(t)
	ctx := context.Background()
	_, other, _ := w.heldAtHome(t)
	if err := w.members.SignIn(ctx, other); err != nil {
		t.Fatal(err)
	}
	w.fake.RefuseAlways(contracttest.CallAccount, kc.CodeUnavailable)
	stop := run(t, w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{}))
	w.closes(t)
	w.comesTo(t, store.ClosingSeen)
	stop()
	w.exec(ctx, t, `UPDATE contract_accounts SET applied_version = applied_version - 1 WHERE sub = $1`, w.who)
	w.failFor(t, w.who)
	var mu sync.Mutex
	asked := map[string]int{}
	w.fake.Before(contracttest.CallAccount, func(sub string) { mu.Lock(); defer mu.Unlock(); asked[sub]++ })
	w.fake.RefuseAlways(contracttest.CallAccount, "")
	run(t, w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{}))
	if err := w.fake.CloseAccount(other.String()); err != nil {
		t.Fatal(err)
	}
	eventually(t, soon, "the other's closing", func() bool {
		var n int
		if err := w.pool.QueryRow(ctx, `SELECT count(*) FROM contract_closings WHERE sub = $1 AND confirmed_at IS NOT NULL`, other).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	})
	if r, _ := w.closing(t); r.State != store.ClosingSeen || r.Live != 2 {
		t.Fatalf("not applied: %+v", r)
	}
	mu.Lock()
	defer mu.Unlock()
	if asked[w.who.String()] != 0 {
		t.Fatalf("asked %d times about a document not applied", asked[w.who.String()])
	}
}

// TestClosingAsksLessInSilence: a platform that gives no document is asked
// less and less often, and again at the step's own pace once it does.
func TestClosingAsksLessInSilence(t *testing.T) {
	w := newClosingWorld(t)
	w.fake.RefuseAlways(contracttest.CallAccount, kc.CodeUnavailable)
	run(t, w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{AskEvery: 40 * time.Millisecond, AskMax: 4 * time.Second}))
	w.closes(t)
	w.comesTo(t, store.ClosingSeen)
	time.Sleep(2 * time.Second)
	// The client itself asks a second time.
	if n := w.fake.Count(contracttest.CallAccount); n < 4 || n > 20 {
		t.Fatalf("%d requests in 2 seconds of silence", n)
	}
	w.fake.RefuseAlways(contracttest.CallAccount, "")
	w.comesTo(t, store.ClosingWaiting)
}

// TestClosingAskCadence: rarely with no step to take, often with one, and
// less and less often in silence.
func TestClosingAskCadence(t *testing.T) {
	w := &closingWork{}
	for _, tc := range []struct {
		silent int
		step   bool
		want   time.Duration
	}{
		{0, false, 30 * time.Minute}, {1, false, time.Hour}, {9, false, time.Hour},
		{0, true, 5 * time.Minute}, {1, true, 10 * time.Minute}, {2, true, 20 * time.Minute}, {4, true, time.Hour}, {500, true, time.Hour},
	} {
		at := func(ago time.Duration) *closingAt { return &closingAt{asked: time.Now().Add(-ago), silent: tc.silent} }
		if w.askDue(at(tc.want-time.Minute), tc.step) || !w.askDue(at(tc.want), tc.step) {
			t.Errorf("silent %d, step %v: not every %s", tc.silent, tc.step, tc.want)
		}
	}
	if !w.askDue(&closingAt{}, false) {
		t.Error("a start does not ask at once")
	}
	// The answer a step waited for still serves at the next one, and the
	// look at the bucket still does after the last ask and the store's look.
	if closingAskEvery > store.HoldAnswerFor || closingFilesWait+5*time.Minute >= store.ClosingFilesFor {
		t.Error("an answer or a look at the bucket ages before its step")
	}
}

// TestClosingSaysWhyOnce: a look through the workspaces that ran out of time
// is one ERROR, however often it does, and every other refusal one line.
func TestClosingSaysWhyOnce(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		err  error
		line string
	}{
		{store.ErrClosingLook, "level=ERROR"},
		{store.ErrApplyBusy, "level=INFO"},
		{fmt.Errorf("%w: x", store.ErrClosingMismatch), "class=mismatch"},
		{store.ErrClosingUnsettled, "class=unsettled"},
		{store.ErrClosingActive, "class=active"},
		{store.ErrClosingNumbersLeft, "class=numbers_left"},
		{errors.New("some words"), "class=other"},
	} {
		logs := &membershiptest.Logs{}
		w, at := &closingWork{m: &Members{Log: logs.Logger()}}, &closingAt{}
		for range 3 {
			if err := w.failed(ctx, uuid.New(), at, tc.err); err != nil {
				t.Fatalf("%v ends the pass: %v", tc.err, err)
			}
		}
		if n := len(logs.Lines("contract closing: ", tc.line)); n != 1 || strings.Contains(logs.String(), "some words") {
			t.Errorf("%v: %d lines\n%s", tc.err, n, logs)
		}
	}
	w, logs := &closingWork{}, &membershiptest.Logs{}
	w.m = &Members{Log: logs.Logger()}
	for _, quiet := range []error{nil, store.ErrNotFound, store.ErrClosingCancelled, store.ErrClosingForgotten, store.ErrClosingUnconfirmed} {
		if err := w.failed(ctx, uuid.New(), &closingAt{}, quiet); err != nil || logs.String() != "" {
			t.Errorf("%v: %v, %s", quiet, err, logs)
		}
	}
	if err := w.failed(ctx, uuid.New(), &closingAt{}, store.ErrApplyNeedsEnforce); !errors.Is(err, store.ErrApplyNeedsEnforce) {
		t.Errorf("below enforce: %v", err)
	}
}

// TestPurgeHoldKeepsThePerson: with the purges on hold nobody is taken out
// of a workspace or forgotten, approved or not, which is said once; with
// them on again the closing ends.
func TestPurgeHoldKeepsThePerson(t *testing.T) {
	w := newClosingWorld(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	held := w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{Hold: true})
	ended := make(chan struct{})
	go func() { defer close(ended); held.Run(ctx) }()
	w.closes(t)
	w.comesTo(t, store.ClosingWaiting)
	w.approves(t)
	w.purges(t)
	const line = "contract closing: WS_DELETED_NUMBER_PURGE is hold"
	eventually(t, soon, "the hold to be said", func() bool { return len(w.logs.Lines(line)) > 0 })
	time.Sleep(300 * time.Millisecond)
	stop()
	<-ended
	if n := len(w.logs.Lines(line)); n != 1 || w.files.looked() != 0 || w.here(t) != "account=true home=true numbers=0" {
		t.Fatalf("on hold: said %d times, %d looks, %s", n, w.files.looked(), w.here(t))
	}
	run(t, w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{}))
	w.comesTo(t, store.ClosingForgotten)
}

// TestDocumentsEndIsInTheLedger: the numbers an active document brings back
// are in the deletion ledger when the apply returns: a restore would else
// delete them again.
func TestDocumentsEndIsInTheLedger(t *testing.T) {
	w := newClosingWorld(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	l := w.closingLeader(w.members, w.logs, lockKey(t), ClosingsConfig{})
	ended := make(chan struct{})
	go func() { defer close(ended); l.Run(ctx) }()
	w.closes(t)
	w.comesTo(t, store.ClosingWaiting)
	stop()
	<-ended

	ctx = context.Background()
	var gen uuid.UUID
	var version int64
	if err := w.pool.QueryRow(ctx, `SELECT generation, version FROM contract_accounts WHERE sub = $1`, w.who).Scan(&gen, &version); err != nil {
		t.Fatal(err)
	}
	if out, err := w.contract.StoreDocuments(ctx, store.ContractFeed, store.ContractDoc{Sub: w.who, Generation: gen, Version: version + 1, Status: kc.AccountActive,
		Workspaces: []store.ContractDocWorkspace{{ID: w.own, Kind: "personal", Role: "owner", Status: "open", WVersion: version + 1}},
		Raw: fmt.Appendf(nil, `{"sub":%q,"generation":%q,"version":%d,"status":"active","workspaces":[{"id":%q,"kind":"personal","role":"owner","status":"open","wversion":%d,"name":null}]}`,
			w.who, gen, version+1, w.own, version+1)}); err != nil || out[0] != store.ContractDocStored {
		t.Fatalf("%v %v", out, err)
	}
	w.members.ApplyPending(ctx)
	if w.here(t) != allHere {
		t.Fatalf("after it: %s", w.here(t))
	}
	f, err := os.Open(w.ledger.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // Read-only.
	read, err := ledger.Read(f)
	if err != nil {
		t.Fatal(err)
	}
	var back []uuid.UUID
	for _, line := range read.Lines {
		if line.Type == ledger.TypeRecovered {
			back = append(back, line.DeviceID)
		}
	}
	if len(back) != 2 || !slices.Contains(back, w.numbers[0]) || !slices.Contains(back, w.numbers[1]) {
		t.Fatalf("the ledger brings back %v of %v", back, w.numbers)
	}
}

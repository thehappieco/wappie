package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/thehappieco/kit/contract/contracttest"
	"go.mau.fi/whatsmeow/types"

	"whatserver2/internal/blob"
	"whatserver2/internal/config"
	"whatserver2/internal/domain"
	"whatserver2/internal/ledger"
	"whatserver2/internal/mailer"
	"whatserver2/internal/media"
	"whatserver2/internal/membership"
	"whatserver2/internal/pg"
	"whatserver2/internal/store"
	"whatserver2/internal/wa"
)

// The whole life of a closing, through the leader, the operator's commands,
// the alerts and the janitor, against a platform and a bucket of the test's.

// lifeBucket is a bucket the janitor deletes from and the closings look at.
type lifeBucket struct {
	mu   sync.Mutex
	keys map[string]bool
	err  error
	// looked, when set, runs in each look.
	looked func()
}

func (b *lifeBucket) Configured() bool { return true }

func (b *lifeBucket) Delete(_ context.Context, key string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err == nil {
		delete(b.keys, key)
	}
	return b.err
}

func (b *lifeBucket) List(_ context.Context, prefix, _ string, fn func(blob.ObjectInfo) error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.looked != nil {
		b.looked()
	}
	for k := range b.keys {
		if strings.HasPrefix(k, prefix) {
			if err := fn(blob.ObjectInfo{Key: k}); err != nil {
				return err
			}
		}
	}
	return b.err
}

func (b *lifeBucket) fail(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.err = err
}

// left are the workspace's files.
func (b *lifeBucket) left(ws uuid.UUID) (n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k := range b.keys {
		if strings.HasPrefix(k, ws.String()+"/") {
			n++
		}
	}
	return n
}

// closingLife is a closer whose documents a platform of the test's sends: p
// has two numbers with a file each, one with a WhatsApp session, and is in a
// team with a number its owner reads too.
type closingLife struct {
	*closer
	server   *platformWorld
	app      *app
	bucket   *lifeBucket
	unlinker *fakeSessionUnlinker
	mail     string
}

func newClosingLife(t *testing.T) *closingLife {
	t.Helper()
	s := newPlatformWorld(t)
	r := &reader{opWorld: s.opWorld}
	r.owner, r.p = s.known(t), s.known(t)
	r.team = s.shared(t, "Vendas", r.owner, map[opPerson]string{r.p: "member"})
	r.device = s.number(t, r.team, r.owner, r.p)
	w := &closingLife{closer: &closer{reader: r}, server: s, bucket: &lifeBucket{keys: map[string]bool{}},
		unlinker: &fakeSessionUnlinker{pool: s.pool}, mail: t.TempDir()}
	w.tools = closingTools{files: w.bucket}
	execSQL(t, w.pool, `CREATE TABLE whatsmeow_device (jid text PRIMARY KEY, registration_id bigint NOT NULL)`)
	execSQL(t, w.pool, `CREATE TABLE whatsmeow_privacy_tokens (our_jid text, their_jid text, token bytea NOT NULL, timestamp bigint NOT NULL, PRIMARY KEY (our_jid, their_jid))`)
	w.app = &app{log: slog.New(slog.DiscardHandler), pools: &pg.Pools{Live: s.pool, History: s.pool, API: s.pool}, devices: store.NewDevices(s.pool),
		storage: store.NewStorage(s.pool), unlinker: w.unlinker, ledger: &ledger.File{Path: filepath.Join(t.TempDir(), "ledger.jsonl")}}
	for range 2 {
		d := w.linked(t)
		w.own = append(w.own, d)
		w.file(t, w.p.user, d)
	}
	w.file(t, w.team, w.device)
	jid := types.JID{User: "551191234567", Server: types.DefaultUserServer}
	if err := w.app.devices.SetIdentity(context.Background(), w.p.user.String(), w.own[0].String(), wa.Identity{PN: jid}); err != nil {
		t.Fatal(err)
	}
	if err := w.app.devices.SetStatus(context.Background(), w.p.user.String(), w.own[0].String(), wa.StatusOnline, ""); err != nil {
		t.Fatal(err)
	}
	execSQL(t, w.pool, `INSERT INTO whatsmeow_device (jid, registration_id) VALUES ($1, 7)`, jid.String())

	// The contract observed, everybody's documents stored, and enforced.
	execSQL(t, w.pool, `UPDATE contract_state SET mode = 'observe', events_from = clock_timestamp()`)
	stop := s.serve(t)
	eventually(t, "the documents", func() bool {
		var n int
		if err := w.pool.QueryRow(context.Background(), `SELECT count(*) FROM contract_accounts WHERE doc IS NOT NULL`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 2
	})
	stop()
	w.enforce(t)
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(strings.Join(s.logs.Lines("contract closing"), "\n"))
		}
	})
	return w
}

// file is a message of the number with a stored file.
func (w *closingLife) file(t *testing.T, ws, device uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	uid := uuid.New()
	if _, err := store.NewMessages(w.pool).Insert(ctx, store.InsertMessage{UID: uid, TenantID: ws, DeviceID: device, WAID: uid.String(),
		ChatKey: "chat", Kind: domain.KindMessage, Type: domain.TypeImage, Source: domain.SourceLive, TS: time.Now(), BodySealed: []byte{1},
		Media: &store.InsertMedia{MediaType: "image", FileEncSHA256: []byte(uid.String())}}); err != nil {
		t.Fatal(err)
	}
	key := media.ObjectKey(ws, []byte(uid.String()))
	if err := store.NewMedia(w.pool).MarkDone(ctx, ws, uid, key, 10); err != nil {
		t.Fatal(err)
	}
	w.bucket.keys[key] = true
}

// run is a server from its start until stop, as a restart runs it: nothing
// is kept of the one before. change may alter its closings.
func (w *closingLife) run(t *testing.T, change func(m *membership.Members, cfg *membership.ClosingsConfig, end func())) (stop func(), ended <-chan struct{}) {
	t.Helper()
	s := w.server
	m := &membership.Members{Client: s.members.Client, Contract: w.c, Log: s.logs.Logger(), ModeCache: -1, Pace: time.Millisecond, Ledger: w.app.exportLedger}
	cfg := w.app.closingsConfig()
	cfg.Files = w.bucket
	cfg.Every, cfg.EndMin, cfg.EndMax, cfg.AskEvery, cfg.AskMax = 20*time.Millisecond, 20*time.Millisecond, 100*time.Millisecond, 20*time.Millisecond, 100*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	if change != nil {
		change(m, &cfg, cancel)
	}
	l := &membership.Leader{Members: m, Pool: w.pool, Log: s.logs.Logger(), Key: s.key, Wait: 1, Retry: 50 * time.Millisecond, ModeCheck: 100 * time.Millisecond,
		BackoffMin: 20 * time.Millisecond, BackoffMax: 200 * time.Millisecond, RoundEvery: 200 * time.Millisecond, SweepEvery: 50 * time.Millisecond,
		ApplyEvery: 50 * time.Millisecond, Closings: cfg}
	done := make(chan struct{})
	go func() { defer close(done); l.Run(ctx) }()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return stop, done
}

// comesTo waits until the list says the closing is at state.
func (w *closingLife) comesTo(t *testing.T, state store.ClosingState) {
	t.Helper()
	eventually(t, "the closing to be "+string(state), func() bool {
		list, err := w.c.Closings(context.Background(), true)
		if err != nil {
			t.Fatal(err)
		}
		return len(list.Closings) == 1 && list.Closings[0].State == state
	})
}

func (w *closingLife) closes(t *testing.T) {
	t.Helper()
	if err := w.server.fake.CloseAccount(w.p.sub.String()); err != nil {
		t.Fatal(err)
	}
}

// passes moves the closing's days, and its numbers' dates with them, ago
// before now.
func (w *closingLife) passes(t *testing.T, ago string) {
	t.Helper()
	w.shift(t, ago)
	w.excluded(t, `UPDATE devices SET purge_after = purge_after - $1::interval WHERE purge_after < $2`, ago, store.ClosingHoldDate)
}

// janitor is one pass of it.
func (w *closingLife) janitor() { w.app.maintainOnce(context.Background(), 30*24*time.Hour, w.bucket) }

// here is what is left of p.
func (w *closingLife) here(t *testing.T) string {
	t.Helper()
	var identity, home bool
	if err := w.pool.QueryRow(context.Background(), `SELECT EXISTS (SELECT 1 FROM platform_identities WHERE sub = $1), EXISTS (SELECT 1 FROM tenants WHERE id = $2)`,
		w.p.sub, w.p.user).Scan(&identity, &home); err != nil {
		t.Fatal(err)
	}
	messages := w.count(t, w.p.user, `SELECT count(*) FROM messages`)
	return fmt.Sprintf("account=%v home=%v numbers=%d messages=%d files=%d", identity, home, w.numbers(t, "true"), messages, w.bucket.left(w.p.user))
}

const (
	lifeAll  = "account=true home=true numbers=2 messages=2 files=2"
	lifeNone = "account=false home=false numbers=0 messages=0 files=0"
)

// others checks that the team lost nothing but p.
func (w *closingLife) others(t *testing.T) {
	t.Helper()
	if n := w.count(t, w.team, `SELECT count(*) FROM messages`); n != 1 || w.bucket.left(w.team) != 1 {
		t.Fatalf("the team has %d messages and %d files", n, w.bucket.left(w.team))
	}
	if n := w.count(t, w.team, `SELECT count(*) FROM workspace_memberships WHERE role = 'owner'`); n != 1 {
		t.Fatalf("the team has %d owners", n)
	}
	if n := w.count(t, w.team, `SELECT count(*) FROM device_key_grants WHERE user_id = $1`, w.owner.user); n != 1 {
		t.Fatalf("the owner has %d keys", n)
	}
	if err := w.pool.QueryRow(context.Background(), `SELECT 1 FROM platform_identities WHERE sub = $1`, w.owner.sub).Scan(new(int)); err != nil {
		t.Fatalf("the owner: %v", err)
	}
}

func (w *closingLife) unfollowed(t *testing.T) {
	t.Helper()
	execSQL(t, w.pool, `UPDATE contract_accounts SET subscribed_at = subscribed_at - interval '1 hour' WHERE sub = $1`, w.p.sub)
	w.comesTo(t, store.ClosingDone)
	if w.server.fake.Following("wappie", w.p.sub.String()) {
		t.Fatal("the platform still sends the person")
	}
}

// TestClosingsWholeLife: the closed document, the mail that it waits, show,
// approve, the logout and the purge by the janitor, the person forgotten and
// the platform told to send them no more; nothing goes a day early.
func TestClosingsWholeLife(t *testing.T) {
	w := newClosingLife(t)
	w.run(t, nil)
	w.closes(t)
	w.comesTo(t, store.ClosingWaiting)
	w.passes(t, "10 minutes")
	if c := w.mailed(t, w.mail, mailer.ClosingAlertWaits); c.State != "waiting" || c.Numbers != 2 {
		t.Fatalf("the mail: %+v", c)
	}
	w.passes(t, "26 days")
	w.janitor()
	if w.here(t) != lifeAll || w.unlinker.logouts != 0 {
		t.Fatalf("before an approval: %s, %d logouts", w.here(t), w.unlinker.logouts)
	}
	w.says(t, 0, "show "+w.p.sub.String(), "state=waiting", "number "+w.own[0].String(), "number "+w.own[1].String(), "files: 2 under the workspace's prefix, 0 of them")
	w.says(t, exitRefused, "approve "+w.p.sub.String(), "nothing changed; to go on: contract closings approve "+w.p.sub.String()+" -numbers 2 -by NAME")
	w.says(t, 0, "approve "+w.p.sub.String()+" -numbers 2 -by ana")
	w.janitor()
	time.Sleep(200 * time.Millisecond)
	if w.here(t) != lifeAll {
		t.Fatalf("a day early: %s", w.here(t))
	}
	w.passes(t, "3 days")
	w.janitor()
	if w.unlinker.logouts != 1 || w.numbers(t, "true") != 0 {
		t.Fatalf("the janitor's pass: %d logouts, %s", w.unlinker.logouts, w.here(t))
	}
	w.comesTo(t, store.ClosingForgotten)
	if w.here(t) != lifeNone {
		t.Fatalf("forgotten: %s", w.here(t))
	}
	w.unfollowed(t)
	w.others(t)
	w.says(t, 0, "-all", "user=none workspace=none state=done")
	if e := w.server.logs.Lines("level=ERROR"); len(e) != 0 {
		t.Fatalf("%v", e)
	}
}

// TestClosingsWholeLifeCancelled: cancelled on its last day, approved and
// all, everything is there again, and no time and no pass takes it.
func TestClosingsWholeLifeCancelled(t *testing.T) {
	w := newClosingLife(t)
	w.run(t, nil)
	w.closes(t)
	w.comesTo(t, store.ClosingWaiting)
	w.says(t, 0, "approve "+w.p.sub.String()+" -numbers 2 -by ana")
	w.passes(t, "27 days 23 hours")
	w.janitor()
	w.says(t, 0, "cancel "+w.p.sub.String()+" -by ana")
	w.comesTo(t, store.ClosingCancelled)
	w.passes(t, "40 days")
	asks := w.server.fake.Count(contracttest.CallAccount)
	w.janitor()
	time.Sleep(300 * time.Millisecond)
	w.janitor()
	if n := w.numbers(t, "deleted_at IS NULL AND purge_after IS NULL AND paused"); w.here(t) != lifeAll || n != 2 {
		t.Fatalf("cancelled: %s, %d numbers back", w.here(t), n)
	}
	if n := w.count(t, w.p.user, `SELECT count(*) FROM users WHERE id = $1 AND status = 'active'`, w.p.user); n != 1 {
		t.Fatal("the account is not enabled")
	}
	if n := w.server.fake.Count(contracttest.CallAccount); n != asks {
		t.Fatalf("%d asks about a closing that ended", n-asks)
	}
	w.comesTo(t, store.ClosingCancelled)
	w.others(t)
}

// TestClosingsWholeLifeThroughRestarts: the server ends at each step, right
// after what it did, and the next one goes on from there, doing nothing
// twice.
func TestClosingsWholeLifeThroughRestarts(t *testing.T) {
	w := newClosingLife(t)
	ends := func(what string, change func(m *membership.Members, cfg *membership.ClosingsConfig, end func())) {
		t.Helper()
		stop, ended := w.run(t, change)
		select {
		case <-ended:
		case <-time.After(20 * time.Second):
			t.Fatalf("the server did not come to %s", what)
		}
		stop()
		w.server.fake.Before(contracttest.CallAccount, nil)
	}
	atAsk := func(_ *membership.Members, _ *membership.ClosingsConfig, end func()) {
		w.server.fake.Before(contracttest.CallAccount, func(sub string) {
			if sub == w.p.sub.String() {
				end()
			}
		})
	}
	// Its ledger's export comes right after a number's deletion.
	atNumber := func(m *membership.Members, _ *membership.ClosingsConfig, end func()) {
		m.Ledger = func(context.Context, uuid.UUID) { end() }
	}

	stop, _ := w.run(t, atAsk)
	stop()
	w.closes(t)
	ends("the first ask", atAsk)
	if n := w.numbers(t, "deleted_at IS NOT NULL"); n != 0 {
		t.Fatalf("%d numbers deleted with no answer", n)
	}
	for want := 1; want <= 2; want++ {
		ends("a number's deletion", atNumber)
		if n := w.numbers(t, "deleted_at IS NOT NULL"); n != want {
			t.Fatalf("%d numbers deleted, want %d", n, want)
		}
	}
	stop, _ = w.run(t, nil)
	w.comesTo(t, store.ClosingWaiting)
	stop()
	w.passes(t, "28 days")
	stop, _ = w.run(t, nil)
	w.says(t, 0, "approve "+w.p.sub.String()+" -numbers 2 -by ana")
	stop()
	if w.here(t) != lifeAll {
		t.Fatalf("approved: %s", w.here(t))
	}
	w.janitor()
	ends("the look at the bucket", func(_ *membership.Members, _ *membership.ClosingsConfig, end func()) { w.bucket.looked = end })
	w.bucket.looked = nil
	ends("the last ask", atAsk)
	if here := w.here(t); here != "account=true home=true numbers=0 messages=0 files=0" {
		t.Fatalf("before the last answer: %s", here)
	}
	stop, _ = w.run(t, nil)
	w.comesTo(t, store.ClosingForgotten)
	stop()
	if w.here(t) != lifeNone {
		t.Fatalf("forgotten: %s", w.here(t))
	}
	w.run(t, nil)
	w.unfollowed(t)
	w.others(t)
	for _, d := range w.own {
		if n := len(w.server.logs.Lines("contract closing: a number is deleted", d.String())); n != 1 {
			t.Fatalf("number %s was deleted %d times", d, n)
		}
	}
}

// TestClosingsWholeLifeBucketFails: with a bucket that answers nothing, the
// numbers' files stay, and so does the person, who goes once it answers. A
// file of theirs that no row names keeps them until somebody took it away.
func TestClosingsWholeLifeBucketFails(t *testing.T) {
	w := newClosingLife(t)
	w.run(t, nil)
	w.closes(t)
	w.comesTo(t, store.ClosingWaiting)
	w.says(t, 0, "approve "+w.p.sub.String()+" -numbers 2 -by ana -now")
	w.bucket.fail(errors.New("the bucket does not answer"))
	w.janitor()
	time.Sleep(300 * time.Millisecond)
	w.janitor()
	stays := func(what string, files int) {
		t.Helper()
		time.Sleep(300 * time.Millisecond)
		if here := w.here(t); !strings.HasPrefix(here, "account=true home=true") || w.bucket.left(w.p.user) != files {
			t.Fatalf("%s: %s", what, here)
		}
	}
	stays("no bucket", 2)
	w.says(t, 0, "show "+w.p.sub.String(), "state=approved", "the bucket could not be read")

	lost := w.p.user.String() + "/lost"
	w.bucket.mu.Lock()
	w.bucket.err, w.bucket.keys[lost] = nil, true
	w.bucket.mu.Unlock()
	for range 3 {
		w.janitor()
	}
	eventually(t, "the numbers' files to go", func() bool { return w.bucket.left(w.p.user) == 1 })
	stays("a file no row names", 1)
	w.says(t, 0, "show "+w.p.sub.String(), "blocker: files_left")
	w.bucket.mu.Lock()
	delete(w.bucket.keys, lost)
	w.bucket.mu.Unlock()
	w.comesTo(t, store.ClosingForgotten)
	if w.here(t) != lifeNone {
		t.Fatalf("forgotten: %s", w.here(t))
	}
	w.others(t)
}

// TestClosingsConfigOfTheServer: the leader's closings look at this
// server's bucket, and with none at nil, which keeps everybody, never at a
// store that says there is nothing.
func TestClosingsConfigOfTheServer(t *testing.T) {
	bucket, err := blob.New(config.Storage{Configured: true, Endpoint: "http://127.0.0.1:1", Bucket: "b", AccessKey: "a", SecretKey: "s"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg := (&app{blob: bucket}).closingsConfig(); cfg.Files != store.FileLister(bucket) || cfg.Hold {
		t.Fatalf("with a bucket: %+v", cfg)
	}
	for _, none := range []*blob.Store{nil, {}} {
		if cfg := (&app{blob: none}).closingsConfig(); cfg.Files != nil {
			t.Fatalf("with none: %+v", cfg)
		}
	}
	if cfg := (&app{cfg: config.Config{Deletion: config.Deletion{PurgeHold: true}}}).closingsConfig(); !cfg.Hold {
		t.Fatal("WS_DELETED_NUMBER_PURGE=hold does not reach the closings")
	}
	if !strings.Contains(funcBody(t, rawCode(t, "."), "(a *app) startContract"), "Closings: a.closingsConfig()") {
		t.Fatal("the leader has no closings")
	}
}

// TestReplayedClosingIsNotPurged: over a copy from before the closing, whose
// database knows nothing of it, the ledger's deletions are held back: no
// pass of the janitor purges one or logs it out, however old, until the
// closing is recorded, confirmed and approved again.
func TestReplayedClosingIsNotPurged(t *testing.T) {
	w := newClosingLife(t)
	stop, _ := w.run(t, nil)
	w.closes(t)
	w.comesTo(t, store.ClosingWaiting)
	stop()
	b, err := os.ReadFile(w.app.ledger.Path)
	if err != nil {
		t.Fatal(err)
	}
	read, err := ledger.Read(bytes.NewReader(b))
	if err != nil || len(read.Lines) != 2 {
		t.Fatalf("%+v %v", read, err)
	}
	// The copy, 40 days old, and the deletions of 31 days ago.
	const ago = 31 * 24 * time.Hour
	for i := range read.Lines {
		l := &read.Lines[i]
		deleted, purge := l.DeletedAt.Add(-ago), l.PurgeAfter.Add(-ago)
		l.OccurredAt, l.DeletedAt, l.PurgeAfter = l.OccurredAt.Add(-ago), &deleted, &purge
	}
	execSQL(t, w.pool, `DELETE FROM contract_closings`)
	execSQL(t, w.pool, `DELETE FROM contract_accounts WHERE sub = $1`, w.p.sub)
	w.exec(t, w.p.user, `DELETE FROM item_events`)
	w.excluded(t, `UPDATE devices SET deleted_at = NULL, deleted_by = NULL, purge_after = NULL, wa_leftover = NULL, paused = false, pause_cause = NULL WHERE id = ANY ($1)`, w.own)
	r, err := store.ReplayLedger(context.Background(), w.pool, read.Lines, store.ReplayOptions{SnapshotTime: w.now(t).Add(-40 * 24 * time.Hour)})
	if err != nil || len(r.Changes) != 2 || !strings.Contains(r.String(), "held back until an operator approves the closing") || strings.Contains(r.String(), "2999-01-01") {
		t.Fatalf("the replay: %v\n%s", err, r)
	}
	w.janitor()
	w.janitor()
	if w.here(t) != lifeAll || w.unlinker.logouts != 0 {
		t.Fatalf("after the janitor: %s, %d logouts", w.here(t), w.unlinker.logouts)
	}
	w.run(t, nil)
	w.comesTo(t, store.ClosingWaiting)
	w.janitor()
	if w.here(t) != lifeAll {
		t.Fatalf("recorded again: %s", w.here(t))
	}
}

// TestStatusSaysWhatOnlyTheLeaderMeets: a row the database does not let go
// with the account shows in no look, so the leader records it, and status
// and the mail name it.
func TestStatusSaysWhatOnlyTheLeaderMeets(t *testing.T) {
	w := newClosingLife(t)
	execSQL(t, w.pool, `CREATE TABLE cloud_installations (id int, created_by uuid REFERENCES users (id))`)
	execSQL(t, w.pool, `INSERT INTO cloud_installations VALUES (1, $1)`, w.p.user)
	stop, _ := w.run(t, nil)
	w.closes(t)
	w.comesTo(t, store.ClosingWaiting)
	w.says(t, 0, "approve "+w.p.sub.String()+" -numbers 2 -by ana -now")
	w.janitor()
	eventually(t, "the refusal", func() bool {
		s, err := w.c.State(context.Background())
		return err == nil && s.ErrorClass == store.ContractErrorClosingRefused
	})
	stop()
	w.says(t, 0, "show "+w.p.sub.String(), "blocker: refused_by_database")
	w.shift(t, "3 hours")
	list, err := w.c.Closings(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	blocked := func(want string) {
		t.Helper()
		if s := w.tools.readClosings(context.Background(), w.c, w.now(t)); s.late[w.p.sub] != want {
			t.Fatalf("status: %q, want %q", s.late[w.p.sub], want)
		}
	}
	blocked("refused_by_database")
	if look, err := w.tools.alertLook(context.Background(), w.c, list.Closings[0], false); err != nil || !slices.Equal(look.Blockers, []string{"refused_by_database"}) {
		t.Fatalf("the mail: %+v %v", look, err)
	}
	// Another ERROR since: the log alone has why, and that is said.
	if err := w.c.RecordError(context.Background(), store.ContractErrorClosingContradicted); err != nil {
		t.Fatal(err)
	}
	blocked("nothing seen here blocks it: the server's log has why, contract closing: …")
}

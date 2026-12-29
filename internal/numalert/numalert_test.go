package numalert

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"whatserver2/internal/mailer"
)

const (
	devA    = "0f8f3c52-6a4e-4d43-9a43-7d1f4c1c8b11"
	devB    = "5b0e9f0e-8a77-4f5e-9d2c-3b2a1c0d9e88"
	devC    = "9a1d2c3b-4e5f-4a6b-8c7d-0e1f2a3b4c5d"
	tenantX = "c2b0a4f4-1d0e-4b8f-a3a6-5e6f7a8b9c0d"
	tenantY = "d3c1b5a5-2e1f-4c9a-b4b7-6f7a8b9c0d1e"
)

// t0 is when the owner's number went offline on 2026-12-07.
var t0 = time.Date(2026, 12, 7, 23, 23, 0, 0, time.UTC)

// sent is one mail a rig's Alerts sent.
type sent struct {
	kind string
	nums []mailer.NumberAlert
}

// rig is an Alerts on a directory whose mail is recorded. A restart is a
// new rig on the same directory.
type rig struct {
	a    *Alerts
	mu   sync.Mutex
	sent []sent
	// fail, when set, is what the sends return.
	fail error
	logs *strings.Builder
}

func newRig(t *testing.T, dir string) *rig {
	t.Helper()
	r := &rig{logs: &strings.Builder{}}
	r.a = &Alerts{Dir: dir, After: 30 * time.Minute, Log: slog.New(slog.NewTextHandler(r.logs, nil))}
	r.a.Mail = func(_ context.Context, kind string, nums []mailer.NumberAlert) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.fail != nil {
			return r.fail
		}
		r.sent = append(r.sent, sent{kind: kind, nums: nums})
		return nil
	}
	return r
}

// take returns the mail sent since the last take.
func (r *rig) take() []sent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.sent
	r.sent = nil
	return out
}

func (r *rig) observe(at time.Time, nums ...Number) {
	r.a.Observe(context.Background(), Pass{Numbers: nums}, at)
}

// summary is the mail as "kind:device,device;kind:..." for comparison.
func summary(mails []sent) string {
	var out []string
	for _, m := range mails {
		var ids []string
		for _, n := range m.nums {
			ids = append(ids, n.Device[:4])
		}
		out = append(out, m.kind+":"+strings.Join(ids, ","))
	}
	return strings.Join(out, ";")
}

func down(dev, tenant, reason string) Number {
	return Number{Device: dev, Tenant: tenant, State: "offline", Reason: reason}
}

func up(dev, tenant string) Number { return Number{Device: dev, Tenant: tenant, Online: true} }

// The 405 of 2026-12-07: one mail once the number has been offline for the
// threshold, none before, none again on the next passes, and one when it
// is back.
func TestOfflineAlertCrossesTheThreshold(t *testing.T) {
	r := newRig(t, t.TempDir())
	r.observe(t0.Add(-time.Minute), up(devA, tenantX))
	for m := time.Duration(0); m < 30*time.Minute; m += 30 * time.Second {
		r.observe(t0.Add(m), down(devA, tenantX, "client_outdated"))
	}
	if got := r.take(); len(got) != 0 {
		t.Fatalf("mailed before the threshold: %s", summary(got))
	}
	r.observe(t0.Add(30*time.Minute), down(devA, tenantX, "client_outdated"))
	got := r.take()
	if summary(got) != "offline:0f8f" {
		t.Fatalf("at the threshold: %s", summary(got))
	}
	n := got[0].nums[0]
	if n.Tenant != tenantX || n.State != "offline" || n.Reason != "client_outdated" || !n.Since.Equal(t0) {
		t.Fatalf("alert = %+v", n)
	}
	for m := 31 * time.Minute; m < 20*time.Hour; m += 7 * time.Minute {
		r.observe(t0.Add(m), down(devA, tenantX, "client_outdated"))
	}
	if got := r.take(); len(got) != 0 {
		t.Fatalf("mailed again in the same episode: %s", summary(got))
	}
	back := t0.Add(20 * time.Hour)
	r.observe(back, up(devA, tenantX))
	got = r.take()
	if summary(got) != "online:0f8f" || !got[0].nums[0].Since.Equal(t0) || !got[0].nums[0].Online.Equal(back) {
		t.Fatalf("back online: %+v", got)
	}
	r.observe(back.Add(time.Minute), up(devA, tenantX))
	if got := r.take(); len(got) != 0 {
		t.Fatalf("mailed after the episode: %s", summary(got))
	}
	if !strings.Contains(r.logs.String(), "outcome=sent") || strings.Contains(r.logs.String(), "level=WARN") {
		t.Fatalf("log:\n%s", r.logs)
	}
}

// A number back before the threshold mails nothing, and a new episode
// counts from its own start.
func TestShortEpisodesMailNothing(t *testing.T) {
	r := newRig(t, t.TempDir())
	r.observe(t0, down(devA, tenantX, "disconnected"))
	r.observe(t0.Add(29*time.Minute), down(devA, tenantX, "disconnected"))
	r.observe(t0.Add(29*time.Minute+30*time.Second), up(devA, tenantX))
	r.observe(t0.Add(40*time.Minute), down(devA, tenantX, "disconnected"))
	r.observe(t0.Add(69*time.Minute), down(devA, tenantX, "disconnected"))
	if got := r.take(); len(got) != 0 {
		t.Fatalf("mailed: %s", summary(got))
	}
	r.observe(t0.Add(70*time.Minute), down(devA, tenantX, "disconnected"))
	if got := r.take(); summary(got) != "offline:0f8f" || !got[0].nums[0].Since.Equal(t0.Add(40*time.Minute)) {
		t.Fatalf("second episode: %+v", got)
	}
}

// A restart keeps the open episode, its start and its alert: it neither
// mails the alert again nor starts the count over, and the back-online mail
// still goes.
func TestRestartNeitherRepeatsNorLoses(t *testing.T) {
	dir := t.TempDir()
	first := newRig(t, dir)
	first.observe(t0, down(devA, tenantX, "client_outdated"), down(devB, tenantX, "logged_out"))
	first.observe(t0.Add(20*time.Minute), down(devA, tenantX, "client_outdated"), down(devB, tenantX, "logged_out"))

	// A restart 20 minutes in: the count goes on from t0, not from now.
	second := newRig(t, dir)
	second.observe(t0.Add(25*time.Minute), down(devA, tenantX, "client_outdated"), down(devB, tenantX, "logged_out"))
	if got := second.take(); len(got) != 0 {
		t.Fatalf("mailed early: %s", summary(got))
	}
	second.observe(t0.Add(30*time.Minute), down(devA, tenantX, "client_outdated"), down(devB, tenantX, "logged_out"))
	got := second.take()
	if summary(got) != "offline:0f8f,5b0e" || !got[0].nums[0].Since.Equal(t0) {
		t.Fatalf("after the restart: %+v", got)
	}

	// Another restart: nothing again for the same episode.
	third := newRig(t, dir)
	third.observe(t0.Add(3*time.Hour), down(devA, tenantX, "client_outdated"), down(devB, tenantX, "logged_out"))
	if got := third.take(); len(got) != 0 {
		t.Fatalf("mailed twice for one episode: %s", summary(got))
	}
	third.observe(t0.Add(4*time.Hour), up(devA, tenantX), down(devB, tenantX, "logged_out"))
	if got := third.take(); summary(got) != "online:0f8f" || !got[0].nums[0].Since.Equal(t0) {
		t.Fatalf("back online after restarts: %+v", got)
	}
	info, err := os.Stat(filepath.Join(dir, StateFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", info, err)
	}
}

// A number that stops being live (paused, deleted, its workspace stopped)
// ends its episode with no mail; a workspace whose list failed keeps its
// episodes as they are.
func TestNoLongerLiveEndsQuietly(t *testing.T) {
	r := newRig(t, t.TempDir())
	r.observe(t0, down(devA, tenantX, "disconnected"), down(devB, tenantY, "disconnected"))
	// devA is paused (not in the pass); tenantY's list failed.
	r.a.Observe(context.Background(), Pass{Unread: map[string]bool{tenantY: true}}, t0.Add(10*time.Minute))
	r.observe(t0.Add(40*time.Minute), down(devB, tenantY, "disconnected"))
	got := r.take()
	if summary(got) != "offline:5b0e" || !got[0].nums[0].Since.Equal(t0) {
		t.Fatalf("mail: %+v", got)
	}
	// Alerted, then paused: no back-online mail, and a resume that stays
	// offline is a new episode.
	r.observe(t0.Add(50 * time.Minute))
	r.observe(t0.Add(60*time.Minute), up(devB, tenantY))
	r.observe(t0.Add(61*time.Minute), down(devA, tenantX, "disconnected"))
	r.observe(t0.Add(90*time.Minute), down(devA, tenantX, "disconnected"))
	if got := r.take(); len(got) != 0 {
		t.Fatalf("mailed: %s", summary(got))
	}
	r.observe(t0.Add(91*time.Minute), down(devA, tenantX, "disconnected"))
	if got := r.take(); summary(got) != "offline:0f8f" || !got[0].nums[0].Since.Equal(t0.Add(61*time.Minute)) {
		t.Fatalf("new episode: %+v", got)
	}
}

// Numbers due together go in one mail; one that falls due within mailGap of
// it waits and goes alone once the gap is over, not before.
func TestMailsAreBatchedAndSpaced(t *testing.T) {
	r := newRig(t, t.TempDir())
	r.observe(t0, down(devA, tenantX, "client_outdated"), down(devB, tenantY, "client_outdated"))
	r.observe(t0.Add(2*time.Minute), down(devA, tenantX, "client_outdated"), down(devB, tenantY, "client_outdated"),
		down(devC, tenantX, "logged_out"))
	r.observe(t0.Add(30*time.Minute), down(devA, tenantX, "client_outdated"), down(devB, tenantY, "client_outdated"),
		down(devC, tenantX, "logged_out"))
	if got := r.take(); summary(got) != "offline:0f8f,5b0e" {
		t.Fatalf("first: %s", summary(got))
	}
	all := []Number{down(devA, tenantX, "client_outdated"), down(devB, tenantY, "client_outdated"), down(devC, tenantX, "logged_out")}
	r.observe(t0.Add(32*time.Minute), all...)
	r.observe(t0.Add(34*time.Minute), all...)
	if got := r.take(); len(got) != 0 {
		t.Fatalf("within the gap: %s", summary(got))
	}
	r.observe(t0.Add(35*time.Minute), all...)
	if got := r.take(); summary(got) != "offline:9a1d" {
		t.Fatalf("after the gap: %s", summary(got))
	}
	// Both back on one pass: one mail. The online mail has its own gap.
	r.observe(t0.Add(36*time.Minute), up(devA, tenantX), up(devB, tenantY), up(devC, tenantX))
	if got := r.take(); summary(got) != "online:0f8f,5b0e,9a1d" {
		t.Fatalf("back: %s", summary(got))
	}
}

// A send that fails gives its claim back and is tried again after
// mailRetry, not on every pass; the back-online mail as well.
func TestFailedMailIsRetried(t *testing.T) {
	r := newRig(t, t.TempDir())
	r.observe(t0, down(devA, tenantX, "client_outdated"))
	r.fail = errors.New("mailer: SMTP connection failed")
	r.observe(t0.Add(30*time.Minute), down(devA, tenantX, "client_outdated"))
	r.fail = nil
	r.observe(t0.Add(35*time.Minute), down(devA, tenantX, "client_outdated"))
	if got := r.take(); len(got) != 0 {
		t.Fatalf("retried before mailRetry: %s", summary(got))
	}
	if !strings.Contains(r.logs.String(), "outcome=failed") {
		t.Fatalf("log:\n%s", r.logs)
	}
	r.observe(t0.Add(40*time.Minute), down(devA, tenantX, "client_outdated"))
	if got := r.take(); summary(got) != "offline:0f8f" {
		t.Fatalf("retry: %s", summary(got))
	}

	r.fail = errors.New("mailer: SMTP connection failed")
	r.observe(t0.Add(50*time.Minute), up(devA, tenantX))
	r.fail = nil
	// Restarted meanwhile: the failed back-online mail is still owed.
	again := newRig(t, r.a.Dir)
	again.observe(t0.Add(55*time.Minute), up(devA, tenantX))
	if got := again.take(); len(got) != 0 {
		t.Fatalf("retried before mailRetry: %s", summary(got))
	}
	again.observe(t0.Add(60*time.Minute), up(devA, tenantX))
	if got := again.take(); summary(got) != "online:0f8f" || !got[0].nums[0].Online.Equal(t0.Add(50*time.Minute)) {
		t.Fatalf("back-online retry: %+v", got)
	}
}

// A file that is not the state stops the mail, with a warning at most
// every stateWarnEvery, and is never overwritten.
func TestUnreadableStateMailsNothing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, StateFile)
	if err := os.WriteFile(path, []byte(`{"v":9}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r := newRig(t, dir)
	r.observe(t0, down(devA, tenantX, "client_outdated"))
	r.observe(t0.Add(time.Hour), down(devA, tenantX, "client_outdated"))
	r.observe(t0.Add(time.Hour+time.Minute), down(devA, tenantX, "client_outdated"))
	if got := r.take(); len(got) != 0 {
		t.Fatalf("mailed without state: %s", summary(got))
	}
	if n := strings.Count(r.logs.String(), "cannot keep their state"); n != 2 {
		t.Fatalf("%d warnings:\n%s", n, r.logs)
	}
	if b, _ := os.ReadFile(path); string(b) != `{"v":9}` {
		t.Fatalf("overwritten: %s", b)
	}
}

// Passes that change nothing write nothing: a quiet server does not rewrite
// its state file every thirty seconds.
func TestQuietPassesWriteNothing(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t, dir)
	r.observe(t0, up(devA, tenantX))
	if _, err := os.Stat(filepath.Join(dir, StateFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state written for an online number: %v", err)
	}
	r.observe(t0, down(devA, tenantX, "disconnected"))
	before, err := os.Stat(filepath.Join(dir, StateFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(dir, StateFile), t0, t0); err != nil {
		t.Fatal(err)
	}
	r.observe(t0.Add(time.Minute), down(devA, tenantX, "disconnected"))
	after, err := os.Stat(filepath.Join(dir, StateFile))
	if err != nil || !after.ModTime().Equal(t0) || after.Size() != before.Size() {
		t.Fatalf("rewritten: %v %v", after.ModTime(), err)
	}
}

// A nil Alerts, the alerts off, does nothing.
func TestNilAlerts(t *testing.T) {
	var a *Alerts
	a.Observe(context.Background(), Pass{Numbers: []Number{down(devA, tenantX, "disconnected")}}, t0)
}

// A pass whose ctx is cancelled (a shutdown) still sends the mail it
// claimed, under a deadline: the send is neither cut short nor recorded as
// failed, so it is not mailed again after the restart.
func TestShutdownDoesNotCutAClaimedMail(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t, dir)
	var sawErr error
	var sawDeadline bool
	mail := r.a.Mail
	r.a.Mail = func(ctx context.Context, kind string, nums []mailer.NumberAlert) error {
		sawErr = ctx.Err()
		_, sawDeadline = ctx.Deadline()
		return mail(ctx, kind, nums)
	}
	r.observe(t0, Number{Device: devA, Tenant: tenantX, State: "offline", Reason: "client_outdated"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.a.Observe(ctx, Pass{Numbers: []Number{{Device: devA, Tenant: tenantX, State: "offline", Reason: "client_outdated"}}}, t0.Add(30*time.Minute))
	if got := summary(r.take()); got != "offline:0f8f" || sawErr != nil || !sawDeadline {
		t.Fatalf("mail %q, ctx err %v, deadline %v", got, sawErr, sawDeadline)
	}
	if strings.Contains(r.logs.String(), "outcome=failed") {
		t.Fatalf("logged a failure:\n%s", r.logs.String())
	}
	// After a restart nothing is due again.
	r2 := newRig(t, dir)
	r2.observe(t0.Add(40*time.Minute), Number{Device: devA, Tenant: tenantX, State: "offline", Reason: "client_outdated"})
	if got := r2.take(); len(got) != 0 {
		t.Fatalf("mailed again after the restart: %v", summary(got))
	}
}

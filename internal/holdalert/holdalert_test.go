package holdalert

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/mailer"
	"whatserver2/internal/store"
)

var (
	holdA = uuid.MustParse("0f8f3c52-6a4e-4d43-9a43-7d1f4c1c8b11")
	holdB = uuid.MustParse("5b0e9f0e-8a77-4f5e-9d2c-3b2a1c0d9e88")

	t0 = time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC)
)

// open is a hold that opened at at.
func open(id uuid.UUID, at time.Time) store.Hold {
	return store.Hold{ID: id, Workspace: uuid.New(), Sub: uuid.New(), Strands: 1, Numbers: 2, Grants: 3, OpenedAt: at}
}

func ended(h store.Hold, at time.Time, as store.HoldEnd) store.Hold {
	h.ClosedAt, h.ClosedAs = &at, as
	return h
}

// rig is an Alerts on a directory whose mail is recorded. A restart is a
// new rig on the same directory.
type rig struct {
	a    *Alerts
	sent []string
	last []mailer.HoldAlert
	// fail, when set, is what the sends return.
	fail error
	logs strings.Builder
}

func newRig(dir string) *rig {
	r := &rig{}
	r.a = &Alerts{Dir: dir, Log: slog.New(slog.NewTextHandler(&r.logs, nil)), Mail: func(_ context.Context, kind string, holds []mailer.HoldAlert) error {
		if r.fail != nil {
			return r.fail
		}
		ids := []string{}
		for _, h := range holds {
			ids = append(ids, h.ID[:4])
		}
		r.sent, r.last = append(r.sent, kind+":"+strings.Join(ids, ",")), holds
		return nil
	}}
	return r
}

// at observes holds at now and says what was mailed.
func (r *rig) at(t *testing.T, now time.Time, want string, holds ...store.Hold) {
	t.Helper()
	r.sent = nil
	r.a.Observe(context.Background(), holds, now)
	if got := strings.Join(r.sent, ";"); got != want {
		t.Fatalf("at %s mailed %q, want %q\n%s", now.Sub(t0), got, want, r.logs.String())
	}
}

// A hold is mailed once it is open five minutes, not before, and once; one
// that ends before that mails nothing, and one that opens beside it waits
// for the next mail.
func TestAlertWaitsFiveMinutes(t *testing.T) {
	r := newRig(t.TempDir())
	a, b := open(holdA, t0), open(holdB, t0.Add(time.Minute))
	r.at(t, t0, "", a)
	r.at(t, t0.Add(5*time.Minute-time.Second), "", a, b)
	r.at(t, t0.Add(5*time.Minute), "open:0f8f", a, b)
	h := r.last[0]
	if h.Workspace != a.Workspace.String() || h.Sub != a.Sub.String() || strings.Join(h.Reasons, " ") != "strands" || h.Numbers != 2 || h.Keys != 3 ||
		!h.Opened.Equal(t0) || h.Told || h.Covered {
		t.Fatalf("the hold mailed: %+v", h)
	}
	r.at(t, t0.Add(6*time.Minute), "", a, b)
	r.at(t, t0.Add(10*time.Minute), "open:5b0e", a, b)
	r.at(t, t0.Add(20*time.Minute), "", a, b)
	// What the rows and the operator said since is in the reminder.
	told := t0.Add(time.Hour)
	b.Covered, b.ToldAt = true, &told
	r.at(t, t0.Add(25*time.Hour), "reminder:0f8f,5b0e", a, b)
	if r.last[0].Covered || r.last[0].Told || !r.last[1].Covered || !r.last[1].Told {
		t.Fatalf("the holds mailed again: %+v", r.last)
	}

	short := newRig(t.TempDir())
	short.at(t, t0.Add(4*time.Minute), "", a)
	short.at(t, t0.Add(6*time.Minute), "", ended(a, t0.Add(5*time.Minute), store.HoldReturned))
	// Holds due together go in one mail.
	short.at(t, t0.Add(time.Hour), "open:0f8f,5b0e", a, b)
}

// An open hold is mailed again every day, across restarts too.
func TestAlertRemindsDaily(t *testing.T) {
	dir := t.TempDir()
	r := newRig(dir)
	a := open(holdA, t0)
	first := t0.Add(5 * time.Minute)
	r.at(t, first, "open:0f8f", a)
	r = newRig(dir)
	r.at(t, first.Add(24*time.Hour-time.Second), "", a)
	r.at(t, first.Add(24*time.Hour), "reminder:0f8f", a)
	r = newRig(dir)
	r.at(t, first.Add(25*time.Hour), "", a)
	r.at(t, first.Add(48*time.Hour), "reminder:0f8f", a)
	r.at(t, first.Add(72*time.Hour), "closed:0f8f", ended(a, first.Add(71*time.Hour), store.HoldReleased))
	r.at(t, first.Add(96*time.Hour), "", ended(a, first.Add(71*time.Hour), store.HoldReleased))
}

// The end of a hold that was mailed is mailed once, however late; the end
// of any other mails nothing, and nor does a hold gone with its workspace.
func TestAlertSaysClosed(t *testing.T) {
	r := newRig(t.TempDir())
	a, b := open(holdA, t0), open(holdB, t0.Add(4*time.Minute))
	r.at(t, t0.Add(5*time.Minute), "open:0f8f", a, b)
	closedA := ended(a, t0.Add(6*time.Minute), store.HoldReturned)
	closedB := ended(b, t0.Add(6*time.Minute), store.HoldGone)
	r.at(t, t0.Add(7*time.Minute), "closed:0f8f", closedA, closedB)
	if h := r.last[0]; h.ClosedAs != "returned" || !h.Closed.Equal(t0.Add(6*time.Minute)) {
		t.Fatalf("the end mailed: %+v", h)
	}
	r.at(t, t0.Add(48*time.Hour), "", closedA, closedB)

	r = newRig(t.TempDir())
	r.at(t, t0.Add(5*time.Minute), "open:0f8f", a)
	r.at(t, t0.Add(30*time.Hour), "")
	if !strings.Contains(r.logs.String(), "gone with its workspace") {
		t.Fatalf("log:\n%s", r.logs.String())
	}
}

// The claim is in the file before the mail goes: a crash in the send loses
// that mail and never sends it twice. A send that fails gives it back, for
// each kind, and is tried again after ten minutes.
func TestAlertClaimsBeforeSending(t *testing.T) {
	dir := t.TempDir()
	a := open(holdA, t0)
	crash := newRig(dir)
	crash.a.Mail = func(context.Context, string, []mailer.HoldAlert) error {
		b, err := os.ReadFile(filepath.Join(dir, StateFile))
		if err != nil || !strings.Contains(string(b), holdA.String()) {
			t.Errorf("sending, the state is %s %v", b, err)
		}
		panic("the process ends here")
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("nothing was sent")
			}
		}()
		crash.a.Observe(context.Background(), []store.Hold{a}, t0.Add(5*time.Minute))
	}()
	newRig(dir).at(t, t0.Add(20*time.Minute), "", a)

	r := newRig(t.TempDir())
	r.fail = errors.New("mailer: SMTP connection failed")
	fails := func(now, again time.Time, then string, h store.Hold) {
		t.Helper()
		r.fail = errors.New("mailer: SMTP connection failed")
		r.at(t, now, "", h)
		r.fail = nil
		r.at(t, again.Add(-time.Second), "", h)
		r.at(t, again, then, h)
	}
	fails(t0.Add(5*time.Minute), t0.Add(15*time.Minute), "open:0f8f", a)
	day := t0.Add(15*time.Minute + 24*time.Hour)
	fails(day, day.Add(10*time.Minute), "reminder:0f8f", a)
	end := ended(a, day.Add(time.Hour), store.HoldReleased)
	fails(day.Add(time.Hour), day.Add(70*time.Minute), "closed:0f8f", end)
	r.at(t, day.Add(3*time.Hour), "", end)
	if strings.Count(r.logs.String(), "outcome=failed") != 3 || strings.Count(r.logs.String(), "outcome=sent") != 3 {
		t.Fatalf("log:\n%s", r.logs.String())
	}
	// A hold whose first mail never went ends with none.
	r = newRig(t.TempDir())
	r.fail = errors.New("mailer: SMTP connection failed")
	r.at(t, t0.Add(5*time.Minute), "", a)
	r.fail = nil
	r.at(t, t0.Add(time.Hour), "", ended(a, t0.Add(6*time.Minute), store.HoldGone))
}

// A mail that fails gives back nothing another process has taken since: the
// end it mailed meanwhile, as at a restart's overlap, is not mailed again.
func TestAlertGivesBackOnlyItsOwn(t *testing.T) {
	dir := t.TempDir()
	r := newRig(dir)
	a := open(holdA, t0)
	r.at(t, t0.Add(5*time.Minute), "open:0f8f", a)
	day := t0.Add(25 * time.Hour)
	end := ended(a, day, store.HoldReturned)
	r.a.Mail = func(context.Context, string, []mailer.HoldAlert) error {
		newRig(dir).at(t, day.Add(time.Second), "closed:0f8f", end) //nolint:contextcheck // another process, on a context of its own
		return errors.New("mailer: SMTP connection failed")
	}
	r.at(t, day, "", a)
	newRig(dir).at(t, day.Add(time.Hour), "", end)
}

// A shutdown does not cut a claimed mail short, and it has a deadline. No
// hold writes no state; a file that is not the state mails nothing and stays
// as it is; a nil Alerts does nothing.
func TestAlertKeepsItsState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, StateFile)
	r := newRig(dir)
	r.at(t, t0, "")
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state with no hold: %v", err)
	}
	var sawErr error
	deadline := false
	r.a.Mail = func(ctx context.Context, _ string, _ []mailer.HoldAlert) error {
		sawErr = ctx.Err()
		_, deadline = ctx.Deadline()
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.a.Observe(ctx, []store.Hold{open(holdA, t0)}, t0.Add(time.Hour))
	if sawErr != nil || !deadline {
		t.Fatalf("the mail's context: %v, deadline %v", sawErr, deadline)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", info, err)
	}

	if err := os.WriteFile(path, []byte(`{"v":9}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r = newRig(dir)
	for _, m := range []time.Duration{0, 9 * time.Minute, 11 * time.Minute} {
		r.at(t, t0.Add(time.Hour+m), "", open(holdA, t0))
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != `{"v":9}` {
		t.Fatalf("overwritten: %s %v", b, err)
	}
	if n := strings.Count(r.logs.String(), "cannot keep their state"); n != 2 {
		t.Fatalf("%d warnings:\n%s", n, r.logs.String())
	}
	var none *Alerts
	none.Observe(context.Background(), []store.Hold{open(holdA, t0)}, t0.Add(time.Hour))
}

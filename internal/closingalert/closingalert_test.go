package closingalert

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/mailer"
	"whatserver2/internal/store"
)

var (
	subA = uuid.MustParse("0f8f3c52-6a4e-4d43-9a43-7d1f4c1c8b11")
	subB = uuid.MustParse("5b0e9f0e-8a77-4f5e-9d2c-3b2a1c0d9e88")
	home = uuid.MustParse("7c1f9e10-2b3c-4d5e-8f90-a1b2c3d4e5f6")
	lost = uuid.MustParse("9d2e8f21-3c4d-4e5f-9a01-b2c3d4e5f607")

	t0 = time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC)
)

const day = 24 * time.Hour

// seen is sub's closing first seen at t0; the others go on from it.
func seen(sub uuid.UUID) store.ClosingRow {
	user := uuid.New()
	return store.ClosingRow{Closing: store.Closing{Sub: sub, User: &user, Workspace: &home, SeenAt: t0}, State: store.ClosingSeen, StoredClosed: true, Numbers: 2}
}

func unrecorded(sub uuid.UUID) store.ClosingRow {
	r := seen(sub)
	r.State = store.ClosingNotRecorded
	return r
}

func waiting(sub uuid.UUID, at time.Time) store.ClosingRow {
	r, due := seen(sub), t0.Add(28*day)
	r.State, r.ConfirmedAt, r.PurgeDueAt = store.ClosingWaiting, &at, &due
	return r
}

func approved(sub uuid.UUID, at time.Time) store.ClosingRow {
	r := waiting(sub, t0)
	r.State, r.ApprovedAt, r.ApprovedBy = store.ClosingApproved, &at, "ana"
	return r
}

func cancelled(sub uuid.UUID, at time.Time) store.ClosingRow {
	r := waiting(sub, t0)
	r.State, r.CanceledAt = store.ClosingCancelled, &at
	return r
}

func forgotten(sub uuid.UUID, at time.Time) store.ClosingRow {
	r := approved(sub, at)
	r.State, r.ForgottenAt, r.User, r.Workspace, r.Numbers = store.ClosingForgotten, &at, nil, nil, 0
	return r
}

func done(sub uuid.UUID, at time.Time) store.ClosingRow {
	r := forgotten(sub, at)
	r.State, r.UnsubscribedAt = store.ClosingDone, &at
	return r
}

// rig is an Alerts on a directory whose mail is recorded. A restart is a new
// rig on the same directory.
type rig struct {
	a    *Alerts
	dir  string
	mode string
	half []uuid.UUID
	held []uuid.UUID
	look Look
	sent []string
	last mailer.ClosingAlert
	// fail, blind and unheld, when set, are what the sends, the looks and the
	// reads of the numbers held return.
	fail, blind, unheld error
	logs                strings.Builder
}

func newRig(dir string) *rig {
	r := &rig{dir: dir, mode: store.ContractEnforce}
	r.a = &Alerts{Dir: dir, Log: slog.New(slog.NewTextHandler(&r.logs, nil)),
		Look: func(_ context.Context, _ store.ClosingRow, early bool) (Look, error) {
			look := r.look
			if !early {
				look.Blockers = append(slices.Clone(look.Blockers), "numbers_left")
			}
			return look, r.blind
		},
		Held: func(_ context.Context, ws uuid.UUID) (store.HeldNumbers, error) {
			h := store.HeldNumbers{Workspace: ws}
			if ws == home {
				h.HalfPurged, h.Whole = r.half, r.held
			}
			return h, r.unheld
		},
		Mail: func(_ context.Context, kind string, c mailer.ClosingAlert) error {
			if r.fail != nil {
				return r.fail
			}
			r.sent, r.last = append(r.sent, kind+":"+c.Sub[:4]), c
			return nil
		}}
	return r
}

func (r *rig) list(rows ...store.ClosingRow) store.ClosingList {
	return store.ClosingList{Mode: r.mode, Closings: rows}
}

// at observes rows at now and says what was mailed.
func (r *rig) at(t *testing.T, now time.Time, want string, rows ...store.ClosingRow) {
	t.Helper()
	r.sent = nil
	r.a.Observe(context.Background(), r.list(rows...), now)
	slices.Sort(r.sent)
	if got := strings.Join(r.sent, ";"); got != want {
		t.Fatalf("at %s mailed %q, want %q\n%s", now.Sub(t0), got, want, r.logs.String())
	}
}

func (r *rig) state(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(r.dir, StateFile))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestClosingAlertOncePerDay: a closing that waits is mailed 5 minutes after
// it was confirmed and every 24 hours from there, across restarts too, and
// as late from day 21.
func TestClosingAlertOncePerDay(t *testing.T) {
	dir := t.TempDir()
	r := newRig(dir)
	w := waiting(subA, t0.Add(time.Hour))
	first := t0.Add(time.Hour + 5*time.Minute)
	r.at(t, t0, "", seen(subA))
	r.at(t, first.Add(-time.Second), "", w)
	r.at(t, first, "waits:0f8f", w)
	if c := r.last; c.Sub != subA.String() || c.Workspace != home.String() || c.State != "waiting" || c.DaysLeft != 30 || c.Numbers != 2 ||
		!c.Seen.Equal(t0) || !c.Confirmed.Equal(t0.Add(time.Hour)) || !c.PurgeDue.Equal(t0.Add(28*day)) || c.Mode != "enforce" {
		t.Fatalf("the closing mailed: %+v", c)
	}
	r.at(t, first.Add(time.Minute), "", w)
	r = newRig(dir)
	r.at(t, first.Add(day-time.Second), "", w)
	r.at(t, first.Add(day), "waits:0f8f", w)
	if r.last.DaysLeft != 29 {
		t.Fatalf("%d days left", r.last.DaysLeft)
	}
	// Each closing has its own day.
	r.at(t, first.Add(day+time.Hour), "waits:5b0e", w, waiting(subB, t0.Add(time.Hour)))

	r = newRig(t.TempDir())
	r.at(t, t0.Add(21*day-time.Second), "waits:0f8f", w)
	r.at(t, t0.Add(21*day), "late:0f8f", w)
	r.at(t, t0.Add(22*day-time.Second), "", w)
	r.at(t, t0.Add(22*day), "late:0f8f", w)
	r.at(t, t0.Add(29*day+time.Hour), "late:0f8f", w)
	if r.last.DaysLeft != 1 {
		t.Fatalf("%d days left", r.last.DaysLeft)
	}
	r.at(t, t0.Add(31*day), "late:0f8f", w)
	if r.last.DaysLeft != 0 {
		t.Fatalf("%d days left past the 30", r.last.DaysLeft)
	}
	// One not even confirmed is late as well.
	newRig(t.TempDir()).at(t, t0.Add(21*day), "late:5b0e", seen(subB))
}

// Each other thing an operator has to hear of, not before its time.
func TestClosingAlertKinds(t *testing.T) {
	r := newRig(t.TempDir())
	r.at(t, t0.Add(day-time.Second), "", seen(subA), unrecorded(subB))
	r.at(t, t0.Add(day), "unconfirmed:0f8f;unconfirmed:5b0e", seen(subA), unrecorded(subB))
	r.at(t, t0.Add(day+time.Hour), "", seen(subA), unrecorded(subB))

	r = newRig(t.TempDir())
	due := t0.Add(28 * day)
	r.at(t, due.Add(2*time.Hour-time.Second), "", approved(subA, t0.Add(day)))
	r.at(t, due.Add(2*time.Hour), "unfinished:0f8f", approved(subA, t0.Add(day)))
	if got := r.last.Blockers; !slices.Equal(got, []string{"numbers_left"}) {
		t.Fatalf("past its date, blocked by %q", got)
	}
	// One approved after its date has its two hours too.
	r.at(t, due.Add(day+time.Hour), "", approved(subB, due.Add(day)), approved(subA, t0.Add(day)))
	r.at(t, due.Add(day+2*time.Hour), "unfinished:0f8f;unfinished:5b0e", approved(subB, due.Add(day)), approved(subA, t0.Add(day)))
	held := approved(subA, t0.Add(day))
	held.State, held.Emptied = store.ClosingHeld, true
	r.at(t, due.Add(2*day+2*time.Hour), "unfinished:0f8f;unfinished:5b0e", approved(subB, due.Add(day)), held)

	for _, mode := range []string{store.ContractObserve, store.ContractOff} {
		r = newRig(t.TempDir())
		r.mode = mode
		all := []store.ClosingRow{unrecorded(subB), approved(subA, t0)}
		r.at(t, t0, "stopped:0f8f;stopped:5b0e", all...)
		if r.last.Mode != mode {
			t.Fatalf("at %s: %+v", mode, r.last)
		}
		r.at(t, t0.Add(day-time.Second), "", all...)
		r.at(t, t0.Add(day), "stopped:0f8f;stopped:5b0e", all...)
	}
}

// TestFirstMailNamesTheBlockers: what already stops a closing is in the first
// mail of it, and a look that fails is said there and stops no mail.
func TestFirstMailNamesTheBlockers(t *testing.T) {
	w := waiting(subA, t0)
	r := newRig(t.TempDir())
	r.look = Look{Blockers: []string{"billing_live", "files_left", "hold_open"}, Hold: true}
	r.at(t, t0.Add(5*time.Minute), "waits:0f8f", w)
	if c := r.last; !slices.Equal(c.Blockers, r.look.Blockers) || !c.Hold || c.FilesUnknown || c.BlockersUnknown {
		t.Fatalf("the first mail: %+v", c)
	}
	r = newRig(t.TempDir())
	r.look = Look{FilesUnknown: true}
	r.at(t, t0.Add(5*time.Minute), "waits:0f8f", w)
	if c := r.last; !c.FilesUnknown || c.BlockersUnknown {
		t.Fatalf("with no look at the bucket: %+v", c)
	}
	r = newRig(t.TempDir())
	r.blind = errors.New("timeout")
	r.at(t, t0.Add(5*time.Minute), "waits:0f8f", w)
	if !r.last.BlockersUnknown || !strings.Contains(r.logs.String(), "could not read a closing's blockers") {
		t.Fatalf("with no look at all: %+v\n%s", r.last, r.logs.String())
	}
}

// TestCancelledClosingKeepsMailing: the end once, and from a day after it
// every day while the platform still says closed. Taken up again it is a
// closing as any other, with an end of its own.
func TestCancelledClosingKeepsMailing(t *testing.T) {
	r := newRig(t.TempDir())
	at := t0.Add(2 * day)
	r.at(t, t0.Add(day), "waits:0f8f", waiting(subA, t0))
	r.half = []uuid.UUID{lost}
	c := cancelled(subA, at)
	r.at(t, at, "ended:0f8f", c)
	if m := r.last; m.EndedAs != "cancelled" || !m.StoredClosed || !slices.Equal(m.HalfPurged, []string{lost.String()}) {
		t.Fatalf("the end: %+v", m)
	}
	r.at(t, at.Add(day-time.Second), "", c)
	r.at(t, at.Add(day), "cancelled:0f8f", c)
	if m := r.last; m.DaysLeft != 27 {
		t.Fatalf("%d days left", m.DaysLeft)
	}
	r.at(t, at.Add(2*day-time.Second), "", c)
	r.at(t, at.Add(2*day), "cancelled:0f8f", c)
	open := c
	open.StoredClosed = false
	r.at(t, at.Add(4*day), "", open)

	again := waiting(subA, at.Add(4*day))
	r.at(t, at.Add(4*day+5*time.Minute), "waits:0f8f", again)
	r.at(t, at.Add(5*day), "ended:0f8f", cancelled(subA, at.Add(5*day)))
	// The document that says active takes the row, and there is no more.
	r.at(t, at.Add(6*day), "")
	if s := r.state(t); strings.Contains(s, subA.String()) {
		t.Fatalf("the state keeps it: %s", s)
	}
	// One cancelled before these alerts knew of it has no end to mail.
	r = newRig(t.TempDir())
	r.at(t, at.Add(time.Hour), "", c)
	r.at(t, at.Add(day), "cancelled:0f8f", c)
}

// TestClosingAlertWhenTheRowIsGone: a newer document that ends a closing
// deletes its row, and its end is mailed once all the same, though nothing
// was mailed of it before, with each number half purged of its workspace.
func TestClosingAlertWhenTheRowIsGone(t *testing.T) {
	r := newRig(t.TempDir())
	r.at(t, t0, "", waiting(subA, t0))
	r = newRig(r.dir)
	r.half = []uuid.UUID{lost}
	r.at(t, t0.Add(time.Minute), "ended:0f8f")
	if c := r.last; c.EndedAs != "answered" || c.State != "" || c.Workspace != home.String() || !c.Seen.Equal(t0) || c.Scrubbed ||
		!slices.Equal(c.HalfPurged, []string{lost.String()}) {
		t.Fatalf("the end: %+v", c)
	}
	r.at(t, t0.Add(2*time.Minute), "")
	r.at(t, t0.Add(9*day), "")
	if s := r.state(t); strings.Contains(s, "0f8f") {
		t.Fatalf("the state keeps it: %s", s)
	}
	// Closed again, it is a new one.
	r.at(t, t0.Add(10*day), "waits:0f8f", waiting(subA, t0))

	held := approved(subB, t0)
	held.State, held.Emptied = store.ClosingHeld, true
	r = newRig(t.TempDir())
	r.at(t, t0, "", held)
	r.at(t, t0.Add(time.Minute), "ended:5b0e")
	if !r.last.Scrubbed {
		t.Fatalf("the name was gone: %+v", r.last)
	}
}

// A forgotten closing is mailed once, and every day while the platform
// still sends the sub; the state then keeps no workspace of it, and nothing
// once it is done.
func TestForgottenClosing(t *testing.T) {
	r := newRig(t.TempDir())
	r.at(t, t0, "", approved(subA, t0))
	f := forgotten(subA, t0.Add(time.Hour))
	r.at(t, t0.Add(time.Hour), "ended:0f8f", f)
	if c := r.last; c.EndedAs != "forgotten" || c.Workspace != home.String() || len(c.HalfPurged) != 0 {
		t.Fatalf("the end: %+v", c)
	}
	r.at(t, t0.Add(2*time.Hour), "", f)
	if s := r.state(t); strings.Contains(s, home.String()) || !strings.Contains(s, subA.String()) {
		t.Fatalf("the state: %s", s)
	}
	r.at(t, t0.Add(day), "", f)
	r.at(t, t0.Add(day+time.Hour), "forgotten:0f8f", f)
	r.at(t, t0.Add(day+2*time.Hour), "", f)
	r.at(t, t0.Add(day+3*time.Hour), "", done(subA, t0.Add(time.Hour)))
	if s := r.state(t); strings.Contains(s, "0f8f") {
		t.Fatalf("the state keeps it: %s", s)
	}
	// Its record stays 13 months, and says nothing.
	r.at(t, t0.Add(40*day), "", done(subA, t0.Add(time.Hour)))

	// All of it between two looks.
	r = newRig(t.TempDir())
	r.at(t, t0, "", approved(subA, t0))
	r.at(t, t0.Add(time.Minute), "ended:0f8f", done(subA, t0))
	if r.last.EndedAs != "forgotten" {
		t.Fatalf("the end: %+v", r.last)
	}
	r.at(t, t0.Add(2*time.Minute), "", done(subA, t0))
}

// The claim is in the file before the mail goes: a crash in the send loses
// that mail and never sends it twice. A send that fails gives it back, an
// end's too, and is tried again after ten minutes.
func TestClosingAlertClaimsBeforeSending(t *testing.T) {
	dir, w, at := t.TempDir(), waiting(subA, t0), t0.Add(5*time.Minute)
	crash := newRig(dir)
	crash.a.Mail = func(context.Context, string, mailer.ClosingAlert) error {
		if s := crash.state(t); !strings.Contains(s, `"waits"`) {
			t.Errorf("sending, the state is %s", s)
		}
		panic("the process ends here")
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("nothing was sent")
			}
		}()
		crash.a.Observe(context.Background(), crash.list(w), at)
	}()
	newRig(dir).at(t, at.Add(time.Hour), "", w)

	r := newRig(t.TempDir())
	fails := func(now time.Time, then string, rows ...store.ClosingRow) {
		t.Helper()
		r.fail = errors.New("mailer: SMTP connection failed")
		r.at(t, now, "", rows...)
		r.fail = nil
		r.at(t, now.Add(10*time.Minute-time.Second), "", rows...)
		r.at(t, now.Add(10*time.Minute), then, rows...)
		r.at(t, now.Add(20*time.Minute), "", rows...)
	}
	fails(at, "waits:0f8f", w)
	fails(at.Add(day+10*time.Minute), "waits:0f8f", w)
	fails(at.Add(3*day), "ended:0f8f")
	r.at(t, t0.Add(4*day), "", approved(subB, t0))
	fails(t0.Add(5*day), "ended:5b0e", forgotten(subB, t0.Add(5*day)))
	if strings.Count(r.logs.String(), "outcome=failed") != 4 || strings.Count(r.logs.String(), "outcome=sent") != 4 {
		t.Fatalf("log:\n%s", r.logs.String())
	}
}

// A mail that fails gives back nothing another process has taken since, and
// an end that another took for mailed is not lost.
func TestClosingAlertGivesBackOnlyItsOwn(t *testing.T) {
	dir, w, at := t.TempDir(), waiting(subA, t0), t0.Add(5*time.Minute)
	r := newRig(dir)
	r.a.Mail = func(context.Context, string, mailer.ClosingAlert) error {
		newRig(dir).at(t, at.Add(day), "waits:0f8f", w) //nolint:contextcheck // another process, on a context of its own
		return errors.New("mailer: SMTP connection failed")
	}
	r.at(t, at, "", w)
	newRig(dir).at(t, at.Add(day+time.Hour), "", w)

	r.a.Mail = func(context.Context, string, mailer.ClosingAlert) error {
		newRig(dir).at(t, at.Add(2*day), "") //nolint:contextcheck // as above
		return errors.New("mailer: SMTP connection failed")
	}
	r.at(t, at.Add(2*day), "")
	newRig(dir).at(t, at.Add(2*day+10*time.Minute), "ended:0f8f")
}

// A shutdown gives back what did not begin, and does not cut short a mail
// that did, which has a deadline.
func TestClosingAlertAtAShutdown(t *testing.T) {
	r, w := newRig(t.TempDir()), waiting(subA, t0)
	ctx, cancel := context.WithCancel(context.Background())
	send := r.a.Mail
	r.a.Mail = func(mailCtx context.Context, kind string, c mailer.ClosingAlert) error {
		cancel()
		if _, bounded := mailCtx.Deadline(); mailCtx.Err() != nil || !bounded {
			t.Errorf("the mail's context: %v, deadline %v", mailCtx.Err(), bounded)
		}
		return send(mailCtx, kind, c)
	}
	r.a.Observe(ctx, r.list(w, waiting(subB, t0)), t0.Add(time.Hour))
	if got := strings.Join(r.sent, ";"); got != "waits:0f8f" {
		t.Fatalf("mailed %q", got)
	}
	r.a.Mail = send
	r.at(t, t0.Add(2*time.Hour), "waits:5b0e", w, waiting(subB, t0))
}

// No closing writes no state; a file that is not the state mails nothing and
// stays as it is; a nil Alerts does nothing.
func TestClosingAlertKeepsItsState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, StateFile)
	r, w := newRig(dir), waiting(subA, t0)
	r.at(t, t0, "")
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state with no closing: %v", err)
	}
	r.at(t, t0.Add(time.Hour), "waits:0f8f", w)
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", info, err)
	}
	for _, bad := range []string{`{"v":9}`, `{"v":1,"closings":{"x":null}}`, `not it`} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		r = newRig(dir)
		for _, m := range []time.Duration{0, 9 * time.Minute, 11 * time.Minute} {
			r.at(t, t0.Add(time.Hour+m), "", w)
		}
		if s := r.state(t); s != bad {
			t.Fatalf("overwritten: %s", s)
		}
		if n := strings.Count(r.logs.String(), "cannot keep their state"); n != 2 {
			t.Fatalf("%d warnings:\n%s", n, r.logs.String())
		}
	}
	var none *Alerts
	none.Observe(context.Background(), store.ClosingList{Closings: []store.ClosingRow{w}}, t0.Add(time.Hour))
}

func TestDaysLeft(t *testing.T) {
	for age, want := range map[time.Duration]int{0: 30, time.Second: 30, day: 29, 29 * day: 1, 30*day - time.Second: 1, 30 * day: 0, 90 * day: 0} {
		if got := DaysLeft(t0.Add(age), t0); got != want {
			t.Errorf("after %s: %d days left, want %d", age, got, want)
		}
	}
}

// An emptied account whose approval no longer counts waits for a new one:
// its mails go by what is confirmed and approved, and say it is emptied.
func TestEmptiedClosingIsMailedByItsApproval(t *testing.T) {
	w := waiting(subA, t0)
	w.Emptied = true
	r := newRig(t.TempDir())
	r.at(t, t0.Add(5*time.Minute), "waits:0f8f", w)
	if !r.last.Scrubbed {
		t.Fatalf("the mail: %+v", r.last)
	}
	s := seen(subA)
	s.Emptied = true
	newRig(t.TempDir()).at(t, t0.Add(day), "unconfirmed:0f8f", s)
}

// The row gone, by a release that knows no closing or a restore, and the
// numbers never given back: the end names them, and not as numbers that are
// back. So does a cancel that leaves some.
func TestEndNamesWhatIsStillHeld(t *testing.T) {
	r := newRig(t.TempDir())
	r.at(t, t0, "", waiting(subA, t0))
	r.held = []uuid.UUID{lost}
	r.at(t, t0.Add(time.Minute), "ended:0f8f")
	if c := r.last; c.EndedAs != "answered" || !slices.Equal(c.Held, []string{lost.String()}) || len(c.HalfPurged) != 0 {
		t.Fatalf("the end: %+v", c)
	}
	r.at(t, t0.Add(2*time.Minute), "", waiting(subB, t0))
	r.at(t, t0.Add(3*time.Minute), "ended:5b0e", cancelled(subB, t0))
	if c := r.last; c.EndedAs != "cancelled" || !slices.Equal(c.Held, []string{lost.String()}) {
		t.Fatalf("the cancel: %+v", c)
	}
}

// What an ended closing left half purged that cannot be read is no reason
// to say that nothing is: the mail goes at the next look.
func TestEndWaitsForWhatItLeft(t *testing.T) {
	r := newRig(t.TempDir())
	r.at(t, t0, "", waiting(subA, t0))
	r.half, r.unheld = []uuid.UUID{lost}, errors.New("timeout")
	r.at(t, t0.Add(time.Minute), "")
	r.unheld = nil
	r.at(t, t0.Add(30*time.Minute), "ended:0f8f")
	if !slices.Equal(r.last.HalfPurged, []string{lost.String()}) {
		t.Fatalf("the end: %+v", r.last)
	}
}

// A closing whose document no longer says closed is mailed as that.
func TestReopenedClosingIsSaid(t *testing.T) {
	r := newRig(t.TempDir())
	r.mode = store.ContractObserve
	s := seen(subA)
	s.StoredClosed, s.Reopened, s.Purged = false, true, 1
	r.at(t, t0, "stopped:0f8f", s)
	if !r.last.Reopened || r.last.Purged != 1 {
		t.Fatalf("the mail: %+v", r.last)
	}
}

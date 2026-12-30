package backupalert

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var now = time.Date(2027, 1, 5, 0, 10, 0, 0, time.UTC)

// late is the stamp of a copy that is late at now.
var late = now.Add(-9 * 24 * time.Hour)

// mails counts what is sent.
type mails struct{ n int }

func (m *mails) send(context.Context) error { m.n++; return nil }

func check(t *testing.T, dir string, newest, at time.Time, send func(context.Context) error, want Outcome) {
	t.Helper()
	got, err := Check(context.Background(), dir, newest, at, false, send)
	if err != nil || got != want {
		t.Fatalf("copy of %s at %s: %d, %v; want %d", newest, at, got, err, want)
	}
}

// A copy is late past 8 days, not at 8 days, and a late or a missing one is
// mailed at most once per window, across runs.
func TestBackupAlertWindow(t *testing.T) {
	dir, m := t.TempDir(), &mails{}
	check(t, dir, now.Add(-LateAfter), now, m.send, OnTime)
	check(t, dir, now.Add(-LateAfter-time.Second), now, m.send, Sent)
	check(t, dir, late, now.Add(Window-time.Second), m.send, AlreadyMailed)
	check(t, dir, time.Time{}, now.Add(Window-time.Second), m.send, AlreadyMailed)
	// This server's clock went back: still the same mail.
	check(t, dir, late, now.Add(-time.Hour), m.send, AlreadyMailed)
	if m.n != 1 {
		t.Fatalf("%d mails", m.n)
	}
	check(t, dir, time.Time{}, now.Add(Window), m.send, Sent)
	// A clock once far ahead does not silence the alert.
	check(t, dir, late, now.Add(-Window), m.send, Sent)
	if m.n != 3 {
		t.Fatalf("%d mails", m.n)
	}
	if info, err := os.Stat(filepath.Join(dir, StateFile)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state: %v, %v", info, err)
	}
}

// More to tell is mailed though the newest copy is young, in the same window
// as a late one: one mail a day, whatever it is about.
func TestBackupAlertMoreToTell(t *testing.T) {
	dir, m := t.TempDir(), &mails{}
	for _, tc := range []struct {
		at   time.Time
		more bool
		want Outcome
	}{
		{now, false, OnTime}, {now, true, Sent}, {now.Add(Window - time.Second), true, AlreadyMailed},
		{now.Add(Window), false, OnTime}, {now.Add(Window), true, Sent},
	} {
		if got, err := Check(context.Background(), dir, now.Add(-time.Hour), tc.at, tc.more, m.send); err != nil || got != tc.want {
			t.Fatalf("%v, more %v: %v, %v", tc.at, tc.more, got, err)
		}
	}
	check(t, dir, late, now.Add(Window), m.send, AlreadyMailed)
	if m.n != 2 {
		t.Fatalf("%d mails", m.n)
	}
}

// A stamp a little ahead is a fresh copy; one further ahead is an error, and
// writes nothing.
func TestBackupAlertFutureStamp(t *testing.T) {
	dir, m := t.TempDir(), &mails{}
	if _, err := Check(context.Background(), dir, now.Add(MaxAhead+time.Second), now, true, m.send); err == nil || !strings.Contains(err.Error(), "in the future") {
		t.Fatalf("err = %v", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatalf("files %v, %v", files, err)
	}
	check(t, dir, now.Add(MaxAhead), now, m.send, OnTime)
	if m.n != 0 {
		t.Fatalf("%d mails", m.n)
	}
}

// A send that fails gives the claim back, so the next run mails; the claim of
// an earlier mail stays what it was.
func TestBackupAlertFailedSendRetries(t *testing.T) {
	dir, m := t.TempDir(), &mails{}
	refused := errors.New("mailer: SMTP connection failed")
	fail := func(context.Context) error { return refused }
	if _, err := Check(context.Background(), dir, late, now, false, fail); !errors.Is(err, refused) {
		t.Fatalf("err = %v", err)
	}
	check(t, dir, late, now.Add(time.Minute), m.send, Sent)
	next := now.Add(25 * time.Hour)
	if _, err := Check(context.Background(), dir, late, next, false, fail); !errors.Is(err, refused) {
		t.Fatalf("err = %v", err)
	}
	if st, err := load(filepath.Join(dir, StateFile)); err != nil || !st.Mailed.Equal(now.Add(time.Minute)) {
		t.Fatalf("state %+v, %v", st, err)
	}
	check(t, dir, late, next, m.send, Sent)
}

// The claim is on disk before the mail goes: a run that dies while sending
// loses that window's mail, and never sends it twice.
func TestBackupAlertClaimsBeforeTheMail(t *testing.T) {
	dir := t.TempDir()
	check(t, dir, late, now, func(context.Context) error {
		st, err := load(filepath.Join(dir, StateFile))
		if err != nil || !st.Mailed.Equal(now) {
			t.Errorf("while sending: %+v, %v", st, err)
		}
		return nil
	}, Sent)
}

// Many runs at once send one mail.
func TestBackupAlertConcurrentRuns(t *testing.T) {
	dir := t.TempDir()
	var sent atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := Check(context.Background(), dir, late, now, false, func(context.Context) error { sent.Add(1); return nil }); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if sent.Load() != 1 {
		t.Fatalf("%d mails", sent.Load())
	}
}

// A file that is not the state, or a directory that is not there, is an
// error, with a fresh copy too. Nothing is mailed, and the file stays.
func TestBackupAlertUnreadableState(t *testing.T) {
	m := &mails{}
	for _, content := range []string{"", "{}", `{"v":2}`, "not json"} {
		dir := t.TempDir()
		path := filepath.Join(dir, StateFile)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, newest := range []time.Time{late, now} {
			if _, err := Check(context.Background(), dir, newest, now, false, m.send); err == nil || !strings.Contains(err.Error(), StateFile) {
				t.Errorf("%q: err = %v", content, err)
			}
		}
		if b, err := os.ReadFile(path); err != nil || string(b) != content {
			t.Errorf("%q became %q, %v", content, b, err)
		}
	}
	if _, err := Check(context.Background(), filepath.Join(t.TempDir(), "gone"), now, now, false, m.send); err == nil {
		t.Error("no directory: no error")
	}
	if m.n != 0 {
		t.Fatalf("%d mails", m.n)
	}
}

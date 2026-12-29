// Package holdalert mails the operator about the contract's held removals
// (docs/deployment.md, "Contract hold alerts"): a person was removed and
// their keys kept aside, and only an operator ends that.
//
// Observe takes every hold, the ended ones too, once a minute. A hold still
// open mailAfter after it opened is mailed; again every remindEvery while it
// is open; and once more when it ended. A hold that ended before its first
// mail mails nothing.
//
// The holds themselves are the database's. The state file keeps only which
// of them were mailed and when, under a file lock, as the number offline
// alerts keep theirs: a restart neither loses a mail nor sends one twice. A
// mail is claimed in the file before it is sent, so a crash between the
// two loses that mail rather than sending it twice. A send that fails gives
// its claim back and is tried again at most every mailRetry. All the holds
// due at once go in one mail, and each kind of mail goes at most once per
// mailGap.
package holdalert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"whatserver2/internal/mailer"
	"whatserver2/internal/store"
)

const (
	// StateFile is the alerts' state, in the API unit's state directory
	// (the deletion ledger's), with its lock beside it.
	StateFile = "hold-alerts.json"

	// mailAfter is how long a hold is open before it is mailed: one that a
	// document a moment later ends by itself is nobody's work.
	mailAfter = 5 * time.Minute
	// remindEvery is how often an open hold is mailed again.
	remindEvery = 24 * time.Hour
	// mailGap is how often each kind of mail may go.
	mailGap = 5 * time.Minute
	// mailBudget bounds the mails of one call together.
	mailBudget = 20 * time.Second
	// mailRetry is how often a kind whose mail failed is tried again.
	mailRetry = 10 * time.Minute
	// stateVersion is the state file's version.
	stateVersion = 1
	// stateWarnEvery bounds the warning that the state cannot be kept.
	stateWarnEvery = 10 * time.Minute
)

// Alerts mails the operator about the held removals. Built only when an
// operator address, a mail server and a state directory are configured; a
// nil *Alerts does nothing.
type Alerts struct {
	// Dir is the directory the state file and its lock are in.
	Dir string
	// Mail sends one mail: mailer.HoldAlertOpen, HoldAlertReminder or
	// HoldAlertClosed, and its holds.
	Mail func(ctx context.Context, kind string, holds []mailer.HoldAlert) error
	Log  *slog.Logger

	// mu guards stateWarned, when the state last could not be kept.
	mu          sync.Mutex
	stateWarned time.Time
}

// state is the state file.
type state struct {
	V int `json:"v"`
	// Mailed is when each hold was last mailed as open, its reminders too,
	// by hold id. A hold is in it from its first mail to its last.
	Mailed map[string]time.Time `json:"mailed,omitempty"`
	// Sent is when each kind of mail was last claimed, Failed when each
	// last failed.
	Sent   map[string]time.Time `json:"sent,omitempty"`
	Failed map[string]time.Time `json:"failed,omitempty"`
}

// claim is one mail claimed in the state: its holds, when, and what Mailed
// said of them before.
type claim struct {
	kind   string
	holds  []mailer.HoldAlert
	at     time.Time
	mailed map[string]time.Time
}

// Observe takes holds, every hold of the database, at now, and mails what
// they call for. It blocks while a mail is sent, for mailBudget at most, and
// a cancelled ctx does not cut a claimed mail short.
func (a *Alerts) Observe(ctx context.Context, holds []store.Hold, now time.Time) {
	if a == nil || a.Mail == nil {
		return
	}
	f := file{path: filepath.Join(a.Dir, StateFile)}
	var claims []claim
	var gone []string
	err := f.update(func(s *state) bool {
		claims, gone = nil, nil
		due := map[string][]store.Hold{}
		known := map[string]bool{}
		for _, h := range holds {
			id := h.ID.String()
			known[id] = true
			last, mailed := s.Mailed[id]
			switch {
			case h.ClosedAt != nil && mailed:
				due[mailer.HoldAlertClosed] = append(due[mailer.HoldAlertClosed], h)
			case h.ClosedAt != nil:
			case !mailed && now.Sub(h.OpenedAt) >= mailAfter:
				due[mailer.HoldAlertOpen] = append(due[mailer.HoldAlertOpen], h)
			case mailed && !within(now, last, remindEvery):
				due[mailer.HoldAlertReminder] = append(due[mailer.HoldAlertReminder], h)
			}
		}
		// A hold goes with its workspace: nobody has anything to decide.
		for id := range s.Mailed {
			if !known[id] {
				delete(s.Mailed, id)
				gone = append(gone, id)
			}
		}
		for _, kind := range []string{mailer.HoldAlertOpen, mailer.HoldAlertReminder, mailer.HoldAlertClosed} {
			if len(due[kind]) == 0 || !mayMail(s, kind, now) {
				continue
			}
			c := claim{kind: kind, at: now, mailed: map[string]time.Time{}}
			for _, h := range due[kind] {
				id := h.ID.String()
				c.holds = append(c.holds, alert(h))
				c.mailed[id] = s.Mailed[id]
				if kind == mailer.HoldAlertClosed {
					delete(s.Mailed, id)
				} else {
					s.Mailed[id] = now
				}
			}
			s.Sent[kind] = now
			claims = append(claims, c)
		}
		return len(claims) > 0 || len(gone) > 0
	})
	if err != nil {
		a.warnState(err, now)
		return
	}
	for _, id := range gone {
		a.log().Info("a hold an alert named is gone with its workspace; nothing is mailed of its end", "event", "hold_alert", "hold", id)
	}
	if len(claims) == 0 {
		return
	}
	// A shutdown does not abort a mail already claimed: the mail server may
	// have accepted it, and it would go again after the restart.
	mailCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mailBudget)
	defer cancel()
	for _, c := range claims {
		a.send(mailCtx, f, c, now)
	}
}

// alert is what a mail says of h.
func alert(h store.Hold) mailer.HoldAlert {
	out := mailer.HoldAlert{ID: h.ID.String(), Workspace: h.Workspace.String(), Sub: h.Sub.String(), Reasons: strings.Split(h.Reasons(), ","),
		Numbers: h.Numbers, Keys: h.Grants, Covered: h.Covered, Told: h.ToldAt != nil, Opened: h.OpenedAt, ClosedAs: string(h.ClosedAs)}
	if h.ClosedAt != nil {
		out.Closed = *h.ClosedAt
	}
	return out
}

// send sends one claimed mail, and gives the claim back when it fails.
func (a *Alerts) send(ctx context.Context, f file, c claim, now time.Time) {
	sendErr := a.Mail(ctx, c.kind, c.holds)
	finishErr := f.update(func(s *state) bool {
		if sendErr == nil {
			if _, ok := s.Failed[c.kind]; !ok {
				return false
			}
			delete(s.Failed, c.kind)
			return true
		}
		s.Failed[c.kind] = now
		// Give the holds back, unless another claim has taken one since. The
		// kind's own time stays: mailRetry is longer than mailGap.
		for id, was := range c.mailed {
			last, ok := s.Mailed[id]
			switch {
			case ok && !last.Equal(c.at), !ok && c.kind != mailer.HoldAlertClosed:
			case was.IsZero():
				delete(s.Mailed, id)
			default:
				s.Mailed[id] = was
			}
		}
		return true
	})
	for _, h := range c.holds {
		attrs := []any{"event", "hold_alert", "kind", c.kind, "hold", h.ID, "workspace", h.Workspace}
		if sendErr != nil {
			a.log().Warn("hold alert", append(attrs, "outcome", "failed", "error", sendErr)...)
		} else {
			a.log().Info("hold alert", append(attrs, "outcome", "sent")...)
		}
	}
	if finishErr != nil {
		a.warnState(finishErr, now)
	}
}

// mayMail reports whether a mail of kind may be claimed at now: none
// claimed within mailGap, and none failed within mailRetry.
func mayMail(s *state, kind string, now time.Time) bool {
	if at, ok := s.Failed[kind]; ok && within(now, at, mailRetry) {
		return false
	}
	if at, ok := s.Sent[kind]; ok && within(now, at, mailGap) {
		return false
	}
	return true
}

// within reports whether now and then are less than d apart either way, as
// the number offline alerts' does: this server's clock going back never
// mails twice, and one once far ahead does not silence a kind for ever.
func within(now, then time.Time, d time.Duration) bool {
	gap := now.Sub(then)
	return gap < d && gap > -d
}

func (a *Alerts) log() *slog.Logger {
	if a.Log != nil {
		return a.Log
	}
	return slog.Default()
}

// warnState warns, at most every stateWarnEvery, that the state cannot be
// kept: nothing is mailed without it.
func (a *Alerts) warnState(err error, now time.Time) {
	a.mu.Lock()
	quiet := !a.stateWarned.IsZero() && within(now, a.stateWarned, stateWarnEvery)
	if !quiet {
		a.stateWarned = now
	}
	a.mu.Unlock()
	if quiet {
		return
	}
	a.log().Warn("contract hold alerts cannot keep their state; nothing is mailed without it",
		"event", "hold_alert", "file", filepath.Join(a.Dir, StateFile), "error", err)
}

// file is the state file and its lock beside it.
type file struct{ path string }

func (f file) lockPath() string { return strings.TrimSuffix(f.path, ".json") + ".lock" }

// update runs fn on the state under the lock, and writes the state back
// when fn reports a change.
func (f file) update(fn func(*state) bool) error {
	unlock, err := lockFile(f.lockPath())
	if err != nil {
		return err
	}
	defer unlock()
	st, err := f.load()
	if err != nil {
		return err
	}
	if !fn(st) {
		return nil
	}
	return f.save(st)
}

// load reads the state; a missing file is an empty state. A file that is
// not the state is an error, never an empty state: it would forget what was
// mailed.
func (f file) load() (*state, error) {
	st := &state{V: stateVersion}
	b, err := os.ReadFile(f.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, st); err != nil || st.V != stateVersion {
			return nil, fmt.Errorf("%s is not version %d of the hold alerts' state", f.path, stateVersion)
		}
	}
	for _, m := range []*map[string]time.Time{&st.Mailed, &st.Sent, &st.Failed} {
		if *m == nil {
			*m = map[string]time.Time{}
		}
	}
	return st, nil
}

// save writes the state atomically: a temporary file, synced, renamed over
// the old one, and the directory synced.
func (f file) save(st *state) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	dir := filepath.Dir(f.path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(f.path)+".*")
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			tmp.Close()           //nolint:errcheck,gosec // abandoned on an error already returned
			os.Remove(tmp.Name()) //nolint:errcheck,gosec // as above
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), f.path); err != nil {
		return err
	}
	done = true
	d, err := os.Open(dir) //nolint:gosec // G304: the state file's own directory
	if err != nil {
		return err
	}
	defer d.Close() //nolint:errcheck // read-only
	return d.Sync()
}

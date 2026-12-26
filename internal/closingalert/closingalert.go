// Package closingalert mails the operator about the closings of accounts
// (docs/deployment.md, "Contract closing alerts"): what a person had here is
// deleted for good, and by the platform's promise within 30 days, but only
// once an operator approved it.
//
// Observe takes every closing, the ended ones too, once a minute. What an
// operator has to do, or has to hear, is mailed every day while it stands,
// and the end of a closing once: also of one whose row a newer document took
// away.
//
// The closings themselves are the database's. The state file keeps only
// which of them were mailed and when, under a file lock, as the contract
// hold alerts keep theirs: a mail is claimed in the file before it is sent,
// so a crash between the two loses that mail rather than sending it twice. A
// send that fails gives its claim back and is tried again at most every
// mailRetry. One mail is about one closing.
package closingalert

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

	"github.com/google/uuid"

	"whatserver2/internal/mailer"
	"whatserver2/internal/store"
)

const (
	// StateFile is the alerts' state, in the API unit's state directory
	// (the deletion ledger's), with its lock beside it.
	StateFile = "closing-alerts.json"

	// Days is when a closing's numbers and account must be gone, counted
	// from when it was first seen.
	Days = 30 * 24 * time.Hour
	// UnfinishedAfter is how long after its date an approved closing may
	// take. The janitor passes once an hour.
	UnfinishedAfter = 2 * time.Hour

	// waitsAfter is how long a closing waits for its approval before it is
	// mailed.
	waitsAfter = 5 * time.Minute
	// lateAfter is the age from which one not approved is late: the week
	// before its numbers' date.
	lateAfter = 21 * 24 * time.Hour
	// unconfirmedAfter, stillClosedAfter and unsubscribedAfter are how long
	// a closing may be not confirmed, cancelled while the platform still
	// says closed, or forgotten here and still subscribed.
	unconfirmedAfter  = 24 * time.Hour
	stillClosedAfter  = 24 * time.Hour
	unsubscribedAfter = 24 * time.Hour
	// remindEvery is how often what still stands is mailed again.
	remindEvery = 24 * time.Hour
	// lookBudget bounds the look at one closing's blockers, and mailBudget
	// one mail.
	lookBudget = time.Minute
	mailBudget = 20 * time.Second
	// mailRetry is how often a mail that failed is tried again.
	mailRetry = 10 * time.Minute
	// stateVersion is the state file's version.
	stateVersion = 1
	// stateWarnEvery bounds the warning that the state cannot be kept.
	stateWarnEvery = 10 * time.Minute
)

// DaysLeft is how many of the days are left of a closing first seen at seen,
// a day begun counting whole; 0 once they are over.
func DaysLeft(now, seen time.Time) int {
	left := seen.Add(Days).Sub(now)
	return max(int((left+24*time.Hour-1)/(24*time.Hour)), 0)
}

// DueSince is when the purges of r's numbers began to be due, the zero time
// for a closing that is not approved.
func DueSince(r store.ClosingRow) time.Time {
	if r.ApprovedAt == nil || r.PurgeDueAt == nil {
		return time.Time{}
	}
	if r.ApprovedAt.After(*r.PurgeDueAt) {
		return *r.ApprovedAt
	}
	return *r.PurgeDueAt
}

// Unfinished reports whether r is approved and not finished though its date
// passed.
func Unfinished(now time.Time, r store.ClosingRow) bool {
	since := DueSince(r)
	return r.Open() && !since.IsZero() && now.Sub(since) >= UnfinishedAfter
}

// Look is what keeps a closing from its end, as a mail says it.
type Look struct {
	// Blockers are keys of mailer.ClosingAlertBlockers.
	Blockers []string
	// FilesUnknown: the bucket could not be read, and NoBucket that none is
	// configured.
	FilesUnknown, NoBucket bool
	// Sooner are the numbers the person had deleted whose own dates come
	// before the closing's.
	Sooner []mailer.ClosingAlertNumber
	// Hold: a hold elsewhere keeps the person's keys.
	Hold bool
}

// Alerts mails the operator about the closings. Built only when an operator
// address, a mail server and a state directory are configured; a nil *Alerts
// does nothing.
type Alerts struct {
	// Dir is the directory the state file and its lock are in.
	Dir string
	// Look reads what keeps the closing of r from its end: all of it, or
	// with early only what does not go away by itself. One that fails is
	// said in the mail, never the mail's end.
	Look func(ctx context.Context, r store.ClosingRow, early bool) (Look, error)
	// Held reads what an ended closing left held in its workspace, for the
	// end's mail, which fails with it and is tried again.
	Held func(ctx context.Context, workspace uuid.UUID) (store.HeldNumbers, error)
	// Mail sends one mail of kind, a mailer.ClosingAlert… kind.
	Mail func(ctx context.Context, kind string, c mailer.ClosingAlert) error
	Log  *slog.Logger

	// mu guards stateWarned, when the state last could not be kept.
	mu          sync.Mutex
	stateWarned time.Time
}

// state is the state file, by sub.
type state struct {
	V        int               `json:"v"`
	Closings map[string]*entry `json:"closings,omitempty"`
}

// entry is one closing the alerts know of. Workspace, "" without one, Seen,
// and Scrubbed, that the person's name and address are gone, are for the
// end's mail: the row may be gone by then.
type entry struct {
	Workspace string    `json:"workspace,omitempty"`
	Seen      time.Time `json:"seen"`
	Scrubbed  bool      `json:"scrubbed,omitempty"`
	// Mailed is when each kind was last mailed, and Failed when each last
	// failed. Once the end is in Mailed there is no other mail of it.
	Mailed map[string]time.Time `json:"mailed,omitempty"`
	Failed map[string]time.Time `json:"failed,omitempty"`
}

func (e *entry) ended() bool { _, ok := e.Mailed[mailer.ClosingAlertEnded]; return ok }

// may reports whether a mail of kind may go now: none went within
// remindEvery, and none failed within mailRetry.
func (e *entry) may(kind string, now time.Time) bool {
	if at, ok := e.Failed[kind]; ok && within(now, at, mailRetry) {
		return false
	}
	at, ok := e.Mailed[kind]
	return !ok || !within(now, at, remindEvery)
}

// claim is one mail claimed in the state: its closing's row, nil once it is
// gone, and the entry as it was before.
type claim struct {
	kind string
	sub  string
	row  *store.ClosingRow
	mail mailer.ClosingAlert
	at   time.Time
	was  entry
}

// Observe takes list, every closing of the database, at now, and mails what
// they call for. A cancelled ctx gives back the claims whose mail did not
// begin, and does not cut one that did.
func (a *Alerts) Observe(ctx context.Context, list store.ClosingList, now time.Time) {
	if a == nil || a.Mail == nil {
		return
	}
	f := file{path: filepath.Join(a.Dir, StateFile)}
	var claims []claim
	err := f.update(func(s *state) bool {
		var changed bool
		claims, changed = claimsOf(s, list, now)
		return changed
	})
	if err != nil {
		a.warnState(err, now)
		return
	}
	for _, c := range claims {
		a.send(ctx, f, c, now)
	}
}

// claimsOf claims in s the mails that list calls for at now, and says
// whether s changed.
func claimsOf(s *state, list store.ClosingList, now time.Time) (claims []claim, changed bool) {
	take := func(kind, sub string, e *entry, r *store.ClosingRow, m mailer.ClosingAlert) {
		if !e.may(kind, now) {
			return
		}
		c := claim{kind: kind, sub: sub, row: r, mail: m, at: now, was: e.copy()}
		c.mail.Sub, c.mail.Workspace, c.mail.Seen, c.mail.Mode = sub, e.Workspace, e.Seen, list.Mode
		c.mail.DaysLeft = DaysLeft(now, e.Seen)
		e.Mailed[kind] = now
		claims, changed = append(claims, c), true
	}
	known := map[string]bool{}
	for i := range list.Closings {
		r := &list.Closings[i]
		sub := r.Sub.String()
		known[sub] = true
		e := s.Closings[sub]
		if r.State == store.ClosingNotRecorded || r.Open() {
			if e == nil || e.ended() {
				e = newEntry()
				s.Closings[sub], changed = e, true
			}
			workspace := ""
			if r.Workspace != nil {
				workspace = r.Workspace.String()
			}
			if e.Workspace != workspace || !e.Seen.Equal(r.SeenAt) || e.Scrubbed != r.Emptied {
				e.Workspace, e.Seen, e.Scrubbed, changed = workspace, r.SeenAt, r.Emptied, true
			}
			if kind := openKind(*r, list.Mode, now); kind != "" {
				take(kind, sub, e, r, alert(*r))
			}
			continue
		}
		if e == nil {
			if r.State == store.ClosingDone {
				continue
			}
			// It ended before these alerts knew of it.
			e = newEntry()
			e.Seen, e.Mailed[mailer.ClosingAlertEnded] = r.SeenAt, now
			s.Closings[sub], changed = e, true
		}
		if !e.ended() {
			m := alert(*r)
			m.EndedAs = "forgotten"
			if r.State == store.ClosingCancelled {
				m.EndedAs = "cancelled"
			}
			take(mailer.ClosingAlertEnded, sub, e, r, m)
			continue
		}
		switch {
		case r.State == store.ClosingDone:
			delete(s.Closings, sub)
			changed = true
		case r.State == store.ClosingForgotten:
			if e.Workspace != "" {
				// Its row names none any more either.
				e.Workspace, changed = "", true
			}
			if now.Sub(*r.ForgottenAt) >= unsubscribedAfter {
				take(mailer.ClosingAlertForgotten, sub, e, r, alert(*r))
			}
		case r.StoredClosed && now.Sub(*r.CanceledAt) >= stillClosedAfter:
			take(mailer.ClosingAlertCancelled, sub, e, r, alert(*r))
		}
	}
	for sub, e := range s.Closings {
		switch {
		case known[sub]:
		case e.ended():
			delete(s.Closings, sub)
			changed = true
		default:
			take(mailer.ClosingAlertEnded, sub, e, nil, mailer.ClosingAlert{EndedAs: "answered", Scrubbed: e.Scrubbed})
		}
	}
	return claims, changed
}

// openKind is the mail a closing not ended calls for, "" for none yet.
func openKind(r store.ClosingRow, mode string, now time.Time) string {
	old := now.Sub(r.SeenAt)
	switch {
	case mode != store.ContractEnforce:
		return mailer.ClosingAlertStopped
	case r.ApprovedAt != nil:
		if Unfinished(now, r) {
			return mailer.ClosingAlertUnfinished
		}
	case old >= lateAfter:
		return mailer.ClosingAlertLate
	case r.ConfirmedAt == nil:
		if old >= unconfirmedAfter {
			return mailer.ClosingAlertUnconfirmed
		}
	case now.Sub(*r.ConfirmedAt) >= waitsAfter:
		return mailer.ClosingAlertWaits
	}
	return ""
}

// alert is what a mail says of r's row.
func alert(r store.ClosingRow) mailer.ClosingAlert {
	at := func(t *time.Time) time.Time {
		if t == nil {
			return time.Time{}
		}
		return *t
	}
	return mailer.ClosingAlert{State: string(r.State), Confirmed: at(r.ConfirmedAt), PurgeDue: at(r.PurgeDueAt), Approved: at(r.ApprovedAt),
		Cancelled: at(r.CanceledAt), Forgotten: at(r.ForgottenAt), Numbers: r.Numbers, Live: r.Live, Begun: r.Begun, Purged: r.Purged,
		StoredClosed: r.StoredClosed, Reopened: r.Reopened, Scrubbed: r.Emptied}
}

// send reads the blockers of one claimed mail, sends it, and gives the claim
// back when it fails.
func (a *Alerts) send(ctx context.Context, f file, c claim, now time.Time) {
	sendErr := ctx.Err()
	if sendErr == nil {
		if c.row != nil && a.Look != nil && (c.row.State == store.ClosingNotRecorded || c.row.Open()) {
			lookCtx, cancel := context.WithTimeout(ctx, lookBudget)
			look, err := a.Look(lookCtx, *c.row, c.kind != mailer.ClosingAlertUnfinished)
			cancel()
			if err != nil {
				a.log().Warn("contract closing alerts: could not read a closing's blockers", "event", "closing_alert", "sub", c.sub, "error", err)
			}
			c.mail.Blockers, c.mail.FilesUnknown, c.mail.NoBucket, c.mail.Hold = look.Blockers, look.FilesUnknown, look.NoBucket, look.Hold
			c.mail.Sooner, c.mail.BlockersUnknown = look.Sooner, err != nil
		}
		if c.kind == mailer.ClosingAlertEnded && c.mail.EndedAs != "forgotten" {
			c.mail.HalfPurged, c.mail.Held, sendErr = a.left(ctx, c.mail.Workspace)
		}
		if sendErr == nil {
			sendErr = ctx.Err()
		}
		if sendErr == nil {
			// A shutdown does not abort a mail that begins: the mail server
			// may have accepted it, and it would go again after the restart.
			mailCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mailBudget)
			sendErr = a.Mail(mailCtx, c.kind, c.mail)
			cancel()
		}
	}
	finishErr := f.update(func(s *state) bool { return c.finish(s, sendErr != nil, now) })
	attrs := []any{"event", "closing_alert", "kind", c.kind, "sub", c.sub}
	if sendErr != nil {
		a.log().Warn("closing alert", append(attrs, "outcome", "failed", "error", sendErr)...)
	} else {
		a.log().Info("closing alert", append(attrs, "outcome", "sent")...)
	}
	if finishErr != nil {
		a.warnState(finishErr, now)
	}
}

// left are the numbers of the workspace, "" for none, that the end of its
// closing left half purged, and those still deleted and held back: a release
// that knows no closing took the row away, or a restore did.
func (a *Alerts) left(ctx context.Context, workspace string) (half, whole []string, err error) {
	if workspace == "" || a.Held == nil {
		return nil, nil, nil
	}
	id, err := uuid.Parse(workspace)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, lookBudget)
	defer cancel()
	held, err := a.Held(ctx, id)
	for _, n := range held.HalfPurged {
		half = append(half, n.String())
	}
	for _, n := range held.Whole {
		whole = append(whole, n.String())
	}
	return half, whole, err
}

// finish ends the claim in s, and says whether s changed. A failed one is
// given back, unless another claim has taken its place since.
func (c claim) finish(s *state, failed bool, now time.Time) bool {
	e := s.Closings[c.sub]
	if !failed {
		if e == nil {
			return false
		}
		_, was := e.Failed[c.kind]
		delete(e.Failed, c.kind)
		return was
	}
	switch {
	case e == nil && c.kind == mailer.ClosingAlertEnded:
		// Another process took the claimed end for a mailed one.
		was := c.was.copy()
		e = &was
		s.Closings[c.sub] = e
	case e == nil || !e.Mailed[c.kind].Equal(c.at):
		return false
	default:
		if last, ok := c.was.Mailed[c.kind]; ok {
			e.Mailed[c.kind] = last
		} else {
			delete(e.Mailed, c.kind)
		}
	}
	e.Failed[c.kind] = now
	return true
}

func newEntry() *entry {
	return &entry{Mailed: map[string]time.Time{}, Failed: map[string]time.Time{}}
}

func (e *entry) copy() entry {
	out := newEntry()
	out.Workspace, out.Seen, out.Scrubbed = e.Workspace, e.Seen, e.Scrubbed
	for k, v := range e.Mailed {
		out.Mailed[k] = v
	}
	for k, v := range e.Failed {
		out.Failed[k] = v
	}
	return *out
}

// within reports whether now and then are less than d apart either way, as
// the hold alerts' does: this server's clock going back never mails twice,
// and one once far ahead does not silence a kind for ever.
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
	a.log().Warn("contract closing alerts cannot keep their state; nothing is mailed without it",
		"event", "closing_alert", "file", filepath.Join(a.Dir, StateFile), "error", err)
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
			return nil, fmt.Errorf("%s is not version %d of the closing alerts' state", f.path, stateVersion)
		}
	}
	if st.Closings == nil {
		st.Closings = map[string]*entry{}
	}
	for sub, e := range st.Closings {
		if e == nil {
			return nil, fmt.Errorf("%s has an empty closing", f.path)
		}
		c := e.copy()
		st.Closings[sub] = &c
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

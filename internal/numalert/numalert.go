// Package numalert mails the operator when a WhatsApp number this server is
// supposed to keep connected has not been online for a while, and again when
// it is back (docs/deployment.md, "Number offline alerts").
//
// On 2026-12-07 a number went offline at 23:23Z, refused by WhatsApp as
// "Client outdated (405)", and nobody noticed for about twenty hours. The
// supervisor already looks at every number every thirty seconds; this is
// what it now tells somebody.
//
// The supervisor hands each of its passes over as a Pass: every live number
// (not deleted, not paused, its workspace active and capturing), whether it
// is online, and its state and reason as fixed words. A number seen not
// online opens an episode, which closes at the first pass that sees it
// online. An episode still open After after it opened is mailed, once, and
// its close is mailed once more, as "back online". A number that stops
// being live (paused, deleted, its workspace stopped) ends its episode with
// no mail. An episode that closes before After mails nothing.
//
// Everything is kept in one state file under a file lock, as the reader
// clock alerts keep theirs, so a restart neither loses an open episode nor
// mails one twice. A mail is claimed in the file before it is sent: a crash
// between the claim and the send loses that mail rather than sending it
// twice. A send that fails gives its claim back and is tried again at most
// every mailRetry. All the numbers due on one pass go in one mail, and each
// kind of mail goes at most once per mailGap: numbers that fall due meanwhile
// wait and go together in the next.
package numalert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"whatserver2/internal/mailer"
)

const (
	// StateFile is the alerts' state, in the API unit's state directory
	// (the deletion ledger's), with its lock beside it.
	StateFile = "number-alerts.json"

	// mailGap is how often each kind of mail may go.
	mailGap = 5 * time.Minute
	// mailBudget bounds the mails of one pass together.
	mailBudget = 20 * time.Second
	// mailRetry is how often a kind whose mail failed is tried again.
	mailRetry = 10 * time.Minute
	// stateVersion is the state file's version.
	stateVersion = 1
	// stateWarnEvery bounds the warning that the state cannot be kept.
	stateWarnEvery = 10 * time.Minute
)

// Number is one live number as one pass of the supervisor saw it.
type Number struct {
	// Device and Tenant are its device id and its workspace id.
	Device, Tenant string
	// Online is an authenticated, connected client for it.
	Online bool
	// State and Reason are mailer.NumberAlertStates and a key of
	// mailer.NumberAlertReasons, for a number not online.
	State, Reason string
}

// Pass is one pass of the supervisor over every live number.
type Pass struct {
	Numbers []Number
	// Unread are the workspaces whose numbers this pass could not read:
	// their open episodes stay as they are. An episode of any other
	// workspace whose number is not in Numbers ends, since the number is no
	// longer live.
	Unread map[string]bool
}

// Alerts mails the operator about numbers that are not online. Built only
// when an operator address, a mail server and a state directory are
// configured; a nil *Alerts does nothing.
type Alerts struct {
	// Dir is the directory the state file and its lock are in.
	Dir string
	// After is how long an episode stays open before it is mailed.
	After time.Duration
	// Mail sends one mail: mailer.NumberAlertOffline or
	// mailer.NumberAlertOnline, and its numbers.
	Mail func(ctx context.Context, kind string, nums []mailer.NumberAlert) error
	Log  *slog.Logger

	// mu guards stateWarned, when the state last could not be kept.
	mu          sync.Mutex
	stateWarned time.Time
}

// state is the state file.
type state struct {
	V int `json:"v"`
	// Numbers are the open episodes, by device id.
	Numbers map[string]*episode `json:"numbers,omitempty"`
	// Back are the episodes that closed after their alert, whose
	// back-online mail has not gone yet.
	Back []closed `json:"back,omitempty"`
	// Sent is when each kind of mail was last claimed, Failed when each
	// last failed.
	Sent   map[string]time.Time `json:"sent,omitempty"`
	Failed map[string]time.Time `json:"failed,omitempty"`
}

// episode is one number not online.
type episode struct {
	Tenant string `json:"tenant"`
	// Since is the first pass that saw it not online.
	Since time.Time `json:"since"`
	// State and Reason are what the last pass saw.
	State  string `json:"state"`
	Reason string `json:"reason"`
	// Alerted is when its offline alert was claimed, zero before.
	Alerted time.Time `json:"alerted,omitzero"`
}

// closed is an episode that closed after its alert.
type closed struct {
	Device  string    `json:"device"`
	Tenant  string    `json:"tenant"`
	Since   time.Time `json:"since"`
	Online  time.Time `json:"online"`
	Alerted time.Time `json:"alerted"`
}

// claim is one mail claimed in the state: its numbers, when, and the claim
// of its kind it replaced.
type claim struct {
	kind     string
	nums     []mailer.NumberAlert
	at, prev time.Time
	// back are the closed episodes an online claim took.
	back []closed
}

// change is what one pass changed, to be logged once the state is kept.
type change struct {
	msg    string
	device string
	ep     episode
}

// Observe takes one pass at now and mails what it calls for. It blocks
// while a mail is sent, for mailBudget at most, and a cancelled ctx does
// not cut a claimed mail short.
func (a *Alerts) Observe(ctx context.Context, pass Pass, now time.Time) {
	if a == nil || a.Mail == nil {
		return
	}
	st := store{path: filepath.Join(a.Dir, StateFile)}
	var claims []claim
	var changes []change
	err := st.update(func(s *state) bool {
		claims, changes = nil, nil
		dirty := false
		live := map[string]bool{}
		for _, n := range pass.Numbers {
			live[n.Device] = true
			ep := s.Numbers[n.Device]
			switch {
			case n.Online && ep == nil:
			case n.Online:
				delete(s.Numbers, n.Device)
				dirty = true
				if ep.Alerted.IsZero() {
					changes = append(changes, change{"number back online before its alert", n.Device, *ep})
					continue
				}
				s.Back = append(s.Back, closed{Device: n.Device, Tenant: ep.Tenant, Since: ep.Since, Online: now, Alerted: ep.Alerted})
				changes = append(changes, change{"number back online after its alert", n.Device, *ep})
			case ep == nil:
				ep = &episode{Tenant: n.Tenant, Since: now, State: n.State, Reason: n.Reason}
				s.Numbers[n.Device] = ep
				dirty = true
				changes = append(changes, change{"number not online; its offline episode opened", n.Device, *ep})
			case ep.Tenant != n.Tenant || ep.State != n.State || ep.Reason != n.Reason:
				ep.Tenant, ep.State, ep.Reason = n.Tenant, n.State, n.Reason
				dirty = true
			}
		}
		for id, ep := range s.Numbers {
			if live[id] || pass.Unread[ep.Tenant] {
				continue
			}
			delete(s.Numbers, id)
			dirty = true
			changes = append(changes, change{"number no longer live; its offline episode ended with no mail", id, *ep})
		}

		var due []string
		for id, ep := range s.Numbers {
			if ep.Alerted.IsZero() && now.Sub(ep.Since) >= a.After {
				due = append(due, id)
			}
		}
		if len(due) > 0 && mayMail(s, mailer.NumberAlertOffline, now) {
			slices.Sort(due)
			c := claim{kind: mailer.NumberAlertOffline, at: now, prev: s.Sent[mailer.NumberAlertOffline]}
			for _, id := range due {
				ep := s.Numbers[id]
				ep.Alerted = now
				c.nums = append(c.nums, mailer.NumberAlert{Device: id, Tenant: ep.Tenant, State: ep.State, Reason: ep.Reason, Since: ep.Since})
			}
			s.Sent[c.kind] = now
			claims = append(claims, c)
			dirty = true
		}
		if len(s.Back) > 0 && mayMail(s, mailer.NumberAlertOnline, now) {
			c := claim{kind: mailer.NumberAlertOnline, at: now, prev: s.Sent[mailer.NumberAlertOnline], back: s.Back}
			at := map[string]int{}
			for _, b := range s.Back {
				// Two closes of one number waiting (a failed mail given
				// back beside a newer close) go as one line, from the
				// first offline to the last online.
				if i, ok := at[b.Device]; ok {
					n := &c.nums[i]
					if b.Since.Before(n.Since) {
						n.Since = b.Since
					}
					if b.Online.After(n.Online) {
						n.Online, n.Tenant = b.Online, b.Tenant
					}
					continue
				}
				at[b.Device] = len(c.nums)
				c.nums = append(c.nums, mailer.NumberAlert{Device: b.Device, Tenant: b.Tenant, Since: b.Since, Online: b.Online})
			}
			s.Back = nil
			s.Sent[c.kind] = now
			claims = append(claims, c)
			dirty = true
		}
		return dirty
	})
	if err != nil {
		a.warnState(err, now)
		return
	}
	for _, c := range changes {
		a.log().Info(c.msg, "event", "number_alert", "device", c.device, "tenant", c.ep.Tenant,
			"state", c.ep.State, "reason", c.ep.Reason, "since", c.ep.Since.UTC().Format(time.RFC3339))
	}
	if len(claims) == 0 {
		return
	}
	// A shutdown does not abort a mail already claimed: cancelling it would
	// fail a send the mail server may have accepted, give the claim back
	// and mail it again after the restart. The mails of one pass share one
	// budget, so a slow mail server holds the pass up for mailBudget at
	// most.
	mailCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mailBudget)
	defer cancel()
	for _, c := range claims {
		a.send(mailCtx, st, c, now)
	}
}

// send sends one claimed mail, and gives the claim back when it fails.
func (a *Alerts) send(ctx context.Context, st store, c claim, now time.Time) {
	sendErr := a.Mail(ctx, c.kind, c.nums)
	finishErr := st.update(func(s *state) bool {
		if sendErr == nil {
			if _, ok := s.Failed[c.kind]; !ok {
				return false
			}
			delete(s.Failed, c.kind)
			return true
		}
		s.Failed[c.kind] = now
		// Give the claim back, unless another has taken it since.
		if last, ok := s.Sent[c.kind]; ok && last.Equal(c.at) {
			if c.prev.IsZero() {
				delete(s.Sent, c.kind)
			} else {
				s.Sent[c.kind] = c.prev
			}
		}
		switch c.kind {
		case mailer.NumberAlertOffline:
			claimed := map[string]bool{}
			for _, n := range c.nums {
				claimed[n.Device] = true
				if ep := s.Numbers[n.Device]; ep != nil && ep.Alerted.Equal(c.at) {
					ep.Alerted = time.Time{}
				}
			}
			// An episode that closed since under this claim had no alert
			// after all, so it has no back-online mail either.
			s.Back = slices.DeleteFunc(s.Back, func(b closed) bool { return claimed[b.Device] && b.Alerted.Equal(c.at) })
		case mailer.NumberAlertOnline:
			s.Back = append(c.back, s.Back...)
		}
		return true
	})
	for _, n := range c.nums {
		attrs := []any{"event", "number_alert", "kind", c.kind, "device", n.Device, "tenant", n.Tenant,
			"since", n.Since.UTC().Format(time.RFC3339)}
		if c.kind == mailer.NumberAlertOffline {
			attrs = append(attrs, "state", n.State, "reason", n.Reason)
		}
		if sendErr != nil {
			a.log().Warn("number alert", append(attrs, "outcome", "failed", "error", sendErr)...)
		} else {
			a.log().Info("number alert", append(attrs, "outcome", "sent")...)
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
// the reader clock alerts' does: a claim stamped ahead of now counts too, so
// that this server's clock going back never mails twice, and one more than
// d ahead is ignored, so that a clock once far ahead does not silence a
// kind for ever.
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
	a.log().Warn("number offline alerts cannot keep their state; nothing is mailed without it",
		"event", "number_alert", "file", filepath.Join(a.Dir, StateFile), "error", err)
}

// store is the state file and its lock beside it.
type store struct{ path string }

func (s store) lockPath() string { return strings.TrimSuffix(s.path, ".json") + ".lock" }

// update runs fn on the state under the lock, and writes the state back
// when fn reports a change.
func (s store) update(fn func(*state) bool) error {
	unlock, err := lockFile(s.lockPath())
	if err != nil {
		return err
	}
	defer unlock()
	st, err := s.load()
	if err != nil {
		return err
	}
	if !fn(st) {
		return nil
	}
	return s.save(st)
}

// load reads the state; a missing file is an empty state. A file that is
// not the state is an error, never an empty state: it would forget the
// episodes and their alerts.
func (s store) load() (*state, error) {
	st := &state{V: stateVersion}
	b, err := os.ReadFile(s.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, st); err != nil || st.V != stateVersion {
			return nil, fmt.Errorf("%s is not version %d of the number alerts' state", s.path, stateVersion)
		}
	}
	if st.Numbers == nil {
		st.Numbers = map[string]*episode{}
	}
	if st.Sent == nil {
		st.Sent = map[string]time.Time{}
	}
	if st.Failed == nil {
		st.Failed = map[string]time.Time{}
	}
	return st, nil
}

// save writes the state atomically: a temporary file, synced, renamed over
// the old one, and the directory synced.
func (s store) save(st *state) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(s.path)+".*")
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
	if err := os.Rename(tmp.Name(), s.path); err != nil {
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

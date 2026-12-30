// Package backupalert mails the operator when the newest backup off the host
// is too old, or none is known, or when the host says that its copies need a
// look for another reason (docs/deployment.md, "Backup-age alert").
//
// The host's daily prune knows that backup's stamp, and the rest, and hands it over
// (whatserverd backup-alert). This package decides whether it is late, and
// keeps in its own small file when it last mailed: at most once per Window.
package backupalert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// StateFile is when the last mail went, in the API unit's state
	// directory (the deletion ledger's), with its lock beside it.
	StateFile = "backup-alert.json"
	// LateAfter is the age past which the newest copy is late: the week
	// between two copies, and a day for the push and the prune.
	LateAfter = 8 * 24 * time.Hour
	// Window is how long one mail stands. It is under a day, so that a daily
	// prune that starts a little earlier than yesterday's still mails.
	Window = 23 * time.Hour
	// MaxAhead is how far ahead of this server's clock a stamp may be.
	MaxAhead = time.Hour

	stateVersion = 1
)

// Outcome is what Check did.
type Outcome int

const (
	// OnTime: the newest copy is not late, and nothing is mailed.
	OnTime Outcome = iota
	// Sent: it is late or there is more to tell, and the mail went.
	Sent
	// AlreadyMailed: the same, and a mail went within Window.
	AlreadyMailed
)

// state is the file's content.
type state struct {
	V      int       `json:"v"`
	Mailed time.Time `json:"mailed"`
}

// Check mails with send when the copy taken at newest is late at now, or
// when newest is zero: none is known, or when there is more to tell of a
// newest copy that is not late. A stamp more than MaxAhead ahead is an
// error, never a fresh copy.
//
// The mail is claimed in the file in dir before it is sent, so a crash
// between the two loses that day's mail rather than sending it twice. A send
// that fails gives the claim back. The lock is held until the send ends, so
// a second run waits and then knows whether it went. The file is read even
// when nothing is late: one that cannot be kept is known before it matters.
func Check(ctx context.Context, dir string, newest, now time.Time, more bool, send func(context.Context) error) (Outcome, error) {
	if newest.Sub(now) > MaxAhead {
		return OnTime, fmt.Errorf("the stamp %s is in the future", newest.UTC().Format(time.RFC3339))
	}
	path := filepath.Join(dir, StateFile)
	unlock, err := lockFile(strings.TrimSuffix(path, ".json") + ".lock")
	if err != nil {
		return OnTime, err
	}
	defer unlock()
	st, err := load(path)
	if err != nil {
		return OnTime, err
	}
	switch {
	case !more && !newest.IsZero() && now.Sub(newest) <= LateAfter:
		return OnTime, nil
	case within(now, st.Mailed, Window):
		return AlreadyMailed, nil
	}
	if err := save(path, state{V: stateVersion, Mailed: now}); err != nil {
		return OnTime, err
	}
	if err := send(ctx); err != nil {
		if back := save(path, st); back != nil {
			err = errors.Join(err, fmt.Errorf("the claim was not given back: %w", back))
		}
		return OnTime, err
	}
	return Sent, nil
}

// within reports whether now and then are less than d apart either way, as
// the other alerts' does: a clock going back never mails twice, and one once
// far ahead does not silence the alert for ever.
func within(now, then time.Time, d time.Duration) bool {
	gap := now.Sub(then)
	return gap < d && gap > -d
}

// load reads the state; a missing file is an empty state. A file that is not
// the state is an error, never an empty state, and is never overwritten.
func load(path string) (state, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the alert's own state file
	switch {
	case errors.Is(err, os.ErrNotExist):
		return state{V: stateVersion}, nil
	case err != nil:
		return state{}, err
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil || st.V != stateVersion {
		return state{}, fmt.Errorf("%s is not version %d of the backup-age alert's state", path, stateVersion)
	}
	return st, nil
}

// save writes the state atomically: a temporary file, synced, renamed over
// the old one, and the directory synced.
func save(path string, st state) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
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
	if err := os.Rename(tmp.Name(), path); err != nil {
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

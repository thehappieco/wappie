package membership

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/store"
)

// The closings of accounts (docs/contract.md, "Closing an account"): the
// leader takes each open one as far as it goes by itself. It asks the
// platform again whether the account is closed, deletes the numbers, each
// held back, and confirms; and, once an operator approved and the janitor
// purged the numbers, it cleans the other workspaces and forgets the person.
//
// Each step is the store's (contract_closings.go, contract_forget.go there),
// which reads everything again under its locks and refuses with nothing
// written. This loop only says when to try, so what it remembers may be lost
// at any moment. It runs beside the applies and never in their way: a slow
// platform or a long look here keeps no suspension waiting.

const (
	// closingEvery is how often the open closings are looked at.
	closingEvery = time.Minute
	// closingAskIdle is how often the platform is asked about a closing with
	// no step to take, within the hour its purges ask for (store.FreshFor).
	closingAskIdle = 30 * time.Minute
	// closingAskEvery is how often while a step waits for the answer, which
	// serves as long (store.HoldAnswerFor).
	closingAskEvery = 5 * time.Minute
	// closingAskMax is the longest wait after asks with no document, each
	// twice the one before.
	closingAskMax = time.Hour
	// closingEndMin and closingEndMax bound the wait between two tries to
	// forget a person that the same things keep, twice the one before.
	closingEndMin = 5 * time.Minute
	closingEndMax = 30 * time.Minute
	// closingFilesWait bounds a look at the bucket: with the last ask and
	// the store's own look, it ends inside store.ClosingFilesFor.
	closingFilesWait = 3 * time.Minute
)

// ClosingsConfig is what the closings need beside the database, and their
// timings, the constants above when zero (tests shorten them).
type ClosingsConfig struct {
	// Files is the bucket, looked at before a person is forgotten. Without
	// one nobody who has a personal workspace is: what it holds is not known.
	Files store.FileLister
	// Hold is WS_DELETED_NUMBER_PURGE=hold: nobody is taken out of another
	// workspace or forgotten, as no number is purged.
	Hold bool

	Every, AskIdle, AskEvery, AskMax, EndMin, EndMax time.Duration
}

// closingWork is the loop, with what a pass keeps for the next.
type closingWork struct {
	m   *Members
	cfg ClosingsConfig
	at  map[uuid.UUID]*closingAt
}

// closingAt is what the loop remembers of one closing.
type closingAt struct {
	// asked is the last ask, and silent how many in a row got no document.
	asked  time.Time
	silent int
	// ended is the last try to forget the person, endWait the wait after it,
	// and blockers what stopped it.
	ended    time.Time
	endWait  time.Duration
	blockers []store.ClosingBlocker
	// recorded is when an ERROR of it was last recorded for status --check,
	// which finds one for a day.
	recorded time.Time
	// said is why it does not go on, as last logged.
	said string
}

// closings runs the passes until ctx ends. A maintenance start's moves
// nothing.
func (l *Leader) closings(ctx context.Context) {
	if l.Members.NoApply {
		return
	}
	w := &closingWork{m: l.Members, cfg: l.Closings, at: map[uuid.UUID]*closingAt{}}
	for ctx.Err() == nil {
		if err := w.pass(ctx); err != nil && ctx.Err() == nil {
			l.log().Warn("contract closing: a pass could not go on; the next one does", "class", applyErrorClass(err))
		}
		select {
		case <-ctx.Done():
		case <-time.After(or(l.Closings.Every, closingEvery)):
		}
	}
}

// pass takes every open closing once, whatever becomes of the one before.
// Below enforce it only marks those that ended.
func (w *closingWork) pass(ctx context.Context) error {
	c := w.m.Contract
	if n, err := c.FinishClosings(ctx); err != nil {
		return err
	} else if n > 0 {
		w.m.log().Info("contract closing: marked as unsubscribed", "closings", n)
	}
	state, err := c.State(ctx)
	if err != nil || !state.Enforcing() {
		return err
	}
	open, err := c.OpenClosings(ctx)
	if err != nil {
		return err
	}
	kept := make(map[uuid.UUID]*closingAt, len(open))
	for _, o := range open {
		if kept[o.Sub] = w.at[o.Sub]; kept[o.Sub] == nil {
			kept[o.Sub] = &closingAt{}
		}
	}
	w.at = kept
	for _, o := range open {
		at := w.at[o.Sub]
		if err := w.failed(ctx, o.Sub, at, w.take(ctx, o, at)); err != nil {
			if errors.Is(err, store.ErrApplyNeedsEnforce) {
				// The mode went back while the pass ran.
				return nil
			}
			return err
		}
	}
	return nil
}

// take has one closing go on as far as it does now.
func (w *closingWork) take(ctx context.Context, o store.OpenClosing, at *closingAt) error {
	if applied, err := w.applied(ctx, o.Sub); err != nil || !applied {
		return err
	}
	confirm := o.ConfirmedAt == nil || o.Live > 0 || o.ApprovedAt == nil && o.Loose > 0
	end := o.Due && o.Live+o.Numbers == 0 && time.Since(at.ended) >= at.endWait
	if o.Outlived {
		if end {
			return w.end(ctx, o, at)
		}
		return nil
	}
	step := confirm || end
	if !step || !o.Fresh {
		if !w.askDue(at, step) {
			return nil
		}
		if closed, err := w.ask(ctx, o.Sub, at); err != nil || !closed {
			return err
		}
		if applied, err := w.applied(ctx, o.Sub); err != nil || !applied {
			return err
		}
	}
	var err error
	switch {
	case confirm:
		err = w.confirm(ctx, o)
	case end:
		err = w.end(ctx, o, at)
	}
	if err == nil {
		at.said = ""
	}
	return err
}

// applied reports whether sub's document is wholly applied, which comes
// before any step, and wakes the applies when it is not.
func (w *closingWork) applied(ctx context.Context, sub uuid.UUID) (bool, error) {
	needed, err := w.m.Contract.ApplyNeeded(ctx, sub)
	if needed {
		w.m.wakeApply()
	}
	return err == nil && !needed, err
}

// askDue reports whether the platform is to be asked now.
func (w *closingWork) askDue(at *closingAt, step bool) bool {
	wait, most := or(w.cfg.AskIdle, closingAskIdle), or(w.cfg.AskMax, closingAskMax)
	if step {
		wait = or(w.cfg.AskEvery, closingAskEvery)
	}
	for range at.silent {
		if wait = min(2*wait, most); wait == most {
			break
		}
	}
	return at.asked.IsZero() || time.Since(at.asked) >= wait
}

// ask is the signed GET about sub, and reports whether it says closed. With
// no document nothing goes on; one that says something else is stored, so the
// approval is gone already, and the applies end the closing.
func (w *closingWork) ask(ctx context.Context, sub uuid.UUID, at *closingAt) (bool, error) {
	if err := w.m.paced(ctx); err != nil {
		return false, err
	}
	doc, err := w.m.get(ctx, sub)
	at.asked = time.Now()
	switch {
	case doc.Status != "" && doc.Status != kc.AccountClosed:
		at.silent = 0
		return false, store.ErrClosingContradicted
	case err != nil:
		at.silent++
		return false, nil //nolint:nilerr // get logged it, and the next pass asks again
	}
	at.silent = 0
	return true, nil
}

// confirm deletes the closing's numbers, one at a time and each held back,
// and then confirms it.
func (w *closingWork) confirm(ctx context.Context, o store.OpenClosing) error {
	c, log := w.m.Contract, w.m.log()
	for {
		r, err := c.ExcludeClosingNumber(ctx, o.Sub)
		if err != nil {
			return err
		}
		if r.Held > 0 {
			log.Warn("contract closing: numbers are held back again until an approval", "sub", o.Sub, "numbers", r.Held)
		}
		if r.Number == nil {
			break
		}
		log.Info("contract closing: a number is deleted, and held back until the approval", "sub", o.Sub, "device", r.Number.DeviceID,
			"assistants_ended", len(r.Number.AssistantsEnded), "keys_narrowed", len(r.Number.KeysNarrowed))
		w.ledger(ctx, o.Workspace)
		w.m.revalidate()
	}
	done, err := c.ConfirmClosing(ctx, o.Sub)
	if err != nil {
		return err
	}
	if o.ConfirmedAt == nil || !done.ConfirmedAt.Equal(*o.ConfirmedAt) {
		log.Info("contract closing: confirmed; it waits for an operator's approval", "sub", o.Sub, "seen", done.SeenAt, "purge_due", done.PurgeDueAt)
	}
	return nil
}

func (w *closingWork) ledger(ctx context.Context, workspace *uuid.UUID) {
	if w.m.Ledger != nil && workspace != nil {
		w.m.Ledger(ctx, *workspace)
	}
}

// recordEvery is how often an ERROR that stays is recorded again: well
// within the day status --check finds it.
const recordEvery = 12 * time.Hour

// record has status --check, and the alerts, say why a person is not
// forgotten that only this loop knows.
func (w *closingWork) record(ctx context.Context, at *closingAt, class string) {
	if !at.recorded.IsZero() && time.Since(at.recorded) < recordEvery {
		return
	}
	if err := w.m.Contract.RecordError(ctx, class); err != nil {
		w.m.log().Warn("contract: could not record an ERROR", "error", err)
		return
	}
	at.recorded = time.Now()
}

// end takes the person out of every other workspace and forgets them. The
// last thing before that is one more answer of the platform's.
func (w *closingWork) end(ctx context.Context, o store.OpenClosing, at *closingAt) error {
	least, most := or(w.cfg.EndMin, closingEndMin), or(w.cfg.EndMax, closingEndMax)
	before, wait := at.blockers, at.endWait
	if w.cfg.Hold {
		at.blockers, at.endWait, at.ended = []store.ClosingBlocker{store.BlockerPurgesHeld}, least, time.Now()
		if !slices.Equal(before, at.blockers) {
			w.m.log().Warn("contract closing: WS_DELETED_NUMBER_PURGE is hold: the person is not forgotten", "sub", o.Sub)
		}
		return nil
	}
	at.blockers, at.endWait = nil, least
	defer func() {
		// At its end: a try may take minutes.
		at.ended = time.Now()
	}()
	if err := w.clean(ctx, o); err != nil {
		return err
	}
	w.ledger(ctx, o.Workspace)
	files, err := w.files(ctx, o)
	if err != nil {
		return err
	}
	if !o.Outlived {
		if closed, err := w.ask(ctx, o.Sub, at); err != nil || !closed {
			return err
		}
	}
	done, err := w.m.Contract.ForgetClosing(ctx, o.Sub, files)
	switch {
	case errors.Is(err, store.ErrClosingLook):
		at.endWait = most
		w.record(ctx, at, store.ContractErrorClosingLook)
		return err
	case err != nil || done.Forgotten:
		return err
	case done.Scrubbed:
		// Only the hold's end changes it.
		at.blockers, at.endWait = done.Blockers, most
	default:
		at.blockers = done.Blockers
		if slices.Equal(before, done.Blockers) {
			at.endWait = min(max(2*wait, least), most)
		}
	}
	if slices.Contains(done.Blockers, store.BlockerRefused) {
		w.record(ctx, at, store.ContractErrorClosingRefused)
	}
	if !slices.Equal(before, done.Blockers) {
		w.m.log().Info("contract closing: the person is not forgotten yet", "sub", o.Sub, "blockers", done.Blockers)
	}
	return nil
}

// clean takes the person out of each other workspace where nothing of theirs
// still lives. What is left is ForgetClosing's to refuse.
func (w *closingWork) clean(ctx context.Context, o store.OpenClosing) error {
	traces, err := w.m.Contract.ClosingTraces(ctx, o.Sub)
	if err != nil {
		return err
	}
	for _, t := range traces {
		if t.Waiting > 0 || len(t.Left) == 0 {
			continue
		}
		done, err := w.m.Contract.CleanClosing(ctx, o.Sub, t.Workspace)
		switch {
		case errors.Is(err, store.ErrClosingWaits), errors.Is(err, store.ErrApplyBusy):
			w.m.log().Info("contract closing: a workspace is not cleaned yet", "sub", o.Sub, "workspace", t.Workspace, "left", t.Left, "class", applyErrorClass(err))
		case err != nil:
			return err
		}
		for _, e := range done.Ended {
			w.m.log().Info("mcp connection revoked", "connection", e.ID, "reason", "closing")
		}
		w.m.tellReaders(ctx, done.Ended)
		if len(done.Ended) > 0 {
			w.m.revalidate()
		}
	}
	return nil
}

// errClosingFiles is a bucket that could not be read: never taken for an
// empty one.
var errClosingFiles = errors.New("membership: the bucket could not be read before a person is forgotten")

// files looks at the bucket under the closing's workspace, nil without one
// or with no workspace, which ForgetClosing tells apart.
func (w *closingWork) files(ctx context.Context, o store.OpenClosing) (*store.ClosingFiles, error) {
	if o.Workspace == nil || w.cfg.Files == nil {
		return nil, nil
	}
	look, cancel := context.WithTimeout(ctx, closingFilesWait)
	defer cancel()
	f, err := w.m.Contract.ClosingFiles(look, *o.Workspace, w.cfg.Files)
	if err != nil {
		return nil, errors.Join(errClosingFiles, err)
	}
	return &f, nil
}

// failed judges what stopped a closing, and logs it once for as long as it
// stays. It returns err only when the pass is over with it.
func (w *closingWork) failed(ctx context.Context, sub uuid.UUID, at *closingAt, err error) error {
	why := applyErrorClass(err)
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, store.ErrApplyNeedsEnforce):
		return err
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrClosingCancelled), errors.Is(err, store.ErrClosingForgotten),
		errors.Is(err, store.ErrClosingUnconfirmed):
		// It ended since the list was read, or the answer aged meanwhile.
		return nil
	case errors.Is(err, store.ErrClosingContradicted):
		why = "contradicted"
		// What was stored may end the closing.
		w.m.wakeApply()
	case errors.Is(err, store.ErrClosingLook):
		why = "look"
	case errors.Is(err, errClosingFiles):
		why = "files"
	case errors.Is(err, store.ErrClosingUnsettled):
		why = "unsettled"
	case errors.Is(err, store.ErrClosingMismatch):
		why = "mismatch"
	case errors.Is(err, store.ErrClosingActive):
		why = "active"
	case errors.Is(err, store.ErrClosingNumbersLeft):
		why = "numbers_left"
	}
	if at.said == why {
		return nil
	}
	at.said = why
	log := w.m.log()
	switch why {
	case "contradicted":
		log.Error("contract closing: the platform does not say again that the account is closed; nothing goes on", "sub", sub)
		if err := w.m.Contract.RecordError(ctx, store.ContractErrorClosingContradicted); err != nil {
			log.Warn("contract: could not record an ERROR", "error", err)
		}
	case "look":
		log.Error("contract closing: the look for the person in every workspace took too long; they are not forgotten", "sub", sub)
	case "busy":
		log.Info("contract closing: another change is in the way; the step is tried again", "sub", sub)
	default:
		log.Warn("contract closing: a step does not go on; it is tried again", "sub", sub, "class", why)
	}
	return nil
}

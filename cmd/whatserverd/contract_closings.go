package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/blob"
	"whatserver2/internal/closingalert"
	"whatserver2/internal/config"
	"whatserver2/internal/membership"
	"whatserver2/internal/store"
)

// whatserverd contract closings: the closings of accounts, and what only an
// operator does to one (docs/contract.md, "Closing an account"). A purge of
// a closing's numbers begins here and nowhere else, so every refusal leaves
// everything as it was. Ids, counts and times only.

// closingFilesWait bounds a look at the bucket.
const closingFilesWait = 30 * time.Second

// closingTools is what the closings' commands, findings and mails use beside
// the database.
type closingTools struct {
	// files is the bucket, nil without one, or with filesErr when its
	// settings are wrong.
	files    store.FileLister
	filesErr error
	// purgeHeld: WS_DELETED_NUMBER_PURGE=hold.
	purgeHeld bool
	// alertsOff is why the closings' mails are off, "" when they can be on.
	alertsOff string
	// ledger appends a workspace's new events to the deletion ledger, nil
	// for none.
	ledger func(ctx context.Context, workspace uuid.UUID) error
}

func newClosingTools(cfg config.Config) closingTools {
	t := closingTools{purgeHeld: cfg.Deletion.PurgeHold, alertsOff: readerAlertsOff(cfg)}
	objects, err := blob.New(cfg.Storage)
	if t.filesErr = err; err == nil && objects.Configured() {
		t.files = objects
	}
	return t
}

// closingLooked is sub's closing with a look at its workspace's files, which
// is nil when there was none, and filesErr when it failed.
type closingLooked struct {
	store.ClosingDetail
	files    *store.ClosingFiles
	filesErr error
}

// noBucket: the closing's files cannot be looked at here, so its person is
// never forgotten.
func (d closingLooked) noBucket() bool {
	return d.Workspace != nil && d.files == nil && d.filesErr == nil
}

// block adds b to the blockers of an open closing, once.
func (d *closingLooked) block(b store.ClosingBlocker) {
	if d.State != store.ClosingNotRecorded && d.Open() && !slices.Contains(d.Blockers, b) {
		d.Blockers = append(d.Blockers, b)
	}
}

// look reads sub's closing with every blocker, those that only a server's
// settings make among them. A look at the bucket that fails is said, and
// never taken for one that found nothing.
func (t closingTools) look(ctx context.Context, c *store.Contract, sub uuid.UUID) (closingLooked, error) {
	out := closingLooked{filesErr: t.filesErr}
	d, err := c.ClosingBrief(ctx, sub)
	if err != nil {
		return out, err
	}
	if t.files != nil && d.Workspace != nil {
		filesCtx, cancel := context.WithTimeout(ctx, closingFilesWait)
		files, err := c.ClosingFiles(filesCtx, *d.Workspace, t.files)
		cancel()
		switch {
		case ctx.Err() != nil:
			return out, ctx.Err()
		case err != nil:
			out.filesErr = err
		default:
			out.files = &files
		}
	}
	if out.ClosingDetail, err = c.ClosingOf(ctx, sub, out.files); err != nil {
		return out, err
	}
	if out.noBucket() {
		out.block(store.BlockerFilesLeft)
	}
	if t.purgeHeld {
		out.block(store.BlockerPurgesHeld)
	}
	return out, out.leaderSaid(ctx, c)
}

// unexplained: the closing is approved, and nothing seen here blocks it.
func (d closingLooked) unexplained() bool {
	return len(d.Blockers) == 0 && d.filesErr == nil && d.Open() && d.ApprovedAt != nil
}

// leaderSaid adds, when nothing seen here blocks an approved closing past its
// date, what the leader last recorded that only it meets.
func (d *closingLooked) leaderSaid(ctx context.Context, c *store.Contract) error {
	if !d.unexplained() {
		return nil
	}
	now, err := clock(ctx, c)
	if err != nil {
		return err
	}
	st, err := c.State(ctx)
	if err != nil {
		return err
	}
	if since := closingalert.DueSince(d.ClosingRow); st.ErrorAt == nil || st.ErrorAt.Before(since) || now.Sub(*st.ErrorAt) > checkErrors {
		return nil
	}
	switch st.ErrorClass {
	case store.ContractErrorClosingRefused:
		d.block(store.BlockerRefused)
	case store.ContractErrorClosingLook:
		d.block(store.BlockerLook)
	}
	return nil
}

// closingRun is a closings command whose arguments are read already.
type closingRun func(ctx context.Context, c *store.Contract, t closingTools, out io.Writer) error

// contractClosingsCommand runs contract closings args.
func contractClosingsCommand(args []string, out io.Writer) error {
	run, err := closingsArgs(args)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), operatorTimeout)
	defer cancel()
	a, closeAll, err := setupCurrent(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	t := newClosingTools(a.cfg)
	if a.ledger != nil {
		t.ledger = func(ctx context.Context, workspace uuid.UUID) error {
			_, err := store.ExportLedger(ctx, a.pools.API, workspace, a.ledger)
			return err
		}
	}
	return run(ctx, store.NewContract(a.pools.API), t, out)
}

// closingsArgs is contract closings [-all] [-check-rollback] | show S |
// approve S | cancel S | restart S.
func closingsArgs(args []string) (closingRun, error) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		var all, rollback *bool
		if err := operatorArgs("closings", args, func(fs *flag.FlagSet) {
			all = fs.Bool("all", false, "the closings with nothing left to do too")
			rollback = fs.Bool("check-rollback", false, "say whether a closing stops a return to the release before closings")
		}); err != nil {
			return nil, err
		}
		if *rollback {
			return checkClosingsRollback, nil
		}
		return func(ctx context.Context, c *store.Contract, _ closingTools, out io.Writer) error {
			return listClosings(ctx, c, *all, out)
		}, nil
	}
	act, name := args[0], "closings "+args[0]
	if !slices.Contains([]string{"show", "approve", "cancel", "restart"}, act) {
		return nil, badArgs("closings", "unknown argument %q", act)
	}
	if len(args) < 2 {
		return nil, badArgs(name, "the closing's sub is needed")
	}
	sub, err := uuid.Parse(args[1])
	if err != nil || sub == uuid.Nil {
		return nil, badArgs(name, "%q is no sub", args[1])
	}
	by, numbers, now, partly := new(string), new(int), new(bool), new(bool)
	if err := operatorArgs(name, args[2:], func(fs *flag.FlagSet) {
		if act == "show" {
			return
		}
		by = byFlag(fs)
		switch act {
		case "approve":
			numbers = fs.Int("numbers", -1, "how many numbers go, as the command without it says")
			now = fs.Bool("now", false, "purge them now, not at the closing's date")
		case "cancel":
			partly = fs.Bool("partly", false, "save what is left once a number's purge began")
		}
	}); err != nil {
		return nil, err
	}
	switch act {
	case "show":
		return func(ctx context.Context, c *store.Contract, t closingTools, out io.Writer) error {
			return showClosing(ctx, c, t, sub, out)
		}, nil
	case "approve":
		if *numbers == -1 {
			if *by != "" || *now {
				return nil, badArgs(name, "-by and -now go with -numbers N")
			}
			return func(ctx context.Context, c *store.Contract, t closingTools, out io.Writer) error {
				return showApproval(ctx, c, t, sub, out)
			}, nil
		}
		if *numbers < 0 {
			return nil, badArgs(name, "-numbers is a count")
		}
	}
	if err := needBy(name, *by); err != nil {
		return nil, err
	}
	return func(ctx context.Context, c *store.Contract, t closingTools, out io.Writer) error {
		switch act {
		case "approve":
			return approveClosing(ctx, c, t, sub, store.ClosingApproval{By: *by, Numbers: *numbers, Now: *now}, out)
		case "cancel":
			return cancelClosing(ctx, c, t, sub, *by, *partly, out)
		}
		return restartClosing(ctx, c, sub, *by, out)
	}, nil
}

// closingRefusals are the words of a closing's refusals.
var closingRefusals = map[error]string{
	store.ErrNotFound:            "no such closing",
	store.ErrClosingNotRecorded:  "the platform says closed, and no closing is recorded yet; nothing changed",
	store.ErrClosingNotConfirmed: "not confirmed yet",
	store.ErrClosingContradicted: "the platform now answers something else; nothing is purged",
	store.ErrClosingUnconfirmed:  "no fresh answer from the platform; nothing is purged",
	store.ErrClosingUnsettled:    "the generation is not confirmed, or its dry run was not read",
	store.ErrClosingCancelled:    "it was cancelled",
	store.ErrClosingForgotten:    "already forgotten; nothing can come back",
	store.ErrClosingScrubbed:     "the name and address are already gone; only the platform's document ends this now",
	store.ErrClosingNumbersLeft:  "a number is not deleted, or not held back, yet; nothing is purged",
	store.ErrClosingActive:       "the account is active; nothing is purged",
	store.ErrClosingMismatch:     "its record names another person or workspace than the account; nothing is purged",
	store.ErrApplyBusy:           "busy; nothing changed; try again in a minute",
}

// closingID is an id a closing may have lost, as a line prints it.
func closingID(id *uuid.UUID) string {
	if id == nil {
		return "none"
	}
	return id.String()
}

// closingGoesOn reports whether r still has something to end: its days count
// only then.
func closingGoesOn(r store.ClosingRow) bool {
	return r.State == store.ClosingNotRecorded || r.Open() || r.State == store.ClosingCancelled && r.StoredClosed
}

func closingLine(now time.Time, r store.ClosingRow) string {
	due, left := "none", ""
	if r.PurgeDueAt != nil {
		due = stamp(*r.PurgeDueAt)
	}
	if closingGoesOn(r) {
		left = fmt.Sprintf(" days_left=%d", closingalert.DaysLeft(now, r.SeenAt))
	}
	return fmt.Sprintf("closing sub=%s user=%s workspace=%s state=%s seen=%s numbers=%d purged=%d purge_due=%s%s answered=%s",
		r.Sub, closingID(r.User), closingID(r.Workspace), r.State, age(now, &r.SeenAt), r.Numbers, r.Purged, due, left, age(now, r.AnsweredAt))
}

// closingNotes are what the line of a closing does not say by its state.
func closingNotes(w *lines, r store.ClosingRow) {
	if r.State == store.ClosingNotRecorded || !r.Open() {
		return
	}
	if r.Emptied {
		w.f("  only the account is left, with no name or address, for a hold elsewhere")
	}
	if r.Reopened {
		w.f("  the platform's document no longer says closed: the closing ends at enforce, or with closings cancel")
	}
}

func joinIDs(ids []uuid.UUID) string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return strings.Join(out, " ")
}

// clock is the database's.
func clock(ctx context.Context, c *store.Contract) (time.Time, error) {
	_, now, err := c.Answers(ctx, uuid.Nil)
	return now, err
}

// listClosings prints the closings, the first seen first, and the numbers
// held back with none.
func listClosings(ctx context.Context, c *store.Contract, all bool, out io.Writer) error {
	list, err := c.Closings(ctx, all)
	if err != nil {
		return err
	}
	now, err := clock(ctx, c)
	if err != nil {
		return err
	}
	w, open, states := &lines{w: out}, false, map[uuid.UUID]store.ClosingRow{}
	for _, r := range list.Closings {
		w.f("%s", closingLine(now, r))
		closingNotes(w, r)
		states[r.Sub] = r
		open = open || r.State == store.ClosingNotRecorded || r.Open()
	}
	if open && list.Mode != store.ContractEnforce {
		w.f("on hold: mode %s", list.Mode)
	}
	for _, h := range list.Unrecorded {
		if len(h.Whole) > 0 {
			w.f("held with no closing: workspace=%s sub=%s numbers=%s", h.Workspace, closingID(h.Sub), joinIDs(h.Whole))
			if h.Sub == nil {
				w.f("  an owner of the workspace recovers them, or purges them now; with none, whatserverd devices purge-deleted -device ID -now purges one")
			} else {
				switch r := states[*h.Sub]; {
				case r.State == store.ClosingNotRecorded:
					w.f("  the closing is still to be recorded")
				case r.State == store.ClosingCancelled && r.StoredClosed:
					w.f("  its closing is cancelled: contract closings cancel %s -by NAME gives them back, and contract closings restart %s -by NAME takes the closing up again", r.Sub, r.Sub)
				default:
					w.f("  contract closings cancel %s -by NAME gives them back", *h.Sub)
				}
			}
		}
		if len(h.HalfPurged) > 0 {
			w.f("half purged, with no closing: workspace=%s sub=%s numbers=%s", h.Workspace, closingID(h.Sub), joinIDs(h.HalfPurged))
		}
	}
	if len(list.Closings)+len(list.Unrecorded) == 0 {
		w.f("no closing")
	}
	return w.err
}

// checkClosingsRollback says whether a closing stops a return to the release
// before closings, whose janitor asks a number's date alone.
func checkClosingsRollback(ctx context.Context, c *store.Contract, _ closingTools, out io.Writer) error {
	r, err := c.CheckRollback(ctx)
	if err != nil {
		return err
	}
	now, err := clock(ctx, c)
	if err != nil {
		return err
	}
	w := &lines{w: out}
	for _, row := range r.Warn {
		w.f("%s", closingLine(now, row))
		w.f("  cancelled: the older release disables the account again with its next document, and deletes nothing")
	}
	for _, row := range r.Refuse {
		w.f("%s", closingLine(now, row))
		if row.Dated > 0 {
			w.f("  the older release purges %s of it on a date, with no approval asked", numbers(row.Dated))
		}
	}
	for _, row := range r.Change {
		w.f("%s", closingLine(now, row))
		if row.OwnDated > 0 {
			w.f("  the older release purges %s the person had deleted on their own dates, the first %s, with no approval asked; WS_DELETED_NUMBER_PURGE=hold keeps them",
				numbers(row.OwnDated), dateOrOnce(now, *row.OwnFirst))
		}
		if row.Sessions > 0 {
			w.f("  the older release logs %s of it out of WhatsApp within the hour, with no approval asked, and WS_DELETED_NUMBER_PURGE=hold does not stop it; "+
				"a cancel after that gives them back to be linked again: if the closing may still be undone, cancel it first", numbers(row.Sessions))
		}
	}
	if len(r.Refuse) == 0 {
		w.f("no closing stops a rollback")
		return w.err
	}
	if w.err != nil {
		return w.err
	}
	return refuse("closings", "%d closings stop a rollback: finish each, or cancel it, first", len(r.Refuse))
}

// dateOrOnce is at, or that it passed.
func dateOrOnce(now, at time.Time) string {
	if at.After(now) {
		return stamp(at)
	}
	return "at once"
}

// showClosing prints one closing with all that an operator weighs.
func showClosing(ctx context.Context, c *store.Contract, t closingTools, sub uuid.UUID, out io.Writer) error {
	d, err := t.look(ctx, c, sub)
	if err != nil {
		return refusal("closings show", err, closingRefusals)
	}
	now, err := clock(ctx, c)
	if err != nil {
		return err
	}
	w := &lines{w: out}
	w.f("%s", closingLine(now, d.ClosingRow))
	closingNotes(w, d.ClosingRow)
	if (d.State == store.ClosingNotRecorded || d.Open()) && d.Mode != store.ContractEnforce {
		w.f("on hold: mode %s", d.Mode)
	}
	at := func(what string, t *time.Time, by string) {
		if t == nil {
			return
		}
		if by != "" {
			by = " by " + by
		}
		w.f("  %s %s%s", what, stamp(*t), by)
	}
	at("seen", &d.SeenAt, "")
	at("confirmed", d.ConfirmedAt, "")
	at("approved", d.ApprovedAt, d.ApprovedBy)
	at("cancelled", d.CanceledAt, d.CanceledBy)
	at("forgotten", d.ForgottenAt, "")
	at("unsubscribed", d.UnsubscribedAt, "")
	for _, n := range d.Numbers {
		w.f("  %s", closingNumberLine(n))
	}
	for _, id := range d.Gone {
		w.f("  number %s by=closing purged whole", id)
	}
	for _, id := range d.OwnGone {
		w.f("  number %s by=person purged whole", id)
	}
	d.elsewhereLines(w, now)
	if len(d.Billing) > 0 {
		w.f("  live billing in %s: %s", closingID(d.Workspace), strings.Join(d.Billing, ", "))
	}
	d.filesLine(w)
	if d.Mismatch {
		w.f("  %s", closingRefusals[store.ErrClosingMismatch])
	}
	for _, b := range d.Blockers {
		w.f("  blocker: %s", b)
	}
	return w.err
}

func closingNumberLine(n store.ClosingNumber) string {
	if n.DeletedAt == nil {
		return fmt.Sprintf("number %s not deleted yet", n.ID)
	}
	by, purge, logout := "closing", "held", string(n.Logout)
	if n.Own {
		by = "person"
	}
	if !n.Held && n.PurgeAfter != nil {
		purge = stamp(*n.PurgeAfter)
	}
	switch n.Logout {
	case store.LogoutNone:
		logout = "no session"
	case store.LogoutWaiting, store.LogoutFailed:
		logout = fmt.Sprintf("%d of %d failed", n.Attempts, store.MaxUnlinkAttempts)
	}
	began := "no"
	if n.PurgeStarted {
		began = "yes"
	}
	return fmt.Sprintf("number %s deleted=%s by=%s purge=%s logout=%q purge_began=%s", n.ID, stamp(*n.DeletedAt), by, purge, logout, began)
}

// elsewhereLines are what the person's going does in the other workspaces.
func (d closingLooked) elsewhereLines(w *lines, now time.Time) {
	for _, l := range d.Losses {
		w.f("  workspace %s loses saved_ai_keys=%d assistants=%d sends=%d usage=%d", l.Workspace, l.SavedKeys, l.Assistants, l.Sends, l.Used)
	}
	for _, u := range d.Unreadable {
		w.f("  workspace %s: nobody else can read %s: %s", u.Workspace, numbers(len(u.Numbers)), joinIDs(u.Numbers))
	}
	for _, h := range d.Holds {
		w.f("  hold %s workspace=%s for=%s numbers=%d opened=%s told=%s", h.ID, h.Workspace, h.Reasons(), h.Numbers, age(now, &h.OpenedAt), age(now, h.ToldAt))
	}
}

func (d closingLooked) filesLine(w *lines) {
	switch {
	case d.Workspace == nil:
	case d.filesErr != nil:
		w.f("  files: the bucket could not be read, so files_left is not known")
	case d.files == nil:
		w.f("  files: no bucket is configured here, so the account is never deleted")
	default:
		w.f("  files: %d under the workspace's prefix, %d of them no row names", d.files.Files, d.files.Left)
	}
}

// approvedAlready is the line of an approval that finds one, "" with none.
func approvedAlready(c store.Closing) string {
	if !c.Open() || c.ApprovedAt == nil {
		return ""
	}
	return fmt.Sprintf("already approved by %s at %s; nothing changed", c.ApprovedBy, stamp(*c.ApprovedAt))
}

// approvable is why an approval would be refused as things are, nil when
// only the platform's answer is missing.
func (d closingLooked) approvable(name string) error {
	why := func(of error) error { return refuse(name, "%s", closingRefusals[of]) }
	switch {
	case d.State == store.ClosingNotRecorded && d.Mode == store.ContractEnforce:
		return why(store.ErrClosingNotConfirmed)
	case d.CanceledAt != nil:
		return why(store.ErrClosingCancelled)
	case d.ForgottenAt != nil:
		return why(store.ErrClosingForgotten)
	case d.Mode != store.ContractEnforce:
		return refuse(name, "the mode is %s; nothing is approved there", d.Mode)
	case d.Mismatch:
		return why(store.ErrClosingMismatch)
	case d.ConfirmedAt == nil:
		return why(store.ErrClosingNotConfirmed)
	case len(d.Billing) > 0:
		return refuse(name, "a subscription, checkout or billing event is live in %s: %s", closingID(d.Workspace), strings.Join(d.Billing, ", "))
	}
	return nil
}

// showApproval says what an approval would delete, and changes nothing.
func showApproval(ctx context.Context, c *store.Contract, t closingTools, sub uuid.UUID, out io.Writer) error {
	const name = "closings approve"
	d, err := t.look(ctx, c, sub)
	if err != nil {
		return refusal(name, err, closingRefusals)
	}
	w := &lines{w: out}
	if line := approvedAlready(d.Closing); line != "" {
		w.f("%s", line)
		return w.err
	}
	if d.ConfirmedAt == nil || !d.Open() {
		// It has no date, or nothing is left to delete.
		if err := d.approvable(name); err != nil {
			return err
		}
	}
	now, err := clock(ctx, c)
	if err != nil {
		return err
	}
	from := now
	if d.PurgeDueAt != nil && d.PurgeDueAt.After(now) {
		from = *d.PurgeDueAt
	}
	workspace := "no personal workspace"
	if d.Workspace != nil {
		workspace = "the personal workspace " + d.Workspace.String()
	}
	var assistants, sends, used int64
	for _, l := range d.Losses {
		assistants, sends, used = assistants+l.Assistants, sends+l.Sends, used+l.Used
	}
	if d.Emptied {
		w.f("approving closing %s deletes the account %s for good, once no hold keeps it; its numbers, its personal workspace, its name and its address are gone already",
			sub, closingID(d.User))
	} else {
		w.f("approving closing %s deletes %s, their history and files, %s and the account %s for good, from %s on; nothing undoes it after that",
			sub, numbers(d.ClosingRow.Numbers), workspace, closingID(d.User), stamp(from))
		soonerLines(w, d.ClosingDetail, now, from)
	}
	w.f("in teams it deletes %d assistants the person made, with %d send records and %d usage rows", assistants, sends, used)
	d.elsewhereLines(w, now)
	d.filesLine(w)
	for _, b := range closingBlocksEarly(d.Blockers) {
		w.f("  blocker: %s", b)
	}
	w.f("the first real run on any account but a test one needs the owner's own yes for this account")
	if w.err != nil {
		return w.err
	}
	if err := d.approvable(name); err != nil {
		return err
	}
	return refuse(name, "nothing changed; to go on: contract closings approve %s -numbers %d -by NAME", sub, d.ClosingRow.Numbers)
}

// soonerLines name the numbers of d that an approval leaves on a date of
// their person's own, before due.
func soonerLines(w *lines, d store.ClosingDetail, now, due time.Time) {
	sooner := d.Sooner(now, due)
	if len(sooner) == 0 {
		return
	}
	w.f("the person had deleted %s of them, which go sooner, on their own dates; a cancel saves each only until then:", numbers(len(sooner)))
	for _, n := range sooner {
		w.f("  number %s from %s on", n.ID, stamp(*n.PurgeAfter))
	}
}

// closingBlocksEarly are the blockers that do not go away by themselves once
// the closing is approved and its date comes.
func closingBlocksEarly(all []store.ClosingBlocker) (out []store.ClosingBlocker) {
	for _, b := range all {
		switch b {
		case store.BlockerFilesLeft, store.BlockerBillingLive, store.BlockerStillMember, store.BlockerHoldOpen, store.BlockerPurgesHeld:
			out = append(out, b)
		}
	}
	return out
}

// approveClosing approves sub's closing, once the platform answered anew
// that the account is closed.
func approveClosing(ctx context.Context, c *store.Contract, t closingTools, sub uuid.UUID, a store.ClosingApproval, out io.Writer) error {
	const name = "closings approve"
	was, err := c.ClosingBrief(ctx, sub)
	if err != nil {
		return refusal(name, err, closingRefusals)
	}
	w := &lines{w: out}
	line := approvedAlready(was.Closing)
	if line == "" {
		if err := (closingLooked{ClosingDetail: was}).approvable(name); err != nil {
			return err
		}
	} else if !a.Now {
		w.f("%s", line)
		return w.err
	}
	_, since, err := c.Answers(ctx, sub)
	if err != nil {
		return err
	}
	if err := c.Wake(ctx, membership.AskFor(sub)); err != nil {
		return err
	}
	var answer store.AccountAnswer
	came, err := askedUntil(ctx, releaseAnswerWait, func() (bool, error) {
		answers, _, err := c.Answers(ctx, sub)
		if err != nil {
			return false, err
		}
		answer = answers[0]
		return answer.At != nil && !answer.At.Before(since), nil
	})
	switch {
	case err != nil:
		return err
	case !came:
		return refusal(name, store.ErrClosingUnconfirmed, closingRefusals)
	case !answer.Agrees:
		return refusal(name, store.ErrClosingContradicted, closingRefusals)
	}
	done, already, err := c.ApproveClosing(ctx, sub, a)
	switch {
	case errors.Is(err, store.ErrNotFound):
		// It was there: the platform's answer ended it.
		return refusal(name, store.ErrClosingContradicted, closingRefusals)
	case errors.Is(err, store.ErrClosingCount), errors.Is(err, store.ErrClosingBilling):
		d, derr := c.ClosingBrief(ctx, sub)
		if derr != nil {
			return derr
		}
		if errors.Is(err, store.ErrClosingCount) {
			return refuse(name, "it is %s, not %d", numbers(d.ClosingRow.Numbers), a.Numbers)
		}
		return refuse(name, "a subscription, checkout or billing event is live in %s: %s", closingID(d.Workspace), strings.Join(d.Billing, ", "))
	case errors.Is(err, store.ErrApplyNeedsEnforce):
		return refuse(name, "the mode is no longer enforce; nothing is approved there")
	case err != nil:
		return refusal(name, err, closingRefusals)
	}
	if already && was.PurgeDueAt != nil && done.PurgeDueAt.Equal(*was.PurgeDueAt) {
		w.f("%s", approvedAlready(done))
		return w.err
	}
	if was.Emptied {
		w.f("approved closing %s: the account is deleted once no hold keeps it", sub)
	} else {
		w.f("approved closing %s: %s are purged from %s on; contract closings cancel %s undoes it until each purge begins",
			sub, numbers(a.Numbers), stamp(*done.PurgeDueAt), sub)
	}
	if t.purgeHeld {
		w.f("warning: WS_DELETED_NUMBER_PURGE is hold: nothing is purged, and nobody is forgotten, until it is on again")
	}
	if d, err := c.ClosingBrief(ctx, sub); err != nil {
		w.f("its numbers' own dates could not be read: contract closings show %s", sub)
	} else {
		// From the approval on: one overdue then goes on the closing's date.
		soonerLines(w, d, *done.ApprovedAt, *done.PurgeDueAt)
	}
	return w.err
}

// cancelClosing undoes sub's closing, as far as it can be undone.
func cancelClosing(ctx context.Context, c *store.Contract, t closingTools, sub uuid.UUID, by string, partly bool, out io.Writer) error {
	const name = "closings cancel"
	was, err := c.ClosingBrief(ctx, sub)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	w := &lines{w: out}
	done, err := c.CancelClosing(ctx, sub, by, partly)
	purged := slices.Concat(done.Begun, done.Gone, done.OwnGone)
	lost := func() {
		for _, id := range done.Begun {
			w.f("  %s half purged; it stays so", id)
		}
		for _, id := range done.Gone {
			w.f("  %s purged whole", id)
		}
		for _, id := range done.OwnGone {
			w.f("  %s purged whole; the person had deleted it", id)
		}
	}
	switch {
	case errors.Is(err, store.ErrClosingCancelled) && was.CanceledAt != nil:
		w.f("already cancelled by %s at %s; nothing changed", was.CanceledBy, stamp(*was.CanceledAt))
		return w.err
	case errors.Is(err, store.ErrClosingPurging):
		if lost(); w.err != nil {
			return w.err
		}
		save := fmt.Sprintf("to save the other %d", len(done.Back)+len(done.Own))
		if len(done.Back)+len(done.Own) == 0 {
			save = "no number is left to save; to keep the workspace and the account"
		}
		return refuse(name, "the purge of %s began and cannot be undone: %s; %s: add -partly", numbers(len(purged)), joinIDs(purged), save)
	case errors.Is(err, store.ErrClosingUnconfirmed):
		return refuse(name, "there is no document of the platform's generation; nothing changed")
	case err != nil:
		return refusal(name, err, closingRefusals)
	}
	// Before anything else, and whatever becomes of the output: a restore
	// deletes again what the ledger does not say came back.
	var unwritten error
	if t.ledger != nil && done.Workspace != uuid.Nil {
		unwritten = t.ledger(context.WithoutCancel(ctx), done.Workspace)
	}
	ledgered := func() error {
		if unwritten != nil {
			w.f("warning: the deletion ledger could not be written, and a restore before it is would delete these numbers again: whatserverd deletions export-ledger (%v)", unwritten)
		}
		return w.err
	}
	if done.Unrecorded {
		why := "no closing was recorded"
		if was.CanceledAt != nil {
			why = "the closing was cancelled already, by " + was.CanceledBy
		}
		w.f("%s: %s of workspace %s are back, paused", why, numbers(len(done.Back)), done.Workspace)
		return ledgered()
	}
	account := "account " + closingID(was.User) + " stays as it was"
	if done.Enabled {
		account = "account " + closingID(was.User) + " is enabled"
	}
	w.f("cancelled closing %s: %s are back, paused; %s", sub, numbers(len(done.Back)), account)
	lost()
	if len(done.Own) > 0 {
		w.f("%s the person had deleted stay deleted", numbers(len(done.Own)))
	}
	w.f("sessions, API keys, assistants, AI connections and team places do not come back; a number already logged out must be linked again")
	if done.OperatorDisable {
		w.f("the account stays disabled by an operator: contract account lift")
	}
	if done.StillClosed {
		w.f("the platform still says closed: the person cannot sign in through it until it says active")
	}
	return ledgered()
}

// restartClosing has a cancelled closing, or a wrong approval, begin again.
func restartClosing(ctx context.Context, c *store.Contract, sub uuid.UUID, by string, out io.Writer) error {
	const name = "closings restart"
	err := c.RestartClosing(ctx, sub, by)
	switch {
	case errors.Is(err, store.ErrClosingContradicted):
		return refuse(name, "the platform's document no longer says closed; nothing changed")
	case errors.Is(err, store.ErrClosingUnconfirmed):
		return refuse(name, "there is no document of the platform's generation; nothing changed")
	case err != nil:
		return refusal(name, err, closingRefusals)
	}
	d, err := c.ClosingBrief(ctx, sub)
	if err != nil {
		return err
	}
	w := &lines{w: out}
	w.f("restarted closing %s, first seen %s: it is confirmed anew, and needs a new approval", sub, stamp(d.SeenAt))
	return w.err
}

// snapshotArgs is contract snapshot WORKSPACE.
func snapshotArgs(args []string) (contractRun, error) {
	const name = "snapshot"
	if len(args) != 1 {
		return nil, badArgs(name, "one workspace's id is needed")
	}
	workspace, err := uuid.Parse(args[0])
	if err != nil || workspace == uuid.Nil {
		return nil, badArgs(name, "%q is no workspace's id", args[0])
	}
	return bounded(func(ctx context.Context, c *store.Contract, out io.Writer) error {
		state, err := c.State(ctx)
		if err != nil {
			return err
		}
		if !state.On() {
			return refuse(name, "the contract is off: no snapshot is sent")
		}
		at, parked, err := c.SnapshotNow(ctx, workspace)
		switch {
		case err != nil:
			return refusal(name, err, map[error]string{store.ErrNotFound: "no such platform workspace"})
		case parked != nil:
			return refuse(name, "workspace %s is parked since %s: its snapshots are not sent", workspace, stamp(*parked))
		}
		w := &lines{w: out}
		w.f("snapshot of workspace %s is due since %s: the running server sends it, and only one measured after that time counts",
			workspace, at.UTC().Format(time.RFC3339Nano))
		return w.err
	}), nil
}

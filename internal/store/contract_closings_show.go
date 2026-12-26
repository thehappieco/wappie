package store

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// What an operator, the alerts and the closings' loop read of the closings.
// Ids, counts and times only, and nothing here writes.

// ClosingRow is one closing in the list.
type ClosingRow struct {
	Closing
	State ClosingState
	// AnsweredAt is the platform's last signed answer about the sub, nil
	// for none, and Agrees that it is the stored document, which says
	// StoredClosed.
	AnsweredAt           *time.Time
	Agrees, StoredClosed bool
	// Reopened: the stored document says something else than closed. The
	// next apply ends the closing, and below enforce none comes.
	Reopened bool
	// Emptied: only the account is left, for an open hold (scrubTx),
	// approved or not.
	Emptied bool
	// Numbers are the deleted numbers of the personal workspace, as an
	// approval counts them; Live its linked ones not deleted; Begun those
	// whose purge began; Purged those gone whole since the closing was seen,
	// counted while it is open.
	Numbers, Live, Begun, Purged int
	// Dated are the numbers a purge that knows no closing would take before
	// their person's 30 days: those the closing deleted and does not hold
	// back, and the person's own on a sooner date.
	Dated int
	// OwnDated are the numbers the person had deleted, which that purge
	// takes on their own dates, OwnFirst the first of them.
	OwnDated int
	OwnFirst *time.Time
	// Sessions are the deleted numbers whose WhatsApp logout is not done and
	// has attempts left, which a release that knows no closing tries at once.
	Sessions int
}

// HeldNumbers are the numbers of a workspace at ClosingHoldDate that no open
// closing explains.
type HeldNumbers struct {
	Workspace uuid.UUID
	// Sub is the person's whose personal workspace it is, nil for none.
	Sub *uuid.UUID
	// Whole come back with a cancel; HalfPurged are what an ended closing
	// left of a purge that had begun.
	Whole, HalfPurged []uuid.UUID
}

// ClosingList is every closing, and what is held with none.
type ClosingList struct {
	// Mode is the contract's: below enforce every closing is on hold.
	Mode       string
	Closings   []ClosingRow
	Unrecorded []HeldNumbers
}

// closingRowsSQL reads the closings and the closed documents with none, of a
// person Wappie holds.
const closingRowsSQL = `SELECT q.sub, cl.sub IS NOT NULL, coalesce(cl.user_id, pi.user_id), coalesce(cl.personal_workspace, t.id),
		coalesce(cl.seen_at, a.applied_at, a.subscribed_at), cl.confirmed_at, cl.purge_due_at, cl.approved_at, coalesce(cl.approved_by, ''),
		cl.canceled_at, coalesce(cl.canceled_by, ''), cl.forgotten_at, cl.unsubscribed_at,
		a.answer_at, coalesce(a.answer_agrees AND a.answer_version = a.version, false), coalesce(a.status = 'closed', false),
		coalesce(a.status <> 'closed', false), cl.user_id IS NOT NULL AND ` + scrubbedClosingSQL + `
	FROM (SELECT sub FROM contract_closings
		UNION SELECT a.sub FROM contract_accounts a JOIN platform_identities pi ON pi.sub = a.sub WHERE a.status = 'closed') q
	LEFT JOIN contract_closings cl ON cl.sub = q.sub
	LEFT JOIN contract_accounts a ON a.sub = q.sub
	LEFT JOIN platform_identities pi ON pi.sub = q.sub AND cl.sub IS NULL
	LEFT JOIN tenants t ON t.personal_owner_id = pi.user_id
	WHERE $1::uuid IS NULL OR q.sub = $1
	ORDER BY 5, 1`

// closingRowsTx reads them, sub's alone unless nil.
func closingRowsTx(ctx context.Context, tx pgx.Tx, sub *uuid.UUID) ([]ClosingRow, error) {
	rows, err := tx.Query(ctx, closingRowsSQL, sub)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (ClosingRow, error) {
		var r ClosingRow
		var recorded bool
		err := row.Scan(&r.Sub, &recorded, &r.User, &r.Workspace, &r.SeenAt, &r.ConfirmedAt, &r.PurgeDueAt, &r.ApprovedAt, &r.ApprovedBy,
			&r.CanceledAt, &r.CanceledBy, &r.ForgottenAt, &r.UnsubscribedAt, &r.AnsweredAt, &r.Agrees, &r.StoredClosed, &r.Reopened, &r.Emptied)
		switch {
		case !recorded:
			r.State = ClosingNotRecorded
		case r.CanceledAt != nil:
			r.State = ClosingCancelled
		case r.UnsubscribedAt != nil:
			r.State = ClosingDone
		case r.ForgottenAt != nil:
			r.State = ClosingForgotten
		case r.Emptied && r.ApprovedAt != nil:
			r.State = ClosingHeld
		case r.ApprovedAt != nil:
			r.State = ClosingApproved
		case r.ConfirmedAt != nil:
			r.State = ClosingWaiting
		default:
			r.State = ClosingSeen
		}
		return r, err
	})
	if err != nil {
		return nil, err
	}
	for i := range out {
		if r := &out[i]; r.Workspace != nil {
			if err := closingRowNumbersTx(ctx, tx, r); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func closingRowNumbersTx(ctx context.Context, tx pgx.Tx, r *ClosingRow) error {
	if err := scope(ctx, tx, *r.Workspace, uuid.Nil); err != nil {
		return err
	}
	return withQuarantine(ctx, tx, func() error {
		return tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE deleted_at IS NOT NULL), count(*) FILTER (WHERE deleted_at IS NULL AND `+linkedSQL+`),
			count(*) FILTER (WHERE purge_started_at IS NOT NULL),
			count(*) FILTER (WHERE deleted_at IS NOT NULL AND purge_after <> `+closingHoldSQL+`
				AND (deleted_by IS NULL OR purge_after < deleted_at + interval '30 days')),
			count(*) FILTER (WHERE deleted_by IS NOT NULL AND purge_after <> `+closingHoldSQL+`),
			min(purge_after) FILTER (WHERE deleted_by IS NOT NULL AND purge_after <> `+closingHoldSQL+`),
			count(*) FILTER (WHERE deleted_at IS NOT NULL AND purge_started_at IS NULL AND `+leftoverSQL+`),
			(SELECT count(*) FROM (`+goneNumbersSQL+`) gone WHERE $3)
			FROM devices WHERE tenant_id = $1`, *r.Workspace, r.SeenAt, r.State != ClosingNotRecorded && r.Open()).
			Scan(&r.Numbers, &r.Live, &r.Begun, &r.Dated, &r.OwnDated, &r.OwnFirst, &r.Sessions, &r.Purged)
	})
}

// ClosingRows lists every closing, the first seen first, and not what is held
// with none, whose look goes through every workspace.
func (c *Contract) ClosingRows(ctx context.Context) (ClosingList, error) {
	var out ClosingList
	err := readOnly(ctx, c, func(tx pgx.Tx) error { return closingListTx(ctx, tx, &out) })
	return out, err
}

func closingListTx(ctx context.Context, tx pgx.Tx, out *ClosingList) error {
	st, err := applyStateTx(ctx, tx, false, false)
	if err != nil {
		return err
	}
	out.Mode = st.mode
	out.Closings, err = closingRowsTx(ctx, tx, nil)
	return err
}

// Closings lists the closings, the first seen first: those that still ask
// for something, or all of them, and the numbers held back with none open.
func (c *Contract) Closings(ctx context.Context, all bool) (ClosingList, error) {
	var out ClosingList
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		if err := closingListTx(ctx, tx, &out); err != nil {
			return err
		}
		if !all {
			out.Closings = slices.DeleteFunc(out.Closings, func(r ClosingRow) bool { return r.State == ClosingDone })
		}
		rows, err := tx.Query(ctx, `SELECT t.id, pi.sub FROM tenants t LEFT JOIN platform_identities pi ON pi.user_id = t.personal_owner_id
			WHERE NOT `+closingOpenSQL("t.id")+` ORDER BY t.id`)
		if err != nil {
			return err
		}
		spaces, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (h HeldNumbers, err error) {
			err = row.Scan(&h.Workspace, &h.Sub)
			return h, err
		})
		if err != nil {
			return err
		}
		for _, s := range spaces {
			h, err := heldNumbersTx(ctx, tx, s.Workspace)
			if err != nil {
				return err
			}
			h.Sub = s.Sub
			if len(h.Whole)+len(h.HalfPurged) > 0 {
				out.Unrecorded = append(out.Unrecorded, h)
			}
		}
		return nil
	})
	return out, err
}

// OpenClosing is an open closing as the leader's loop takes it: what it
// stands at, on the database's clock.
type OpenClosing struct {
	ClosingRow
	// Loose are the numbers the closing deleted that are not at the hold
	// date, which only its approval takes them from.
	Loose int
	// Fresh: the platform's last answer still lets a step go on.
	Fresh bool
	// Due: it is approved and its date passed.
	Due bool
	// Outlived: the platform keeps this closing no more, and the answer that
	// confirmed it stands (outlivedTx).
	Outlived bool
}

// OpenClosings lists them, the first seen first. It decides nothing: each
// step reads everything again under its locks.
func (c *Contract) OpenClosings(ctx context.Context) ([]OpenClosing, error) {
	var out []OpenClosing
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		rows, err := closingRowsTx(ctx, tx, nil)
		if err != nil {
			return err
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		for _, r := range rows {
			if r.State == ClosingNotRecorded || !r.Open() {
				continue
			}
			o := OpenClosing{ClosingRow: r,
				Fresh: r.StoredClosed && r.Agrees && r.AnsweredAt != nil && r.AnsweredAt.After(r.SeenAt) && now.Sub(*r.AnsweredAt) < HoldAnswerFor,
				Due:   r.ApprovedAt != nil && r.PurgeDueAt != nil && !r.PurgeDueAt.After(now)}
			if r.Workspace != nil {
				n, err := closingCountsTx(ctx, tx, *r.Workspace)
				if err != nil {
					return err
				}
				o.Loose = n.Loose
			}
			if r.Emptied {
				a, err := outlivedTx(ctx, tx, r.Sub)
				if err != nil {
					return err
				}
				o.Outlived = a != nil
			}
			out = append(out, o)
		}
		return nil
	})
	return out, err
}

// HeldNumbers are those of one workspace, none while a closing of it is open.
func (c *Contract) HeldNumbers(ctx context.Context, workspace uuid.UUID) (out HeldNumbers, err error) {
	err = readOnly(ctx, c, func(tx pgx.Tx) error {
		var open bool
		if err := tx.QueryRow(ctx, `SELECT `+closingOpenSQL("$1::uuid"), workspace).Scan(&open); err != nil || open {
			return err
		}
		out, err = heldNumbersTx(ctx, tx, workspace)
		return err
	})
	return out, err
}

func heldNumbersTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID) (HeldNumbers, error) {
	h := HeldNumbers{Workspace: workspace}
	if err := scope(ctx, tx, workspace, uuid.Nil); err != nil {
		return h, err
	}
	err := withQuarantine(ctx, tx, func() error {
		const held = `SELECT id FROM devices WHERE tenant_id = $1 AND deleted_at IS NOT NULL AND purge_after = ` + closingHoldSQL
		return tx.QueryRow(ctx, `SELECT ARRAY(`+held+` AND purge_started_at IS NULL ORDER BY id), ARRAY(`+held+` AND purge_started_at IS NOT NULL ORDER BY id)`,
			workspace).Scan(&h.Whole, &h.HalfPurged)
	})
	return h, err
}

// ClosingRollback is what a closing does to a return to the release before
// closings, whose janitor asks a number's date alone.
type ClosingRollback struct {
	// Refuse are the closings that stop it: approved, emptied, or with a
	// number on a date that release would purge it on. They are finished,
	// cancelled or, once the approval is gone, held back by the next step
	// first.
	Refuse []ClosingRow
	// Change are the other open ones that release does something to with no
	// approval, though it stops nothing: it purges on their own dates the
	// numbers the person had deleted (ClosingRow.OwnDated), and logs out of
	// WhatsApp those not logged out yet (Sessions), which a cancel then gives
	// back to be linked again.
	Change []ClosingRow
	// Warn are the cancelled ones: that release suspends the person again
	// with the next document, and deletes nothing.
	Warn []ClosingRow
}

// CheckRollback says whether a closing stops that return.
func (c *Contract) CheckRollback(ctx context.Context) (ClosingRollback, error) {
	var out ClosingRollback
	list, err := c.ClosingRows(ctx)
	for _, r := range list.Closings {
		switch {
		case r.State == ClosingForgotten, r.State == ClosingDone, r.State == ClosingNotRecorded:
		case r.State == ClosingCancelled:
			out.Warn = append(out.Warn, r)
		case r.State == ClosingApproved, r.Emptied, r.Dated > 0:
			out.Refuse = append(out.Refuse, r)
		case r.OwnDated > 0, r.Sessions > 0:
			out.Change = append(out.Change, r)
		}
	}
	return out, err
}

// ClosingLogout is what a deleted number's WhatsApp session is at.
type ClosingLogout string

const (
	// LogoutConfirmed: logged out, or its session is gone.
	LogoutConfirmed ClosingLogout = "confirmed"
	// LogoutNone: it had no session when it was deleted.
	LogoutNone ClosingLogout = "no_session"
	// LogoutWaiting: its purge waits for the logout; ClosingNumber.Attempts
	// of MaxUnlinkAttempts failed.
	LogoutWaiting ClosingLogout = "waiting"
	// LogoutFailed: every attempt failed; the purge removes the session.
	LogoutFailed ClosingLogout = "failed"
)

// ClosingNumber is one number of a closing's personal workspace.
type ClosingNumber struct {
	ID uuid.UUID
	// DeletedAt and PurgeAfter are nil for a live one. Held: it has no date
	// yet, and PurgeAfter is the one its person was told.
	DeletedAt, PurgeAfter *time.Time
	Held                  bool
	// Own: its person deleted it, before the closing.
	Own          bool
	PurgeStarted bool
	// Logout is "" for a live one.
	Logout   ClosingLogout
	Attempts int
}

// ClosingUnreadable are the numbers of a workspace that nobody but the
// closing's person can read: with them gone, or with the hold that keeps
// their keys released, nobody ever will.
type ClosingUnreadable struct {
	Workspace uuid.UUID
	Numbers   []uuid.UUID
}

// ClosingDetail is one closing with all that an operator weighs.
type ClosingDetail struct {
	ClosingRow
	Mode    string
	Numbers []ClosingNumber
	// Gone are the numbers the closing deleted that were purged whole since
	// it was seen, and OwnGone the same of those the person had deleted,
	// while it is open.
	Gone, OwnGone []uuid.UUID
	// Losses are the other workspaces that lose something with the person.
	Losses     []ClosingLoss
	Unreadable []ClosingUnreadable
	// Holds are their open holds.
	Holds []Hold
	// Billing are the tables with live billing of the workspace.
	Billing []string
	// Blockers is all that keeps the person from being forgotten now, for
	// an open closing.
	Blockers []ClosingBlocker
	// Mismatch: the record names another person or workspace than the
	// account's, so no step goes on.
	Mismatch bool
}

// Sooner are the numbers the person had deleted whose own date comes before
// due, at now: an approval leaves each on it (purgeOnTx).
func (d ClosingDetail) Sooner(now, due time.Time) (out []ClosingNumber) {
	for _, n := range d.Numbers {
		if n.Own && !n.Held && n.PurgeAfter != nil && n.PurgeAfter.After(now) && n.PurgeAfter.Before(due) {
			out = append(out, n)
		}
	}
	return out
}

// ClosingBrief is ClosingOf without what looks through every workspace:
// Losses, Unreadable, Holds and Blockers are not read.
func (c *Contract) ClosingBrief(ctx context.Context, sub uuid.UUID) (ClosingDetail, error) {
	var out ClosingDetail
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		st, err := applyStateTx(ctx, tx, false, false)
		if err != nil {
			return err
		}
		_, err = out.briefTx(ctx, tx, st, sub)
		return err
	})
	return out, err
}

// briefTx reads it, and the step of an open closing whose record fits its
// account, nil for any other.
func (d *ClosingDetail) briefTx(ctx context.Context, tx pgx.Tx, st applyState, sub uuid.UUID) (*closingStep, error) {
	rows, err := closingRowsTx(ctx, tx, &sub)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	d.ClosingRow, d.Mode = rows[0], st.mode
	if d.Workspace != nil {
		if d.Numbers, err = closingNumberListTx(ctx, tx, *d.Workspace); err != nil {
			return nil, err
		}
		if d.Billing, err = billingLiveTx(ctx, tx, *d.Workspace); err != nil {
			return nil, err
		}
	}
	if d.State == ClosingNotRecorded || !d.Open() {
		return nil, nil
	}
	if d.Workspace != nil {
		if d.Gone, d.OwnGone, err = goneNumbersTx(ctx, tx, *d.Workspace, d.SeenAt); err != nil {
			return nil, err
		}
	}
	s, err := closingStepTx(ctx, tx, st, sub)
	if errors.Is(err, ErrClosingMismatch) {
		d.Mismatch = true
		return nil, nil
	}
	return &s, err
}

// ClosingOf is sub's closing in detail, a closed document with none recorded
// too; ErrNotFound for any other sub. files is a look at the bucket, nil for
// none: files_left is then not said. It looks through every workspace.
func (c *Contract) ClosingOf(ctx context.Context, sub uuid.UUID, files *ClosingFiles) (ClosingDetail, error) {
	var out ClosingDetail
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		st, err := applyStateTx(ctx, tx, false, false)
		if err != nil {
			return err
		}
		s, err := out.briefTx(ctx, tx, st, sub)
		if err != nil {
			return err
		}
		if out.User != nil {
			if err := out.elsewhereTx(ctx, tx); err != nil {
				return err
			}
		}
		if s == nil {
			if out.Mismatch {
				out.Blockers = []ClosingBlocker{BlockerNotAllowed}
			}
			return nil
		}
		traces, err := closingTracesTx(ctx, tx, s.user, sub, s.personal)
		if err != nil {
			return err
		}
		if out.Blockers, err = s.blockersTx(ctx, tx, files, traces); err != nil {
			return err
		}
		waits := slices.ContainsFunc(out.Numbers, func(n ClosingNumber) bool { return n.Logout == LogoutWaiting })
		if i := slices.Index(out.Blockers, BlockerNumbersLeft); i >= 0 && waits {
			out.Blockers = slices.Insert(out.Blockers, i+1, BlockerLogoutWaits)
		}
		return nil
	})
	return out, err
}

func closingNumberListTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID) (out []ClosingNumber, err error) {
	if err := scope(ctx, tx, workspace, uuid.Nil); err != nil {
		return nil, err
	}
	err = withQuarantine(ctx, tx, func() error {
		rows, err := tx.Query(ctx, `SELECT id, deleted_at, `+purgeShownSQL("devices")+`, coalesce(purge_after = `+closingHoldSQL+`, false),
				deleted_by IS NOT NULL, purge_started_at IS NOT NULL,
				CASE WHEN deleted_at IS NULL THEN '' WHEN `+leftoverSQL+` THEN $2 WHEN wa_leftover IS NOT NULL AND status <> 'logged_out' THEN $3
					WHEN status_reason = $5 THEN $4 ELSE $6 END, coalesce((wa_leftover->>'attempts')::int, 0)
			FROM devices WHERE tenant_id = $1 AND (deleted_at IS NOT NULL OR `+linkedSQL+`) ORDER BY id`,
			workspace, string(LogoutWaiting), string(LogoutFailed), string(LogoutNone), reasonNoSession, string(LogoutConfirmed))
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ClosingNumber, error) {
			var n ClosingNumber
			err := row.Scan(&n.ID, &n.DeletedAt, &n.PurgeAfter, &n.Held, &n.Own, &n.PurgeStarted, &n.Logout, &n.Attempts)
			return n, err
		})
		return err
	})
	return out, err
}

// elsewhereTx reads what the person's going does in the other workspaces.
func (d *ClosingDetail) elsewhereTx(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT `+holdColumns+` FROM contract_holds WHERE user_id = $1 AND closed_at IS NULL ORDER BY opened_at, id`, *d.User)
	if err != nil {
		return err
	}
	if d.Holds, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Hold, error) { return scanHold(row) }); err != nil {
		return err
	}
	if rows, err = tx.Query(ctx, `SELECT id FROM tenants WHERE personal_owner_id IS DISTINCT FROM $1 ORDER BY id`, *d.User); err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	for _, id := range ids {
		l, err := closingLossTx(ctx, tx, id, *d.User)
		if err != nil {
			return err
		}
		if l != (ClosingLoss{Workspace: id}) {
			d.Losses = append(d.Losses, l)
		}
		alone, err := humanStrandedTx(ctx, tx, id, *d.User, nil)
		if err != nil {
			return err
		}
		for _, h := range d.Holds {
			if h.Workspace != id {
				continue
			}
			held, err := heldAloneTx(ctx, tx, h.ID)
			if err != nil {
				return err
			}
			alone = append(alone, held...)
		}
		if len(alone) > 0 {
			slices.SortFunc(alone, compareIDs)
			d.Unreadable = append(d.Unreadable, ClosingUnreadable{Workspace: id, Numbers: slices.Compact(alone)})
		}
	}
	return nil
}

package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/obs"
)

// The steps of a closing (closing_types.go) from its record to its approval,
// and an operator's way back: each number excluded, the confirmation, the
// approval, the cancel and the restart. What comes after the numbers' purge
// is contract_forget.go.
//
// Each step is one transaction, its locks in an apply's order:
// contract_state (shared), the account's row, the closing's, the personal
// workspace's record and row, the passkey lock and the person's row. Each
// reads everything again under them, so a step run twice changes nothing,
// and one refused writes nothing.

// ClosingWait is how long after it was seen a closing's numbers are purged,
// once approved.
const ClosingWait = 28 * 24 * time.Hour

// linkedSQL holds for a row of devices that ever was a WhatsApp number: any
// but a registration that never linked, which goes with its workspace.
const linkedSQL = `(lid IS NOT NULL OR pn IS NOT NULL OR last_connected_at IS NOT NULL)`

// closedAddress is the address in place of a person's own once their closing
// did all but delete the account, which an open hold elsewhere still needs
// (contract_forget.go). It marks that they were scrubbed.
func closedAddress(user uuid.UUID) string { return "closed-" + user.String() + "@invalid" }

// closingStep is an open closing and its person, locked for a step; or only
// read, for a look (applyState.apply false).
type closingStep struct {
	Closing
	st   applyState
	acct applyAccountRow
	doc  *applyDoc
	// user is the sub's account here, home the workspace its row is scoped
	// to, and personal their personal workspace, Nil for none.
	user, home, personal uuid.UUID
	status, email        string
}

// scrubbed is scrubbedClosingSQL. An account the platform opened again has a
// workspace, and this address until its next sign-in.
func (s closingStep) scrubbed() bool {
	return s.personal == uuid.Nil && s.email == closedAddress(s.user)
}

// closingStepTx takes sub's open closing for a step: ErrNotFound with no
// record, ErrClosingForgotten and ErrClosingCancelled for one that is over,
// and ErrClosingMismatch unless the record is of the account's person and
// personal workspace, which only a scrub deletes before them. A workspace
// another transaction holds, or a number moves out of, is ErrApplyBusy.
func closingStepTx(ctx context.Context, tx pgx.Tx, st applyState, sub uuid.UUID) (closingStep, error) {
	s := closingStep{st: st}
	var err error
	if s.acct, s.doc, err = accountTx(ctx, tx, st, sub); err != nil {
		return s, err
	}
	c, err := closingTx(ctx, tx, sub, st.apply)
	switch {
	case err != nil:
		return s, err
	case c == nil:
		return s, ErrNotFound
	case c.ForgottenAt != nil:
		return s, ErrClosingForgotten
	case c.CanceledAt != nil:
		return s, ErrClosingCancelled
	}
	s.Closing = *c
	err = tx.QueryRow(ctx, `SELECT pi.user_id, l.tenant_id, coalesce(t.id, $2) FROM platform_identities pi
		JOIN user_logins l ON l.user_id = pi.user_id LEFT JOIN tenants t ON t.personal_owner_id = pi.user_id
		WHERE pi.sub = $1`, sub, uuid.Nil).Scan(&s.user, &s.home, &s.personal)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return s, err
	}
	if err != nil || c.User == nil || *c.User != s.user || s.personal != uuid.Nil && (c.Workspace == nil || *c.Workspace != s.personal) {
		return s, ErrClosingMismatch
	}
	if s.personal != uuid.Nil {
		if err := closingWorkspaceTx(ctx, tx, st, s.personal); err != nil {
			return s, err
		}
	}
	if err := closingPersonTx(ctx, tx, st, s.user, s.home, &s.status, &s.email); err != nil {
		return s, err
	}
	if s.personal == uuid.Nil && c.Workspace != nil && !s.scrubbed() {
		return s, ErrClosingMismatch
	}
	return s, nil
}

// closingWorkspaceTx locks a closing's workspace, its record first.
func closingWorkspaceTx(ctx context.Context, tx pgx.Tx, st applyState, workspace uuid.UUID) error {
	if !st.apply {
		return nil
	}
	if _, err := tx.Exec(ctx, lockWorkspacesSQL(`workspace_id = $1`), workspace); err != nil {
		return err
	}
	left, err := lockTenantTx(ctx, tx, workspace)
	switch {
	case err != nil:
		return err
	case left == HeldWorkspaceMoving:
		return errClosingMoving
	case left != "":
		return ErrApplyBusy
	}
	return nil
}

// closingPersonTx locks a closing's person, in the scope of their home, and
// reads their status and address.
func closingPersonTx(ctx context.Context, tx pgx.Tx, st applyState, user, home uuid.UUID, status, email *string) error {
	lock := ""
	if st.apply {
		// A sign-in takes this lock and then the person's row.
		if err := lockPasskeyRegistration(ctx, tx, user); err != nil {
			return err
		}
		lock = ` FOR NO KEY UPDATE`
	}
	if err := scope(ctx, tx, home, uuid.Nil); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT status, email FROM users WHERE id = $1`+lock, user).Scan(status, email); err != nil {
		return fmt.Errorf("store: the closing's person: %w", err)
	}
	return nil
}

// allowed is what each step of a closing that goes on asks first: enforce,
// a settled generation, a stored document that says closed, a signed answer
// under HoldAnswerFor old, later than the closing, that is that document,
// and the person disabled.
func (s closingStep) allowed(ctx context.Context, tx pgx.Tx) error {
	switch {
	case s.st.mode != ContractEnforce:
		return ErrApplyNeedsEnforce
	case !s.st.settled():
		return ErrClosingUnsettled
	}
	if err := s.answered(ctx, tx); err != nil {
		return err
	}
	if s.status == "active" {
		return ErrClosingActive
	}
	return nil
}

func (s closingStep) answered(ctx context.Context, tx pgx.Tx) error {
	switch a := s.acct; {
	case s.doc != nil && s.doc.Status != "closed", a.answerAgrees != nil && !*a.answerAgrees:
		return ErrClosingContradicted
	case s.doc == nil || a.answerAt == nil || a.answerVersion == nil || *a.answerVersion != *a.version || !a.answerAt.After(s.SeenAt):
		return ErrClosingUnconfirmed
	}
	var fresh bool
	if err := tx.QueryRow(ctx, `SELECT $1::timestamptz > clock_timestamp() - $2::interval`, s.acct.answerAt, HoldAnswerFor).Scan(&fresh); err != nil {
		return err
	}
	if !fresh {
		return ErrClosingUnconfirmed
	}
	return nil
}

// closingCounts are the numbers of a closing's workspace, as its steps ask.
type closingCounts struct {
	// Live are its linked numbers not deleted, and Deleted all the others.
	Live, Deleted int
	// Loose are those the closing deleted whose purge has not begun and
	// that are not at the hold date.
	Loose int
}

func closingCountsTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID) (n closingCounts, err error) {
	if workspace == uuid.Nil {
		return n, nil
	}
	if err := scope(ctx, tx, workspace, uuid.Nil); err != nil {
		return n, err
	}
	err = withQuarantine(ctx, tx, func() error {
		return tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE deleted_at IS NULL AND `+linkedSQL+`), count(*) FILTER (WHERE deleted_at IS NOT NULL),
			count(*) FILTER (WHERE deleted_at IS NOT NULL AND deleted_by IS NULL AND purge_started_at IS NULL AND purge_after <> `+closingHoldSQL+`)
			FROM devices WHERE tenant_id = $1`, workspace).Scan(&n.Live, &n.Deleted, &n.Loose)
	})
	return n, err
}

// ClosingExcluded is what an ExcludeClosingNumber did.
type ClosingExcluded struct {
	// Number is the one it deleted, nil when none was left.
	Number *Quarantined
	// Held are the numbers it put back to the hold date.
	Held int64
}

// ExcludeClosingNumber deletes the next linked number of sub's closing, as
// nobody's act and with no purge date (quarantineTx), one in each call: the
// caller goes on until none is left. While the closing is not approved it
// first puts back to the hold date every number the closing deleted that is
// not there, which an approval taken back or a replayed ledger leaves. A
// number that came after the confirmation takes the confirmation and the
// approval back: they were of the numbers there were. It refuses as
// closingStepTx and allowed do.
func (c *Contract) ExcludeClosingNumber(ctx context.Context, sub uuid.UUID) (ClosingExcluded, error) {
	var out ClosingExcluded
	err := c.applyTx(ctx, applyLockTimeout, true, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		out = ClosingExcluded{}
		s, err := closingStepTx(ctx, tx, st, sub)
		if err != nil {
			return err
		}
		if err := s.allowed(ctx, tx); err != nil {
			return err
		}
		if s.personal == uuid.Nil {
			return nil
		}
		if err := scope(ctx, tx, s.personal, uuid.Nil); err != nil {
			return err
		}
		var next *uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT (SELECT id FROM devices WHERE tenant_id = $1 AND deleted_at IS NULL AND `+linkedSQL+` ORDER BY id LIMIT 1)`,
			s.personal).Scan(&next); err != nil {
			return err
		}
		if next != nil && s.ConfirmedAt != nil {
			if err := doubtClosingsTx(ctx, tx, &sub); err != nil {
				return err
			}
			s.ApprovedAt = nil
		}
		if s.ApprovedAt == nil {
			if out.Held, err = holdBackTx(ctx, tx, s.personal); err != nil {
				return err
			}
		}
		if next == nil {
			return nil
		}
		q, err := quarantineTx(ctx, tx, s.personal, *next, numberActor{sub: &sub}, nil)
		out.Number = &q
		return err
	})
	if err != nil {
		return ClosingExcluded{}, err
	}
	return out, nil
}

// holdBackTx puts the numbers a closing deleted in the workspace of tx back
// to the hold date, but those whose purge began.
func holdBackTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID) (n int64, err error) {
	err = withQuarantine(ctx, tx, func() error {
		tag, err := tx.Exec(ctx, `UPDATE devices SET purge_after = `+closingHoldSQL+` WHERE tenant_id = $1 AND deleted_at IS NOT NULL
			AND deleted_by IS NULL AND purge_started_at IS NULL AND purge_after <> `+closingHoldSQL, workspace)
		n = tag.RowsAffected()
		return err
	})
	return n, err
}

// ConfirmClosing records that the platform said again that sub's account is
// closed, with every linked number deleted and held back, and when their
// purge is due: ClosingWait after the closing was seen, or now if that is
// past. A closing confirmed already is left as it is. It refuses as
// ExcludeClosingNumber does, and with ErrClosingNumbersLeft.
func (c *Contract) ConfirmClosing(ctx context.Context, sub uuid.UUID) (Closing, error) {
	var out Closing
	err := c.applyTx(ctx, applyLockTimeout, true, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		s, err := closingStepTx(ctx, tx, st, sub)
		if err != nil {
			return err
		}
		out = s.Closing
		if s.ConfirmedAt != nil {
			return nil
		}
		if err := s.allowed(ctx, tx); err != nil {
			return err
		}
		if err := s.settledNumbersTx(ctx, tx); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `UPDATE contract_closings SET confirmed_at = now.t, purge_due_at = greatest(now.t, seen_at + $2::interval)
			FROM (SELECT clock_timestamp() AS t) now WHERE sub = $1 RETURNING confirmed_at, purge_due_at`, sub, ClosingWait).
			Scan(&out.ConfirmedAt, &out.PurgeDueAt); err != nil {
			return err
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return Closing{}, err
	}
	return out, nil
}

// settledNumbersTx refuses while a linked number is live, or one the closing
// deleted has a purge date.
func (s closingStep) settledNumbersTx(ctx context.Context, tx pgx.Tx) error {
	n, err := closingCountsTx(ctx, tx, s.personal)
	if err == nil && n.Live+n.Loose > 0 {
		err = fmt.Errorf("%w: %d not deleted, %d not held back", ErrClosingNumbersLeft, n.Live, n.Loose)
	}
	return err
}

// changed makes due what the platform is shown of the personal workspace.
func (s closingStep) changed(ctx context.Context, tx pgx.Tx) error {
	if s.personal == uuid.Nil {
		return nil
	}
	return workspacesChangedTx(ctx, tx, s.personal)
}

// ClosingApproval is what an operator approves: their name, how many deleted
// numbers they say go, and whether at once and not at the closing's date.
type ClosingApproval struct {
	By      string
	Numbers int
	Now     bool
}

// ApproveClosing lets sub's closing go on: the numbers it deleted get its
// date as their purge's, and those the person had deleted before go on
// theirs or, if sooner, on that one. One whose own date passed while the
// closing waited goes on the closing's too, but with Now: nothing goes at
// once that was not asked for. Until each purge begins CancelClosing
// undoes it. The result already is an approval that found one: the first approver
// stands, and nothing is written unless Now brings the date earlier. It
// refuses as closingStepTx and allowed do, a closing not confirmed
// (ErrClosingNotConfirmed), a linked number not deleted
// (ErrClosingNumbersLeft), another count of numbers (ErrClosingCount) and a
// payment that may still be running (ErrClosingBilling).
func (c *Contract) ApproveClosing(ctx context.Context, sub uuid.UUID, a ClosingApproval) (out Closing, already bool, err error) {
	if a.By == "" {
		return Closing{}, false, errNoOperator
	}
	err = c.applyTx(ctx, operatorLockTimeout, true, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		s, err := closingStepTx(ctx, tx, st, sub)
		if err != nil {
			return err
		}
		out, already = s.Closing, s.ApprovedAt != nil
		if already {
			var later bool
			if err := tx.QueryRow(ctx, `SELECT $1::timestamptz > clock_timestamp()`, s.PurgeDueAt).Scan(&later); err != nil || !a.Now || !later {
				return err
			}
		}
		if err := s.allowed(ctx, tx); err != nil {
			return err
		}
		if s.ConfirmedAt == nil {
			return ErrClosingNotConfirmed
		}
		n, err := closingCountsTx(ctx, tx, s.personal)
		switch {
		case err != nil:
			return err
		case n.Live > 0 || !already && n.Loose > 0:
			return fmt.Errorf("%w: %d not deleted, %d not held back", ErrClosingNumbersLeft, n.Live, n.Loose)
		case n.Deleted != a.Numbers:
			return fmt.Errorf("%w: %d", ErrClosingCount, n.Deleted)
		}
		if s.personal != uuid.Nil {
			live, err := billingLiveTx(ctx, tx, s.personal)
			if err != nil {
				return err
			}
			if len(live) > 0 {
				return fmt.Errorf("%w: %v", ErrClosingBilling, live)
			}
		}
		if err := tx.QueryRow(ctx, `UPDATE contract_closings SET purge_due_at = CASE WHEN $3 THEN least(purge_due_at, now.t) ELSE purge_due_at END,
				approved_at = coalesce(approved_at, now.t), approved_by = coalesce(approved_by, $2)
			FROM (SELECT clock_timestamp() AS t) now WHERE sub = $1 RETURNING purge_due_at, approved_at, approved_by`, sub, a.By, a.Now).
			Scan(&out.PurgeDueAt, &out.ApprovedAt, &out.ApprovedBy); err != nil {
			return err
		}
		if s.personal == uuid.Nil {
			return nil
		}
		if err := purgeOnTx(ctx, tx, s.personal, *out.PurgeDueAt, !a.Now); err != nil {
			return err
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return Closing{}, false, err
	}
	if !already || a.Now {
		obs.LoggerFrom(ctx).Info("contract closing: approved", "sub", sub, "by", a.By, "now", a.Now, "numbers", a.Numbers, "purge_due", out.PurgeDueAt)
	}
	return out, already, nil
}

// purgeOnTx gives every deleted number of the workspace, which tx is scoped
// to, the date due, and its notices with it: never later than its own, but
// with overdue one whose own date passed.
func purgeOnTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID, due time.Time, overdue bool) error {
	return withQuarantine(ctx, tx, func() error {
		_, err := tx.Exec(ctx, `WITH moved AS (
				UPDATE devices SET purge_after = $2 WHERE tenant_id = $1 AND deleted_at IS NOT NULL
					AND (purge_after > $2 OR $3 AND purge_after <= clock_timestamp()) RETURNING id)
			UPDATE device_notices n SET until = $2 FROM moved
			WHERE n.tenant_id = $1 AND n.device_id = moved.id AND n.kind IN ('`+NoticeNumberDeleted+`', '`+NoticeNumberStranded+`') AND n.until IS NOT NULL`,
			workspace, due, overdue)
		return err
	})
}

// ClosingCancel is what a cancel did, or, with ErrClosingPurging, would.
type ClosingCancel struct {
	// Workspace is the personal workspace, Nil for a person with none.
	Workspace uuid.UUID
	// Back are the numbers that come back, paused; Own those the person had
	// deleted, which stay deleted; Begun those whose purge began, which
	// cannot come back whole.
	Back, Own, Begun []uuid.UUID
	// Gone are those the closing deleted that were purged whole since it was
	// seen, and OwnGone the same of those the person had deleted.
	Gone, OwnGone []uuid.UUID
	// Enabled: the account is active again. OperatorDisable: an operator
	// disabled it, and it stays so.
	Enabled, OperatorDisable bool
	// StillClosed: the platform's stored document says closed, so the
	// record stays, cancelled.
	StillClosed bool
	// Unrecorded: there was no open closing, only numbers held back.
	Unrecorded bool
}

// CancelClosing undoes sub's closing, for the operator by, in any mode: the
// numbers it deleted come back, paused, and the person is active again
// unless an operator disabled them. What the suspension ended does not come
// back. It refuses one whose person was scrubbed (ErrClosingScrubbed), and
// one with a purge begun or done (ErrClosingPurging, with what it would do)
// unless partly: a number half purged stays so, at the hold date. A number,
// or the workspace, that something else holds refuses the whole of it
// (ErrApplyBusy).
//
// The record stays while the stored document says closed, so that it is not
// applied again. With no record, but numbers held back by one an older
// release dropped, and a document that is not closed, it only gives them
// back; ErrNotFound with none, and ErrClosingNotRecorded while the document
// says closed. Numbers still held back under a closing already cancelled,
// which a restore leaves when the closing had begun again since, come back so
// too, and the record stays; ErrClosingCancelled with none.
func (c *Contract) CancelClosing(ctx context.Context, sub uuid.UUID, by string, partly bool) (ClosingCancel, error) {
	if by == "" {
		return ClosingCancel{}, errNoOperator
	}
	var out ClosingCancel
	err := c.applyTx(ctx, operatorLockTimeout, false, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		out = ClosingCancel{}
		_, doc, err := accountTx(ctx, tx, st, sub)
		if err != nil {
			return err
		}
		out.StillClosed = doc != nil && doc.Status == "closed"
		c, err := closingTx(ctx, tx, sub, true)
		switch {
		case err != nil:
			return err
		case c == nil:
			return cancelUnrecordedTx(ctx, tx, st, sub, doc, &out)
		case c.ForgottenAt != nil:
			return ErrClosingForgotten
		case c.CanceledAt != nil && c.Workspace != nil:
			out.Unrecorded, out.Workspace = true, *c.Workspace
			err := cancelHeldTx(ctx, tx, st, sub, &out)
			if errors.Is(err, ErrNotFound) {
				return ErrClosingCancelled
			}
			return err
		case c.CanceledAt != nil:
			return ErrClosingCancelled
		}
		return cancelClosingTx(ctx, tx, st, *c, doc, by, partly, &out)
	})
	if errors.Is(err, ErrDeviceBusy) {
		err = fmt.Errorf("%w: %w", ErrApplyBusy, err)
	}
	if errors.Is(err, ErrClosingPurging) {
		return out, err
	}
	if err != nil {
		return ClosingCancel{}, err
	}
	obs.LoggerFrom(ctx).Info("contract closing: cancelled", "sub", sub, "by", by, "back", len(out.Back), "half_purged", len(out.Begun), "purged", len(out.Gone)+len(out.OwnGone),
		"enabled", out.Enabled)
	return out, nil
}

func cancelClosingTx(ctx context.Context, tx pgx.Tx, st applyState, c Closing, doc *applyDoc, by string, partly bool, out *ClosingCancel) error {
	// The record's own person and workspace: a record that no longer fits
	// the sub's account is an operator's to cancel too.
	var home uuid.UUID
	if c.User != nil {
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT tenant_id FROM user_logins WHERE user_id = $1), $2)`, *c.User, uuid.Nil).Scan(&home); err != nil {
			return err
		}
	}
	if c.Workspace != nil {
		out.Workspace = *c.Workspace
		if err := closingWorkspaceTx(ctx, tx, st, *c.Workspace); err != nil {
			return err
		}
	}
	var status, email string
	if home != uuid.Nil {
		if err := closingPersonTx(ctx, tx, st, *c.User, home, &status, &email); err != nil {
			return err
		}
		var scrubbed bool
		if err := tx.QueryRow(ctx, `SELECT `+scrubbedClosingSQL+` FROM contract_closings cl WHERE cl.sub = $1`, c.Sub).Scan(&scrubbed); err != nil {
			return err
		}
		if scrubbed {
			return ErrClosingScrubbed
		}
	}
	var numbers closingNumbers
	if c.Workspace != nil {
		if err := scope(ctx, tx, *c.Workspace, uuid.Nil); err != nil {
			return err
		}
		var err error
		if numbers, err = closingNumbersTx(ctx, tx, true); err != nil {
			return err
		}
		out.Back, out.Own, out.Begun = numbers.back, numbers.own, numbers.begun
		if out.Gone, out.OwnGone, err = goneNumbersTx(ctx, tx, *c.Workspace, c.SeenAt); err != nil {
			return err
		}
		if len(out.Begun)+len(out.Gone)+len(out.OwnGone) > 0 && !partly {
			return ErrClosingPurging
		}
	}
	// Before the numbers: their events name the readers there are now.
	if status == "disabled" && (doc == nil || doc.Status != "disabled") {
		if err := cancelEnablesTx(ctx, tx, st, c, home, by, out); err != nil {
			return err
		}
	}
	if c.Workspace != nil {
		if err := scope(ctx, tx, *c.Workspace, uuid.Nil); err != nil {
			return err
		}
		if err := numbers.giveBackTx(ctx, tx, *c.Workspace, c.Sub); err != nil {
			return err
		}
		if err := workspacesChangedTx(ctx, tx, *c.Workspace); err != nil {
			return err
		}
	}
	tag, err := tx.Exec(ctx, `UPDATE contract_closings SET canceled_at = clock_timestamp(), canceled_by = $2
		WHERE sub = $1 AND canceled_at IS NULL AND forgotten_at IS NULL`, c.Sub, by)
	return oneRow(tag.RowsAffected(), err, "the cancelled closing")
}

// goneNumbersSQL are the numbers of workspace $1 purged whole since $2, in
// its scope and with deleted numbers visible: one a restore brought back, to
// be purged again, is there. Once it is, its replayed event keeps the time of
// the purge before the restore, and replayed_at has this one's (PurgeDevice).
const goneNumbersSQL = `SELECT DISTINCT ON (e.item_id) e.item_id, e.deleted_at FROM item_events e
	WHERE e.tenant_id = $1 AND e.type = '` + eventPurged + `' AND coalesce(e.replayed_at, e.occurred_at) >= $2
	  AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.id = e.item_id)
	ORDER BY e.item_id, e.deleted_at DESC`

// goneNumbersTx lists the numbers of the workspace, which it scopes tx to,
// purged whole since a closing was seen; nothing but an approval let a purge
// go from then on. Their events are all that is left of them. Those the
// person had deleted are apart; one whose deletion's event is gone too
// counts as the closing's.
func goneNumbersTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID, seen time.Time) (gone, own []uuid.UUID, err error) {
	if err := scope(ctx, tx, workspace, uuid.Nil); err != nil {
		return nil, nil, err
	}
	err = withQuarantine(ctx, tx, func() error {
		rows, err := tx.Query(ctx, `SELECT g.item_id, EXISTS (SELECT 1 FROM item_events d WHERE d.tenant_id = $1 AND d.item_id = g.item_id
				AND d.type = '`+eventDeleted+`' AND d.deleted_at = g.deleted_at AND d.actor_user_id IS NOT NULL)
			FROM (`+goneNumbersSQL+`) g ORDER BY g.item_id`, workspace, seen)
		if err != nil {
			return err
		}
		return forEachRow(rows, func(row pgx.Rows) error {
			var id uuid.UUID
			var theirs bool
			if err := row.Scan(&id, &theirs); err != nil {
				return err
			}
			if theirs {
				own = append(own, id)
			} else {
				gone = append(gone, id)
			}
			return nil
		})
	})
	return gone, own, err
}

// cancelEnablesTx makes the closing's person active again, only from a
// suspension no operator made.
func cancelEnablesTx(ctx context.Context, tx pgx.Tx, st applyState, c Closing, home uuid.UUID, by string, out *ClosingCancel) error {
	if err := scope(ctx, tx, home, uuid.Nil); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE users SET status = 'active' WHERE id = $1 AND status = 'disabled' AND disabled_by = 'contract'`, *c.User)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		out.OperatorDisable = true
		return nil
	}
	out.Enabled = true
	return recordOperatorActTx(ctx, tx, operatorAct{operator: by, act: "account_lift", mode: st.mode, sub: &c.Sub, user: c.User})
}

// unrecordedTx is ErrClosingNotRecorded for a person Wappie holds whose
// stored document doc says closed, whose closing is still to be recorded,
// and ErrNotFound for any other sub with no record.
func unrecordedTx(ctx context.Context, tx pgx.Tx, sub uuid.UUID, doc *applyDoc) error {
	var held bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM platform_identities WHERE sub = $1)`, sub).Scan(&held); err != nil {
		return err
	}
	if held && doc != nil && doc.Status == "closed" {
		return ErrClosingNotRecorded
	}
	return ErrNotFound
}

func cancelUnrecordedTx(ctx context.Context, tx pgx.Tx, st applyState, sub uuid.UUID, doc *applyDoc, out *ClosingCancel) error {
	out.Unrecorded = true
	if err := unrecordedTx(ctx, tx, sub, doc); !errors.Is(err, ErrNotFound) {
		return err
	}
	err := tx.QueryRow(ctx, `SELECT t.id FROM platform_identities pi JOIN tenants t ON t.personal_owner_id = pi.user_id WHERE pi.sub = $1`, sub).Scan(&out.Workspace)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if err := cancelHeldTx(ctx, tx, st, sub, out); err != nil {
		return err
	}
	if doc == nil {
		// It may say closed.
		return ErrClosingUnconfirmed
	}
	return nil
}

// cancelHeldTx gives back the numbers of out.Workspace, sub's personal one,
// that are held back with no open closing; ErrNotFound with none.
func cancelHeldTx(ctx context.Context, tx pgx.Tx, st applyState, sub uuid.UUID, out *ClosingCancel) error {
	if err := closingWorkspaceTx(ctx, tx, st, out.Workspace); err != nil {
		return err
	}
	if err := scope(ctx, tx, out.Workspace, uuid.Nil); err != nil {
		return err
	}
	if err := withQuarantine(ctx, tx, func() error {
		rows, err := tx.Query(ctx, `SELECT id FROM devices WHERE tenant_id = $1 AND deleted_by IS NULL AND purge_started_at IS NULL
			AND purge_after = `+closingHoldSQL+` ORDER BY id FOR UPDATE`, out.Workspace)
		if err != nil {
			return err
		}
		out.Back, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	}); err != nil {
		return err
	}
	if len(out.Back) == 0 {
		return ErrNotFound
	}
	if err := (closingNumbers{back: out.Back}).giveBackTx(ctx, tx, out.Workspace, sub); err != nil {
		return err
	}
	return workspacesChangedTx(ctx, tx, out.Workspace)
}

// RestartClosing has sub's closing begin again, for the operator by, after a
// cancel or a wrong approval, in any mode: the next pass applies the closed
// document again. The record keeps when it was first seen, so the days do
// not begin again. It is refused unless the stored document says closed
// (ErrClosingContradicted, ErrClosingUnconfirmed with none).
func (c *Contract) RestartClosing(ctx context.Context, sub uuid.UUID, by string) error {
	if by == "" {
		return errNoOperator
	}
	err := c.applyTx(ctx, operatorLockTimeout, false, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		_, doc, err := accountTx(ctx, tx, st, sub)
		if err != nil {
			return err
		}
		c, err := closingTx(ctx, tx, sub, true)
		switch {
		case err != nil:
			return err
		case c == nil:
			return unrecordedTx(ctx, tx, sub, doc)
		case c.ForgottenAt != nil:
			return ErrClosingForgotten
		case doc == nil:
			return ErrClosingUnconfirmed
		case doc.Status != "closed":
			return ErrClosingContradicted
		}
		if err := restartClosingTx(ctx, tx, sub, false); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE contract_accounts SET applied_version = NULL WHERE sub = $1`, sub)
		return oneRow(tag.RowsAffected(), err, "the closing's account")
	})
	if err != nil {
		return err
	}
	obs.LoggerFrom(ctx).Info("contract closing: restarted", "sub", sub, "by", by)
	return nil
}

// oneRow is err, or an error unless a write that must hit one row hit it.
func oneRow(rows int64, err error, what string) error {
	if err == nil && rows != 1 {
		err = fmt.Errorf("store: %s: %d rows, want 1", what, rows)
	}
	return err
}

// billingTables are the cloud's tables of its private schema that say a
// payment may still be running in a workspace, each with the condition its
// own trigger refuses the workspace's deletion by. They are not here in an
// installation without the cloud.
var billingTables = []struct{ table, live string }{
	{"cloud_stripe_subscriptions", `status NOT IN ('canceled', 'incomplete_expired')`},
	{"cloud_storage_subscriptions", `status NOT IN ('canceled', 'incomplete_expired')`},
	{"cloud_stripe_checkouts", `state = 'pending' AND clock_timestamp() <= expires_at + interval '1 day'`},
	{"cloud_storage_checkouts", `state = 'pending' AND clock_timestamp() <= expires_at + interval '1 day'`},
	{"cloud_stripe_events", `processed_at IS NULL`},
}

// billingLiveTx lists the tables where the workspace has live billing.
func billingLiveTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID) ([]string, error) {
	if err := scope(ctx, tx, workspace, uuid.Nil); err != nil {
		return nil, err
	}
	var live []string
	for _, b := range billingTables {
		var there, found bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, b.table).Scan(&there); err != nil {
			return nil, err
		}
		if !there {
			continue
		}
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+b.table+` WHERE tenant_id = $1 AND `+b.live+`)`, workspace).Scan(&found); err != nil {
			return nil, err
		}
		if found {
			live = append(live, b.table)
		}
	}
	return slices.Clip(live), nil
}

// ClosingRetention is how long the record of a closing that ended is kept,
// and that of an operator's act: ids, times and names.
const ClosingRetention = HoldRetention

// RetainClosings deletes both past it. An open closing stays however old,
// one whose subscription is not ended too, and a cancelled one whose stored
// document still says closed: without its row the closing would begin again.
func (c *Contract) RetainClosings(ctx context.Context) (closings, acts int64, err error) {
	tag, err := c.pool.Exec(ctx, `DELETE FROM contract_closings cl
		WHERE cl.unsubscribed_at < clock_timestamp() - $1::interval
		   OR cl.canceled_at < clock_timestamp() - $1::interval
			AND NOT EXISTS (SELECT 1 FROM contract_accounts a WHERE a.sub = cl.sub AND a.status = 'closed')`, ClosingRetention)
	if err != nil {
		return 0, 0, err
	}
	closings = tag.RowsAffected()
	tag, err = c.pool.Exec(ctx, `DELETE FROM contract_operator_acts WHERE at < clock_timestamp() - $1::interval`, ClosingRetention)
	return closings, tag.RowsAffected(), err
}

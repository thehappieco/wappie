package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/obs"
)

// A closed account: the person is suspended, every team lets them go, and the
// closing is recorded. Any other document ends the closing, and what it had
// deleted comes back.

// closingTx reads sub's closing, nil for none, locked with lock: after
// contract_state and the account's row, and before any workspace.
func closingTx(ctx context.Context, tx pgx.Tx, sub uuid.UUID, lock bool) (*Closing, error) {
	q := `SELECT sub, user_id, personal_workspace, seen_at, confirmed_at, purge_due_at, approved_at, coalesce(approved_by, ''),
		canceled_at, coalesce(canceled_by, ''), forgotten_at, unsubscribed_at FROM contract_closings WHERE sub = $1`
	if lock {
		q += ` FOR UPDATE`
	}
	var c Closing
	err := tx.QueryRow(ctx, q, sub).Scan(&c.Sub, &c.User, &c.Workspace, &c.SeenAt, &c.ConfirmedAt, &c.PurgeDueAt, &c.ApprovedAt, &c.ApprovedBy,
		&c.CanceledAt, &c.CanceledBy, &c.ForgottenAt, &c.UnsubscribedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &c, err
}

// canceled reports a closing an operator cancelled, with the document still
// closed: the person keeps their account and their teams. A cancel of
// another account the sub had says nothing of this one.
func (r *applyRun) canceled() bool {
	return r.closed && r.record != nil && r.record.CanceledAt != nil && r.record.User != nil && *r.record.User == r.user
}

// endClosing ends the closing of a document that is not closed: the numbers
// it deleted come back, and its record goes. A workspace left for the next
// pass, or a number a client still holds, leaves the whole of it, the gate on
// the numbers included.
func (r *applyRun) endClosing(ctx context.Context) error {
	if r.record == nil {
		return nil
	}
	if r.record.Open() {
		done, err := r.endOpenClosing(ctx, r.record.Workspace)
		if err != nil || !done {
			return err
		}
	}
	if !r.writes() {
		return nil
	}
	_, err := r.tx.Exec(ctx, `DELETE FROM contract_closings WHERE sub = $1`, r.sub)
	return err
}

// endOpenClosing gives the numbers of the workspace back, and reports
// whether it did, or a plan would.
func (r *applyRun) endOpenClosing(ctx context.Context, workspace *uuid.UUID) (bool, error) {
	ended := ApplyAction{Kind: ApplyClosingEnded, User: r.user}
	if workspace == nil {
		r.out.add(ended)
		return true, nil
	}
	if !r.reach(*workspace) {
		return false, nil
	}
	if err := r.inWorkspace(ctx, *workspace); err != nil {
		return false, err
	}
	sp, err := r.tx.Begin(ctx)
	if err != nil {
		return false, err
	}
	numbers, err := closingNumbersTx(ctx, sp, r.writes())
	if err == nil && r.writes() {
		err = numbers.giveBackTx(ctx, sp, *workspace, r.sub)
	}
	if errors.Is(err, ErrDeviceBusy) || errors.Is(err, ErrIdentityInUse) || lockTimedOut(err) {
		obs.LoggerFrom(ctx).Warn("contract apply: a closing's number cannot come back yet: the closing stays",
			"sub", r.sub, "workspace", *workspace, "error", err)
		r.hold(HeldWorkspaceBusy, *workspace)
		return false, sp.Rollback(ctx)
	}
	if err != nil {
		return false, err
	}
	if err := sp.Commit(ctx); err != nil {
		return false, err
	}
	ended.Workspace, ended.Count = *workspace, int64(len(numbers.back))
	r.changed[*workspace] = true
	r.out.add(ended)
	return true, nil
}

// closingNumbers are the deleted numbers of a closing's workspace, by what
// the end of the closing does with them.
type closingNumbers struct {
	// back are those the closing deleted, own those their person had, and
	// begun those whose purge began, whoever deleted them.
	back, own, begun []uuid.UUID
}

// closingNumbersTx reads them in the workspace tx is scoped to, locked with
// lock.
func closingNumbersTx(ctx context.Context, tx pgx.Tx, lock bool) (closingNumbers, error) {
	var out closingNumbers
	q := `SELECT id, deleted_by IS NULL, purge_started_at IS NOT NULL FROM devices WHERE deleted_at IS NOT NULL ORDER BY id`
	if lock {
		q += ` FOR UPDATE`
	}
	err := withQuarantine(ctx, tx, func() error {
		rows, err := tx.Query(ctx, q)
		if err != nil {
			return err
		}
		return forEachRow(rows, func(row pgx.Rows) error {
			var id uuid.UUID
			var byClosing, begun bool
			if err := row.Scan(&id, &byClosing, &begun); err != nil {
				return err
			}
			switch {
			case begun:
				out.begun = append(out.begun, id)
			case byClosing:
				out.back = append(out.back, id)
			default:
				out.own = append(out.own, id)
			}
			return nil
		})
	})
	return out, err
}

// giveBackTx undoes what the closing of sub's account did to the numbers of
// its workspace, whose row tx holds and which it is scoped to. Those it
// deleted come back, paused. Those the person had deleted stay deleted, with
// their 30 days again, which an approval may have cut short, and at least 7
// from now to recover them; the date an approval gave one ends with the closing,
// and a replay gives as many days (decideReplay). One whose purge began cannot come back whole: it
// goes to the hold date, where only an operator's -now, or its owner's purge
// now, goes on with it.
func (n closingNumbers) giveBackTx(ctx context.Context, tx pgx.Tx, workspace, sub uuid.UUID) error {
	for _, id := range n.back {
		if _, err := takeBackTx(ctx, tx, workspace, id, numberActor{sub: &sub}); err != nil {
			return err
		}
	}
	if err := withQuarantine(ctx, tx, func() error {
		if _, err := tx.Exec(ctx, `UPDATE devices SET purge_after = `+closingHoldSQL+` WHERE id = ANY ($1)`, n.begun); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `WITH own AS (
				UPDATE devices SET purge_after = greatest(deleted_at + interval '30 days', clock_timestamp() + interval '7 days')
				WHERE id = ANY ($1) RETURNING id, purge_after)
			UPDATE device_notices n SET until = own.purge_after FROM own
			WHERE n.device_id = own.id AND n.kind IN ('`+NoticeNumberDeleted+`', '`+NoticeNumberStranded+`') AND n.until IS NOT NULL`, n.own)
		return err
	}); err != nil {
		return err
	}
	for _, id := range n.begun {
		obs.LoggerFrom(ctx).Warn("a closing ended after the purge of a number began: it is held half purged",
			"sub", sub, "workspace", workspace, "device", id)
	}
	return nil
}

// closing records that the document says closed, once, with the time the
// document was stored: at observe that may be days before. A record of a
// person forgotten since, of another account of theirs, or of another
// workspace gives way to this one; only the first is a new closing. One that
// is open, with deleted numbers in that other workspace, stays for an
// operator: without it nothing would hold them back.
func (r *applyRun) closing(ctx context.Context) error {
	if c := r.record; c != nil && c.ForgottenAt == nil && c.User != nil && *c.User == r.user &&
		(r.personal == uuid.Nil || c.Workspace != nil && *c.Workspace == r.personal) {
		return nil
	}
	if c := r.record; c != nil && c.Open() && c.Workspace != nil && *c.Workspace != r.personal {
		keeps, err := r.deletedIn(ctx, *c.Workspace)
		if err != nil {
			return err
		}
		if keeps {
			if r.writes() {
				obs.LoggerFrom(ctx).Error("contract apply: an open closing names another workspace, with deleted numbers: it is not replaced",
					"sub", r.sub, "user", r.user, "workspace", *c.Workspace)
			}
			r.hold(HeldPersonalMismatch, *c.Workspace)
			return nil
		}
	}
	r.out.add(ApplyAction{Kind: ApplyClosingSeen, User: r.user})
	if !r.writes() {
		return nil
	}
	var personal *uuid.UUID
	if r.personal != uuid.Nil {
		personal = &r.personal
	}
	_, err := r.tx.Exec(ctx, `INSERT INTO contract_closings AS c (sub, user_id, personal_workspace, seen_at)
		SELECT sub, $2, $3, coalesce(applied_at, clock_timestamp()) FROM contract_accounts WHERE sub = $1
		ON CONFLICT (sub) DO UPDATE SET user_id = excluded.user_id, personal_workspace = excluded.personal_workspace,
			seen_at = CASE WHEN c.forgotten_at IS NULL THEN c.seen_at ELSE excluded.seen_at END,
			confirmed_at = NULL, purge_due_at = NULL, approved_at = NULL, approved_by = NULL, canceled_at = NULL, canceled_by = NULL,
			forgotten_at = NULL, unsubscribed_at = NULL`, r.sub, r.user, personal)
	return err
}

// reopen makes the empty personal workspace again of a person whose closing
// deleted theirs and kept the account for a hold (scrubTx), once the
// platform's document names it. Nobody else is without one, and nothing else
// makes one.
func (r *applyRun) reopen(ctx context.Context, personal uuid.UUID) error {
	if r.personal != uuid.Nil || r.email != closedAddress(r.user) || r.facts[personal].local {
		return nil
	}
	if !r.writes() {
		r.personal = personal
		return nil
	}
	if _, err := r.tx.Exec(ctx, `INSERT INTO tenants (id, name, kind, personal_owner_id) VALUES ($1, 'Personal', 'personal', $2)`, personal, r.user); err != nil {
		return err
	}
	if err := r.inWorkspace(ctx, personal); err != nil {
		return err
	}
	if _, err := r.tx.Exec(ctx, `INSERT INTO workspace_memberships (tenant_id, user_id, role) VALUES ($1, $2, 'owner')`, personal, r.user); err != nil {
		return err
	}
	r.personal, r.changed[personal] = personal, true
	obs.LoggerFrom(ctx).Warn("contract apply: a person whose closing had deleted everything but the account is back, with an empty personal workspace",
		"sub", r.sub, "user", r.user, "workspace", personal)
	return nil
}

// deletedIn reports whether the workspace has a deleted number not purged.
func (r *applyRun) deletedIn(ctx context.Context, workspace uuid.UUID) (found bool, err error) {
	if err := r.inWorkspace(ctx, workspace); err != nil {
		return false, err
	}
	err = withQuarantine(ctx, r.tx, func() error {
		return r.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE deleted_at IS NOT NULL)`).Scan(&found)
	})
	return found, err
}

// platformCopies is how old a copy of itself the platform may go back to.
const platformCopies = 90 * 24 * time.Hour

// doubtClosingsTx takes back the confirmation and the approval of the open
// closing of sub: something other than closed was heard. For nil it is of
// every sub, since another generation began, but of the emptied accounts
// (scrubTx) whose closing is in every copy the platform can have gone back
// to: nothing of theirs is left to save, and once the platform keeps their
// closing no more (outlivedTx) nothing could confirm it again. The numbers'
// dates stay, behind the gate, so no workspace is waited for.
func doubtClosingsTx(ctx context.Context, tx pgx.Tx, sub *uuid.UUID) error {
	tag, err := tx.Exec(ctx, `UPDATE contract_closings cl SET confirmed_at = NULL, purge_due_at = NULL, approved_at = NULL, approved_by = NULL
		WHERE (cl.sub = $1 OR $1::uuid IS NULL AND NOT (cl.seen_at < clock_timestamp() - $2::interval AND `+scrubbedClosingSQL+`))
		  AND `+openClosingSQL+` AND cl.confirmed_at IS NOT NULL`, sub, platformCopies)
	if err == nil && tag.RowsAffected() > 0 {
		obs.LoggerFrom(ctx).Warn("contract: a closing's confirmation and approval no longer count", "closings", tag.RowsAffected())
	}
	return err
}

// doubtRestoredTx does the same for a restored copy: whatever an operator
// did after the copy was taken, a cancel included, is not in it. Only an
// emptied account past the platform's record is left: nothing could confirm
// it again, and a cancel never reaches it (ErrClosingScrubbed).
func doubtRestoredTx(ctx context.Context, tx pgx.Tx) (int64, error) {
	tag, err := tx.Exec(ctx, `UPDATE contract_closings cl SET confirmed_at = NULL, purge_due_at = NULL, approved_at = NULL, approved_by = NULL
		WHERE `+openClosingSQL+` AND cl.confirmed_at IS NOT NULL
		  AND NOT (cl.seen_at < clock_timestamp() - $1::interval AND `+scrubbedClosingSQL+`)`, ClosingRetention)
	return tag.RowsAffected(), err
}

// restartClosingTx makes sub's closing one just seen, whatever an operator
// had done with it: a newer document that is not closed ended it, or, with
// again, a closed one came after such a document.
func restartClosingTx(ctx context.Context, tx pgx.Tx, sub uuid.UUID, again bool) error {
	tag, err := tx.Exec(ctx, `UPDATE contract_closings SET confirmed_at = NULL, purge_due_at = NULL, approved_at = NULL, approved_by = NULL,
			canceled_at = NULL, canceled_by = NULL, seen_at = CASE WHEN $2 THEN clock_timestamp() ELSE seen_at END
		WHERE sub = $1 AND forgotten_at IS NULL AND ($2 OR confirmed_at IS NOT NULL OR canceled_at IS NOT NULL)`, sub, again)
	if err == nil && tag.RowsAffected() > 0 {
		obs.LoggerFrom(ctx).Warn("contract: a newer document starts an account's closing over", "sub", sub)
	}
	return err
}

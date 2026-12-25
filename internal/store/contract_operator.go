package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// What an operator does by hand with whatserverd contract (DS63), beside
// the ends of holds (contract_holds.go), of suspensions
// (contract_apply_account.go) and of kept services (contract_kept.go). Each
// takes an apply's locks in an apply's order, waits at most
// operatorLockTimeout for each, and writes its contract_operator_acts row
// in its own transaction: a refusal writes nothing.

// OperatorRefusal refuses an operator's command: nothing changed, and Text
// tells them why.
type OperatorRefusal struct{ Code, Text string }

func (e *OperatorRefusal) Error() string { return "store: " + e.Text }

var (
	// ErrRemoveAtEnforce refuses an operator's removal of a person with a
	// sub at enforce, where only the platform's document removes them.
	ErrRemoveAtEnforce error = &OperatorRefusal{"enforce", "at enforce the platform removes them on Members"}
	// ErrRemoveHasSub refuses RemoveUnlinked for a person with a sub.
	ErrRemoveHasSub error = &OperatorRefusal{"has_sub", "this person has a sub: use -sub"}
	// ErrRemoveNeedsHold refuses RemoveUnlinked when the removal would have
	// to be held: with no sub, nothing could ever end the hold.
	ErrRemoveNeedsHold error = &OperatorRefusal{"needs_hold",
		"give another person the key, or the team another owner, first: no document could ever repeat this removal"}
	// ErrNoTeamPlace refuses a removal from a personal workspace, or of a
	// service account.
	ErrNoTeamPlace error = &OperatorRefusal{"no_team_place", "not a person's place in a team"}
	// ErrNoMember is a person, a workspace or a membership that is not
	// there.
	ErrNoMember error = &OperatorRefusal{"not_a_member", "not a member"}
	// ErrNotStanding refuses an inviter for what is no standing service
	// account.
	ErrNotStanding error = &OperatorRefusal{"not_standing", "not a standing service account"}
	// ErrNoPerson is a sub Wappie holds nobody of.
	ErrNoPerson error = &OperatorRefusal{"no_person", "no such person"}
)

// RemovePerson ends the membership of sub's person in a team, for the
// operator by, as a document would: the same effects, event and hold, but
// never held as unsettled. It is for a removal the platform tells while the
// contract is off or at observe; at enforce it is ErrRemoveAtEnforce. The
// hold, when there is one, is the member_lost action's.
func (c *Contract) RemovePerson(ctx context.Context, workspace, sub uuid.UUID, by string) (ApplyResult, error) {
	return c.remove(ctx, workspace, sub, uuid.Nil, by)
}

// RemoveUnlinked ends, in any mode, the membership of a person with no sub,
// whom no document can name. It is never held (ErrRemoveNeedsHold).
func (c *Contract) RemoveUnlinked(ctx context.Context, workspace, user uuid.UUID, by string) (ApplyResult, error) {
	return c.remove(ctx, workspace, uuid.Nil, user, by)
}

// PlanRemoval is what RemovePerson of sub, or without one RemoveUnlinked of
// user, would do now or be refused for, with nothing written.
func (c *Contract) PlanRemoval(ctx context.Context, workspace, sub, user uuid.UUID) (ApplyResult, error) {
	var out ApplyResult
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		st, err := applyStateTx(ctx, tx, false, false)
		if err != nil {
			return err
		}
		out, err = removeByOperatorTx(ctx, tx, st, workspace, sub, user, "plan")
		return err
	})
	return out, err
}

func (c *Contract) remove(ctx context.Context, workspace, sub, user uuid.UUID, by string) (ApplyResult, error) {
	if by == "" {
		return ApplyResult{}, errNoOperator
	}
	var out ApplyResult
	err := c.applyTx(ctx, operatorLockTimeout, false, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		var err error
		if out, err = removeByOperatorTx(ctx, tx, st, workspace, sub, user, by); err != nil {
			return err
		}
		if err := workspacesChangedTx(ctx, tx, workspace); err != nil {
			return err
		}
		act := operatorAct{operator: by, act: "member_remove", mode: st.mode, user: &out.Losses[0].User, workspace: &workspace}
		if sub != uuid.Nil {
			act.sub = &sub
		}
		if hold := out.Losses[0].Hold; hold != uuid.Nil {
			act.hold = &hold
		}
		return recordOperatorActTx(ctx, tx, act)
	})
	if err != nil {
		return ApplyResult{}, err
	}
	logHolds(ctx, out)
	return out, nil
}

// removeByOperatorTx is an operator's removal (st.apply) or its plan.
func removeByOperatorTx(ctx context.Context, tx pgx.Tx, st applyState, workspace, sub, user uuid.UUID, by string) (ApplyResult, error) {
	out := ApplyResult{Sub: sub, Workspace: workspace}
	if sub != uuid.Nil {
		if st.mode == ContractEnforce {
			return out, ErrRemoveAtEnforce
		}
		if _, _, err := accountTx(ctx, tx, st, sub); err != nil {
			return out, err
		}
		err := tx.QueryRow(ctx, `SELECT user_id FROM platform_identities WHERE sub = $1`, sub).Scan(&user)
		if errors.Is(err, pgx.ErrNoRows) {
			return out, ErrNoMember
		}
		if err != nil {
			return out, err
		}
	} else {
		var linked bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM platform_identities WHERE user_id = $1)`, user).Scan(&linked); err != nil {
			return out, err
		}
		if linked {
			return out, ErrRemoveHasSub
		}
	}
	if st.apply {
		if _, err := tx.Exec(ctx, lockWorkspacesSQL(`workspace_id = $1`), workspace); err != nil {
			return out, err
		}
	}
	if err := scope(ctx, tx, workspace, uuid.Nil); err != nil {
		return out, err
	}
	if st.apply {
		if err := lockWorkspaceAccess(ctx, tx, workspace); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return out, err
		}
	}
	var place bool
	var email string
	err := tx.QueryRow(ctx, `SELECT t.kind = 'team' AND m.role <> 'service' AND u.role <> 'service' AND m.expires_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM mcp_connections c WHERE c.service_user_id = m.user_id), u.email
		FROM workspace_memberships m JOIN tenants t ON t.id = m.tenant_id JOIN users u ON u.id = m.user_id
		WHERE m.tenant_id = $1 AND m.user_id = $2`, workspace, user).Scan(&place, &email)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return out, ErrNoMember
	case err != nil:
		return out, err
	case !place:
		return out, ErrNoTeamPlace
	}
	// Looked at first: what would be held is refused before it is written.
	loss, err := applyMembershipLossTx(ctx, tx, workspace, user, sub, email, lossBy{operator: by}, false)
	if err != nil {
		return out, err
	}
	switch {
	case loss.Moving:
		return out, ErrApplyBusy
	case loss.Held && sub == uuid.Nil:
		return out, ErrRemoveNeedsHold
	case st.apply:
		if loss, err = applyMembershipLossTx(ctx, tx, workspace, user, sub, email, lossBy{operator: by}, true); err != nil {
			return out, err
		}
		// A move takes its hold without the workspace's row.
		if loss.Moving {
			return out, ErrApplyBusy
		}
	}
	loss.report(&out, workspace, user)
	return out, nil
}

// SetServiceInviter records, for the operator by, who invited a standing
// service account: the person sub, whose recovery then stops it, or with
// nil the operator, whom none does. When the invitation was made is not
// known any more unless a row says it: then it is the earliest it can have
// been, a service invitation's life before the account, so a recovery in
// between stops it (a service stopped by mistake is made again; one left to
// an intruder is not seen). A recovery applied before this was said did not
// look at the account: the next pass at enforce takes it again.
func (c *Contract) SetServiceInviter(ctx context.Context, workspace, user uuid.UUID, sub *uuid.UUID, by string) error {
	return c.applyTx(ctx, operatorLockTimeout, false, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		var inviter *uuid.UUID
		if sub != nil {
			// The person's row first, as an apply takes it.
			if _, _, err := accountTx(ctx, tx, st, *sub); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `SELECT user_id FROM platform_identities WHERE sub = $1`, *sub).Scan(&inviter); errors.Is(err, pgx.ErrNoRows) {
				return ErrNoPerson
			} else if err != nil {
				return err
			}
		}
		if err := scope(ctx, tx, workspace, uuid.Nil); err != nil {
			return err
		}
		if err := lockWorkspaceAccess(ctx, tx, workspace); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotStanding
		} else if err != nil {
			return err
		}
		if kept, err := keptServiceTx(ctx, tx, workspace, user); err != nil {
			return err
		} else if kept {
			return ErrNotStanding
		}
		var invited time.Time
		err := tx.QueryRow(ctx, `INSERT INTO contract_service_inviters (tenant_id, user_id, invited_by, invited_at, known_by)
			SELECT m.tenant_id, m.user_id, $3, u.created_at - $4::interval, 'operator'
			FROM workspace_memberships m JOIN users u ON u.id = m.user_id
			WHERE m.tenant_id = $1 AND m.user_id = $2 AND `+standingServiceSQL+`
			ON CONFLICT (tenant_id, user_id) DO UPDATE SET invited_by = excluded.invited_by, known_by = excluded.known_by
			RETURNING invited_at`, workspace, user, inviter, serviceInviteLife).Scan(&invited)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotStanding
		}
		if err != nil {
			return err
		}
		if sub != nil {
			// What else the recovery named has ended, so only this is new to it.
			if _, err := tx.Exec(ctx, `UPDATE contract_accounts SET applied_credentials_revoked_at = NULL
				WHERE sub = $1 AND applied_credentials_revoked_at > $2`, *sub, invited); err != nil {
				return err
			}
		}
		return recordOperatorActTx(ctx, tx, operatorAct{operator: by, act: "service_inviter", mode: st.mode, sub: sub, user: &user, workspace: &workspace})
	})
}

// serviceInviteLife is the longest a console's invitation lives.
const serviceInviteLife = 7 * 24 * time.Hour

// UnknownInviters lists the standing service accounts whose inviter Wappie
// does not know.
func (c *Contract) UnknownInviters(ctx context.Context) ([]UnknownInviter, error) {
	var out []UnknownInviter
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		var err error
		out, err = unknownInvitersTx(ctx, tx, []uuid.UUID{})
		return err
	})
	return out, err
}

// AccountAnswer is what the platform last answered about a sub, signed.
type AccountAnswer struct {
	Sub uuid.UUID
	// At is nil when it never answered in this generation, and Version is
	// then nil too.
	At      *time.Time
	Version *int64
	// Agrees: the answer is the stored document's.
	Agrees bool
	// Stored is the stored document's version, nil for none.
	Stored *int64
}

// Answers reads the last answer about each of subs, or, with none given,
// about every sub Wappie holds, in sub order, and the database's clock.
func (c *Contract) Answers(ctx context.Context, subs ...uuid.UUID) (answers []AccountAnswer, now time.Time, err error) {
	err = readOnly(ctx, c, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT p.sub, a.answer_at, a.answer_version, coalesce(a.answer_agrees, false), a.version
			FROM (SELECT sub FROM platform_identities WHERE $1::uuid[] IS NULL UNION SELECT unnest($1::uuid[])) p
			LEFT JOIN contract_accounts a ON a.sub = p.sub ORDER BY p.sub`, subs)
		if err != nil {
			return err
		}
		answers, err = pgx.CollectRows(rows, pgx.RowToStructByPos[AccountAnswer])
		return err
	})
	return answers, now, err
}

// UnprovenEnable is the latest disable Wappie saw of sub's account, when
// the stored document says active without it (HeldEnableUnproven); nil
// otherwise.
func (c *Contract) UnprovenEnable(ctx context.Context, sub uuid.UUID) (*time.Time, error) {
	var at *time.Time
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		st, err := applyStateTx(ctx, tx, false, false)
		if err != nil {
			return err
		}
		acct, doc, err := accountTx(ctx, tx, st, sub)
		if err == nil && doc != nil && doc.Status == "active" && !enableProven(acct, *doc) {
			at = acct.disabledAt
		}
		return err
	})
	return at, err
}

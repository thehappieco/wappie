package store

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"
)

// A membership the platform's document ends, or that an operator does for
// it: every effect of a member's removal (removeMembershipTx), without the
// console's refusals, and the person's saved AI keys there. Nothing is
// refused: what a refusal would protect is held instead. The person goes at
// once, and only their key envelopes and flags stay, sealed
// (contract_holds.go), and their saved AI keys where they are, when a number
// would be left with no person able to read it, when the team would have no
// active owner, or when the document's generation is not settled.

// lossBy is who ends a membership.
type lossBy struct {
	// operator is the operator's name, "" for a document's.
	operator string
	// generation and version are the document's.
	generation *uuid.UUID
	version    int64
	// settled is applyState.settled. An operator's removal never asks it:
	// no document decided there.
	settled bool
	// closed: the account's closing asks for it. Once settled it takes the
	// saved AI keys of a held removal too.
	closed bool
	// ended are the things the account's earlier steps end, which the
	// counts leave out: in a plan they are all still alive.
	ended []uuid.UUID
	// sim is what a plan's earlier steps changed; nil in an apply.
	sim *planSim
}

// LossCounts is what a removal takes from one person in one workspace, read
// before it writes, so a plan's and the run's are the same. Sessions, keys
// and invitations are those that still work. Keychain is 0 for a removal
// that keeps the saved AI keys: a held one, but a closing's once settled.
type LossCounts struct{ Sessions, Keys, Connections, Grants, Permissions, Invites, Keychain int64 }

// lossResult is what one membership's loss did, or would do.
type lossResult struct {
	// Moving: a number is moving out of the workspace; nothing was written.
	// Not asked in a plan (sim), which says the loss whole (heldByMoves).
	Moving bool
	// Role is the membership's.
	Role string
	// Held: the person's keys and flags are kept aside, in Hold (Nil in a
	// plan), and their saved AI keys stay.
	Held bool
	Hold uuid.UUID
	// Strands are the numbers left with no person able to read them.
	Strands              []uuid.UUID
	LastOwner, Unsettled bool
	Counts               LossCounts
	Ended                []EndedConnection
	// Relinks are the numbers whose running relink the caller cancels: those
	// this person started, and the stranded ones.
	Relinks []uuid.UUID
}

// reasons is why the loss is held, "" when it is not.
func (l lossResult) reasons() string {
	return holdReasons(l.LastOwner, len(l.Strands) > 0, l.Unsettled)
}

// report writes the loss into r.
func (l lossResult) report(r *ApplyResult, workspace, user uuid.UUID) {
	r.add(ApplyAction{Kind: ApplyMemberLost, User: user, Workspace: workspace, Local: l.Role, Count: int64(len(l.Strands)),
		Reason: l.reasons(), Hold: l.Hold, Lost: l.Counts})
	if l.Hold != uuid.Nil {
		r.add(ApplyAction{Kind: ApplyHoldOpened, User: user, Workspace: workspace, Count: int64(len(l.Strands)), Reason: l.reasons(), Hold: l.Hold})
	}
	r.Ended = append(r.Ended, l.Ended...)
	r.Losses = append(r.Losses, MembershipLoss{Workspace: workspace, User: user, Hold: l.Hold, Relinks: l.Relinks})
}

// applyMembershipLossTx ends user's membership in tenant (apply), or says
// what that would do. email is the person's address, for the history and
// the invitations sent to it. The caller holds app.tenant_id = tenant, the
// workspace's row and the person's account row (contract_accounts), and
// makes the workspace's snapshot due.
func applyMembershipLossTx(ctx context.Context, tx pgx.Tx, tenant, user, sub uuid.UUID, email string, by lossBy, apply bool) (lossResult, error) {
	var out lossResult
	var err error
	if by.sim == nil {
		if out.Moving, err = moveRunningTx(ctx, tx, tenant); err != nil || out.Moving {
			return out, err
		}
	}
	if err := tx.QueryRow(ctx, `SELECT role FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, tenant, user).Scan(&out.Role); err != nil {
		return out, err
	}
	// The person is checked whatever their membership's status.
	if out.Strands, err = humanStrandedAfterTx(ctx, tx, by.sim, tenant, user); err != nil {
		return out, err
	}
	if out.LastOwner, err = lastOwnerTx(ctx, tx, by.sim, tenant, user); err != nil {
		return out, err
	}
	out.Unsettled = by.operator == "" && !by.settled
	out.Held = out.reasons() != ""
	if out.Counts, err = lossCountsTx(ctx, tx, tenant, user, email, by.ended); err != nil {
		return out, err
	}
	keepsSaved := out.Held && (!by.closed || !by.settled)
	if keepsSaved {
		out.Counts.Keychain = 0
	}
	if out.Relinks, err = relinksOfTx(ctx, tx, tenant, sub, out.Strands); err != nil || !apply {
		return out, err
	}

	if out.Held {
		if out.Hold, err = uuid.NewV7(); err != nil {
			return out, err
		}
		if err := openHoldTx(ctx, tx, out.Hold, holdOpen{tenant: tenant, user: user, sub: sub, role: out.Role, by: by,
			strands: len(out.Strands), lastOwner: out.LastOwner}); err != nil {
			return out, err
		}
		// Before the membership goes: its readers are read here.
		if err := strandByAppTx(ctx, tx, tenant, user, sub, out.Hold, out.Strands); err != nil {
			return out, err
		}
	}
	// Wappie cannot remake a saved AI key either: a held removal leaves them
	// to the hold's end (savedKeysEndTx). Nobody reads them meanwhile, and
	// the connections that use them, all the person's, end below. A closed
	// account's go with the person, whatever the hold keeps of the numbers.
	var ended []EndedConnection
	if !keepsSaved {
		if ended, _, err = emptyKeychainTx(ctx, tx, tenant, user, nil); err != nil {
			return out, err
		}
	}
	more, err := removeMembershipTx(ctx, tx, tenant, user, email)
	out.Ended = append(ended, more...)
	return out, err
}

// lastOwnerTx reports whether user is the workspace's last active owner.
func lastOwnerTx(ctx context.Context, tx pgx.Tx, sim *planSim, tenant, user uuid.UUID) (bool, error) {
	var owner bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM workspace_memberships
		WHERE tenant_id = $1 AND user_id = $2 AND role = 'owner' AND status = 'active')`, tenant, user).Scan(&owner); err != nil || !owner {
		return false, err
	}
	if sim != nil {
		other, err := sim.owned(ctx, tx, tenant, user)
		return !other, err
	}
	other, err := otherActiveOwnerTx(ctx, tx, tenant, []uuid.UUID{user})
	return !other, err
}

// lossCountsTx counts what removeMembershipTx and emptyKeychainTx are about
// to take, but for the things named in ended.
func lossCountsTx(ctx context.Context, tx pgx.Tx, tenant, user uuid.UUID, email string, ended []uuid.UUID) (LossCounts, error) {
	var n LossCounts
	err := tx.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM sessions WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now()
			AND id <> ALL (coalesce($4::uuid[], '{}'))),
		(SELECT count(*) FROM api_keys WHERE tenant_id = $1 AND (acts_as = $2 OR created_by = $2) AND revoked_at IS NULL
			AND (expires_at IS NULL OR expires_at > now()) AND id <> ALL (coalesce($4::uuid[], '{}'))),
		(SELECT count(*) FROM mcp_connections WHERE tenant_id = $1 AND (service_user_id = $2 OR created_by = $2)
			AND status IN ('pending', 'active', 'reseal') AND id <> ALL (coalesce($4::uuid[], '{}'))),
		(SELECT count(*) FROM device_key_grants WHERE tenant_id = $1 AND user_id = $2),
		(SELECT count(*) FROM device_permissions WHERE tenant_id = $1 AND user_id = $2),
		(SELECT count(*) FROM invites WHERE tenant_id = $1 AND (created_by = $2 OR email = $3) AND completed_at IS NULL
			AND revoked_at IS NULL AND expires_at > now() AND id <> ALL (coalesce($4::uuid[], '{}'))),
		(SELECT count(*) FROM ai_keychain WHERE tenant_id = $1 AND user_id = $2 AND deleted_at IS NULL)`, tenant, user, email, ended).
		Scan(&n.Sessions, &n.Keys, &n.Connections, &n.Grants, &n.Permissions, &n.Invites, &n.Keychain)
	return n, err
}

// relinksOfTx is, in id order, the numbers of the workspace with an open
// item.relink of sub's, and the stranded ones.
func relinksOfTx(ctx context.Context, tx pgx.Tx, tenant, sub uuid.UUID, stranded []uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT coalesce(target->>'item', '') FROM contract_commands
		WHERE kind = $1 AND workspace_id = $2 AND actor = $3 AND (outcome IS NULL OR outcome = 'in_progress') AND `+commandLive,
		kc.OpItemRelink, tenant, sub)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := slices.Clone(stranded)
	for _, item := range items {
		// An item that is no id names none of Wappie's.
		if id, err := uuid.Parse(item); err == nil {
			out = append(out, id)
		}
	}
	slices.SortFunc(out, compareIDs)
	return slices.Compact(out), nil
}

// holdReasons is a hold's reasons as one code, "" for none.
func holdReasons(lastOwner, strands, unsettled bool) string {
	var out []string
	for _, r := range []struct {
		on   bool
		name string
	}{{lastOwner, "last_owner"}, {strands, "strands"}, {unsettled, "unsettled"}} {
		if r.on {
			out = append(out, r.name)
		}
	}
	return strings.Join(out, ",")
}

// emptyKeychainTx empties user's saved AI keys in tenant (only ids, when
// given), as DeleteKeychainItem does each: the envelope emptied, the item
// marked deleted, and every live AI connection naming one ended with
// ai_key_deleted. It returns the connections ended and the items emptied.
// The caller holds app.tenant_id = tenant and the workspace's row.
func emptyKeychainTx(ctx context.Context, tx pgx.Tx, tenant, user uuid.UUID, ids []uuid.UUID) ([]EndedConnection, int64, error) {
	rows, err := tx.Query(ctx, `UPDATE ai_keychain SET envelope = '\x', deleted_at = now()
		WHERE tenant_id = $1 AND user_id = $2 AND deleted_at IS NULL AND ($3::uuid[] IS NULL OR id = ANY ($3))
		RETURNING id::text`, tenant, user, ids)
	if err != nil {
		return nil, 0, err
	}
	items, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(items) == 0 {
		return nil, 0, err
	}
	rows, err = tx.Query(ctx, `SELECT id::text, reader FROM mcp_connections
		WHERE tenant_id = $1 AND kind = 'ai' AND status IN ('pending', 'active', 'reseal')
		  AND EXISTS (SELECT 1 FROM jsonb_each(ai_config->'keys') k WHERE k.value->>'keychain_id' = ANY ($2))
		ORDER BY id`, tenant, items)
	if err != nil {
		return nil, 0, err
	}
	targets, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (EndedConnection, error) {
		var e EndedConnection
		err := row.Scan(&e.ID, &e.Reader)
		return e, err
	})
	if err != nil {
		return nil, 0, err
	}
	var ended []EndedConnection
	for _, e := range targets {
		did, err := endMCPConnectionTx(ctx, tx, tenant, e.ID, statusRevoked, ReasonAIKeyDeleted)
		if err != nil {
			return nil, 0, err
		}
		if did {
			ended = append(ended, e)
		}
	}
	return ended, int64(len(items)), nil
}

// strandByAppTx records what a held removal takes from each number it
// leaves with no person able to read it, before the membership goes, whose
// readers it reads: one stranded row per number and hold, live or deleted,
// with the app as the actor, sub as the person and no cause, which the
// platform fills from its own record (README 9). A deleted number also
// raises number_stranded for the workspace's other active owners, until its
// purge; for a live one the event is what tells them (the platform's mail).
// The caller holds the workspace's row.
func strandByAppTx(ctx context.Context, tx pgx.Tx, tenant, target, sub, hold uuid.UUID, devices []uuid.UUID) error {
	if len(devices) == 0 {
		return nil
	}
	var at time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		return err
	}
	return withQuarantine(ctx, tx, func() error {
		rows, err := tx.Query(ctx, `SELECT id, label, coalesce(pn, ''), `+purgeShownSQL("devices")+` FROM devices WHERE id = ANY ($1) ORDER BY id`, devices)
		if err != nil {
			return err
		}
		type number struct {
			id         uuid.UUID
			label, pn  string
			purgeAfter *time.Time
		}
		numbers, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (number, error) {
			var n number
			err := row.Scan(&n.id, &n.label, &n.pn, &n.purgeAfter)
			return n, err
		})
		if err != nil {
			return err
		}
		for _, n := range numbers {
			readers, err := readersTx(ctx, tx, tenant, n.id)
			if err != nil {
				return err
			}
			readerSubs, readerUsers := readerIDs(readers)
			itemName, hint := itemLabel(n.id, n.label, n.pn)
			if err := recordEvent(ctx, tx, tenant, itemEvent{
				Type: eventStranded, ItemID: n.id, DedupeKey: eventStranded + ":" + n.id.String() + ":" + hold.String(),
				OccurredAt: at, ActorKind: actorApp,
				ReaderSubs: readerSubs, ReaderUserIDs: readerUsers, Label: itemName, Hint: hint,
				PersonSub: &sub,
			}); err != nil {
				return err
			}
			if n.purgeAfter == nil {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO device_notices (tenant_id, device_id, user_id, kind, label, hint, raised_by, raised_by_kind, until)
				SELECT $1, $2, m.user_id, 'number_stranded', $3, $4, NULL, 'app', $5
				FROM workspace_memberships m JOIN users o ON o.id = m.user_id
				WHERE m.tenant_id = $1 AND m.role = 'owner' AND m.status = 'active' AND o.status = 'active' AND m.user_id <> $6
				ON CONFLICT (tenant_id, device_id, user_id, kind) WHERE seen_at IS NULL DO UPDATE
				SET label = excluded.label, hint = excluded.hint, raised_at = excluded.raised_at, raised_by = excluded.raised_by,
				    raised_by_kind = excluded.raised_by_kind, until = excluded.until`,
				tenant, n.id, itemName, hint, n.purgeAfter, target); err != nil {
				return err
			}
		}
		return nil
	})
}

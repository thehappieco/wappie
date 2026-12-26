package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"whatserver2/internal/obs"
)

// The held removals (0057): a person whose removal would leave a number
// with nobody able to read it, a team with no owner, or that an unsettled
// document asked for, goes, and only their key envelopes and flags stay,
// sealed in contract_held_grants and contract_held_permissions until an
// operator releases the hold or the person is back. Beside datacheck, which
// counts them, this is the only file that names those two tables. The
// person's saved AI keys stay in ai_keychain, which only a member reads.
//
// Nothing that destroys a number's key runs by itself. A hold that keeps one
// ends when a settled document lists the person again or an operator lifts
// it, and both come back, or when an operator releases it, and both go for
// good. The pass ends by itself only a hold that keeps no number's key; the
// saved AI keys then go, as with any settled removal. They are the person's
// own credential, not the workspace's: a closed account's go once the
// generation is settled, and the hold goes on keeping the numbers' keys.

// HoldRetention is how long an ended hold's row is kept: ids, times and
// counts.
const HoldRetention = "13 months"

// HoldAnswerFor is how old the signed answer that repeats a removal may be
// at the hold's release.
const HoldAnswerFor = 5 * time.Minute

var (
	// ErrMembershipHeld refuses a membership while the person's removal
	// from the workspace is held (0057's WS003).
	ErrMembershipHeld = errors.New("store: this person's removal from the workspace is held")
	// ErrHoldNotOpen is a hold that ended already.
	ErrHoldNotOpen = errors.New("store: this hold is not open")
	// ErrHoldNotListed refuses a lift at enforce: the next pass would only
	// remove the person again.
	ErrHoldNotListed = errors.New("store: the document does not list this person in the workspace")
	// ErrHoldListed refuses a release: the person is coming back.
	ErrHoldListed = errors.New("store: the document lists this person in the workspace again")
	// ErrHoldUnsettled refuses a release in a generation that is not
	// confirmed, or, at enforce, whose dry run was not read.
	ErrHoldUnsettled = errors.New("store: the generation is not confirmed, or its dry run was not read")
	// ErrHoldNoAnswer refuses a release that no new answer of the platform
	// backs.
	ErrHoldNoAnswer = errors.New("store: no signed answer since the removal, under 5 minutes old, repeats it")
	// ErrHoldCount refuses a release whose operator expects another number
	// of numbers to become unreadable.
	ErrHoldCount = errors.New("store: another number of numbers becomes unreadable")
	// ErrHoldTold is a hold the platform was already told of.
	ErrHoldTold = errors.New("store: the platform was already told of this hold")
)

// HoldEnd is how a hold ended.
type HoldEnd string

const (
	// HoldReleased: an operator deleted the keys.
	HoldReleased HoldEnd = "released"
	// HoldReturned: the person is back, with the keys.
	HoldReturned HoldEnd = "returned"
	// HoldGone: no number's key was left to keep.
	HoldGone HoldEnd = "gone"
)

// Hold is one held removal, by ids, times and counts.
type Hold struct {
	ID, Workspace, Sub uuid.UUID
	// User is nil once the account is gone.
	User *uuid.UUID
	// Role is the membership's when it went.
	Role     string
	OpenedAt time.Time
	// Operator is who opened it, "" for a document, whose Generation and
	// Version are then set.
	Operator             string
	Generation           *uuid.UUID
	Version              *int64
	Strands              int
	LastOwner, Unsettled bool
	// Numbers and Grants are what was sealed at the opening.
	Numbers, Grants int
	// SavedKeys are the saved AI keys the person still has in the workspace,
	// which a release empties. Only Holds counts them, for an open hold.
	SavedKeys        int
	ToldAt, ClosedAt *time.Time
	ToldBy, ClosedBy string
	ClosedAs         HoldEnd
	// Covered: the hold keeps keys, and another person has every one of
	// them, by their rows. The rows prove nothing: the operator asks one of
	// them to open an old message before a release.
	Covered bool
}

// Reasons is why the removal is held, as one code: last_owner, strands and
// unsettled, those that hold, by commas.
func (h Hold) Reasons() string { return holdReasons(h.LastOwner, h.Strands > 0, h.Unsettled) }

// person is the hold's account, or an error once it is gone: such a hold has
// nobody to give back to and none of their keys to delete.
func (h Hold) person() (uuid.UUID, error) {
	if h.User == nil {
		return uuid.Nil, fmt.Errorf("store: the person of hold %s is gone", h.ID)
	}
	return *h.User, nil
}

// HoldNumber is one number an open hold keeps keys or flags of.
type HoldNumber struct {
	ID uuid.UUID
	// Unreadable: a release would leave a key of it with no person able to
	// use it and no other open hold keeping it.
	Unreadable bool
	// AlsoIn are the other open holds that keep a key of it.
	AlsoIn []uuid.UUID
}

// HoldEnded is a hold's end.
type HoldEnded struct {
	Hold Hold
	// Paused are the numbers a release paused, StillHeld those it left
	// running because another open hold keeps their current key.
	Paused, StillHeld []uuid.UUID
	// Restored are the grants given back.
	Restored int
	// SavedKeys are the saved AI keys the end emptied.
	SavedKeys int64
}

// HoldRecheck is a pass over the open holds.
type HoldRecheck struct {
	// Open are the holds still open.
	Open  int
	Ended []HoldEnded
	// Emptied are the open holds whose saved AI keys went with their
	// person's closed account (ApplyHoldSavedKeys).
	Emptied []ApplyAction
}

// membershipHeld turns the guard's WS003 (contract_hold_guard) into
// ErrMembershipHeld.
func membershipHeld(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "WS003" {
		return ErrMembershipHeld
	}
	return err
}

// heldNumberTx reports whether an open hold of the workspace tenant keeps
// keys or flags of the number device. tx is scoped to tenant, and a caller
// that acts on the answer holds its tenants row, which every hold's opening
// and end takes.
func heldNumberTx(ctx context.Context, tx pgx.Tx, tenant, device uuid.UUID) (bool, error) {
	var held bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM contract_holds h
		 WHERE h.workspace_id = $1 AND h.closed_at IS NULL
		   AND (EXISTS (SELECT 1 FROM contract_held_grants g WHERE g.hold_id = h.id AND g.device_id = $2)
		     OR EXISTS (SELECT 1 FROM contract_held_permissions p WHERE p.hold_id = h.id AND p.device_id = $2)))`,
		tenant, device).Scan(&held)
	return held, err
}

// openHoldOfTx is the open hold of user's removal from tenant, Nil for
// none. The database allows one.
func openHoldOfTx(ctx context.Context, tx pgx.Tx, tenant, user uuid.UUID) (uuid.UUID, error) {
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM contract_holds WHERE workspace_id = $1 AND user_id = $2 AND closed_at IS NULL`, tenant, user).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil
	}
	return id, err
}

// holdOpen is a hold about to open.
type holdOpen struct {
	tenant, user, sub uuid.UUID
	role              string
	by                lossBy
	strands           int
	lastOwner         bool
}

// openHoldTx opens the hold id and copies the person's flags and envelopes
// in the workspace into it, every one, whoever else can read the number: a
// wrong removal is then undone whole. The caller deletes the live rows,
// and holds app.tenant_id = h.tenant and the workspace's row.
func openHoldTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, h holdOpen) error {
	openedBy, operator, generation, version := "operator", &h.by.operator, (*uuid.UUID)(nil), (*int64)(nil)
	if h.by.operator == "" {
		openedBy, operator, generation, version = "document", nil, h.by.generation, &h.by.version
	}
	if _, err := tx.Exec(ctx, `INSERT INTO contract_holds (id, workspace_id, user_id, sub, role, opened_by, operator,
			opened_generation, opened_version, strands, last_owner, unsettled)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		id, h.tenant, h.user, h.sub, h.role, openedBy, operator, generation, version, h.strands, h.lastOwner,
		h.by.operator == "" && !h.by.settled); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO contract_held_permissions (hold_id, tenant_id, device_id, can_read, can_send, can_manage)
		SELECT $1, tenant_id, device_id, can_read, can_send, can_manage FROM device_permissions
		WHERE tenant_id = $2 AND user_id = $3`, id, h.tenant, h.user); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO contract_held_grants (hold_id, tenant_id, device_id, epoch, sealed_dsk, granted_by, created_at)
		SELECT $1, tenant_id, device_id, epoch, sealed_dsk, granted_by, created_at FROM device_key_grants
		WHERE tenant_id = $2 AND user_id = $3`, id, h.tenant, h.user); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE contract_holds SET
		numbers = (SELECT count(*) FROM (SELECT device_id FROM contract_held_grants WHERE hold_id = $1
			UNION SELECT device_id FROM contract_held_permissions WHERE hold_id = $1) d),
		grants = (SELECT count(*) FROM contract_held_grants WHERE hold_id = $1)
		WHERE id = $1`, id)
	return err
}

// readmitTx puts user in the workspace with role. With their removal held
// it ends the hold as returned, by the operator if one is named, and gives
// back exactly the flags and envelopes it kept, never a session, key,
// assistant or invitation; nil when no hold was open. The caller asks
// first whether the generation is settled (or is an operator's lift), and
// holds app.tenant_id = tenant and the workspace's row.
func readmitTx(ctx context.Context, tx pgx.Tx, tenant, user uuid.UUID, role, operator string) (*HoldEnded, error) {
	id, err := openHoldOfTx(ctx, tx, tenant, user)
	if err != nil {
		return nil, err
	}
	var out *HoldEnded
	if id != uuid.Nil {
		// Closed first: its guard lets no membership in while it is open.
		h, err := closeHoldTx(ctx, tx, id, HoldReturned, operator)
		if err != nil {
			return nil, err
		}
		out = &HoldEnded{Hold: h}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO workspace_memberships (tenant_id, user_id, role) VALUES ($1, $2, $3)
		ON CONFLICT (tenant_id, user_id) DO NOTHING`, tenant, user, role); err != nil || out == nil {
		return nil, membershipHeld(err)
	}
	// A held number may be deleted since. The flags go first: a grant's
	// insert writes Read and Send where no row stands (0023).
	err = withQuarantine(ctx, tx, func() error {
		if _, err := tx.Exec(ctx, `INSERT INTO device_permissions (tenant_id, device_id, user_id, can_read, can_send, can_manage)
			SELECT tenant_id, device_id, $2, can_read, can_send, can_manage FROM contract_held_permissions WHERE hold_id = $1
			ON CONFLICT DO NOTHING`, id, user); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO device_key_grants (tenant_id, device_id, user_id, epoch, sealed_dsk, granted_by, created_at)
			SELECT tenant_id, device_id, $2, epoch, sealed_dsk, granted_by, created_at FROM contract_held_grants WHERE hold_id = $1
			ON CONFLICT DO NOTHING`, id, user)
		out.Restored = int(tag.RowsAffected())
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, dropHeldTx(ctx, tx, id)
}

// dropHeldTx deletes what a hold kept.
func dropHeldTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	for _, q := range []string{`DELETE FROM contract_held_grants WHERE hold_id = $1`, `DELETE FROM contract_held_permissions WHERE hold_id = $1`} {
		if _, err := tx.Exec(ctx, q, id); err != nil {
			return err
		}
	}
	return nil
}

// closeHoldTx ends a hold as returned or gone, by an operator if one is
// named.
func closeHoldTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, as HoldEnd, operator string) (Hold, error) {
	return scanHold(tx.QueryRow(ctx, `UPDATE contract_holds SET closed_at = clock_timestamp(), closed_as = $2, closed_by = nullif($3, '')
		WHERE id = $1 RETURNING `+holdColumns, id, as, operator))
}

const holdColumns = `id, workspace_id, user_id, sub, role, opened_at, coalesce(operator, ''), opened_generation, opened_version,
	strands, last_owner, unsettled, numbers, grants, told_at, coalesce(told_by, ''), closed_at, coalesce(closed_as, ''), coalesce(closed_by, '')`

func scanHold(row pgx.Row) (Hold, error) {
	var h Hold
	err := row.Scan(&h.ID, &h.Workspace, &h.User, &h.Sub, &h.Role, &h.OpenedAt, &h.Operator, &h.Generation, &h.Version,
		&h.Strands, &h.LastOwner, &h.Unsettled, &h.Numbers, &h.Grants, &h.ToldAt, &h.ToldBy, &h.ClosedAt, &h.ClosedAs, &h.ClosedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return h, err
}

// Holds lists the holds, oldest first: the open ones, or all of them.
func (c *Contract) Holds(ctx context.Context, openOnly bool) ([]Hold, error) {
	var out []Hold
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+holdColumns+` FROM contract_holds WHERE closed_at IS NULL OR NOT $1 ORDER BY opened_at, id`, openOnly)
		if err != nil {
			return err
		}
		if out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Hold, error) { return scanHold(row) }); err != nil {
			return err
		}
		for i := range out {
			if out[i].ClosedAt != nil {
				continue
			}
			if err := scope(ctx, tx, out[i].Workspace, uuid.Nil); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `SELECT count(*) > 0 AND bool_and(`+personHoldsSQL("g")+`),
					(SELECT count(*) FROM ai_keychain k WHERE k.tenant_id = $2 AND k.user_id = $3 AND k.deleted_at IS NULL)
				FROM contract_held_grants g WHERE g.hold_id = $1`, out[i].ID, out[i].Workspace, out[i].User).
				Scan(&out[i].Covered, &out[i].SavedKeys); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// personHoldsSQL holds for a held grant (alias g) whose key an active
// person has too, with Read: humanStrandedTx's backup, or a retired epoch,
// which nobody needs.
func personHoldsSQL(g string) string {
	return `(NOT EXISTS (SELECT 1 FROM device_archive_keys k WHERE k.device_id = ` + g + `.device_id AND k.epoch = ` + g + `.epoch AND k.retired_at IS NULL)
		OR EXISTS (SELECT 1 FROM device_key_grants l
			JOIN workspace_memberships m ON m.tenant_id = l.tenant_id AND m.user_id = l.user_id
				AND m.status = 'active' AND m.expires_at IS NULL AND m.role <> 'service'
			JOIN users u ON u.id = m.user_id AND u.status = 'active' AND u.role <> 'service'
			JOIN device_permissions p ON p.tenant_id = l.tenant_id AND p.device_id = l.device_id AND p.user_id = l.user_id AND p.can_read
			WHERE l.tenant_id = ` + g + `.tenant_id AND l.device_id = ` + g + `.device_id AND l.epoch = ` + g + `.epoch
			  AND NOT EXISTS (SELECT 1 FROM mcp_connections c WHERE c.service_user_id = l.user_id)))`
}

// alsoHeldSQL holds for a held grant (alias g) whose key another open hold
// keeps too.
func alsoHeldSQL(g string) string {
	return `EXISTS (SELECT 1 FROM contract_held_grants o JOIN contract_holds oh ON oh.id = o.hold_id AND oh.closed_at IS NULL
		WHERE o.device_id = ` + g + `.device_id AND o.epoch = ` + g + `.epoch AND o.hold_id <> ` + g + `.hold_id)`
}

// heldGiver is who gave each held key. An open hold of the person comes
// back, or goes, as it was sealed.
var heldGiver = userKey{"contract_held_grants", "granted_by", keyNull, "tenant_id",
	`NOT EXISTS (SELECT 1 FROM contract_holds h WHERE h.id = x.hold_id AND h.user_id = $2 AND h.closed_at IS NULL)`}

// heldAloneTx lists the numbers whose key a hold keeps and no person reads.
// Another open hold on the same key reads nothing either, and counts for
// nobody. The caller scopes the transaction to the hold's workspace.
func heldAloneTx(ctx context.Context, tx pgx.Tx, hold uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT g.device_id FROM contract_held_grants g WHERE g.hold_id = $1 AND NOT `+personHoldsSQL("g"), hold)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// returnedKeySQL holds for a grant (alias g) whose key one of the holds in
// the parameter holds keeps with Read, as readmitTx gives them back: a flag
// row missing is Read (0023).
func returnedKeySQL(g, holds string) string {
	return `EXISTS (SELECT 1 FROM contract_held_grants rg
		LEFT JOIN contract_held_permissions rp ON rp.hold_id = rg.hold_id AND rp.device_id = rg.device_id
		WHERE rg.hold_id = ANY (` + holds + `) AND rg.device_id = ` + g + `.device_id AND rg.epoch = ` + g + `.epoch AND coalesce(rp.can_read, true))`
}

// HoldNumbers lists the numbers an open hold keeps keys or flags of, in id
// order, and what a release would do to each. An ended hold keeps none.
func (c *Contract) HoldNumbers(ctx context.Context, id uuid.UUID) ([]HoldNumber, error) {
	var out []HoldNumber
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		h, err := scanHold(tx.QueryRow(ctx, `SELECT `+holdColumns+` FROM contract_holds WHERE id = $1`, id))
		if err != nil {
			return err
		}
		if err := scope(ctx, tx, h.Workspace, uuid.Nil); err != nil {
			return err
		}
		out, err = holdNumbersTx(ctx, tx, id)
		return err
	})
	return out, err
}

// holdNumbersTx is HoldNumbers in tx, scoped to the hold's workspace: the
// one count a release and what the operator saw before it share.
func holdNumbersTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) ([]HoldNumber, error) {
	rows, err := tx.Query(ctx, `SELECT d.device_id,
			EXISTS (SELECT 1 FROM contract_held_grants g WHERE g.hold_id = $1 AND g.device_id = d.device_id
				AND NOT `+personHoldsSQL("g")+` AND NOT `+alsoHeldSQL("g")+`),
			ARRAY(SELECT DISTINCT o.hold_id FROM contract_held_grants o JOIN contract_holds oh ON oh.id = o.hold_id AND oh.closed_at IS NULL
				WHERE o.device_id = d.device_id AND o.hold_id <> $1 ORDER BY 1)
		FROM (SELECT device_id FROM contract_held_grants WHERE hold_id = $1
		      UNION SELECT device_id FROM contract_held_permissions WHERE hold_id = $1) d ORDER BY d.device_id`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (HoldNumber, error) {
		var n HoldNumber
		err := row.Scan(&n.ID, &n.Unreadable, &n.AlsoIn)
		return n, err
	})
}

// heldAccount is an open hold and its person's account, both locked.
type heldAccount struct {
	Hold
	st   applyState
	acct applyAccountRow
	// doc is nil when there is none of the stored generation that may be
	// applied.
	doc *applyDoc
	// recorded: the platform names the workspace.
	recorded bool
	// outlived is the answer that confirmed the closing of the hold's
	// person, once the platform keeps none (outlivedTx); nil otherwise.
	outlived *closingAnswer
}

// lockHoldTx takes a hold for a change, in an apply's order: the caller has
// contract_state, then the account's row, the workspace's record and row,
// and the hold. The person's own row is left out: nothing here reads it.
// The transaction is scoped to the workspace. ErrHoldNotOpen for one that
// ended.
func lockHoldTx(ctx context.Context, tx pgx.Tx, st applyState, id uuid.UUID) (heldAccount, error) {
	h := heldAccount{st: st}
	// Which rows to lock; they never change.
	read, err := scanHold(tx.QueryRow(ctx, `SELECT `+holdColumns+` FROM contract_holds WHERE id = $1`, id))
	if err != nil {
		return h, err
	}
	if h.acct, h.doc, err = accountTx(ctx, tx, st, read.Sub); err != nil {
		return h, err
	}
	tag, err := tx.Exec(ctx, lockWorkspacesSQL(`workspace_id = $1`), read.Workspace)
	if err != nil {
		return h, err
	}
	h.recorded = tag.RowsAffected() > 0
	if err := scope(ctx, tx, read.Workspace, uuid.Nil); err != nil {
		return h, err
	}
	if err := lockWorkspaceAccess(ctx, tx, read.Workspace); err != nil {
		return h, err
	}
	if h.Hold, err = scanHold(tx.QueryRow(ctx, `SELECT `+holdColumns+` FROM contract_holds WHERE id = $1 FOR UPDATE`, id)); err != nil {
		return h, err
	}
	if h.ClosedAt != nil {
		return h, ErrHoldNotOpen
	}
	return h, nil
}

// role is the document's role for the person in the hold's workspace, ""
// when none lists them there.
func (h heldAccount) role() string {
	if h.doc == nil {
		return ""
	}
	return h.doc.role(h.Workspace)
}

// readmit is the person's return, by an operator or by the document.
func (h heldAccount) readmit(ctx context.Context, tx pgx.Tx, role, operator string) (HoldEnded, error) {
	user, err := h.person()
	if err != nil {
		return HoldEnded{}, err
	}
	ended, err := readmitTx(ctx, tx, h.Workspace, user, role, operator)
	if err != nil {
		return HoldEnded{}, err
	}
	if ended.SavedKeys, err = h.emptySavedTx(ctx, tx, HoldReturned); err != nil {
		return HoldEnded{}, err
	}
	return *ended, h.changed(ctx, tx)
}

// savedKeysEndTx are the person's saved AI keys in the workspace that end
// with the hold: all of them when they are gone for good, and on a return
// those from before the last recovery applied, which looked only where they
// were then. A later one, stored and not applied yet, ends the rest itself.
// tx is scoped to the workspace.
func (h heldAccount) savedKeysEndTx(ctx context.Context, tx pgx.Tx, as HoldEnd) ([]uuid.UUID, error) {
	var before *time.Time
	if as == HoldReturned {
		if before = h.acct.appliedCredentialsAt; before == nil {
			return nil, nil
		}
	}
	user, err := h.person()
	if err != nil {
		return nil, err
	}
	items, err := savedKeysTx(ctx, tx, h.Workspace, user, before)
	ids := make([]uuid.UUID, 0, len(items))
	for _, k := range items {
		ids = append(ids, k.id)
	}
	return ids, err
}

// emptySavedTx empties them, and says how many.
func (h heldAccount) emptySavedTx(ctx context.Context, tx pgx.Tx, as HoldEnd) (int64, error) {
	ids, err := h.savedKeysEndTx(ctx, tx, as)
	if err != nil {
		return 0, err
	}
	return h.emptyTx(ctx, tx, ids)
}

// closedKeysTx are the saved AI keys that go though the hold stays: all of
// them, once a settled document says the account is closed and no operator
// cancelled that.
func (h heldAccount) closedKeysTx(ctx context.Context, tx pgx.Tx) ([]uuid.UUID, error) {
	if h.doc == nil || h.doc.Status != "closed" || !h.st.settled() {
		return nil, nil
	}
	if canceled, err := h.canceledTx(ctx, tx); err != nil || canceled {
		return nil, err
	}
	return h.savedKeysEndTx(ctx, tx, HoldGone)
}

// canceledTx reports a closing an operator cancelled, with the document
// still closed: the hold stays, with everything it keeps.
func (h heldAccount) canceledTx(ctx context.Context, tx pgx.Tx) (bool, error) {
	if h.doc == nil || h.doc.Status != "closed" {
		return false, nil
	}
	var canceled bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM contract_closings WHERE sub = $1 AND canceled_at IS NOT NULL)`, h.Sub).Scan(&canceled)
	return canceled, err
}

// emptyTx empties the saved AI keys ids, and says how many.
func (h heldAccount) emptyTx(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	user, err := h.person()
	if err != nil {
		return 0, err
	}
	// No live connection uses them: those the person made ended with the
	// removal, and only their own may.
	_, n, err := emptyKeychainTx(ctx, tx, h.Workspace, user, ids)
	return n, err
}

// changed makes due what the platform is shown of the workspace.
func (h heldAccount) changed(ctx context.Context, tx pgx.Tx) error {
	if !h.recorded {
		return nil
	}
	return workspacesChangedTx(ctx, tx, h.Workspace)
}

// ReleaseHold deletes for good the keys and flags a hold keeps, and the
// person's saved AI keys there, in any mode, for the operator by. It is
// refused unless the generation is confirmed (at enforce, its dry run read
// too), the stored document leaves the person out of the workspace, and the
// platform's last signed answer, newer than the hold and under
// HoldAnswerFor old, is that document. The one that confirmed the person's
// closing will do once the platform keeps none (outlivedTx).
// unreadable is how many numbers the operator says no person will be able
// to read afterwards (HoldNumbers); any other count changes nothing. A live
// number nobody can read any more, and whose current key no other open hold
// keeps, stops capturing. No event is sent.
func (c *Contract) ReleaseHold(ctx context.Context, id uuid.UUID, by string, unreadable int) (HoldEnded, error) {
	var out HoldEnded
	err := c.applyTx(ctx, operatorLockTimeout, false, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		out = HoldEnded{}
		h, err := lockHoldTx(ctx, tx, st, id)
		if err != nil {
			return err
		}
		if h.outlived, err = outlivedTx(ctx, tx, h.Sub); err != nil {
			return err
		}
		if err := h.mayRelease(ctx, tx); err != nil {
			return err
		}
		repeat := closingAnswer{h.acct.generation, h.acct.answerVersion, h.acct.answerAt}
		if h.outlived != nil {
			repeat = *h.outlived
		}
		numbers, err := holdNumbersTx(ctx, tx, id)
		if err != nil {
			return err
		}
		lost := 0
		for _, n := range numbers {
			if n.Unreadable {
				lost++
			}
		}
		if lost != unreadable {
			return fmt.Errorf("%w: %d", ErrHoldCount, lost)
		}
		// Before its rows go: which numbers' keys it kept.
		if out.Paused, out.StillHeld, err = pauseUnreadTx(ctx, tx, id); err != nil {
			return err
		}
		if err := dropHeldTx(ctx, tx, id); err != nil {
			return err
		}
		if out.SavedKeys, err = h.emptySavedTx(ctx, tx, HoldReleased); err != nil {
			return err
		}
		if out.Hold, err = scanHold(tx.QueryRow(ctx, `UPDATE contract_holds SET closed_at = clock_timestamp(), closed_as = 'released', closed_by = $2,
			repeat_generation = $3, repeat_version = $4, repeat_at = $5 WHERE id = $1 RETURNING `+holdColumns,
			id, by, repeat.generation, repeat.version, repeat.at)); err != nil {
			return err
		}
		if err := h.changed(ctx, tx); err != nil {
			return err
		}
		return recordOperatorActTx(ctx, tx, operatorAct{operator: by, act: "hold_release", mode: st.mode, sub: &h.Sub, user: h.User,
			workspace: &h.Workspace, hold: &id})
	})
	if err != nil {
		return HoldEnded{}, err
	}
	logHoldEnded(ctx, out)
	return out, nil
}

// HoldOutlived reports whether the platform can answer no more about a
// hold's person, whose closing is done but for the hold: ReleaseHold then
// needs no new answer.
func (c *Contract) HoldOutlived(ctx context.Context, id uuid.UUID) (outlived bool, err error) {
	err = readOnly(ctx, c, func(tx pgx.Tx) error {
		h, err := scanHold(tx.QueryRow(ctx, `SELECT `+holdColumns+` FROM contract_holds WHERE id = $1`, id))
		if err != nil {
			return err
		}
		a, err := outlivedTx(ctx, tx, h.Sub)
		outlived = a != nil
		return err
	})
	return outlived, err
}

// mayRelease is ReleaseHold's refusals but the count.
func (h heldAccount) mayRelease(ctx context.Context, tx pgx.Tx) error {
	switch a := h.acct; {
	case h.st.generation == nil || !h.st.confirmed || h.st.mode == ContractEnforce && !h.st.settled():
		return ErrHoldUnsettled
	case h.role() != "":
		return ErrHoldListed
	case h.outlived != nil && h.outlived.at.After(h.OpenedAt):
		return nil
	// The version too: a feed page may have stored a later document than
	// the one the answer agreed with.
	case h.doc == nil || a.answerAt == nil || !*a.answerAgrees || *a.answerVersion != *a.version || !a.answerAt.After(h.OpenedAt):
		return ErrHoldNoAnswer
	}
	var fresh bool
	if err := tx.QueryRow(ctx, `SELECT $1::timestamptz > clock_timestamp() - $2::interval`, h.acct.answerAt, HoldAnswerFor).Scan(&fresh); err != nil {
		return err
	}
	if !fresh {
		return ErrHoldNoAnswer
	}
	return nil
}

// pauseUnreadTx pauses, for no reader, each live number the hold keeps a
// key of whose current key no working account and no person has: from then
// on nobody could ever read what it stores. One whose current key another
// open hold keeps goes on capturing, and is paused at that hold's release.
// A number paused already keeps its cause.
func pauseUnreadTx(ctx context.Context, tx pgx.Tx, hold uuid.UUID) (paused, held []uuid.UUID, err error) {
	rows, err := tx.Query(ctx, `SELECT dv.id, `+keyHeldSQL("dv")+`,
			EXISTS (SELECT 1 FROM contract_held_grants o JOIN contract_holds oh ON oh.id = o.hold_id AND oh.closed_at IS NULL
				WHERE o.device_id = dv.id AND o.epoch = dv.current_epoch AND o.hold_id <> $1)
		FROM devices dv WHERE NOT dv.paused AND dv.id IN (SELECT device_id FROM contract_held_grants WHERE hold_id = $1)
		ORDER BY dv.id FOR NO KEY UPDATE OF dv`, hold)
	if err != nil {
		return nil, nil, err
	}
	type number struct {
		ID             uuid.UUID
		Person, InHold bool
	}
	numbers, err := pgx.CollectRows(rows, pgx.RowToStructByPos[number])
	if err != nil {
		return nil, nil, err
	}
	for _, n := range numbers {
		working, err := keyHoldersTx(ctx, tx, n.ID)
		switch {
		case err != nil:
			return nil, nil, err
		case n.Person || working > 0:
			continue
		case n.InHold:
			held = append(held, n.ID)
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE devices SET paused = true, pause_cause = $2, pause_seq = pause_seq + 1 WHERE id = $1`,
			n.ID, PauseForNoReader); err != nil {
			return nil, nil, err
		}
		paused = append(paused, n.ID)
	}
	return paused, held, nil
}

// LiftHold puts the person back with everything their hold kept, for the
// operator by, in a generation that is not settled too. At enforce only
// while the stored document lists them, with its role (ErrHoldNotListed);
// at observe and off always, with the role they had.
func (c *Contract) LiftHold(ctx context.Context, id uuid.UUID, by string) (HoldEnded, error) {
	var out HoldEnded
	err := c.applyTx(ctx, operatorLockTimeout, false, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		h, err := lockHoldTx(ctx, tx, st, id)
		if err != nil {
			return err
		}
		role := h.Role
		if st.mode == ContractEnforce {
			if role = h.role(); role == "" {
				return ErrHoldNotListed
			}
		}
		if out, err = h.readmit(ctx, tx, role, by); err != nil {
			return err
		}
		return recordOperatorActTx(ctx, tx, operatorAct{operator: by, act: "hold_lift", mode: st.mode, sub: &h.Sub, user: h.User,
			workspace: &h.Workspace, hold: &id})
	})
	if err != nil {
		return HoldEnded{}, err
	}
	logHoldEnded(ctx, out)
	return out, nil
}

// HoldTold records that the operator by told the platform of a hold, one
// that ended too. A second time is ErrHoldTold, and the first stands.
func (c *Contract) HoldTold(ctx context.Context, id uuid.UUID, by string) error {
	return c.applyTx(ctx, operatorLockTimeout, false, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		h, err := scanHold(tx.QueryRow(ctx, `SELECT `+holdColumns+` FROM contract_holds WHERE id = $1 FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if h.ToldAt != nil {
			return ErrHoldTold
		}
		if _, err := tx.Exec(ctx, `UPDATE contract_holds SET told_at = clock_timestamp(), told_by = $2 WHERE id = $1`, id, by); err != nil {
			return err
		}
		return recordOperatorActTx(ctx, tx, operatorAct{operator: by, act: "hold_told", mode: st.mode, sub: &h.Sub, user: h.User,
			workspace: &h.Workspace, hold: &id})
	})
}

// RecheckHolds looks at every open hold, at enforce only, and ends at most
// limit of them, each in a transaction of its own: as returned when the
// settled document lists the person again, and as gone when it keeps no
// key, was not the last owner's, and the generation is settled. It never
// deletes a number's key: a row that says another person has it proves
// nothing. The saved AI keys of a closed account go though its hold stays
// (closedKeysTx), but for one whose closing an operator cancelled, which ends
// no hold either. One hold's failure does not stop the next; the first is returned.
func (c *Contract) RecheckHolds(ctx context.Context, limit int) (HoldRecheck, error) {
	var out HoldRecheck
	if s, err := c.State(ctx); err != nil {
		return out, err
	} else if !s.Enforcing() {
		return out, ErrApplyNeedsEnforce
	}
	rows, err := c.pool.Query(ctx, `SELECT id FROM contract_holds WHERE closed_at IS NULL ORDER BY opened_at, id`)
	if err != nil {
		return out, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return out, err
	}
	var failed error
	for _, id := range ids {
		var ended *HoldEnded
		var emptied *ApplyAction
		if len(out.Ended) < limit {
			ended, emptied, err = c.recheckHold(ctx, id)
			if err != nil && failed == nil {
				failed = err
			}
		}
		if emptied != nil {
			obs.LoggerFrom(ctx).Info("contract hold: a closed account's saved AI keys deleted", "hold", emptied.Hold,
				"workspace", emptied.Workspace, "saved_keys", emptied.Lost.Keychain)
			out.Emptied = append(out.Emptied, *emptied)
		}
		if ended == nil {
			out.Open++
			continue
		}
		logHoldEnded(ctx, *ended)
		out.Ended = append(out.Ended, *ended)
	}
	return out, failed
}

// recheckHold ends one hold when it may end by itself, nil when it stays,
// and empties the saved AI keys of one that stays for a closed account. It
// looks without a lock first, so a hold with nothing to do waits for nobody.
func (c *Contract) recheckHold(ctx context.Context, id uuid.UUID) (*HoldEnded, *ApplyAction, error) {
	stays := false
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		st, err := applyStateTx(ctx, tx, false, true)
		if err != nil {
			return err
		}
		h := heldAccount{st: st}
		if h.Hold, err = scanHold(tx.QueryRow(ctx, `SELECT `+holdColumns+` FROM contract_holds WHERE id = $1`, id)); err != nil {
			return err
		}
		if _, h.doc, err = accountTx(ctx, tx, st, h.Sub); err != nil {
			return err
		}
		if err := scope(ctx, tx, h.Workspace, uuid.Nil); err != nil {
			return err
		}
		as, err := h.end(ctx, tx)
		if err != nil || as != "" {
			return err
		}
		keys, err := h.closedKeysTx(ctx, tx)
		stays = len(keys) == 0
		return err
	})
	if err != nil || stays {
		return nil, nil, err
	}
	var out *HoldEnded
	var emptied *ApplyAction
	err = c.applyTx(ctx, applyLockTimeout, true, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		out, emptied = nil, nil
		h, err := lockHoldTx(ctx, tx, st, id)
		if err != nil {
			return err
		}
		as, err := h.end(ctx, tx)
		if err != nil {
			return err
		}
		if as == "" {
			keys, err := h.closedKeysTx(ctx, tx)
			if err != nil || len(keys) == 0 {
				return err
			}
			n, err := h.emptyTx(ctx, tx, keys)
			if err != nil {
				return err
			}
			if emptied, err = h.savedKeysAction(n); err != nil {
				return err
			}
			return h.changed(ctx, tx)
		}
		ended := HoldEnded{}
		if as == HoldReturned {
			ended, err = h.readmit(ctx, tx, h.role(), "")
		} else {
			ended, err = h.gone(ctx, tx)
		}
		out = &ended
		return err
	})
	if errors.Is(err, ErrHoldNotOpen) {
		// An operator ended it since the look.
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return out, emptied, nil
}

// savedKeysAction says that n saved AI keys of the open hold went.
func (h heldAccount) savedKeysAction(n int64) (*ApplyAction, error) {
	user, err := h.person()
	if err != nil {
		return nil, err
	}
	return &ApplyAction{Kind: ApplyHoldSavedKeys, Hold: h.ID, Sub: h.Sub, User: user, Workspace: h.Workspace, Lost: LossCounts{Keychain: n}}, nil
}

// gone ends a hold that keeps no number's key.
func (h heldAccount) gone(ctx context.Context, tx pgx.Tx) (HoldEnded, error) {
	var out HoldEnded
	err := dropHeldTx(ctx, tx, h.ID)
	if err != nil {
		return out, err
	}
	if out.SavedKeys, err = h.emptySavedTx(ctx, tx, HoldGone); err != nil {
		return out, err
	}
	if out.SavedKeys > 0 {
		if err := h.changed(ctx, tx); err != nil {
			return out, err
		}
	}
	out.Hold, err = closeHoldTx(ctx, tx, h.ID, HoldGone, "")
	return out, err
}

// end is how the pass may end the hold now, "" when it stays.
func (h heldAccount) end(ctx context.Context, tx pgx.Tx) (HoldEnd, error) {
	if !h.st.settled() {
		return "", nil
	}
	if h.role() != "" {
		return HoldReturned, nil
	}
	if h.LastOwner {
		return "", nil
	}
	if canceled, err := h.canceledTx(ctx, tx); err != nil || canceled {
		return "", err
	}
	var keeps bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM contract_held_grants WHERE hold_id = $1)`, h.ID).Scan(&keeps); err != nil || keeps {
		return "", err
	}
	return HoldGone, nil
}

// RetainHolds deletes the holds that ended more than HoldRetention ago.
func (c *Contract) RetainHolds(ctx context.Context) (int64, error) {
	tag, err := c.pool.Exec(ctx, `DELETE FROM contract_holds WHERE closed_at < clock_timestamp() - $1::interval`, HoldRetention)
	return tag.RowsAffected(), err
}

func logHoldEnded(ctx context.Context, e HoldEnded) {
	obs.LoggerFrom(ctx).Info("contract hold: closed", "hold", e.Hold.ID, "workspace", e.Hold.Workspace, "as", e.Hold.ClosedAs,
		"grants", e.Restored, "paused", len(e.Paused), "saved_keys", e.SavedKeys)
}

// errNoOperator refuses an operator's act with nobody's name on it.
var errNoOperator = errors.New("store: an operator's act needs the operator's name")

// operatorAct is one row of contract_operator_acts.
type operatorAct struct {
	operator, act, mode        string
	sub, user, workspace, hold *uuid.UUID
	digest                     []byte
}

// recordOperatorActTx records what an operator's command changed, in its
// own transaction. A command that is refused records nothing.
func recordOperatorActTx(ctx context.Context, tx pgx.Tx, a operatorAct) error {
	if a.operator == "" {
		return errNoOperator
	}
	_, err := tx.Exec(ctx, `INSERT INTO contract_operator_acts (operator, act, mode, sub, user_id, workspace_id, hold_id, digest)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, a.operator, a.act, a.mode, a.sub, a.user, a.workspace, a.hold, a.digest)
	return err
}

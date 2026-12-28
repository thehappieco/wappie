package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"go.mau.fi/whatsmeow/types"

	"whatserver2/internal/pg"
	"whatserver2/internal/wa"
)

// A relink links a logged-out number again, into the same row (decision
// 0057): its id, key, epoch, grants, readers and receipt mode stay. The
// pairing lives in memory (internal/wa); the row changes only in
// AttachRelink, once WhatsApp confirmed the link of the number's own
// account.

var (
	// ErrRelinkStateChanged is a number that is no longer one to link
	// again: deleted, moved away, paused since, no longer logged out, or
	// its workspace no longer active, or the person who started the relink
	// no longer an owner or admin of it.
	ErrRelinkStateChanged = errors.New("store: the number changed during the relink")
	// ErrRelinkWorkspaceBusy is a move that runs in the number's
	// workspace: at the relink's start, any move of the workspace
	// (MoveHoldKey); while it pairs, a move of this number (NumberMoveKey)
	// whose pause the number shows. A
	// retry, workspace_busy (the spec's 14.13, DS56), judged before the
	// storage pause and before the pause_seq the move counted, never
	// state_changed or item_busy. A move that has ended is no hold: the
	// pause it left is one the relink lifts (a pause_seq the relink saw at
	// its start), and a number it moved away is ErrRelinkStateChanged.
	ErrRelinkWorkspaceBusy = errors.New("store: a move runs in the workspace")
	// ErrRelinkNumberHeld is an account another live number of the
	// workspace holds.
	ErrRelinkNumberHeld = errors.New("store: this WhatsApp account is linked here as another number")
	// ErrRelinkNoSession is a new link whose session is not stored.
	ErrRelinkNoSession = errors.New("store: the new link's session is not stored")
)

// RelinkRow is what a relink judges a number on.
type RelinkRow struct {
	ID, TenantID uuid.UUID
	// Identity is as stored: device JIDs, either half maybe empty.
	Identity     wa.Identity
	Status       wa.Status
	StatusReason string
	Paused       bool
	PauseCause   string
	PauseSeq     int64
	Epoch        int
	ReceiptMode  wa.ReceiptMode
	// MoveRunning: a move out of the workspace runs now (MoveHoldKey).
	MoveRunning bool
	// NumberMoving: a move of this number runs now (NumberMoveKey).
	NumberMoving bool
	// NoPlace: it waits for a place in the plan and there is none for it
	// now (PlaceWaiting).
	NoPlace bool
}

// RelinkSeen is what the relink saw at its start, which the attach must
// find again.
type RelinkSeen struct {
	PauseSeq int64
	// Actor is the person who started it, who must still be an active owner
	// or admin of the workspace; uuid.Nil asks nothing.
	Actor uuid.UUID
}

// Attached reports what the attach did besides naming the new link.
type Attached struct {
	// ResumedPause is a pause the attach lifted, with its open sync_paused
	// notices marked resumed.
	ResumedPause bool
	// OldSessionLeft is a session row still stored under the old link's
	// JID, which the attach leaves alone (AttachRelink).
	OldSessionLeft bool
	// eventFailed is an item.identity_updated the attach could not write
	// (rolled back to its savepoint): recorded for contract status after
	// the commit, as SetIdentity's.
	eventFailed bool
}

// RelinkRow reads a live number, and whether a move out of its workspace,
// and one of the number, runs. A deleted one, or one of another workspace,
// is ErrNotFound.
func (d *Devices) RelinkRow(ctx context.Context, tenant, device uuid.UUID) (RelinkRow, error) {
	var row RelinkRow
	var lid, pn string
	err := pg.InTenantTx(ctx, d.pool, tenant.String(), func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT id, tenant_id, coalesce(lid, ''), coalesce(pn, ''), status, status_reason,
			paused, coalesce(pause_cause, ''), pause_seq, current_epoch, receipt_mode
			FROM devices WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL`, device, tenant).Scan(
			&row.ID, &row.TenantID, &lid, &pn, &row.Status, &row.StatusReason,
			&row.Paused, &row.PauseCause, &row.PauseSeq, &row.Epoch, &row.ReceiptMode)
		if err != nil {
			return err
		}
		if row.MoveRunning, err = moveRunningTx(ctx, tx, tenant); err != nil {
			return err
		}
		if row.NumberMoving, err = numberMoveRunningTx(ctx, tx, tenant, device); err != nil {
			return err
		}
		row.NoPlace, err = noPlaceTx(ctx, tx, tenant, device, row.PauseCause)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return RelinkRow{}, fmt.Errorf("%w: %s", ErrNotFound, device)
	}
	if err != nil {
		return RelinkRow{}, fmt.Errorf("store: read a number to link again: %w", err)
	}
	row.Identity = wa.Identity{LID: parseJID(lid), PN: parseJID(pn)}
	return row, nil
}

// KeyHeld reports whether a person holds the number's key at its current
// epoch: the key-holder side of sole_key_holders (0051). A suspended person
// whose membership stands still holds it; a service account, a connection's
// service account and an expiring membership do not.
func (d *Devices) KeyHeld(ctx context.Context, tenant, device uuid.UUID) (bool, error) {
	var held bool
	err := pg.InTenantTx(ctx, d.pool, tenant.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT coalesce((SELECT `+keyHeldSQL("dv")+` FROM devices dv WHERE dv.id = $1 AND dv.tenant_id = $2), false)`,
			device, tenant).Scan(&held)
	})
	if err != nil {
		return false, fmt.Errorf("store: who holds a number's key: %w", err)
	}
	return held, nil
}

// keyHeldSQL is KeyHeld's test of the devices row named dv: a person holds
// its key at its current epoch. The numbers section reads it for each
// logged-out row (its can_relink), as the relink's Check reads KeyHeld, and
// for each one paused for no reader (its can_resume), as a resume does.
func keyHeldSQL(dv string) string {
	return `EXISTS (SELECT 1 FROM device_archive_keys k
		  JOIN device_key_grants g ON g.device_id = k.device_id AND g.epoch = k.epoch
		  JOIN workspace_memberships m ON m.tenant_id = ` + dv + `.tenant_id AND m.user_id = g.user_id
		       AND m.status = 'active' AND m.expires_at IS NULL AND m.role <> 'service'
		  JOIN users u ON u.id = m.user_id AND u.status IN ('active', 'disabled') AND u.role <> 'service'
		 WHERE k.device_id = ` + dv + `.id AND k.epoch = ` + dv + `.current_epoch AND k.retired_at IS NULL
		   AND ` + dv + `.current_epoch >= 1
		   AND NOT EXISTS (SELECT 1 FROM mcp_connections c WHERE c.service_user_id = g.user_id))`
}

// HeldElsewhere reports whether another live number of the workspace, not
// logged out and not banned, holds the account: the user part of its phone
// number or of its LID, whatever the device numbers. A paused number
// counts. Only this workspace is asked (spec 14.9, number_held).
func (d *Devices) HeldElsewhere(ctx context.Context, tenant, device uuid.UUID, account wa.Identity) (bool, error) {
	var held bool
	err := pg.InTenantTx(ctx, d.pool, tenant.String(), func(tx pgx.Tx) error {
		var err error
		held, err = heldElsewhereTx(ctx, tx, tenant, device, account)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("store: is the account linked as another number: %w", err)
	}
	return held, nil
}

func heldElsewhereTx(ctx context.Context, tx pgx.Tx, tenant, device uuid.UUID, account wa.Identity) (bool, error) {
	rows, err := tx.Query(ctx, `SELECT coalesce(pn, ''), coalesce(lid, '') FROM devices
		WHERE tenant_id = $1 AND id <> $2 AND deleted_at IS NULL AND status NOT IN ('logged_out', 'banned')
		  AND (pn IS NOT NULL OR lid IS NOT NULL)`, tenant, device)
	if err != nil {
		return false, err
	}
	pairs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[struct{ PN, LID string }])
	if err != nil {
		return false, err
	}
	for _, p := range pairs {
		if HoldsAccount(p.PN, p.LID, account) {
			return true, nil
		}
	}
	return false, nil
}

// HoldsAccount reports whether a number whose stored identity is pn and
// lid (as stored, either maybe "") holds account: the user part of its
// phone number or of its LID, whatever the device numbers. HeldElsewhere
// asks it of every other live number of the workspace not logged out and
// not banned; the numbers section's can_relink asks it of the same rows.
func HoldsAccount(pn, lid string, account wa.Identity) bool {
	return sameAccountUser(parseJID(pn), account.PN) || sameAccountUser(parseJID(lid), account.LID)
}

// sameAccountUser compares two JIDs by user and server, never by device.
func sameAccountUser(a, b types.JID) bool {
	return a.User != "" && a.User == b.User && a.Server == b.Server
}

// RelinkState is the relink's read of the number and its workspace while
// it pairs, with no lock: ErrRelinkStateChanged unless the workspace is
// active, the person who started it still an owner or admin there
// (seen.Actor) and the number is live, logged out and paused no more since
// the start (pause_seq); ErrRelinkWorkspaceBusy, judged before the storage
// pause and those, while a move of this number runs whose pause the number
// shows; ErrStoragePaused when the workspace's storage is paused; last
// ErrCapacity when it waits for a place and there is none for it. A move
// of another number of the workspace leaves a pairing alone, even when the
// number shows a pause a finished move left.
func (d *Devices) RelinkState(ctx context.Context, tenant, device uuid.UUID, seen RelinkSeen) error {
	return pg.InTenantTx(ctx, d.pool, tenant.String(), func(tx pgx.Tx) error {
		return relinkStateTx(ctx, tx, tenant, device, seen, false, false)
	})
}

// RelinkRecheck is RelinkState, then ErrRelinkNumberHeld when another live
// number of the workspace holds the account. The check in the session
// store's first write of a new link runs it.
func (d *Devices) RelinkRecheck(ctx context.Context, tenant, device uuid.UUID, seen RelinkSeen, account wa.Identity) error {
	return d.relinkRecheck(ctx, tenant, device, seen, account, false)
}

// RelinkStartCheck is RelinkRecheck once the relink holds the number
// (HoldRelink) and its pairing started, before its first QR:
// ErrRelinkWorkspaceBusy for any move out of the workspace, as at the
// relink's entry. A move takes its hold before it looks at the relink's
// (RelinkLook), and the relink takes its hold before this look at the
// move's, so one of the two always sees the other: no pause of a move
// ever lands on a pairing it missed.
func (d *Devices) RelinkStartCheck(ctx context.Context, tenant, device uuid.UUID, seen RelinkSeen, account wa.Identity) error {
	return d.relinkRecheck(ctx, tenant, device, seen, account, true)
}

func (d *Devices) relinkRecheck(ctx context.Context, tenant, device uuid.UUID, seen RelinkSeen, account wa.Identity, entry bool) error {
	return pg.InTenantTx(ctx, d.pool, tenant.String(), func(tx pgx.Tx) error {
		if err := relinkStateTx(ctx, tx, tenant, device, seen, false, entry); err != nil {
			return err
		}
		held, err := heldElsewhereTx(ctx, tx, tenant, device, account)
		if err != nil {
			return err
		}
		if held {
			return ErrRelinkNumberHeld
		}
		return nil
	})
}

// relinkStateTx reads the workspace, then the number, locking both when
// lock is set (tenants, then the device: the order Pause, MarkResumed, a
// deletion and a move take). A running move is judged first, with no
// lock, so a relink never waits on a move's transaction (which holds the
// workspace's row) only to learn it: at entry any move of the workspace,
// else a move of this number whose pause the number shows; and again once
// the number is read, for a move of it that paused it meanwhile.
func relinkStateTx(ctx context.Context, tx pgx.Tx, tenant, device uuid.UUID, seen RelinkSeen, lock, entry bool) error {
	if entry {
		running, err := moveRunningTx(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if running {
			return ErrRelinkWorkspaceBusy
		}
	} else {
		running, err := numberMoveRunningTx(ctx, tx, tenant, device)
		if err != nil {
			return err
		}
		if running {
			var cause string
			err := tx.QueryRow(ctx, `SELECT coalesce(pause_cause, '') FROM devices WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL`,
				device, tenant).Scan(&cause)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if cause == PauseForMove {
				return ErrRelinkWorkspaceBusy
			}
		}
	}
	forUpdate := ""
	if lock {
		forUpdate = " FOR UPDATE"
	}
	var status string
	var storagePaused bool
	err := tx.QueryRow(ctx, `SELECT status, storage_paused_at IS NOT NULL FROM tenants WHERE id = $1`+forUpdate, tenant).
		Scan(&status, &storagePaused)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrRelinkStateChanged
	}
	if err != nil {
		return err
	}
	if status != "active" {
		return ErrRelinkStateChanged
	}
	if seen.Actor != uuid.Nil {
		// A removal takes the workspace's row too, so an attach that waited
		// for one finds the membership gone.
		var manages bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM workspace_memberships m JOIN users u ON u.id = m.user_id
			WHERE m.tenant_id = $1 AND m.user_id = $2 AND m.role IN ('owner', 'admin') AND m.status = 'active' AND u.status = 'active'
			  AND (m.expires_at IS NULL OR m.expires_at > clock_timestamp()))`, tenant, seen.Actor).Scan(&manages); err != nil {
			return err
		}
		if !manages {
			return ErrRelinkStateChanged
		}
	}
	if storagePaused {
		return ErrStoragePaused
	}
	var devStatus, cause string
	var pauseSeq int64
	err = tx.QueryRow(ctx, `SELECT status, pause_seq, coalesce(pause_cause, '') FROM devices
		WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL`+forUpdate, device, tenant).Scan(&devStatus, &pauseSeq, &cause)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrRelinkStateChanged
	}
	if err != nil {
		return err
	}
	if cause == PauseForMove {
		// A move of this number that paused it since the first look,
		// judged before the pause_seq it counted; one that has ended left
		// a pause the relink lifts when it saw it at its start.
		if running, err := numberMoveRunningTx(ctx, tx, tenant, device); err != nil || running {
			if err != nil {
				return err
			}
			return ErrRelinkWorkspaceBusy
		}
	}
	if devStatus != string(wa.StatusLoggedOut) || pauseSeq != seen.PauseSeq {
		return ErrRelinkStateChanged
	}
	if none, err := noPlaceTx(ctx, tx, tenant, device, cause); err != nil {
		return err
	} else if none {
		return ErrCapacity
	}
	return nil
}

// AttachRelink writes a new link into the number, in one transaction that
// is a compare-and-set on what the relink saw at its start: the workspace
// active with its storage running, the person who started the relink still
// an owner or admin there, the number live, still logged out, not
// paused again since (pause_seq) and not paused by a move that still runs
// (ErrRelinkWorkspaceBusy), with a place in the plan if it waits for one
// (ErrCapacity), and the account
// held by no other live number of the workspace. It then names the new
// link (pn, lid, push name), marks the number offline until its client
// connects, and lifts its pause with its open sync_paused notices marked
// resumed. Every other column, the key, the grants and the archive stay. It
// writes no item.linked and moves no placed_at: a relink is not a new link;
// a half of the identity the number did not hold before is an
// item.identity_updated (spec 15.12), whose failed write is recorded for
// contract status after the commit and never fails the attach.
//
// It deletes no session. whatsmeow deleted the old link's own when the
// phone logged it out, and a row under that JID now may be another
// workspace's live link: WhatsApp can give the account's freed device
// number to a new link, and number_held asks this workspace only. A dead
// row left behind is named by no number, so nothing loads it. The old
// link's privacy tokens go unless a session under its JID exists.
func (d *Devices) AttachRelink(ctx context.Context, tenant, device uuid.UUID, seen RelinkSeen, linked wa.Identity) (Attached, error) {
	var out Attached
	err := pg.InTenantTx(ctx, d.pool, tenant.String(), func(tx pgx.Tx) error {
		var err error
		out, err = attachRelinkTx(ctx, tx, tenant, device, seen, linked)
		return err
	})
	if err != nil {
		return Attached{}, err
	}
	if out.eventFailed {
		d.recordEventFailure(ctx)
	}
	return out, nil
}

// attachRelinkTx is AttachRelink's body in tx, scoped to tenant: the
// console's command runs it in the transaction that writes its result
// (Contract.AttachRelinkCommand).
func attachRelinkTx(ctx context.Context, tx pgx.Tx, tenant, device uuid.UUID, seen RelinkSeen, linked wa.Identity) (Attached, error) {
	var out Attached
	if linked.PN.IsEmpty() || linked.LID.IsEmpty() {
		return out, errors.New("store: a relink attaches both halves of the new link")
	}
	newPN, newLID := linked.PN.String(), linked.LID.String()
	if err := relinkStateTx(ctx, tx, tenant, device, seen, true, false); err != nil {
		return out, err
	}
	var oldPN, oldLID string
	var paused bool
	if err := tx.QueryRow(ctx, `SELECT coalesce(pn, ''), coalesce(lid, ''), paused FROM devices WHERE id = $1`,
		device).Scan(&oldPN, &oldLID, &paused); err != nil {
		return out, err
	}
	held, err := heldElsewhereTx(ctx, tx, tenant, device, linked)
	if err != nil {
		return out, err
	}
	if held {
		return out, ErrRelinkNumberHeld
	}
	stored, err := sessionStoredTx(ctx, tx, newPN)
	if err != nil {
		return out, err
	}
	if !stored {
		return out, ErrRelinkNoSession
	}
	// The devices_pause_cause trigger clears pause_cause with paused.
	_, err = tx.Exec(ctx, `UPDATE devices SET pn = $2, lid = $3,
		push_name = CASE WHEN $4 <> '' THEN $4 ELSE push_name END,
		status = 'offline', status_reason = 'linked again', paused = false
		WHERE id = $1`, device, newPN, newLID, linked.PushName)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return out, ErrRelinkNumberHeld
	}
	if err != nil {
		return out, err
	}
	// A half of the identity the number did not hold before (spec 15.12:
	// learned later) is an item.identity_updated, as SetIdentity's; the
	// relink itself is no link, and moves no placed_at.
	if oldPN == "" || oldLID == "" {
		var placed bool
		if err := tx.QueryRow(ctx, `SELECT placed_at IS NOT NULL FROM devices WHERE id = $1`, device).Scan(&placed); err != nil {
			return out, err
		}
		if err := identityLearnedTx(ctx, tx, tenant, device, placed, func() { out.eventFailed = true }); err != nil {
			return out, err
		}
	}
	if paused {
		// MarkResumed's statement, in the attach: the notice and the
		// resume commit together.
		if _, err := tx.Exec(ctx, `UPDATE device_notices SET resumed_at = clock_timestamp()
			WHERE tenant_id = $1 AND device_id = $2 AND kind = 'sync_paused' AND resumed_at IS NULL AND seen_at IS NULL`,
			tenant, device); err != nil {
			return out, err
		}
		out.ResumedPause = true
	}
	if oldPN == "" || oldPN == newPN {
		return out, nil
	}
	if out.OldSessionLeft, err = sessionStoredTx(ctx, tx, oldPN); err != nil {
		return out, err
	}
	return out, deletePrivacyTokensTx(ctx, tx, oldPN)
}

// sessionStoredTx reports whether whatsmeow's session store holds a session
// under jid. No session table means none.
func sessionStoredTx(ctx context.Context, tx pgx.Tx, jid string) (bool, error) {
	var table bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('whatsmeow_device') IS NOT NULL`).Scan(&table); err != nil || !table {
		return false, err
	}
	var stored bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM whatsmeow_device WHERE jid = $1)`, jid).Scan(&stored)
	return stored, err
}

// ForgetDiscardedSession deletes the privacy tokens of a new link a refused
// attach logged out, which whatsmeow keeps with no foreign key, unless a
// session under that JID exists again.
func (d *Devices) ForgetDiscardedSession(ctx context.Context, tenant uuid.UUID, jid string) error {
	return pg.InTenantTx(ctx, d.pool, tenant.String(), func(tx pgx.Tx) error {
		return deletePrivacyTokensTx(ctx, tx, jid)
	})
}

// MarkPausedOffline is a stop's display status: offline, "paused by
// request", unless the number is logged out or banned, which a pause keeps.
// It returns the status the number has after it, with its reason.
func (d *Devices) MarkPausedOffline(ctx context.Context, tenantID, deviceID string) (wa.Status, string, error) {
	var status, reason string
	err := pg.InTenantTx(ctx, d.pool, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE devices SET status = 'offline', status_reason = 'paused by request'
			WHERE id = $1 AND status NOT IN ('logged_out', 'banned') RETURNING status, status_reason`, deviceID).
			Scan(&status, &reason)
		if errors.Is(err, pgx.ErrNoRows) {
			err = tx.QueryRow(ctx, `SELECT status, status_reason FROM devices WHERE id = $1`, deviceID).Scan(&status, &reason)
		}
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", fmt.Errorf("%w: %s", ErrNotFound, deviceID)
	}
	if err != nil {
		return "", "", fmt.Errorf("store: mark a paused number offline: %w", err)
	}
	return wa.Status(status), reason, nil
}

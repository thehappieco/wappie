package store

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrLastDeviceReader prevents an access change from destroying the last
// recoverable envelope for a number. Workspace ownership alone is not a key.
var ErrLastDeviceReader = errors.New("store: the number must retain an active reader with its archive key")

// All grant and permission mutations take the same lock, before touching a
// membership. This also serializes them with UpdateMember's owner checks.
func lockWorkspaceAccess(ctx context.Context, tx pgx.Tx, tenant uuid.UUID) error {
	var id uuid.UUID
	return tx.QueryRow(ctx, `SELECT id FROM tenants WHERE id=$1 FOR UPDATE`, tenant).Scan(&id)
}

// requireRemainingReader is called before deleting this member's grants. A nil
// device checks every number affected by disabling a membership. Existing
// keyless CLI devices remain supported; the check only protects envelopes held
// by active members, a suspended person's (a disabled account) included,
// though only an active person is a backup. Even a holder whose read flag was
// withheld may be the only recoverable copy. Old non-retired epochs need a
// reader too.
//
// A connection service account never counts: not as a backup, because its
// grants are sealed to a key that lives only in a reader and dies with it
// (after a restart nobody could open them), and not as the one being
// checked, because its grants are copies of someone else's. That is any
// membership with a deadline, and any account a connection names.
func requireRemainingReader(ctx context.Context, tx pgx.Tx, tenant, target uuid.UUID, device *uuid.UUID) error {
	doomed, err := strandedDevicesTx(ctx, tx, tenant, target, device)
	if err != nil {
		return err
	}
	if len(doomed) > 0 {
		return ErrLastDeviceReader
	}
	return nil
}

// lastHoldersSQL is every (device_id, user_id) of workspace $1 whose key is
// the number's last recoverable one: the database's sole_key_holders
// (0051), the rule the contract's snapshot lists as protected, and those a
// kept service account alone backs. The snapshot counts such an account
// (other_backups), but nobody can open anything with it: it has no API key
// and gets none.
const lastHoldersSQL = `(SELECT device_id, user_id FROM sole_key_holders($1)
	UNION SELECT g.device_id, g.user_id
	  FROM contract_kept_services s
	  JOIN device_key_grants sg ON sg.tenant_id = s.tenant_id AND sg.user_id = s.user_id
	  JOIN device_key_grants g ON g.tenant_id = sg.tenant_id AND g.device_id = sg.device_id AND g.epoch = sg.epoch AND g.user_id <> sg.user_id
	  JOIN device_archive_keys k ON k.device_id = g.device_id AND k.epoch = g.epoch AND k.retired_at IS NULL
	  JOIN workspace_memberships m ON m.tenant_id = g.tenant_id AND m.user_id = g.user_id AND m.status = 'active' AND m.expires_at IS NULL
	 WHERE s.tenant_id = $1
	   AND NOT EXISTS (SELECT 1 FROM mcp_connections c WHERE c.service_user_id = g.user_id)
	   AND NOT EXISTS (
		SELECT 1 FROM device_key_grants b
		  JOIN workspace_memberships bm ON bm.tenant_id = b.tenant_id AND bm.user_id = b.user_id AND bm.status = 'active' AND bm.expires_at IS NULL
		  JOIN users bu ON bu.id = bm.user_id AND bu.status = 'active'
		  JOIN device_permissions bp ON bp.tenant_id = b.tenant_id AND bp.device_id = b.device_id AND bp.user_id = b.user_id AND bp.can_read
		 WHERE b.tenant_id = g.tenant_id AND b.device_id = g.device_id AND b.epoch = g.epoch AND b.user_id <> g.user_id
		   AND NOT EXISTS (SELECT 1 FROM mcp_connections c WHERE c.service_user_id = b.user_id)
		   AND NOT EXISTS (SELECT 1 FROM contract_kept_services bs WHERE bs.tenant_id = b.tenant_id AND bs.user_id = b.user_id)))`

// strandedDevicesTx is every number whose last recoverable envelope target
// holds, by requireRemainingReader's predicate (lastHoldersSQL). It never
// joins devices, so a deleted number keeps protecting its last key holder
// until its purge, as a live one does.
func strandedDevicesTx(ctx context.Context, tx pgx.Tx, tenant, target uuid.UUID, device *uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT device_id FROM `+lastHoldersSQL+` h
		WHERE user_id = $2 AND ($3::uuid IS NULL OR device_id = $3)
		ORDER BY device_id`, tenant, target, device)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// humanStrandedTx is every number, in id order, on which user holds a key
// at an epoch not retired that no other person holds with Read: what the
// loss of user's grants would leave with no person able to read it. It is
// stricter than strandedDevicesTx in two ways. A backup is an active person
// in a membership with no deadline, never a service account, a connection's
// included. And user counts whatever the status of their account and
// membership, a service account too. gone are people not to count as
// backups, for a plan that has already taken them; nil counts everyone. A
// deleted number not purged yet counts, as in sole_key_holders: nothing
// here joins devices.
func humanStrandedTx(ctx context.Context, tx pgx.Tx, tenant, user uuid.UUID, gone []uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT g.device_id
		FROM device_key_grants g
		JOIN device_archive_keys k ON k.device_id = g.device_id AND k.epoch = g.epoch AND k.retired_at IS NULL
		WHERE g.tenant_id = $1 AND g.user_id = $2
		  AND NOT EXISTS (
			SELECT 1 FROM device_key_grants h
			JOIN workspace_memberships m ON m.tenant_id = h.tenant_id AND m.user_id = h.user_id
				AND m.status = 'active' AND m.expires_at IS NULL AND m.role <> 'service'
			JOIN users u ON u.id = m.user_id AND u.status = 'active' AND u.role <> 'service'
			JOIN device_permissions p ON p.tenant_id = h.tenant_id AND p.device_id = h.device_id
				AND p.user_id = h.user_id AND p.can_read
			WHERE h.tenant_id = g.tenant_id AND h.device_id = g.device_id AND h.epoch = g.epoch
			  AND h.user_id <> g.user_id AND h.user_id <> ALL (coalesce($3::uuid[], '{}'))
			  AND NOT EXISTS (SELECT 1 FROM mcp_connections c WHERE c.service_user_id = h.user_id))
		ORDER BY g.device_id`, tenant, user, gone)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// everyGrantKeepsAHumanHolderTx reports whether an active person holds, with
// Read, every key that account holds at an epoch not retired: whether a
// service account can go without a number losing its last person. An account
// with no such key has none to keep. A platform token's identity is never a
// member, so it never counts as a holder.
func everyGrantKeepsAHumanHolderTx(ctx context.Context, tx pgx.Tx, tenant, account uuid.UUID) (bool, error) {
	stranded, err := humanStrandedTx(ctx, tx, tenant, account, nil)
	return err == nil && len(stranded) == 0, err
}

// otherActiveOwnerTx reports whether the workspace has an active owner who
// is none of except. nil excepts nobody.
func otherActiveOwnerTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID, except []uuid.UUID) (bool, error) {
	var other bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM workspace_memberships m JOIN users u ON u.id=m.user_id
		WHERE m.tenant_id=$1 AND m.user_id <> ALL (coalesce($2::uuid[], '{}'))
		  AND m.role='owner' AND m.status='active' AND u.status='active')`, tenant, except).Scan(&other)
	return other, err
}

// DeletedNumberRef names a deleted number to an owner: its raw label inputs,
// which the console turns into a name, and its purge date.
type DeletedNumberRef struct {
	DeviceID   uuid.UUID `json:"device_id"`
	Label      string    `json:"label"`
	PushName   string    `json:"push_name"`
	PN         string    `json:"pn"`
	PurgeAfter time.Time `json:"purge_after"`
}

// ErrLastReaderOfDeleted refuses to remove or disable the last key holder of
// numbers that are deleted and not yet purged. Numbers is for an owner and
// empty for anyone else, who learns neither a label nor a date. The ways out
// are to wait for the purge, at most 30 days, or to recover the number and
// share its key with someone else first.
type ErrLastReaderOfDeleted struct{ Numbers []DeletedNumberRef }

func (e *ErrLastReaderOfDeleted) Error() string {
	return "store: this person holds the last key of a deleted number that is not purged yet"
}

// strandCheckTx refuses removing or disabling target when it is a kept
// service account (ErrServiceKept), or when that would strand a number:
// ErrLastDeviceReader when any of them is live, as 0032 always
// did, and ErrLastReaderOfDeleted, naming them for an owner, when they are
// all deleted. With override, an owner's strand override that the gate
// lets through (UpdateMemberStrandDeleted, RemoveMemberStrandDeleted),
// numbers that are all deleted are not refused: they are returned, for
// strandTx to record, and the act goes on. A live number is never
// overridden.
func strandCheckTx(ctx context.Context, tx pgx.Tx, tenant, target uuid.UUID, actorRole string, override bool) ([]DeletedNumberRef, error) {
	if err := refuseKeptTx(ctx, tx, tenant, target); err != nil {
		return nil, err
	}
	doomed, err := strandedDevicesTx(ctx, tx, tenant, target, nil)
	if err != nil || len(doomed) == 0 {
		return nil, err
	}
	refusal := &ErrLastReaderOfDeleted{Numbers: []DeletedNumberRef{}}
	live := false
	err = withQuarantine(ctx, tx, func() error {
		rows, err := tx.Query(ctx, `SELECT id, deleted_at IS NOT NULL, label, push_name, coalesce(pn,''), `+purgeShownSQL("devices")+`
			FROM devices WHERE id = ANY($1) ORDER BY id`, doomed)
		if err != nil {
			return err
		}
		defer rows.Close()
		found := 0
		for rows.Next() {
			var n DeletedNumberRef
			var deleted bool
			var purgeAfter *time.Time
			if err := rows.Scan(&n.DeviceID, &deleted, &n.Label, &n.PushName, &n.PN, &purgeAfter); err != nil {
				return err
			}
			found++
			if !deleted || purgeAfter == nil {
				live = true
				continue
			}
			n.PurgeAfter = *purgeAfter
			refusal.Numbers = append(refusal.Numbers, n)
		}
		// A grant for a number this workspace cannot see counts as live:
		// the refusal fails closed.
		if found < len(doomed) {
			live = true
		}
		return rows.Err()
	})
	switch {
	case err != nil:
		return nil, err
	case live:
		return nil, ErrLastDeviceReader
	case override && actorRole == "owner":
		return refusal.Numbers, nil
	}
	if actorRole != "owner" {
		refusal.Numbers = []DeletedNumberRef{}
	}
	return nil, refusal
}

// ownersMailedSQL is the gate of the owner's strand override (the plan's
// DB2, as the owner confirmed it on 2026-10-14): it goes on only where the
// platform will mail the workspace's other owners its item.stranded, which
// is a team the platform names (contract_workspaces), not closed there,
// while the contract is on (observe or later). Everywhere else, a
// self-hosted installation included, where no platform mails anyone,
// release A's refusal stands.
const ownersMailedSQL = `SELECT s.mode <> 'off' AND EXISTS (SELECT 1 FROM contract_workspaces w
		WHERE w.workspace_id = $1 AND w.kind = 'team' AND w.status IS DISTINCT FROM 'closed')
		FROM contract_state s`

// ownersMailedTx reads the gate (ownersMailedSQL) without a lock, as a
// page that only shows it does.
func ownersMailedTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID) (bool, error) {
	var mailed bool
	err := tx.QueryRow(ctx, ownersMailedSQL, tenant).Scan(&mailed)
	return mailed, err
}

// strandLockTimeout bounds each lock an override waits for once it holds
// contract_state's share lock (holdOwnersMailedTx).
var strandLockTimeout = 2 * time.Second

// holdOwnersMailedTx is the gate for an act that asks for the override. A
// closed gate, read first without a lock, takes none: a share lock lets
// every later sharer past a writer that waits for it, so flagged requests
// in a stream would starve the writers of contract_state's row (a sign-in's
// documents, the follower's page) for as long as the stream lasts. SetMode
// locks the whole table, so a stream cannot starve it. An open gate is read again under contract_state's
// share lock, held to the commit, so a switch to off waits for the act,
// whose row is then never written in an off period (DB10). It runs before
// the workspace's lock, since every transaction that takes contract_state
// takes it first (DB23), and from then on the act waits at most
// strandLockTimeout for each lock (ErrWorkspaceBusy after), so a queue on
// the workspace holds contract_state for seconds, never the statement
// timeout.
func holdOwnersMailedTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID) (bool, error) {
	open, err := ownersMailedTx(ctx, tx, tenant)
	if err != nil || !open {
		return false, err
	}
	if err := tx.QueryRow(ctx, ownersMailedSQL+` FOR SHARE OF s`, tenant).Scan(&open); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('lock_timeout', $1, true)`,
		strconv.FormatInt(strandLockTimeout.Milliseconds(), 10)+"ms"); err != nil {
		return false, err
	}
	return open, nil
}

// recoveredStrandedTx is a recovery's part in its number's number_stranded
// notices: they stay, since the number still has nobody with its key, but
// no longer name a purge, which the recovery called off.
func recoveredStrandedTx(ctx context.Context, tx pgx.Tx, device uuid.UUID) error {
	_, err := tx.Exec(ctx, `UPDATE device_notices SET until = NULL WHERE device_id = $1 AND kind = 'number_stranded'`, device)
	return err
}

// strandBusy is ErrWorkspaceBusy for an act that gave up waiting for a
// lock (holdOwnersMailedTx's lock_timeout, and the start's check's).
func strandBusy(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "55P03" {
		return ErrWorkspaceBusy
	}
	return err
}

// strandTx records what an owner's override takes from each deleted number
// it strands (the plan's DB13), before the act changes target's membership,
// whose readers it reads: one stranded row per number, with target's sub as
// the person it lost (NULL for an account without one), cause (disabled or
// revoked), the owner as the actor and the people who read it just before,
// target among them when they did (README 9); and a number_stranded notice,
// until its purge, for each other active owner of the workspace, never the
// actor or target (DB14). The number keeps its purge_after. The caller holds
// the workspace's row lock.
func strandTx(ctx context.Context, tx pgx.Tx, tenant, actor, target uuid.UUID, cause string, numbers []DeletedNumberRef) error {
	if len(numbers) == 0 {
		return nil
	}
	var person *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT sub FROM platform_identities WHERE user_id = $1`, target).Scan(&person)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	sub, err := actorSubTx(ctx, tx, actor)
	if err != nil {
		return err
	}
	var at time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		return err
	}
	return withQuarantine(ctx, tx, func() error {
		for _, n := range numbers {
			readers, err := readersTx(ctx, tx, tenant, n.DeviceID)
			if err != nil {
				return err
			}
			readerSubs, readerUsers := readerIDs(readers)
			itemName, hint := itemLabel(n.DeviceID, n.Label, n.PN)
			if err := recordEvent(ctx, tx, tenant, itemEvent{
				Type: eventStranded, ItemID: n.DeviceID,
				DedupeKey:  eventStranded + ":" + n.DeviceID.String() + ":" + target.String() + ":" + strconv.FormatInt(at.UnixMicro(), 10),
				OccurredAt: at, ActorKind: actorPerson, ActorSub: sub, ActorUserID: &actor,
				ReaderSubs: readerSubs, ReaderUserIDs: readerUsers, Label: itemName, Hint: hint,
				PersonSub: person, Cause: &cause,
			}); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO device_notices (tenant_id, device_id, user_id, kind, label, hint, raised_by, raised_by_kind, until)
				SELECT $1, $2, m.user_id, 'number_stranded', $3, $4, $5, 'person', $6
				FROM workspace_memberships m JOIN users o ON o.id = m.user_id
				WHERE m.tenant_id = $1 AND m.role = 'owner' AND m.status = 'active' AND o.status = 'active'
				  AND m.user_id <> $5 AND m.user_id <> $7
				ON CONFLICT (tenant_id, device_id, user_id, kind) WHERE seen_at IS NULL DO UPDATE
				SET label = excluded.label, hint = excluded.hint, raised_at = excluded.raised_at, raised_by = excluded.raised_by,
				    raised_by_kind = excluded.raised_by_kind, until = excluded.until`,
				tenant, n.DeviceID, itemName, hint, actor, n.PurgeAfter, target); err != nil {
				return err
			}
		}
		return nil
	})
}

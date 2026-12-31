package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/label"
	"whatserver2/internal/pg"
)

// The access snapshots Wappie sends of each platform workspace (README 8;
// the plan's 4.10): the read model, measured in one snapshot of the
// database with its clock, and the sender's state on each recorded
// workspace (when its snapshot is due, the last snapshot_seq, its backoff,
// a not_found and a park). internal/membership turns the read model into
// the wire's snapshot and sends it; nothing here calls the platform.

// The states and the pause reasons of a snapshot's item (README 8).
const (
	SnapshotActive     = "active"
	SnapshotSyncPaused = "sync_paused"
	SnapshotDeleted    = "deleted"

	SnapshotByPerson    = "by_person"
	SnapshotNeedsReauth = "needs_reauth"
	SnapshotQuota       = "quota"
	SnapshotError       = "error"
	// SnapshotTeamClosed: the platform closed the team, and the apply
	// suspended its workspace (contract_workspaces.applied_status).
	SnapshotTeamClosed = "team_closed"
	// SnapshotNoReader: Wappie stopped the number, since nobody can read
	// it (PauseForNoReader).
	SnapshotNoReader = "no_reader"
)

// ContractSnapshot is what Wappie's own tables say of one platform
// workspace, in Wappie's terms: subs only, never a local account, an
// email or a phone number.
type ContractSnapshot struct {
	Workspace uuid.UUID
	// Seq is its snapshot_seq, taken in the transaction that read it
	// (SnapshotNumbered); 0 for one Snapshot read, numbered by nothing.
	Seq int64
	// MeasuredAt is the database's clock in the transaction that read it.
	MeasuredAt time.Time
	// Local: Wappie has a workspace of this id. Without one the snapshot is
	// empty, and is sent all the same (the plan's DB9).
	Local bool
	// Items are its numbers, deleted ones until their purge, by id.
	Items []ContractSnapshotItem
	// Labels counts the items' labels by class, never their values.
	Labels map[label.Class]int
	// TokenMode: the token mode was on when it was measured. Only then
	// does each item carry its ordinal and its tokens (step 7's plan,
	// 6.2): the platform decodes strictly, and tokens on says its side
	// takes them.
	TokenMode bool
	// TokensExpire is the earliest expiry after MeasuredAt of a token it
	// lists, or nil. An expiry writes nothing, so once it is accepted the
	// next snapshot is due then (SnapshotSent), and the token leaves it.
	TokensExpire *time.Time
}

// ContractSnapshotItem is one number of a snapshot.
type ContractSnapshotItem struct {
	ID uuid.UUID
	// Label and Hint are the contract's (label.Contract, label.HintFromPN),
	// nil for none: the label is the number's own, never its push name.
	Label, Hint *string
	// State is SnapshotActive, SnapshotSyncPaused or SnapshotDeleted; Reason
	// is a paused item's, "" for any other.
	State, Reason string
	// PurgeAt is a deleted number's purge_after (purgeShownSQL).
	PurgeAt *time.Time
	// OtherBackups counts the key holders without a sub that Wappie's own
	// rule counts as a backup.
	OtherBackups int
	// People are everyone with a sub who has a permission row or a key at
	// an epoch not retired, by sub.
	People []ContractSnapshotPerson
	// Protected are the subs Wappie's rule says the number cannot lose
	// (sole_key_holders), each among People, in order.
	Protected []uuid.UUID
	// Ordinal is the number's place in its workspace (devices.ordinal),
	// nil past 9999. Tokens are the platform tokens that hold a permission
	// Wappie applied on it, by id; empty for none, and for a deleted
	// number. Both are nil while the token mode is off.
	Ordinal *int
	Tokens  []ContractSnapshotToken
}

// ContractSnapshotToken is one token's standing on a number: never a
// person, so never in People, Protected or OtherBackups.
type ContractSnapshotToken struct {
	ID uuid.UUID
	// The perms Wappie applied; pending, waiting and refused ones are not
	// listed.
	Read, Send, Manage bool
	// Reads: Read and a grant to the token's identity at the number's
	// current epoch. Waiting: Read without that grant. Never both.
	Reads, Waiting bool
}

// ContractSnapshotPerson is one person's standing on a number.
type ContractSnapshotPerson struct {
	Sub uuid.UUID
	// The stored flags only (device_permissions); the console adds what a
	// role allows.
	Read, Send, Manage bool
	// Reads: Read with a key at the current epoch, an active membership
	// with no deadline passed and an active person, whatever the
	// workspace's status and whether the number is deleted. Waiting: the
	// same, without the key yet. HoldsKey: a key at an epoch not retired,
	// with or without Read.
	Reads, Waiting, HoldsKey bool
}

// snapshotQuotaSQL is Storage.Check's verdict on workspace t without its
// write (StorageUsageTx records the stop it finds): capture is refused
// once the stop is recorded, or the bytes are at 105% of the limit, or the
// 72 hours of grace over it are spent.
const snapshotQuotaSQL = `coalesce(t.storage_paused_at IS NOT NULL OR (t.storage_limit_bytes IS NOT NULL AND
	(t.storage_archive_bytes::numeric + t.storage_object_bytes >= t.storage_limit_bytes::numeric * 1.05 OR
	 t.storage_over_since + interval '72 hours' <= clock_timestamp())), false)`

// Snapshot reads what the access snapshot of the platform workspace
// workspace says (README 8; the plan's 4.10), in one REPEATABLE READ
// transaction scoped to it, with deleted numbers visible: each number with
// a known identity or a past connection (a pending registration has
// neither, and is never a number of the workspace's), its label and hint,
// its state and reason, who holds what on it, whom Wappie's own rule
// protects (sole_key_holders, the rule that refuses removing them), and
// how many backups without a sub it counts. A deleted number is reported
// as a live one is until its purge: its readers, holders and protected
// are as they were (its permissions and grants stay), and its state and
// purge date say it is deleted. It numbers nothing (Seq 0), and nothing
// may number it after the measurement (TestWorkspaceClockWriters): the
// sender's is SnapshotNumbered. Tests read with it the snapshot of a
// workspace no document recorded, which SnapshotNumbered does not read.
func (c *Contract) Snapshot(ctx context.Context, workspace uuid.UUID) (ContractSnapshot, error) {
	var out ContractSnapshot
	err := pgx.BeginTxFunc(ctx, c.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		out = ContractSnapshot{Workspace: workspace, Items: []ContractSnapshotItem{}, Labels: map[label.Class]int{}}
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.MeasuredAt); err != nil {
			return err
		}
		return snapshotTx(ctx, tx, &out)
	})
	return out, err
}

// snapshotSeqTaken, nil but in a test, runs in SnapshotNumbered's
// transaction while it holds the record with its seq taken, before it
// measures.
var snapshotSeqTaken func(tx pgx.Tx)

// SnapshotNumbered is Snapshot as the sender sends it: one REPEATABLE READ
// transaction whose first statement gives it its snapshot_seq under the
// record's lock (the plan's 3.5, as NumbersOf takes a section's seq). An
// act holding the record (a rename, a stop or a resume: each console act
// updates the record first, actSeqTx) makes it wait, and it then fails
// with a serialization error and runs again (retrySerialization), with a
// view that sees the act, at a higher seq; an act that comes after it
// waits for it, and takes a higher seq. So a snapshot at or above a
// result's seq shows the act: a snapshot measured before a rename's commit
// is never numbered after it. The seq is the measurement's milliseconds,
// or one more than the last snapshot's or section's, whichever is higher;
// then the transaction is read-only, as Snapshot's is. False when the
// workspace is parked, and nothing is to be sent.
func (c *Contract) SnapshotNumbered(ctx context.Context, workspace uuid.UUID) (ContractSnapshot, bool, error) {
	var out ContractSnapshot
	var ok bool
	err := retrySerialization(ctx, func() error {
		out, ok = ContractSnapshot{Workspace: workspace, Items: []ContractSnapshotItem{}, Labels: map[label.Class]int{}}, false
		return pgx.BeginTxFunc(ctx, c.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
			err := tx.QueryRow(ctx, `WITH now AS (SELECT clock_timestamp() AS t)
				UPDATE contract_workspaces w SET snapshot_seq = greatest(`+clockMillisSQL+`, w.snapshot_seq + 1, w.sections_seq + 1)
				FROM now WHERE w.workspace_id = $1 AND w.parked_at IS NULL
				RETURNING w.snapshot_seq, now.t`, workspace).Scan(&out.Seq, &out.MeasuredAt)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			// The seq is its one write: it measures read-only, as the
			// unnumbered read does, so nothing in the quarantine scope
			// can write.
			if _, err := tx.Exec(ctx, `SET TRANSACTION READ ONLY`); err != nil {
				return err
			}
			if snapshotSeqTaken != nil {
				snapshotSeqTaken(tx)
			}
			ok = true
			return snapshotTx(ctx, tx, &out)
		})
	})
	return out, ok, err
}

// snapshotTx reads out's workspace into out in tx, a REPEATABLE READ
// transaction that has read out.MeasuredAt: scoped to the workspace, with
// deleted numbers visible.
func snapshotTx(ctx context.Context, tx pgx.Tx, out *ContractSnapshot) error {
	if _, err := tx.Exec(ctx, `SELECT set_config($1, $2, true)`, pg.TenantGUC, out.Workspace.String()); err != nil {
		return err
	}
	var status string
	var quota, closed bool
	if err := tx.QueryRow(ctx, `SELECT t.id IS NOT NULL, coalesce(t.status, ''), `+snapshotQuotaSQL+`,
			coalesce((SELECT c.applied_status = 'closed' FROM contract_workspaces c WHERE c.workspace_id = w.id), false),
			coalesce((SELECT mode = 'on' FROM contract_token_state), false)
		FROM (SELECT $1::uuid AS id) w LEFT JOIN tenants t ON t.id = w.id`, out.Workspace).
		Scan(&out.Local, &status, &quota, &closed, &out.TokenMode); err != nil {
		return err
	}
	if !out.Local {
		return nil
	}
	return withQuarantine(ctx, tx, func() error {
		return snapshotItemsTx(ctx, tx, out.Workspace, out.MeasuredAt, status == "active", quota,
			closed && status == "suspended", out)
	})
}

// snapshotItemsTx fills out's items from the workspace's tables, read in
// tx with deleted numbers visible; with the token mode on, their ordinals
// and tokens too (snapshotTokensTx). teamClosed is a workspace the apply
// suspended because the platform closed its team: a number paused for that
// alone says team_closed, where one of any other workspace not active says
// error.
func snapshotItemsTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID, at time.Time, active, quota, teamClosed bool, out *ContractSnapshot) error {
	// The numbers. The predicate is exactly what 0051's devices trigger
	// wakes on, so a number never enters the snapshot unannounced.
	rows, err := tx.Query(ctx, `SELECT id, label, coalesce(pn, ''), status, paused, coalesce(pause_cause, ''),
			deleted_at IS NOT NULL, `+purgeShownSQL("devices")+`, ordinal
		FROM devices WHERE tenant_id = $1 AND (lid IS NOT NULL OR pn IS NOT NULL OR last_connected_at IS NOT NULL)
		ORDER BY id`, workspace)
	if err != nil {
		return err
	}
	index := map[uuid.UUID]int{}
	err = forEachRow(rows, func(row pgx.Rows) error {
		var it ContractSnapshotItem
		var name, pn, status, cause string
		var paused, deleted bool
		var purgeAfter *time.Time
		var ordinal *int
		if err := row.Scan(&it.ID, &name, &pn, &status, &paused, &cause, &deleted, &purgeAfter, &ordinal); err != nil {
			return err
		}
		if out.TokenMode {
			it.Ordinal, it.Tokens = ordinal, []ContractSnapshotToken{}
		}
		it.Label = label.Contract(name, pn, it.ID.String())
		it.Hint = label.HintFromPN(pn)
		out.Labels[label.Classify(name, pn, it.ID.String())]++
		it.State, it.Reason = snapshotState(deleted, paused, cause, status, active, quota)
		if teamClosed && it.Reason == SnapshotError && status != "banned" {
			it.Reason = SnapshotTeamClosed
		}
		if it.State == SnapshotDeleted {
			if purgeAfter == nil {
				// 0050's CHECK pairs them: a fault, not a deleted number.
				return fmt.Errorf("store: deleted number %s has no purge date", it.ID)
			}
			it.PurgeAt = purgeAfter
		}
		it.People, it.Protected = []ContractSnapshotPerson{}, []uuid.UUID{}
		index[it.ID] = len(out.Items)
		out.Items = append(out.Items, it)
		return nil
	})
	if err != nil || len(out.Items) == 0 {
		return err
	}

	// Everyone with a sub who has a permission row or a key at an epoch
	// not retired, on each number: their stored flags, the key at the
	// current epoch, a key at any epoch not retired, and whether they are
	// an active member with no deadline passed and an active person.
	rows, err = tx.Query(ctx, `WITH holders AS (
			SELECT DISTINCT g.device_id, g.user_id FROM device_key_grants g
			  JOIN device_archive_keys k ON k.device_id = g.device_id AND k.epoch = g.epoch AND k.retired_at IS NULL
			 WHERE g.tenant_id = $1)
		SELECT x.device_id, pi.sub, coalesce(p.can_read, false), coalesce(p.can_send, false), coalesce(p.can_manage, false),
			h.user_id IS NOT NULL,
			EXISTS (SELECT 1 FROM device_key_grants g WHERE g.tenant_id = $1 AND g.device_id = x.device_id
			         AND g.user_id = x.user_id AND g.epoch = d.current_epoch),
			EXISTS (SELECT 1 FROM workspace_memberships m JOIN users u ON u.id = m.user_id
			         WHERE m.tenant_id = $1 AND m.user_id = x.user_id AND m.status = 'active' AND u.status = 'active'
			           AND (m.expires_at IS NULL OR m.expires_at > $2))
		  FROM (SELECT device_id, user_id FROM device_permissions WHERE tenant_id = $1
		        UNION SELECT device_id, user_id FROM holders) x
		  JOIN devices d ON d.id = x.device_id AND d.tenant_id = $1
		  JOIN platform_identities pi ON pi.user_id = x.user_id
		  LEFT JOIN device_permissions p ON p.tenant_id = $1 AND p.device_id = x.device_id AND p.user_id = x.user_id
		  LEFT JOIN holders h ON h.device_id = x.device_id AND h.user_id = x.user_id
		 ORDER BY x.device_id, pi.sub`, workspace, at)
	if err != nil {
		return err
	}
	err = forEachRow(rows, func(row pgx.Rows) error {
		var device uuid.UUID
		var p ContractSnapshotPerson
		var currentKey, member bool
		if err := row.Scan(&device, &p.Sub, &p.Read, &p.Send, &p.Manage, &p.HoldsKey, &currentKey, &member); err != nil {
			return err
		}
		p.Reads = p.Read && currentKey && member
		p.Waiting = p.Read && !currentKey && member
		if i, ok := index[device]; ok {
			out.Items[i].People = append(out.Items[i].People, p)
		}
		return nil
	})
	if err != nil {
		return err
	}

	// Whom the number cannot lose, by Wappie's own rule: the one function
	// the removal's refusal reads (strandedDevicesTx). A holder without a
	// sub is the app's own concern, and the snapshot lists only subs.
	rows, err = tx.Query(ctx, `SELECT s.device_id, pi.sub FROM sole_key_holders($1) s
		JOIN platform_identities pi ON pi.user_id = s.user_id ORDER BY s.device_id, pi.sub`, workspace)
	if err != nil {
		return err
	}
	err = forEachRow(rows, func(row pgx.Rows) error {
		var device, sub uuid.UUID
		if err := row.Scan(&device, &sub); err != nil {
			return err
		}
		if i, ok := index[device]; ok {
			out.Items[i].Protected = append(out.Items[i].Protected, sub)
		}
		return nil
	})
	if err != nil {
		return err
	}

	// The backups without a sub, as the backup side of sole_key_holders
	// counts them: an active person with an active membership and no
	// deadline, Read, and a key at an epoch not retired, never a
	// connection's service account. Standing service accounts and local
	// people who never linked to the platform.
	rows, err = tx.Query(ctx, `SELECT g.device_id, count(DISTINCT g.user_id) FROM device_key_grants g
		  JOIN device_archive_keys k ON k.device_id = g.device_id AND k.epoch = g.epoch AND k.retired_at IS NULL
		  JOIN workspace_memberships m ON m.tenant_id = g.tenant_id AND m.user_id = g.user_id
		       AND m.status = 'active' AND m.expires_at IS NULL
		  JOIN users u ON u.id = m.user_id AND u.status = 'active'
		  JOIN device_permissions p ON p.tenant_id = g.tenant_id AND p.device_id = g.device_id AND p.user_id = g.user_id AND p.can_read
		 WHERE g.tenant_id = $1
		   AND NOT EXISTS (SELECT 1 FROM mcp_connections c WHERE c.service_user_id = g.user_id)
		   AND NOT EXISTS (SELECT 1 FROM platform_identities pi WHERE pi.user_id = g.user_id)
		 GROUP BY g.device_id`, workspace)
	if err != nil {
		return err
	}
	err = forEachRow(rows, func(row pgx.Rows) error {
		var device uuid.UUID
		var n int
		if err := row.Scan(&device, &n); err != nil {
			return err
		}
		if i, ok := index[device]; ok {
			out.Items[i].OtherBackups = n
		}
		return nil
	})
	if err != nil || !out.TokenMode {
		return err
	}
	return snapshotTokensTx(ctx, tx, workspace, at, index, out)
}

// snapshotTokensTx lists, on each live number of out, the platform tokens
// that hold a permission Wappie applied (step 7's plan, 6.2), from the
// token tables alone, never from device_permissions: a token is never a
// person. A token is left out once it can never work again: revoked (the
// belt counts as revoked, as in its usage), expired at the measurement, or
// unlisted by a reset's pass. A token Wappie stops on its own (an
// operator's stop, apply_failed, local_rule, creator_disabled_here) is
// listed, as the acknowledgement reports it suspended. A deleted number
// lists none: its perms went with its deletion. Tokens are in id order.
func snapshotTokensTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID, at time.Time, index map[uuid.UUID]int, out *ContractSnapshot) error {
	live := newTokenLiveParts("$2", "t.id", "t.tenant_id")
	rows, err := tx.Query(ctx, `SELECT d.id, t.id, bool_or(p.perm = 'read'), bool_or(p.perm = 'send'), bool_or(p.perm = 'manage'),
			t.identity_dropped_at IS NULL AND EXISTS (SELECT 1 FROM device_key_grants g
				WHERE g.user_id = t.identity_user_id AND g.device_id = d.id AND g.epoch = d.current_epoch),
			least(t.expires_at, (SELECT k.earliest_expires_at FROM contract_token_sticky k WHERE k.token_id = t.id))
		  FROM contract_token_perms p
		  JOIN contract_tokens t ON t.id = p.token_id
		  JOIN devices d ON d.id = p.device_id AND d.tenant_id = $1 AND d.deleted_at IS NULL
		 WHERE p.tenant_id = $1 AND p.state = 'applied'
		   AND `+live.NotRevoked+` AND `+live.NotExpired+` AND `+live.Listed+` AND `+live.Belt+`
		 GROUP BY d.id, t.id
		 ORDER BY d.id, t.id`, workspace, at)
	if err != nil {
		return err
	}
	return forEachRow(rows, func(row pgx.Rows) error {
		var device uuid.UUID
		var tok ContractSnapshotToken
		var grant bool
		var expires time.Time
		if err := row.Scan(&device, &tok.ID, &tok.Read, &tok.Send, &tok.Manage, &grant, &expires); err != nil {
			return err
		}
		tok.Reads, tok.Waiting = tok.Read && grant, tok.Read && !grant
		i, ok := index[device]
		if !ok {
			// A number not yet linked is no item of the snapshot.
			return nil
		}
		out.Items[i].Tokens = append(out.Items[i].Tokens, tok)
		if out.TokensExpire == nil || expires.Before(*out.TokensExpire) {
			out.TokensExpire = &expires
		}
		return nil
	})
}

// forEachRow calls fn for each of rows, then closes them.
func forEachRow(rows pgx.Rows, fn func(pgx.Rows) error) error {
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// snapshotState is a number's state and reason (the plan's DB12): deleted
// until its purge; else paused whenever Wappie captures nothing for it (a
// pause, a logged-out or banned session, a storage stop, a workspace that
// is not active), with the first reason that holds of needs_reauth (logged
// out), error (banned, or the workspace not active, which the caller names
// team_closed for a team the platform closed), no_reader (Wappie's own
// pause of a number nobody can read), by_person for a recovered number that
// waits for a place, whether there is one now or not (a recovery's pause goes
// before quota, and only a person ends it), quota, by_person (a
// person's or a key's stop), and error for anything else (a move's pause
// left over, an exclusion's on a live number): a paused number always has
// a reason, and is never active. A number nobody can read is active until
// the release of a held removal pauses it.
func snapshotState(deleted, paused bool, cause, status string, active, quota bool) (string, string) {
	switch {
	case deleted:
		return SnapshotDeleted, ""
	case status == "logged_out":
		return SnapshotSyncPaused, SnapshotNeedsReauth
	case status == "banned", !active:
		return SnapshotSyncPaused, SnapshotError
	case paused && cause == PauseForNoReader:
		return SnapshotSyncPaused, SnapshotNoReader
	case paused && cause == PauseForNoPlace:
		return SnapshotSyncPaused, SnapshotByPerson
	case quota:
		return SnapshotSyncPaused, SnapshotQuota
	case !paused:
		return SnapshotActive, ""
	case cause == PauseByPerson:
		return SnapshotSyncPaused, SnapshotByPerson
	}
	return SnapshotSyncPaused, SnapshotError
}

// ContractSnapshotDue is the recorded workspace whose snapshot is due
// first, as the sender reads it.
type ContractSnapshotDue struct {
	Workspace uuid.UUID
	// Seq is its last snapshot_seq: what an outcome recorded before a new
	// one is given names.
	Seq int64
	// DueAt is when its snapshot is due; Due that it is, on the database's
	// clock, and Wait how long until it is otherwise.
	DueAt time.Time
	Due   bool
	Wait  time.Duration
}

// NextSnapshot reads the workspace whose snapshot is due first, of those
// not parked; false when none is recorded.
func (c *Contract) NextSnapshot(ctx context.Context) (ContractSnapshotDue, bool, error) {
	var d ContractSnapshotDue
	var now time.Time
	err := c.pool.QueryRow(ctx, `SELECT workspace_id, snapshot_seq, snapshot_due_at, clock_timestamp() FROM contract_workspaces
		WHERE parked_at IS NULL ORDER BY snapshot_due_at, workspace_id LIMIT 1`).Scan(&d.Workspace, &d.Seq, &d.DueAt, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return ContractSnapshotDue{}, false, nil
	}
	if err != nil {
		return ContractSnapshotDue{}, false, err
	}
	d.Due = !d.DueAt.After(now)
	d.Wait = max(d.DueAt.Sub(now), 0)
	return d, true, nil
}

// SnapshotsDue makes every recorded workspace's snapshot due now, a parked
// one's included: what a leader's start does (README 8: a snapshot of every
// platform workspace; the plan's 4.10). Due now is the time now, as every
// due-now writer stamps it, so that the late outcome of a snapshot another
// leader measured before this start leaves it due (SnapshotSent's Again).
// A park is released for one try only, since its not_found_since stays:
// one more not_found parks it again at once, and a snapshot refused as
// invalid (a Wappie bug, which a new binary may have fixed) is parked
// again by its refusal: the one measured after this start, since the late
// refusal of one measured before it parks nothing (SnapshotSent's Again).
func (c *Contract) SnapshotsDue(ctx context.Context) error {
	return retryDeadlock(ctx, func() error {
		_, err := c.pool.Exec(ctx, `UPDATE contract_workspaces w SET snapshot_due_at = clock_timestamp(), parked_at = NULL
			FROM (`+lockWorkspacesSQL(`true`)+`) l WHERE w.workspace_id = l.workspace_id`)
		return err
	})
}

// lockWorkspacesSQL selects the recorded workspaces of which where holds,
// locked in id order (DB23). An UPDATE that joins it locks and writes its
// rows in one statement, so none is locked out of order, as a row that
// matched only when a second statement ran would be while another
// transaction holds a lower one. SnapshotsDue and SnapshotsDirty take no
// contract_state lock: every writer of several of these rows (storeDocsTx,
// Restart, Recovered) locks them in this one order.
func lockWorkspacesSQL(where string) string {
	return `SELECT workspace_id FROM contract_workspaces WHERE ` + where + ` ORDER BY workspace_id FOR UPDATE`
}

// SnapshotsDirty makes the snapshots of the workspaces ids (or of every
// recorded workspace, with all) due within debounce: a change they show
// was committed (0051's triggers). A snapshot due sooner stays due then,
// so a run of changes waits at most debounce from its first; a workspace
// backing off after a failure keeps its backoff, and a parked one its
// park.
func (c *Contract) SnapshotsDirty(ctx context.Context, ids []uuid.UUID, all bool, debounce time.Duration) error {
	if len(ids) == 0 && !all {
		return nil
	}
	return retryDeadlock(ctx, func() error {
		_, err := c.pool.Exec(ctx, `UPDATE contract_workspaces w SET snapshot_due_at = clock_timestamp() + $3::interval
			FROM (`+lockWorkspacesSQL(`($1 OR workspace_id = ANY ($2)) AND parked_at IS NULL AND snapshot_tries = 0
				AND snapshot_due_at > clock_timestamp() + $3::interval`)+`) l
			WHERE w.workspace_id = l.workspace_id`, all, ids, debounce)
		return err
	})
}

// SnapshotNow makes one recorded workspace's snapshot due now, whatever the
// sender is at: it stamps one due already too, so that a snapshot measured
// before is followed by another (SnapshotSent's Again), and a workspace
// backing off gets a try at once. It returns that time. ErrNotFound for a
// workspace no document recorded; a parked one stays parked, and parked is
// since when.
func (c *Contract) SnapshotNow(ctx context.Context, workspace uuid.UUID) (at time.Time, parked *time.Time, err error) {
	err = pg.InTx(ctx, c.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT parked_at FROM contract_workspaces WHERE workspace_id = $1 FOR UPDATE`, workspace).Scan(&parked); err != nil || parked != nil {
			return err
		}
		return tx.QueryRow(ctx, `UPDATE contract_workspaces SET snapshot_due_at = clock_timestamp() WHERE workspace_id = $1 RETURNING snapshot_due_at`,
			workspace).Scan(&at)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return at, parked, err
}

// ContractSnapshotOutcome is what became of a snapshot sent.
type ContractSnapshotOutcome int

const (
	// SnapshotAccepted: the platform's signed {"accepted": true}.
	SnapshotAccepted ContractSnapshotOutcome = iota + 1
	// SnapshotNotFound: a signed not_found, a workspace never named to the
	// app (README 8: a platform fault): retried for 24 hours, then parked.
	SnapshotNotFound
	// SnapshotRefused: a signed invalid_request, a Wappie bug: parked,
	// and released by no document (a restart, or a leader's start, tries
	// again).
	SnapshotRefused
	// SnapshotFailed: no answer, an unverified one, any other refusal, or
	// a snapshot Wappie could not read or would not send: retried with
	// the backoff.
	SnapshotFailed
)

// ContractSnapshotTimes are the sender's timings: an accepted snapshot's
// next is due Every later (README 8's hourly), and a failure's after
// BackoffMin doubled with each failure in a row, up to BackoffMax.
// Debounce is README 8's wait after a change: an accepted snapshot that
// lists a token is due again Debounce after its expiry, when that is
// sooner than Every.
type ContractSnapshotTimes struct {
	Every, BackoffMin, BackoffMax, Debounce time.Duration
}

// SnapshotNotFoundFor is how long a workspace's snapshot is retried after
// the platform first answered not_found, before it is parked (README 8).
const SnapshotNotFoundFor = 24 * time.Hour

// ContractSnapshotRecord is what recording an outcome did.
type ContractSnapshotRecord struct {
	// Recorded: the workspace's last snapshot_seq was still the one sent.
	// False when another leader has sent a later one since: nothing was
	// written.
	Recorded bool
	// Again: someone made the snapshot due after it was measured, now (a
	// change a document made, a restart, a name given again, another
	// leader's start) or soon (another leader's debounce), and that due time
	// stands rather than the outcome's later next or backoff.
	Again bool
	// Parked: this outcome parked it.
	Parked bool
	// Tries counts the failures in a row, this one included.
	Tries int
	// NotFoundSince is the first not_found of the run.
	NotFoundSince *time.Time
	// Before is the failure's class recorded before this outcome, "" for
	// none: a run of failures of one class starts where it differs.
	Before string
}

// SnapshotSent records the outcome of the snapshot of workspace sent as
// seq and measured at measured (with class, a failure's: a refusal's code,
// an outcome, a transport's; never a message), by compare-and-set on seq.
// expires is the earliest expiry of a token it lists (TokensExpire), or
// nil. Accepted: accepted now, due again Every later, or Debounce after
// expires when that is sooner (an expiry writes nothing a trigger could
// tell, and expiries under Debounce apart share one snapshot); the run of
// failures, a not_found and a park ended. Not found: the run's first
// not_found kept, and parked once it is SnapshotNotFoundFor old, else the
// backoff. Refused: parked, with no not_found_since, so no document
// releases it. Failed: the backoff. A due time someone set after the
// measurement stands whatever the outcome, unless the outcome's own is
// sooner (Again), and a failure or a refusal then counts no try and parks
// nothing: the snapshot measured after that change is what goes next, and
// it parks if it is refused too. So the late outcome of a leader that lost
// its lock without knowing it yet never puts off what the next leader's
// start or debounce asked, and a snapshot measured before a switch of the
// token mode, refused for what the switch changed, never parks the
// workspace the switch released.
func (c *Contract) SnapshotSent(ctx context.Context, workspace uuid.UUID, seq int64, measured time.Time, expires *time.Time,
	outcome ContractSnapshotOutcome, class string, times ContractSnapshotTimes) (ContractSnapshotRecord, error) {
	var rec ContractSnapshotRecord
	err := pg.InTx(ctx, c.pool, func(tx pgx.Tx) error {
		rec = ContractSnapshotRecord{}
		var due, now time.Time
		var notFound *time.Time
		var tries int
		err := tx.QueryRow(ctx, `SELECT snapshot_due_at, not_found_since, snapshot_tries, coalesce(snapshot_error, ''), clock_timestamp()
			FROM contract_workspaces WHERE workspace_id = $1 AND snapshot_seq = $2 FOR UPDATE`, workspace, seq).
			Scan(&due, &notFound, &tries, &rec.Before, &now)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		// Again: a due time set since the measurement, by another writer:
		// now (a document, a restart, a recovery, another leader's start) or
		// soon (another leader's debounce of a change). It is never this
		// sender's own: its debounce and its send run one after the other.
		again := due.After(measured)
		rec.Recorded, rec.Again, rec.Tries, rec.NotFoundSince = true, again, tries, notFound
		// next is the outcome's next due time; one set since the
		// measurement stands, unless the outcome's is sooner.
		next := func(at time.Time) {
			if !rec.Again || at.Before(due) {
				due = at
			}
		}
		backoff := func() {
			if !rec.Again {
				rec.Tries = tries + 1
			}
			next(now.Add(snapshotBackoff(tries, times)))
		}
		var parked *time.Time
		var errClass *string
		if class != "" {
			errClass = &class
		}
		var accepted *time.Time
		switch outcome {
		case SnapshotAccepted:
			accepted, errClass, rec.Tries, rec.NotFoundSince = &now, nil, 0, nil
			at := now.Add(times.Every)
			if expires != nil && expires.Add(times.Debounce).Before(at) {
				at = expires.Add(times.Debounce)
			}
			next(at)
		case SnapshotNotFound:
			if !rec.Again {
				if rec.NotFoundSince == nil {
					rec.NotFoundSince = &now
				}
				if now.Sub(*rec.NotFoundSince) >= SnapshotNotFoundFor {
					rec.Parked, parked = true, &now
					break
				}
			}
			backoff()
		case SnapshotRefused:
			if rec.Again {
				backoff()
				break
			}
			rec.Parked, parked, rec.NotFoundSince = true, &now, nil
		case SnapshotFailed:
			backoff()
		default:
			return fmt.Errorf("store: unknown snapshot outcome %d", outcome)
		}
		_, err = tx.Exec(ctx, `UPDATE contract_workspaces SET
			snapshot_ok_at = coalesce($3, snapshot_ok_at), snapshot_due_at = $4, snapshot_tries = $5, snapshot_error = $6,
			not_found_since = $7, parked_at = coalesce($8, CASE WHEN $3::timestamptz IS NOT NULL THEN NULL ELSE parked_at END)
			WHERE workspace_id = $1 AND snapshot_seq = $2`,
			workspace, seq, accepted, due, rec.Tries, errClass, rec.NotFoundSince, parked)
		return err
	})
	return rec, err
}

// snapshotBackoff is the wait after the failure that follows tries failures
// in a row: BackoffMin doubled with each, up to BackoffMax.
func snapshotBackoff(tries int, times ContractSnapshotTimes) time.Duration {
	return backoffAfter(tries, times.BackoffMin, times.BackoffMax)
}

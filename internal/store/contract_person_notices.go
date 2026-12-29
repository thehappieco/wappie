package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/pg"
)

// The notices about a person's own account, beside device_notices, whose
// rows each have a workspace, a number and a membership. The person's
// document (PersonOf) carries them only while the switch is on (0058): a
// platform whose release does not know the code refuses the whole document.

// NoticeCredentialsRevoked is the one kind: what a recovery ended.
const NoticeCredentialsRevoked = "credentials_revoked"

// PersonNoticeRetention is how long a person's notice stays once seen.
const PersonNoticeRetention = 30 * 24 * time.Hour

// RecoveryCounts are what a recovery ended, as the notice says it.
type RecoveryCounts struct {
	Sessions int64 `json:"sessions"`
	// APIKeys includes those of the service accounts stopped.
	APIKeys        int64 `json:"api_keys"`
	Assistants     int64 `json:"assistants"`
	AIConnections  int64 `json:"ai_connections"`
	AIProviderKeys int64 `json:"ai_provider_keys"`
	// ServiceAccounts are those removed.
	ServiceAccounts     int64 `json:"service_accounts"`
	ServiceAccountsKept int64 `json:"service_accounts_kept"`
	Invitations         int64 `json:"invitations"`
}

// raiseRecoveryNoticeTx says to user what the recovery at at ended, n, and
// nothing when that is nothing. Into a notice not seen yet it folds: the
// counts add up, the later time stands, and its version rises. One recovery
// may end in two applies, when a workspace was busy, and the second's
// counts belong to the same notice.
func raiseRecoveryNoticeTx(ctx context.Context, tx pgx.Tx, user uuid.UUID, at time.Time, n RecoveryCounts) error {
	if n == (RecoveryCounts{}) {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO contract_person_notices AS p (user_id, kind, at, counts) VALUES ($1, $2, $3, $4)
		ON CONFLICT (user_id, kind) WHERE seen_at IS NULL DO UPDATE SET at = greatest(p.at, excluded.at),
			counts = (SELECT jsonb_object_agg(key, value::bigint + coalesce((p.counts->>key)::bigint, 0)) FROM jsonb_each_text(excluded.counts)),
			version = p.version + 1, raised_at = clock_timestamp()`, user, NoticeCredentialsRevoked, at, n)
	return err
}

// RetainPersonNotices deletes the person notices seen more than
// PersonNoticeRetention ago. One not seen stays.
func (c *Contract) RetainPersonNotices(ctx context.Context) (int64, error) {
	tag, err := c.pool.Exec(ctx, `DELETE FROM contract_person_notices WHERE seen_at < clock_timestamp() - $1::interval`, PersonNoticeRetention)
	return tag.RowsAffected(), err
}

// RecoveryNotice is what a credentials_revoked notice says.
type RecoveryNotice struct {
	// RecoveredAt is the platform's credentials_revoked_at, the latest
	// folded in.
	RecoveredAt time.Time
	Counts      RecoveryCounts
	Version     int64
}

// recoveryNoticesTx appends user's unseen notices of their own account, none
// while the account is not active. It leaves tx scoped to the account's
// home, where its own row is read.
func recoveryNoticesTx(ctx context.Context, tx pgx.Tx, user uuid.UUID, out *[]ContractNotice) error {
	var home uuid.UUID
	err := tx.QueryRow(ctx, `SELECT tenant_id FROM user_logins WHERE user_id = $1`, user).Scan(&home)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := scope(ctx, tx, home, uuid.Nil); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT n.id, n.kind, n.raised_at, n.at, n.counts, n.version FROM contract_person_notices n
		JOIN users u ON u.id = n.user_id WHERE n.user_id = $1 AND n.seen_at IS NULL AND u.status = 'active'`, user)
	if err != nil {
		return err
	}
	return forEachRow(rows, func(row pgx.Rows) error {
		r := &RecoveryNotice{}
		n := ContractNotice{Recovery: r}
		if err := row.Scan(&n.ID, &n.Kind, &n.RaisedAt, &r.RecoveredAt, &r.Counts, &r.Version); err != nil {
			return err
		}
		*out = append(*out, n)
		return nil
	})
}

// dismissRecoveryNoticesTx marks seen those of ids that are user's unseen
// notices of their own account, each only at its version in versions, and
// reports whether one stays. It does not ask the switch.
func dismissRecoveryNoticesTx(ctx context.Context, tx pgx.Tx, user uuid.UUID, ids, versions []int64) (kept bool, err error) {
	if _, err := tx.Exec(ctx, `UPDATE contract_person_notices n SET seen_at = clock_timestamp()
		FROM unnest($2::bigint[], $3::bigint[]) AS s(id, version)
		WHERE n.user_id = $1 AND n.id = s.id AND n.version = s.version AND n.seen_at IS NULL`, user, ids, versions); err != nil {
		return false, err
	}
	err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM contract_person_notices
		WHERE user_id = $1 AND id = ANY ($2) AND seen_at IS NULL)`, user, ids).Scan(&kept)
	return kept, err
}

// The recovery notice's switch (contract_settings_state.recovery_notice).
const (
	RecoveryNoticeOff = "off"
	RecoveryNoticeOn  = "on"
)

// ErrRecoveryNoticeMode is a value the switch does not have.
var ErrRecoveryNoticeMode = errors.New("store: the recovery notice is off or on")

// RecoveryNoticeChange is what a turn of the switch did.
type RecoveryNoticeChange struct {
	From, To string
	// Due counts the documents made due now.
	Due int64
}

// Changed reports whether the switch was the other way.
func (c RecoveryNoticeChange) Changed() bool { return c.From != c.To }

// SetRecoveryNotice turns the sending of the recovery's notice on or off and
// makes due now, a parked one too for one try, the documents that changes:
// off, those the platform may hold with the notice; on, those of who has one
// unseen. The switch is first, and its row waits for every PersonOf that
// read it on, so no document with the notice is made after off, nor missed
// here. Turned the way it is already, it makes them due again.
func (c *Contract) SetRecoveryNotice(ctx context.Context, mode string) (RecoveryNoticeChange, error) {
	return c.setRecoveryNotice(ctx, mode, false)
}

// RecoveryNoticeOffAll is SetRecoveryNotice off that first marks every
// person's document as one the platform may hold with the notice: after a
// restore, the marks are the copy's and say nothing of what was sent since.
func (c *Contract) RecoveryNoticeOffAll(ctx context.Context) (RecoveryNoticeChange, error) {
	return c.setRecoveryNotice(ctx, RecoveryNoticeOff, true)
}

func (c *Contract) setRecoveryNotice(ctx context.Context, mode string, all bool) (RecoveryNoticeChange, error) {
	which := `($1 OR p.recovery_notice_seq IS NOT NULL)`
	switch mode {
	case RecoveryNoticeOff:
	case RecoveryNoticeOn:
		which = `NOT $1 AND EXISTS (SELECT 1 FROM platform_identities i JOIN contract_person_notices n ON n.user_id = i.user_id
			WHERE i.sub = p.sub AND n.seen_at IS NULL)`
	default:
		return RecoveryNoticeChange{}, ErrRecoveryNoticeMode
	}
	var out RecoveryNoticeChange
	err := retryDeadlock(ctx, func() error {
		return pg.InTx(ctx, c.pool, func(tx pgx.Tx) error {
			out = RecoveryNoticeChange{To: mode}
			if err := tx.QueryRow(ctx, `SELECT recovery_notice FROM contract_settings_state FOR UPDATE`).Scan(&out.From); err != nil {
				return err
			}
			if out.Changed() {
				if _, err := tx.Exec(ctx, `UPDATE contract_settings_state SET recovery_notice = $1, recovery_notice_at = clock_timestamp(),
					updated_at = clock_timestamp()`, mode); err != nil {
					return err
				}
			}
			tag, err := tx.Exec(ctx, `UPDATE contract_persons p SET due_at = clock_timestamp(), parked_at = NULL,
				recovery_notice_seq = CASE WHEN $1 THEN greatest(p.sent_seq, 1) ELSE p.recovery_notice_seq END
				FROM (SELECT p.sub FROM contract_persons p JOIN contract_accounts a ON a.sub = p.sub
				      WHERE `+personSendableSQL+` AND `+which+` ORDER BY p.sub FOR UPDATE OF p) l
				WHERE p.sub = l.sub`, all)
			out.Due = tag.RowsAffected()
			return err
		})
	})
	return out, err
}

// ErrNotClosed refuses ClosedRecoveryNotice for a sub Wappie sends a
// document for, or whose last one had no recovery's notice.
var ErrNotClosed error = &OperatorRefusal{"not_closed", "not a closed account whose last document carried the notice"}

// ClosedRecoveryNotice ends the mark of a closed account's last document,
// once the platform said that it holds none of it with the notice: Wappie
// sends no later one that would end it.
func (c *Contract) ClosedRecoveryNotice(ctx context.Context, sub uuid.UUID) error {
	tag, err := c.pool.Exec(ctx, `UPDATE contract_persons p SET recovery_notice_seq = NULL
		WHERE p.sub = $1 AND p.recovery_notice_seq IS NOT NULL
		  AND NOT EXISTS (SELECT 1 FROM contract_accounts a WHERE a.sub = p.sub AND `+personSendableSQL+`)`, sub)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotClosed
	}
	return err
}

// RecoveryNoticeDocument is a person's document the platform may hold with
// the notice.
type RecoveryNoticeDocument struct {
	Sub uuid.UUID
	// Closed: the account is closed, and Wappie sends it no document.
	Closed   bool
	DueAt    time.Time
	Tries    int
	Error    string
	ParkedAt *time.Time
}

// RecoveryNoticeStatus is the switch as an operator sees it.
type RecoveryNoticeStatus struct {
	Mode string
	// ChangedAt is when it was last turned, nil before.
	ChangedAt *time.Time
	// Following: the settings part sends documents.
	Following bool
	// Unseen counts the people with a notice not seen yet.
	Unseen int64
	// Carrying are the documents the platform may hold with the notice. Off,
	// each leaves the list once one without it is accepted: none left is
	// what the platform waits for before a rollback.
	Carrying []RecoveryNoticeDocument
}

// RecoveryNoticeStatus reads the switch and the documents that carry the
// notice, in one snapshot.
func (c *Contract) RecoveryNoticeStatus(ctx context.Context) (RecoveryNoticeStatus, error) {
	var out RecoveryNoticeStatus
	err := pgx.BeginTxFunc(ctx, c.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var settings ContractSettingsState
		if err := tx.QueryRow(ctx, `SELECT recovery_notice, recovery_notice_at, mode,
				(SELECT count(DISTINCT user_id) FROM contract_person_notices WHERE seen_at IS NULL)
			FROM contract_settings_state`).Scan(&out.Mode, &out.ChangedAt, &settings.Mode, &out.Unseen); err != nil {
			return err
		}
		out.Following = settings.Following()
		rows, err := tx.Query(ctx, `SELECT p.sub, NOT coalesce(`+personSendableSQL+`, false), p.due_at, p.tries, coalesce(p.error, ''), p.parked_at
			FROM contract_persons p LEFT JOIN contract_accounts a ON a.sub = p.sub
			WHERE p.recovery_notice_seq IS NOT NULL ORDER BY p.sub`)
		if err != nil {
			return err
		}
		out.Carrying, err = pgx.CollectRows(rows, pgx.RowToStructByPos[RecoveryNoticeDocument])
		return err
	})
	return out, err
}

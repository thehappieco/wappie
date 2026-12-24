package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The notices about a person's own account, beside device_notices, whose
// rows each have a workspace, a number and a membership. Nothing reads them
// yet: the person's document (PersonOf) says nothing of them until the
// platform's release that knows the code.

// personNoticeCredentials is the one kind: what a recovery ended.
const personNoticeCredentials = "credentials_revoked"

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
			version = p.version + 1, raised_at = clock_timestamp()`, user, personNoticeCredentials, at, n)
	return err
}

// RetainPersonNotices deletes the person notices seen more than
// PersonNoticeRetention ago. One not seen stays.
func (c *Contract) RetainPersonNotices(ctx context.Context) (int64, error) {
	tag, err := c.pool.Exec(ctx, `DELETE FROM contract_person_notices WHERE seen_at < clock_timestamp() - $1::interval`, PersonNoticeRetention)
	return tag.RowsAffected(), err
}

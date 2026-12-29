package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// FormerMemberRetention is how long the address of a person who left a team
// is kept there (workspace_member_history), counted from the last time they
// left. After it nothing in the team names them, and a client shows "a
// former member" (the owner's decision of 2026-12-26).
const FormerMemberRetention = "13 months"

// memberSQL is true while user has a membership in tenant, active or
// disabled. Both are SQL expressions, never input.
//
// A query that names whoever did something joins users with it. Row security
// is not enough: it also shows a workspace every account created in it
// (users.tenant_id), so a person who signed up through a team's invitation
// would go on being named, by their current address, after leaving and after
// the history forgot them. A former member is named by the history alone.
func memberSQL(tenant, user string) string {
	return `EXISTS (SELECT 1 FROM workspace_memberships mb WHERE mb.tenant_id = ` + tenant + ` AND mb.user_id = ` + user + `)`
}

// forgetFormerMembersTx deletes the addresses the workspace kept for
// FormerMemberRetention. The caller holds app.tenant_id = tenant: the table
// forces row security, so outside it nothing would match.
func forgetFormerMembersTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID) (int64, error) {
	tag, err := tx.Exec(ctx, `DELETE FROM workspace_member_history
		WHERE tenant_id = $1 AND removed_at < clock_timestamp() - $2::interval`, tenant, FormerMemberRetention)
	if err != nil {
		return 0, fmt.Errorf("store: former member housekeeping: %w", err)
	}
	return tag.RowsAffected(), nil
}

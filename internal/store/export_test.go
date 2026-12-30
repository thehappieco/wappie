package store

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/pg"
)

// EndIfIdle is the idle sweep's re-check of one connection under its row's
// lock, for the test of a connection renewed after the sweep picked it.
func (m *MCPConnections) EndIfIdle(ctx context.Context, tenant uuid.UUID, id string) (bool, error) {
	return m.endIfIdle(ctx, tenant, id)
}

// GrantTakenForTest runs act in tenant's transaction under the
// workspace's lock, then grant.revoke's rule for user on device
// (grantTakenTx), as an act that deletes some of user's grants there, and
// perhaps puts one back, would: for the tests of the two that take
// nothing, an old epoch's grant deleted and a grant replaced in the same
// transaction (DS48).
func GrantTakenForTest(ctx context.Context, pool *pgxpool.Pool, tenant, user, device uuid.UUID, act func(pgx.Tx) error) ([]EndedConnection, error) {
	var ended []EndedConnection
	err := pg.InTenantTx(ctx, pool, tenant.String(), func(tx pgx.Tx) error {
		if err := lockWorkspaceAccess(ctx, tx, tenant); err != nil {
			return err
		}
		if err := act(tx); err != nil {
			return err
		}
		var err error
		ended, err = grantTakenTx(ctx, tx, tenant, user, device)
		return err
	})
	return ended, err
}

// WithQuarantineForTest runs fn in tx with excluded numbers visible: the one
// way a test reaches an excluded number's row, to exclude a number, backdate
// its window in SQL or read what it still holds.
func WithQuarantineForTest(ctx context.Context, tx pgx.Tx, fn func() error) error {
	return withQuarantine(ctx, tx, fn)
}

// The reference checks of DeleteObject and of the orphan pass, for the test
// that reads their plans.
const (
	DeleteObjectCheckQuery   = deleteObjectCheck
	UnreferencedObjectsQuery = unreferencedObjects
)

// SetStrandLockTimeoutForTest sets how long an owner's override waits for
// each lock once it holds the contract's state, until the test ends.
func SetStrandLockTimeoutForTest(t testing.TB, d time.Duration) {
	old := strandLockTimeout
	strandLockTimeout = d
	t.Cleanup(func() { strandLockTimeout = old })
}

// SetAppForTest makes the token store apply another app's records, for the
// kit's vectors of a record as that app receives it (wire-tokens.json's
// Mailie case).
func (t *Tokens) SetAppForTest(app string) { t.app = app }

// SetSweepLockTimeoutForTest sets how long the start's check waits for
// each lock in a workspace, until the test ends.
func SetSweepLockTimeoutForTest(t testing.TB, d time.Duration) {
	old := sweepLockTimeout
	sweepLockTimeout = d
	t.Cleanup(func() { sweepLockTimeout = old })
}

// SnapshotSeqForTest numbers a snapshot of workspace measured at measured,
// outside the measurement: the greater of measured's milliseconds and one
// more than the last snapshot's or section's, false when the workspace is
// parked. It is 12a's measure-then-number, which let a snapshot measured
// before an act's commit be numbered after it (the platform's check of
// fcffb55, finding 3), so no code but a test's numbers one so: the sender
// numbers its snapshot where it measures it (SnapshotNumbered). Tests use
// it to set the workspace's clock from a time of their own.
func (c *Contract) SnapshotSeqForTest(ctx context.Context, workspace uuid.UUID, measured time.Time) (int64, bool, error) {
	var seq int64
	err := c.pool.QueryRow(ctx, `UPDATE contract_workspaces SET snapshot_seq = greatest($2::bigint, snapshot_seq + 1, sections_seq + 1)
		WHERE workspace_id = $1 AND parked_at IS NULL RETURNING snapshot_seq`, workspace, measured.UnixMilli()).Scan(&seq)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return seq, err == nil, err
}

// RecordWorkspacesForTest is recordWorkspacesTx: an account page's
// records, and the entitlements side's hook (its late apply).
func RecordWorkspacesForTest(ctx context.Context, tx pgx.Tx, named map[uuid.UUID]ContractDocWorkspace) error {
	return recordWorkspacesTx(ctx, tx, named)
}

// ReplayRecoveryPlacedForTest is a replayed recovery's placed_at, the
// statement replayStepTx runs.
func ReplayRecoveryPlacedForTest(ctx context.Context, tx pgx.Tx, device uuid.UUID, occurred time.Time) error {
	_, err := tx.Exec(ctx, replayPlacedSQL, device, occurred)
	return err
}

// SetApplyFaultForTest makes every apply fail once it ended n memberships,
// until the test ends or it is set back to 0.
func SetApplyFaultForTest(t testing.TB, n int) {
	applyFaultAfter = n
	t.Cleanup(func() { applyFaultAfter = 0 })
}

// PlanForTest is what applying sub would do now, with nothing written: the
// engine's plan, in a read-only transaction and any mode.
func (c *Contract) PlanForTest(ctx context.Context, sub uuid.UUID) (ApplyResult, error) {
	var out ApplyResult
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		st, err := applyStateTx(ctx, tx, false, false)
		if err != nil {
			return err
		}
		out, err = applyAccountTx(ctx, tx, st, sub)
		return err
	})
	return out, err
}

// PlanWorkspaceForTest is PlanForTest of one workspace.
func (c *Contract) PlanWorkspaceForTest(ctx context.Context, id uuid.UUID) (ApplyResult, error) {
	var out ApplyResult
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		st, err := applyStateTx(ctx, tx, false, false)
		if err != nil {
			return err
		}
		out, err = applyWorkspaceTx(ctx, tx, st, id)
		return err
	})
	return out, err
}

// RemoveByOperatorForTest is a removal by an operator's name, as the
// operator's command will make it.
func (c *Contract) RemoveByOperatorForTest(ctx context.Context, tenant, user, sub uuid.UUID, by string) (MembershipLoss, error) {
	var out ApplyResult
	err := c.applyTx(ctx, operatorLockTimeout, false, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		out = ApplyResult{Sub: sub}
		if _, _, err := accountTx(ctx, tx, st, sub); err != nil {
			return err
		}
		if err := scope(ctx, tx, tenant, uuid.Nil); err != nil {
			return err
		}
		if err := lockWorkspaceAccess(ctx, tx, tenant); err != nil {
			return err
		}
		l, err := applyMembershipLossTx(ctx, tx, tenant, user, sub, "", lossBy{operator: by}, true)
		if err == nil {
			l.report(&out, tenant, user)
		}
		return err
	})
	if err != nil {
		return MembershipLoss{}, err
	}
	return out.Losses[0], nil
}

// SetApplyLockTimeoutsForTest sets how long an apply waits for a
// workspace's row and for any other lock, until the test ends.
func SetApplyLockTimeoutsForTest(t testing.TB, workspace, lock time.Duration) {
	was := [2]time.Duration{workspaceLockTimeout, applyLockTimeout}
	workspaceLockTimeout, applyLockTimeout = workspace, lock
	t.Cleanup(func() { workspaceLockTimeout, applyLockTimeout = was[0], was[1] })
}

// SetApplyBudgetsForTest sets how long a forgetting's look and an apply may
// take, until the test ends.
func SetApplyBudgetsForTest(t testing.TB, look, apply time.Duration) {
	was := [2]time.Duration{closingLookBudget, applyBudget}
	closingLookBudget, applyBudget = look, apply
	t.Cleanup(func() { closingLookBudget, applyBudget = was[0], was[1] })
}

// ExcludeByClosingForTest deletes a number as the closing of sub's account
// will.
func ExcludeByClosingForTest(ctx context.Context, pool *pgxpool.Pool, tenant, device, sub uuid.UUID) (Quarantined, error) {
	var out Quarantined
	err := pg.InTenantTx(ctx, pool, tenant.String(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, tenant); err != nil {
			return err
		}
		var err error
		out, err = quarantineTx(ctx, tx, tenant, device, numberActor{sub: &sub}, nil)
		return err
	})
	return out, err
}

// TakeBackForTest brings back a number as the end of that closing does.
func TakeBackForTest(ctx context.Context, pool *pgxpool.Pool, tenant, device, sub uuid.UUID) (Recovered, error) {
	var out Recovered
	err := pg.InTenantTx(ctx, pool, tenant.String(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, tenant); err != nil {
			return err
		}
		var err error
		out, err = takeBackTx(ctx, tx, tenant, device, numberActor{sub: &sub})
		return err
	})
	return out, err
}

// UserKeysForTest is userKeys: each foreign key to users, as table.column,
// with what a closing does with it.
func UserKeysForTest() map[string]string {
	out := map[string]string{}
	for _, k := range userKeys {
		out[k.table+"."+k.column] = string(k.end)
	}
	return out
}

// ContractRowsForTest is contractRows.
func ContractRowsForTest() []string { return slices.Clone(contractRows) }

// TrimEventsSQLForTest is trimEventsSQL for the package's outside tests.
const TrimEventsSQLForTest = trimEventsSQL

// TrimIdentityRecordsForTest is a trim with other bounds.
func TrimIdentityRecordsForTest(ctx context.Context, pool *pgxpool.Pool, batch int64, budget time.Duration) (pins, events int64, err error) {
	return trimIdentityRecords(ctx, pool, batch, budget)
}

// TokenSuspendedSQLForTest is the stops of a workspace's tokens, as (token,
// cause).
const TokenSuspendedSQLForTest = tokenSuspendedSQL

// APIPausedAtForTest is apiPausedAt.
var APIPausedAtForTest = apiPausedAt

package store

import (
	"context"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The gate on a closing account's numbers. From the moment a closing is
// recorded, nothing of the person's personal workspace is purged or logged
// out, not even a number they had deleted before, until an operator approved
// the closing and for as long as the platform goes on saying closed. Every
// purge asks it inside its own transactions, so no caller goes round it.

// openClosingSQL holds for a row cl of contract_closings that is neither
// cancelled nor forgotten.
const openClosingSQL = `cl.canceled_at IS NULL AND cl.forgotten_at IS NULL`

// closingAllowsSQL holds for a row cl of contract_closings that lets its
// numbers go: approved, at enforce with the generation settled
// (applyState.settled), the stored document of it says closed, the last
// answer is that document's and later than the closing, and the platform
// spoke for the account within FreshFor. A feed page renews the hour, never
// over an answer that disagrees. An unknown is a no.
var closingAllowsSQL = `(cl.approved_at IS NOT NULL AND EXISTS (SELECT 1 FROM contract_state s
		JOIN contract_accounts a ON a.sub = cl.sub AND a.generation = s.generation
		WHERE s.mode = '` + ContractEnforce + `' AND s.generation_confirmed AND s.apply_read_generation = s.generation
		  AND a.status = 'closed' AND a.answer_agrees AND a.answer_version = a.version AND a.answer_at > cl.seen_at
		  AND greatest(a.answer_at, ` + vouchedThroughSQL + `) > clock_timestamp() - ` + intervalSQL(FreshFor) + `))`

// closingOpenSQL holds for the workspace of the column workspace while the
// closing of its person is open.
func closingOpenSQL(workspace string) string {
	return `EXISTS (SELECT 1 FROM contract_closings cl WHERE cl.personal_workspace = ` + workspace + ` AND ` + openClosingSQL + `)`
}

// closingWaitsSQL is the gate: it holds for the workspace of the column
// workspace while an open closing does not let its numbers go.
func closingWaitsSQL(workspace string) string {
	return `EXISTS (SELECT 1 FROM contract_closings cl WHERE cl.personal_workspace = ` + workspace + ` AND ` + openClosingSQL + `
		AND NOT ` + closingAllowsSQL + `)`
}

// closingWaitsTx asks the gate of workspace tenant.
func closingWaitsTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID) (bool, error) {
	var waits bool
	err := tx.QueryRow(ctx, `SELECT `+closingWaitsSQL("$1"), tenant).Scan(&waits)
	return waits, err
}

// purgingSQL holds for a row d of devices whose purge began and goes on by
// itself: not what the end of a closing left at the hold date.
func purgingSQL(d string) string {
	return `(` + d + `.purge_started_at IS NOT NULL AND ` + d + `.purge_after <> ` + closingHoldSQL + `)`
}

// purgeShownSQL is the purge_after of a deleted number, a row d of devices,
// as anything outside the store is told it: 30 days after the deletion in
// place of the hold date.
func purgeShownSQL(d string) string {
	return `CASE WHEN ` + d + `.purge_after = ` + closingHoldSQL + ` THEN ` + d + `.deleted_at + interval '30 days' ELSE ` + d + `.purge_after END`
}

// intervalSQL is d as SQL reads it.
func intervalSQL(d time.Duration) string {
	return `interval '` + strconv.FormatInt(d.Milliseconds(), 10) + ` milliseconds'`
}

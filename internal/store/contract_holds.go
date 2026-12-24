package store

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The held removals (0057): a person whose removal would leave a number
// with nobody able to read it, a team with no owner, or that an unsettled
// document asked for, goes, and only their key envelopes and flags stay,
// sealed in contract_held_grants and contract_held_permissions until an
// operator releases the hold or the person is back. Beside datacheck, which
// counts them, this is the only file that names those two tables.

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

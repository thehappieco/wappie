package store

import (
	"context"

	"github.com/google/uuid"
)

// A closed account in release 1: the person is suspended, every team lets
// them go, and the closing is recorded. Their personal workspace, its
// numbers and the person stay.

// dropClosing deletes the closing's record of a document that is not
// closed, confirmed or not.
func (r *applyRun) dropClosing(ctx context.Context) error {
	if !r.writes() {
		return nil
	}
	_, err := r.tx.Exec(ctx, `DELETE FROM contract_closings WHERE sub = $1`, r.sub)
	return err
}

// closing records that the document says closed, once.
func (r *applyRun) closing(ctx context.Context) error {
	var seen bool
	if err := r.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM contract_closings WHERE sub = $1)`, r.sub).Scan(&seen); err != nil || seen {
		return err
	}
	r.out.add(ApplyAction{Kind: ApplyClosingSeen, User: r.user})
	if !r.writes() {
		return nil
	}
	var personal *uuid.UUID
	if r.personal != uuid.Nil {
		personal = &r.personal
	}
	_, err := r.tx.Exec(ctx, `INSERT INTO contract_closings (sub, user_id, personal_workspace) VALUES ($1, $2, $3)`, r.sub, r.user, personal)
	return err
}

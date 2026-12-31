package store

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The service accounts with no membership. Every way out of a workspace
// revokes the keys acting as one and deletes its key envelopes, so such an
// account should be inert; but the check of an API key does not ask whether
// the account it acts as is still a member. This sweep makes it sure from
// the data's side. The users rows stay: ended connections and keys name
// them.

// personSQL holds for a user (a column) who is a person: each has a
// personal workspace, and no service account does.
func personSQL(user string) string {
	return `EXISTS (SELECT 1 FROM tenants pw WHERE pw.personal_owner_id = ` + user + `)`
}

// orphanServiceSQL holds for a user (a column) of the workspace $1 who is no
// member there, is known as a service account, by a key acting as it, a
// connection or a service invitation it redeemed, and is no person, nor a
// platform token's identity, which is never a member and whose grants are
// its token's (dropTokenIdentitiesTx).
func orphanServiceSQL(user string) string {
	return `NOT EXISTS (SELECT 1 FROM workspace_memberships m WHERE m.tenant_id = $1 AND m.user_id = ` + user + `)
	AND NOT ` + personSQL(user) + `
	AND NOT EXISTS (SELECT 1 FROM users tu WHERE tu.id = ` + user + ` AND tu.token_identity)
	AND (EXISTS (SELECT 1 FROM api_keys ak WHERE ak.acts_as = ` + user + `)
	     OR EXISTS (SELECT 1 FROM mcp_connections c WHERE c.service_user_id = ` + user + `)
	     OR EXISTS (SELECT 1 FROM invites i WHERE i.claimed_by = ` + user + ` AND i.role = 'service'))`
}

// SweepOrphanServices revokes, at enforce, in each workspace the live API
// keys acting as a service account with no membership there, and deletes the
// key envelopes and empties the saved AI keys such an account still has. It
// never touches a person, nor an envelope of a number that no active person
// reads (humanStrandedTx): nothing destroys a last key by itself, so those
// stay and each sweep reports them, for an operator (HeldOrphanLastKey).
// One transaction per workspace, and only for one with something to do; a
// workspace that is busy, or that a number is moving out of, is reported as
// held for the next sweep. One workspace's failure does not stop the next;
// the first is returned, with what the others did.
func (c *Contract) SweepOrphanServices(ctx context.Context) (ApplyResult, error) {
	var out ApplyResult
	if s, err := c.State(ctx); err != nil {
		return out, err
	} else if !s.Enforcing() {
		return out, ErrApplyNeedsEnforce
	}
	var found []ApplyAction
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		var err error
		found, err = planOrphansTx(ctx, tx, newPlanSim())
		return err
	})
	if err != nil {
		return out, err
	}
	var failed error
	for _, f := range found {
		if f.Kind == ApplyHeld {
			out.add(f)
			continue
		}
		var did ApplyAction
		var left string
		err := c.applyTx(ctx, applyLockTimeout, true, func(ctx context.Context, tx pgx.Tx, _ applyState) error {
			did = ApplyAction{}
			if _, err := tx.Exec(ctx, lockWorkspacesSQL(`workspace_id = $1`), f.Workspace); err != nil {
				return err
			}
			var err error
			if left, err = lockTenantTx(ctx, tx, f.Workspace); err != nil || left != "" {
				return err
			}
			if did, err = orphansTx(ctx, tx, nil, f.Workspace); err != nil || did.Lost == (LossCounts{}) {
				return err
			}
			return workspacesChangedTx(ctx, tx, f.Workspace)
		})
		if errors.Is(err, ErrApplyBusy) {
			left = HeldWorkspaceBusy
		} else if errors.Is(err, ErrApplyNeedsEnforce) || err != nil && ctx.Err() != nil {
			return out, err
		} else if err != nil {
			if failed == nil {
				failed = err
			}
			continue
		}
		if left != "" {
			out.Held = left
			out.add(ApplyAction{Kind: ApplyHeld, Workspace: f.Workspace, Reason: left})
		} else if did.Lost != (LossCounts{}) {
			out.add(did)
		}
	}
	return out, failed
}

// planOrphansTx says what the sweep would do, one action for each workspace
// with something, in id order, and after it one for each account whose
// envelopes stay, after what sim's plan did. It locks and writes nothing.
func planOrphansTx(ctx context.Context, tx pgx.Tx, sim *planSim) ([]ApplyAction, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM tenants ORDER BY id`)
	if err != nil {
		return nil, err
	}
	workspaces, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, err
	}
	var out []ApplyAction
	for _, ws := range workspaces {
		a, err := orphansTx(ctx, tx, sim, ws)
		if err != nil {
			return nil, err
		}
		if a.Lost != (LossCounts{}) {
			out = append(out, a)
		}
		orphans, err := orphanHoldersTx(ctx, tx, sim, ws)
		if err != nil {
			return nil, err
		}
		for _, o := range orphans {
			if len(o.alone) > 0 {
				out = append(out, ApplyAction{Kind: ApplyHeld, Workspace: ws, User: o.user, Reason: HeldOrphanLastKey, Count: int64(len(o.alone))})
			}
		}
	}
	return out, nil
}

// orphanHolder is an orphan with key envelopes, and the numbers of them
// that no active person reads.
type orphanHolder struct {
	user  uuid.UUID
	alone []uuid.UUID
}

// orphanHoldersTx lists the workspace's, in id order. tx is scoped to it.
func orphanHoldersTx(ctx context.Context, tx pgx.Tx, sim *planSim, workspace uuid.UUID) ([]orphanHolder, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT o.user_id FROM device_key_grants o WHERE o.tenant_id = $1 AND `+orphanServiceSQL("o.user_id")+`
		ORDER BY o.user_id`, workspace)
	if err != nil {
		return nil, err
	}
	users, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, err
	}
	out := make([]orphanHolder, 0, len(users))
	for _, user := range users {
		alone, err := humanStrandedAfterTx(ctx, tx, sim, workspace, user)
		if err != nil {
			return nil, err
		}
		out = append(out, orphanHolder{user, alone})
	}
	return out, nil
}

// orphansTx is one workspace's sweep or, with sim, its plan: the keys that
// plan ended are not counted, and the service accounts it removed are
// orphans by then. An apply's caller holds the workspace's row.
func orphansTx(ctx context.Context, tx pgx.Tx, sim *planSim, workspace uuid.UUID) (ApplyAction, error) {
	out := ApplyAction{Kind: ApplyOrphanKeysRevoked, Workspace: workspace}
	apply, ended, stopped := sim == nil, []uuid.UUID{}, []uuid.UUID{}
	if !apply {
		ended, stopped = sortedIDs(sim.ended), sortedIDs(sim.stopped)
	}
	orphan := func(user string) string {
		return `o.id <> ALL ($2) AND (` + user + ` = ANY ($3) OR ` + orphanServiceSQL(user) + `)`
	}
	if err := scope(ctx, tx, workspace, uuid.Nil); err != nil {
		return out, err
	}
	for _, part := range []struct {
		n             *int64
		where, change string
	}{
		{&out.Lost.Keys, `api_keys o WHERE o.tenant_id = $1 AND o.revoked_at IS NULL AND (o.expires_at IS NULL OR o.expires_at > now())
			AND ` + orphan("o.acts_as"),
			`UPDATE api_keys SET revoked_at = now(), revoke_reason = 'orphan_service' WHERE id IN (SELECT o.id FROM `},
		{&out.Lost.Keychain, `ai_keychain o WHERE o.tenant_id = $1 AND o.deleted_at IS NULL AND ` + orphan("o.user_id"),
			`UPDATE ai_keychain SET envelope = '\x', deleted_at = now() WHERE id IN (SELECT o.id FROM `},
	} {
		if !apply {
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+part.where, workspace, ended, stopped).Scan(part.n); err != nil {
				return out, err
			}
			continue
		}
		tag, err := tx.Exec(ctx, part.change+part.where+`)`, workspace, ended, stopped)
		if err != nil {
			return out, err
		}
		*part.n = tag.RowsAffected()
	}
	orphans, err := orphanHoldersTx(ctx, tx, sim, workspace)
	if err != nil {
		return out, err
	}
	for _, o := range orphans {
		const theirs = `device_key_grants WHERE tenant_id = $1 AND user_id = $2 AND device_id <> ALL ($3)`
		if !apply {
			var n int64
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+theirs, workspace, o.user, o.alone).Scan(&n); err != nil {
				return out, err
			}
			out.Lost.Grants += n
			continue
		}
		tag, err := tx.Exec(ctx, `DELETE FROM `+theirs, workspace, o.user, o.alone)
		if err != nil {
			return out, err
		}
		out.Lost.Grants += tag.RowsAffected()
	}
	return out, nil
}

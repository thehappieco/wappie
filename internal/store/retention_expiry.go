package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/pg"
)

// ExpireAPIKeys revokes every live key whose deadline has passed and reports
// how many.
//
// The lookup already refuses such a key; this records the fact, so the key
// list shows it revoked at the moment it expired rather than looking live
// with a date in the past. Keys without a deadline are not touched.
func ExpireAPIKeys(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	tag, err := pool.Exec(ctx, `
		UPDATE api_keys SET revoked_at = expires_at
		 WHERE expires_at < now() AND revoked_at IS NULL`)
	if err != nil {
		return 0, fmt.Errorf("store: expire api keys: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ExpireMCPConnections settles the connections whose time is up and reports
// how many it touched.
//
// A pending connection older than pendingTTL is a consent whose handshake
// never completed: the reader has forgotten the request by now, so the row is
// revoked (pending_expired). A live connection past its deadline is marked
// expired. Either way the connection ends through the one helper, one row at
// a time in its own workspace's transaction: its key goes with it and, for
// content, its service account's grants, permissions and membership, which
// force row-level security and could not be reached from here otherwise.
func ExpireMCPConnections(ctx context.Context, pool *pgxpool.Pool, pendingTTL time.Duration) (int64, error) {
	// The ledger carries no policy, so the candidates are found across
	// every workspace in one read.
	rows, err := pool.Query(ctx, `
		SELECT id::text, tenant_id, status = 'pending' AND created_at < $1 FROM mcp_connections
		 WHERE (status = 'pending' AND created_at < $1)
		    OR (status IN ('active','reseal') AND expires_at <= now())
		 ORDER BY id`, time.Now().Add(-pendingTTL))
	if err != nil {
		return 0, fmt.Errorf("store: expire mcp connections: %w", err)
	}
	type candidate struct {
		id     string
		tenant uuid.UUID
		stale  bool
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.id, &c.tenant, &c.stale); err != nil {
			rows.Close()
			return 0, fmt.Errorf("store: expire mcp connections: %w", err)
		}
		candidates = append(candidates, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("store: expire mcp connections: %w", err)
	}
	m := NewMCPConnections(pool)
	var n int64
	var errs []error
	for _, c := range candidates {
		status, reason := statusExpired, ReasonExpired
		if c.stale {
			status, reason = statusRevoked, ReasonPendingExpired
		}
		// One row failing must not keep the rest alive.
		if err := m.endInTenant(ctx, c.tenant, c.id, status, reason, false); err != nil {
			errs = append(errs, err)
			continue
		}
		n++
	}
	if err := errors.Join(errs...); err != nil {
		return n, fmt.Errorf("store: expire mcp connections: %w", err)
	}
	return n, nil
}

// ExpireServiceAccounts removes the connection service accounts whose
// deadline has passed and that no live connection names: a content consent
// abandoned between registering the account and recording the connection.
// Each goes through removeServiceAccountTx in its workspace's transaction,
// with its keys, grants, permissions and membership. It reports how many.
//
// A provisional account can only come from a provisional invitation, and a
// connection's from a content or AI row, so those name every workspace that
// can hold one; memberships force row-level security and are read per workspace.
func ExpireServiceAccounts(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	rows, err := pool.Query(ctx, `
		SELECT tenant_id FROM invites WHERE provisional
		UNION SELECT tenant_id FROM mcp_connections WHERE kind IN ('content', 'ai')`)
	if err != nil {
		return 0, fmt.Errorf("store: expire service accounts: %w", err)
	}
	var tenants []uuid.UUID
	for rows.Next() {
		var tenant uuid.UUID
		if err := rows.Scan(&tenant); err != nil {
			rows.Close()
			return 0, fmt.Errorf("store: expire service accounts: %w", err)
		}
		tenants = append(tenants, tenant)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("store: expire service accounts: %w", err)
	}
	var n int64
	var errs []error
	for _, tenant := range tenants {
		removed := 0
		err := pg.InTenantTx(ctx, pool, tenant.String(), func(tx pgx.Tx) error {
			if err := lockWorkspaceAccess(ctx, tx, tenant); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `SELECT m.user_id FROM workspace_memberships m
				WHERE m.tenant_id=$1 AND m.role='service' AND m.expires_at IS NOT NULL AND m.expires_at <= now()
				  AND NOT EXISTS(SELECT 1 FROM mcp_connections c
				                  WHERE c.service_user_id=m.user_id AND c.status IN ('pending','active','reseal'))
				ORDER BY m.user_id`, tenant)
			if err != nil {
				return err
			}
			var services []uuid.UUID
			for rows.Next() {
				var service uuid.UUID
				if err := rows.Scan(&service); err != nil {
					rows.Close()
					return err
				}
				services = append(services, service)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			for _, service := range services {
				if err := removeServiceAccountTx(ctx, tx, tenant, service); err != nil {
					return err
				}
			}
			removed = len(services)
			return nil
		})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		n += int64(removed)
	}
	if err := errors.Join(errs...); err != nil {
		return n, fmt.Errorf("store: expire service accounts: %w", err)
	}
	return n, nil
}

// keptLegacyAccountsSQL is every old local MCP token of workspace $1 that
// is revoked (legacyTokenSQL, $2 its prefix) and whose standing account is
// still a service member there: an account mcp.legacy_token_revoke kept
// (P8), or one Wappie's own key revoke left behind, which nobody can use
// any more and which sole_key_holders still counts as a backup.
const keptLegacyAccountsSQL = `SELECT k.id, k.acts_as FROM api_keys k
	WHERE k.tenant_id = $1 AND k.revoked_at IS NOT NULL AND k.acts_as IS NOT NULL AND ` + legacyTokenSQL + `
	  AND EXISTS (SELECT 1 FROM workspace_memberships m WHERE m.tenant_id = k.tenant_id AND m.user_id = k.acts_as AND m.role = 'service')
	ORDER BY k.acts_as, k.id`

// keptLegacy is one revoked old token and the standing account it acts as.
type keptLegacy struct{ key, account uuid.UUID }

// keptLegacyAccountsTx lists keptLegacyAccountsSQL's accounts, once each
// (with the first of their keys), and locks their keys when lock: the
// caller holds the tenants row first, as the act does.
func keptLegacyAccountsTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID, lock bool) ([]keptLegacy, error) {
	query := keptLegacyAccountsSQL
	if lock {
		query += ` FOR UPDATE OF k`
	}
	rows, err := tx.Query(ctx, query, tenant, LegacyTokenPrefix)
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (keptLegacy, error) {
		var k keptLegacy
		err := row.Scan(&k.key, &k.account)
		return k, err
	})
	if err != nil {
		return nil, err
	}
	out := make([]keptLegacy, 0, len(all))
	for _, k := range all {
		if len(out) == 0 || out[len(out)-1].account != k.account {
			out = append(out, k)
		}
	}
	return out, nil
}

// RemoveKeptLegacyAccounts is the janitor's half of the platform's P8
// (its second amendment): the standing account of an old local MCP token
// that was revoked goes as soon as removeLegacyAccountTx lets it (no other
// live key acts as it, no connection holds it, it is no number's last key
// holder, and a person holds the key on every number it holds one of at an
// epoch not retired), with no command: once its key is revoked it leaves
// the mcp section's legacy_tokens, so the console can never ask again, and
// until it goes sole_key_holders counts it as a backup that nobody can
// use. Each workspace with such a key is looked at in its own tenant
// transaction: only when one is there, under the act's lock order (the
// tenants row FOR UPDATE, then the keys), and looked at again under it.
// The triggers make the snapshot and the mcp section due. It reports how
// many accounts went.
func RemoveKeptLegacyAccounts(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	// api_keys carries no policy, so one read finds every workspace with a
	// revoked old token; the rest of the rule is read per workspace.
	rows, err := pool.Query(ctx, `SELECT DISTINCT tenant_id FROM api_keys
		WHERE revoked_at IS NOT NULL AND acts_as IS NOT NULL AND starts_with(name, $1::text) AND scope = 'read'
		  AND devices_restricted AND expires_at IS NULL
		ORDER BY tenant_id`, LegacyTokenPrefix)
	if err != nil {
		return 0, fmt.Errorf("store: remove kept legacy accounts: %w", err)
	}
	tenants, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return 0, fmt.Errorf("store: remove kept legacy accounts: %w", err)
	}
	var n int64
	var errs []error
	for _, tenant := range tenants {
		var removed int
		err := pg.InTenantTx(ctx, pool, tenant.String(), func(tx pgx.Tx) error {
			removed = 0
			kept, err := keptLegacyAccountsTx(ctx, tx, tenant, false)
			if err != nil || len(kept) == 0 {
				return err
			}
			switch err := lockWorkspaceAccess(ctx, tx, tenant); {
			case errors.Is(err, pgx.ErrNoRows):
				return nil
			case err != nil:
				return err
			}
			if kept, err = keptLegacyAccountsTx(ctx, tx, tenant, true); err != nil {
				return err
			}
			for _, k := range kept {
				gone, err := removeLegacyAccountTx(ctx, tx, tenant, k.key, k.account)
				if err != nil {
					return err
				}
				if gone {
					removed++
				}
			}
			return nil
		})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		n += int64(removed)
	}
	if err := errors.Join(errs...); err != nil {
		return n, fmt.Errorf("store: remove kept legacy accounts: %w", err)
	}
	return n, nil
}

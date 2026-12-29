package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"whatserver2/internal/obs"
)

// A standing service account that a recovery stopped, and that holds a key
// no active person holds, is kept: a member with its key envelopes and Read
// alone, no API key and no way to get one (0057's api_keys_kept_service).
// The snapshot counts it as a backup without a sub, which it is. Nothing
// removes it by itself: a row that says a person has the key again proves
// nothing. An operator ends it (EndKeptService), after a person opened an
// old message.

var (
	// ErrServiceKept refuses a new API key or a new number to a kept
	// service account, and every act of the console that would change it or
	// take its keys.
	ErrServiceKept = errors.New("store: this service account is kept only for its keys")
	// ErrServiceStillNeeded refuses to end a kept service account while a
	// number and epoch it holds has no active person with the key and Read.
	ErrServiceStillNeeded = errors.New("store: no person holds every key this service account keeps")
)

// serviceKept makes 0057's refusal of an API key acting as a kept service
// account ErrServiceKept.
func serviceKept(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "WS004" {
		return ErrServiceKept
	}
	return err
}

// keptServiceTx reports whether user is a kept service account of tenant.
func keptServiceTx(ctx context.Context, tx pgx.Tx, tenant, user uuid.UUID) (bool, error) {
	var kept bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM contract_kept_services WHERE tenant_id = $1 AND user_id = $2)`, tenant, user).Scan(&kept)
	return kept, err
}

// refuseKeptTx is ErrServiceKept for a kept service account, before a
// console's act that would change its access: another holder's row does not
// prove that they have the key, so an operator ends it (EndKeptService).
// Only a service account is asked for. The caller holds the workspace's row.
func refuseKeptTx(ctx context.Context, tx pgx.Tx, tenant, user uuid.UUID) error {
	var service bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2 AND role = 'service')`, tenant, user).Scan(&service); err != nil || !service {
		return err
	}
	kept, err := keptServiceTx(ctx, tx, tenant, user)
	if err == nil && kept {
		return ErrServiceKept
	}
	return err
}

// revokeServiceKeysTx revokes every key acting as a service account as the
// contract's, one that expired too: its time could be moved.
func revokeServiceKeysTx(ctx context.Context, tx pgx.Tx, tenant, service uuid.UUID) error {
	_, err := tx.Exec(ctx, `UPDATE api_keys SET revoked_at = now(), revoke_reason = 'contract'
		WHERE tenant_id = $1 AND acts_as = $2 AND revoked_at IS NULL`, tenant, service)
	return err
}

// keepServiceTx keeps service only for its keys, after sub's recovery: its
// API keys are revoked, it has Read and nothing else on each number it
// holds a key of, and its row says so. The caller holds app.tenant_id =
// tenant and the workspace's row.
func keepServiceTx(ctx context.Context, tx pgx.Tx, tenant, service, sub uuid.UUID) error {
	if err := revokeServiceKeysTx(ctx, tx, tenant, service); err != nil {
		return err
	}
	numbers, err := numbersHeldTx(ctx, tx, tenant, service)
	if err != nil {
		return err
	}
	// A deleted number's flags too.
	err = withQuarantine(ctx, tx, func() error {
		for _, device := range numbers {
			if _, err := setDevicePermissionTx(ctx, tx, tenant, DevicePermission{UserID: service, DeviceID: device, Read: true}, false); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO contract_kept_services (tenant_id, user_id, sub) VALUES ($1, $2, $3)`, tenant, service, sub)
	return err
}

// numbersHeldTx lists the numbers account holds a key of, in id order.
func numbersHeldTx(ctx context.Context, tx pgx.Tx, tenant, account uuid.UUID) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT device_id FROM device_key_grants WHERE tenant_id = $1 AND user_id = $2 ORDER BY device_id`, tenant, account)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// removeStandingServiceTx removes a standing service account with its
// history row, which names it where it is still written about. The caller
// holds app.tenant_id = tenant and the workspace's row, and knows that each
// key it holds has a person.
func removeStandingServiceTx(ctx context.Context, tx pgx.Tx, tenant, service uuid.UUID) error {
	if _, err := tx.Exec(ctx, `INSERT INTO workspace_member_history (tenant_id, user_id, email)
		SELECT $1, id, email FROM users WHERE id = $2
		ON CONFLICT (tenant_id, user_id) DO UPDATE SET email = excluded.email, removed_at = now()`, tenant, service); err != nil {
		return err
	}
	return removeServiceAccountTx(ctx, tx, tenant, service)
}

// KeptService is one service account kept only for its keys.
type KeptService struct {
	Workspace, User uuid.UUID
	// Sub is the person whose recovery stopped it, Nil once they are
	// forgotten.
	Sub    uuid.UUID
	KeptAt time.Time
	// Numbers are those it holds a key of.
	Numbers []uuid.UUID
	// CanEnd: by the rows, an active person holds every key it holds.
	CanEnd bool
}

// KeptServices lists the kept service accounts, the oldest first.
func (c *Contract) KeptServices(ctx context.Context) ([]KeptService, error) {
	var out []KeptService
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT tenant_id, user_id, sub, kept_at FROM contract_kept_services ORDER BY kept_at, tenant_id, user_id`)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (KeptService, error) {
			var k KeptService
			err := row.Scan(&k.Workspace, &k.User, &k.Sub, &k.KeptAt)
			return k, err
		})
		if err != nil {
			return err
		}
		for i := range out {
			k := &out[i]
			if err := scope(ctx, tx, k.Workspace, uuid.Nil); err != nil {
				return err
			}
			if k.Numbers, err = numbersHeldTx(ctx, tx, k.Workspace, k.User); err != nil {
				return err
			}
			if k.CanEnd, err = everyGrantKeepsAHumanHolderTx(ctx, tx, k.Workspace, k.User); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: the kept service accounts: %w", err)
	}
	return out, nil
}

// EndKeptService removes a kept service account and its key envelopes for
// good, in any mode, for the operator by, who first had a person open an old
// message of each number: the server cannot tell a key envelope that opens
// from one that does not. ErrNotFound for an account that is not kept;
// ErrServiceStillNeeded while an active person has not every key it keeps.
func (c *Contract) EndKeptService(ctx context.Context, workspace, user uuid.UUID, by string) error {
	err := c.applyTx(ctx, operatorLockTimeout, false, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		if _, err := tx.Exec(ctx, lockWorkspacesSQL(`workspace_id = $1`), workspace); err != nil {
			return err
		}
		if err := scope(ctx, tx, workspace, uuid.Nil); err != nil {
			return err
		}
		if err := lockWorkspaceAccess(ctx, tx, workspace); err != nil {
			return err
		}
		if kept, err := keptServiceTx(ctx, tx, workspace, user); err != nil {
			return err
		} else if !kept {
			return ErrNotFound
		}
		if backed, err := everyGrantKeepsAHumanHolderTx(ctx, tx, workspace, user); err != nil {
			return err
		} else if !backed {
			return ErrServiceStillNeeded
		}
		if err := removeStandingServiceTx(ctx, tx, workspace, user); err != nil {
			return err
		}
		if err := workspacesChangedTx(ctx, tx, workspace); err != nil {
			return err
		}
		return recordOperatorActTx(ctx, tx, operatorAct{operator: by, act: "service_end", mode: st.mode, user: &user, workspace: &workspace})
	})
	if err == nil {
		obs.LoggerFrom(ctx).Info("contract kept service: ended", "workspace", workspace, "user", user)
	}
	return err
}

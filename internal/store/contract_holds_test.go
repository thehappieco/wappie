package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/store"
)

// hold writes an open hold of a removal of user from tenant, with nothing
// sealed yet. Nothing in Wappie writes one yet.
func hold(ctx context.Context, tx pgx.Tx, tenant, user uuid.UUID) (uuid.UUID, error) {
	id := uuid.New()
	_, err := tx.Exec(ctx, `INSERT INTO contract_holds (id, workspace_id, user_id, sub, role, opened_by, operator, strands)
		VALUES ($1, $2, $3, gen_random_uuid(), 'member', 'operator', 'op', 1)`, id, tenant, user)
	return id, err
}

// TestMoveRefusedWithHeldKeys: a number an open hold keeps keys or flags of
// does not move, by the preview and by the move, with the one reason and
// nobody named; the Team's other numbers do, and so does this one once the
// hold ended. Deleted, it is not found, whatever the hold still names.
func TestMoveRefusedWithHeldKeys(t *testing.T) {
	const grant = `INSERT INTO contract_held_grants (hold_id, tenant_id, device_id, epoch, sealed_dsk, created_at)
		VALUES ($1, $2, $3, 1, 'sealed', now())`
	const flags = `INSERT INTO contract_held_permissions (hold_id, tenant_id, device_id, can_read, can_send, can_manage)
		VALUES ($1, $2, $3, true, false, false)`
	for _, c := range []struct{ name, sealed string }{{"a held key", grant}, {"held flags alone", flags}} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			w := newTransferWorld(t)
			gone := w.member(t, "member")
			var name string
			var id uuid.UUID
			inTenantTx(ctx, t, w.pool, w.tenant, func(tx pgx.Tx) error {
				if err := tx.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, gone).Scan(&name); err != nil {
					return err
				}
				var err error
				id, err = hold(ctx, tx, w.tenant, gone)
				return err
			})
			// The person is out while the hold is open, as a removal leaves it.
			w.inTenantSQL(t, `DELETE FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, w.tenant, gone)
			if p := w.preview(t); !p.Eligible {
				t.Fatalf("a hold that names no number: %+v", p)
			}
			w.inTenantSQL(t, c.sealed, id, w.tenant, w.device)

			p := w.preview(t)
			if p.Eligible || p.ReasonCode != store.ReasonNumberHeld || p.Reason != "Uma remoção deste Team espera confirmação." ||
				len(p.Others) != 0 || strings.Contains(p.Reason, name) {
				t.Fatalf("the preview: %+v", p)
			}
			var denied *store.TransferDenied
			if _, err := w.move(t); !errors.As(err, &denied) || denied.Code != store.ReasonNumberHeld || len(denied.Others) != 0 {
				t.Fatalf("the move: %v", err)
			}
			if n := w.countIn(t, w.tenant, `SELECT count(*) FROM devices WHERE id = $1`, w.device); n != 1 {
				t.Fatal("a refused move took the number")
			}
			if _, err := w.devices.PreviewPersonalTransfer(ctx, w.tenant, w.owner, uuid.New()); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("a number that is not here: %v", err)
			}

			w.inTenantSQL(t, `UPDATE contract_holds SET closed_at = now(), closed_as = 'returned' WHERE id = $1`, id)
			if p := w.preview(t); !p.Eligible {
				t.Fatalf("after the hold ended: %+v", p)
			}

			w.inTenantSQL(t, `UPDATE contract_holds SET closed_at = NULL, closed_as = NULL WHERE id = $1`, id)
			if _, err := w.devices.Quarantine(ctx, w.tenant, w.owner, w.device, nil); err != nil {
				t.Fatal(err)
			}
			if p, err := w.devices.PreviewPersonalTransfer(ctx, w.tenant, w.owner, w.device); !errors.Is(err, store.ErrNotFound) || p.ReasonCode != "" {
				t.Fatalf("a deleted number the hold names: %+v %v", p, err)
			}
		})
	}

	t.Run("another number's hold", func(t *testing.T) {
		ctx := context.Background()
		w := newTransferWorld(t)
		gone := w.member(t, "member")
		var other uuid.UUID
		w.inTenantSQL(t, `DELETE FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, w.tenant, gone)
		inTenantTx(ctx, t, w.pool, w.tenant, func(tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, `INSERT INTO devices (tenant_id, label) VALUES ($1, 'Outro') RETURNING id`, w.tenant).Scan(&other); err != nil {
				return err
			}
			id, err := hold(ctx, tx, w.tenant, gone)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, flags, id, w.tenant, other)
			return err
		})
		if _, err := w.move(t); err != nil {
			t.Fatalf("the move: %v", err)
		}
	})
}

package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/pg"
)

// An owner's purge now (decision 0045's conditions; the console's
// purge-number act, acts-pilot): a deleted number whose recovery is still
// open is made due at once, and the janitor's next pass purges it with
// PurgeDevice, in its own order and budget, and writes the purged event as
// for any other. Nothing is deleted here: the purge is long and deletes
// objects, so it never runs in a person's request. "Now" is therefore
// "within about an hour": the hourly pass, at most five numbers of a
// workspace each, a number held by a client or a logout left for the next
// one, and none while WS_DELETED_NUMBER_PURGE=hold.
//
// The date only ever moves earlier (least), never later, as the operator's
// --now moves it, and so closes the recovery at once: a recovery is
// refused from purge_after on (Recover). The write fires 0051's and 0052's
// devices triggers, so the snapshot and the numbers section are sent again
// with recovery_open false.

// ErrNotDeleted is a purge now of a number that is not deleted: a live one,
// or a registration that never linked.
var ErrNotDeleted = errors.New("store: this number is not deleted")

// ErrDeletedChanged is a purge now of a deleted number that is no longer what
// the request saw (DeletedSeen).
var ErrDeletedChanged = errors.New("store: this deleted number changed since it was seen")

// DeletedSeen is the state of a deleted number an owner confirmed its purge
// on, as ListDeleted gave it: which deletion, and whether it could still be
// recovered.
type DeletedSeen struct {
	DeletedAt   time.Time
	Recoverable bool
}

// PurgedNow is what PurgeNow did, or found.
type PurgedNow struct {
	DeletedAt, PurgeAfter time.Time
	// Already is a number whose purge was already due, is under way, or
	// has ended: nothing was written, and the answer is the same as for
	// the first call (a retry, or a link drawn before the number fell due).
	Already bool
}

// PurgeNow makes an excluded number due now, for an owner only, in one
// transaction: the live owner check, which locks the workspace's row
// first, as the deletion, the recovery and every purge transaction do (so
// it serializes with them); the number's row, with deleted numbers
// visible; then its purge_after brought to now, and the until of its
// number_deleted and number_stranded notices with it, which say its purge
// date. Anyone but an active owner of an active workspace gets
// ErrOwnerOnly; a number this workspace does not have, another
// workspace's included, ErrNotFound; a live one ErrNotDeleted; one of an
// account whose closing is open ErrClosingWaits. One the end of a closing
// left half purged is made due like any other, and so goes on. A number
// already purged here, its row gone but its purged event kept (the label
// scrubbed; the event housekeeping keeps it at least 30 days), is Already
// with that event's dates: the last step of the same purge, done.
//
// With seen, one that is another deletion by now, or that can be recovered
// and could not, or the other way round, is ErrDeletedChanged. It guards the
// write only: a number that is Already gets that answer, so a retry whose
// first call went through is done, never changed.
func (d *Devices) PurgeNow(ctx context.Context, tenant, actor, device uuid.UUID, seen *DeletedSeen) (PurgedNow, error) {
	var out PurgedNow
	err := pg.InTenantTx(ctx, d.pool, tenant.String(), func(tx pgx.Tx) error {
		if err := requireOwnerTx(ctx, tx, tenant, actor); err != nil {
			return err
		}
		return withQuarantine(ctx, tx, func() error {
			var deletedAt, purgeAfter *time.Time
			var due, closing, started bool
			err := tx.QueryRow(ctx, `SELECT deleted_at, `+purgeShownSQL("devices")+`,
				coalesce(`+purgingSQL("devices")+` OR purge_after <= clock_timestamp(), false), `+closingOpenSQL("devices.tenant_id")+`,
				purge_started_at IS NOT NULL
				FROM devices WHERE id = $1 FOR UPDATE`, device).Scan(&deletedAt, &purgeAfter, &due, &closing, &started)
			if errors.Is(err, pgx.ErrNoRows) {
				return purgedAlreadyTx(ctx, tx, tenant, device, &out)
			}
			if err != nil {
				return err
			}
			if deletedAt == nil || purgeAfter == nil {
				return ErrNotDeleted
			}
			if closing {
				return ErrClosingWaits
			}
			out.DeletedAt, out.PurgeAfter = *deletedAt, *purgeAfter
			if due {
				out.Already = true
				return nil
			}
			// Not due and in no closing, it can be recovered unless its purge
			// began (ListDeleted's Recoverable).
			if seen != nil && (!seen.DeletedAt.Equal(*deletedAt) || seen.Recoverable == started) {
				return ErrDeletedChanged
			}
			if err := tx.QueryRow(ctx, `UPDATE devices SET purge_after = least(purge_after, clock_timestamp()),
				wa_leftover = CASE WHEN purge_after = `+closingHoldSQL+` THEN `+logoutFirstSQL+` ELSE wa_leftover END
				WHERE id = $1 AND deleted_at IS NOT NULL RETURNING purge_after`, device).Scan(&out.PurgeAfter); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE device_notices SET until = least(until, $2)
				WHERE device_id = $1 AND kind IN ('`+NoticeNumberDeleted+`', '`+NoticeNumberStranded+`') AND until IS NOT NULL`,
				device, out.PurgeAfter)
			return err
		})
	})
	return out, err
}

// purgedAlreadyTx answers a purge now of a number whose row is gone: the
// latest purged event of device in tenant, with its deleted_at and
// purge_after, is Already; none is ErrNotFound (an id this workspace never
// purged, another workspace's included).
func purgedAlreadyTx(ctx context.Context, tx pgx.Tx, tenant, device uuid.UUID, out *PurgedNow) error {
	err := tx.QueryRow(ctx, `SELECT deleted_at, purge_after FROM item_events
		WHERE tenant_id = $1 AND item_id = $2 AND type = '`+eventPurged+`'
		ORDER BY seq DESC LIMIT 1`, tenant, device).Scan(&out.DeletedAt, &out.PurgeAfter)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	out.Already = true
	return nil
}

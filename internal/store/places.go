package store

import (
	"context"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The places of a workspace's plan (workspace_capacity.max_devices; no row or
// NULL is no limit). Every live number takes one, a waiting one included, so
// nobody links a new number into a place that is waited for. A deleted number
// takes none. An owner's recovery is never refused for want of a place: the
// number comes back paused with PauseForNoPlace, and waits. Whether there is a
// place for it now is asked each time and stored nowhere.

// A waiting number's place, as the wire's place says it. Any other number
// has "".
const (
	// PlaceWaiting is a number with no place for it now: it is not resumed
	// and not linked again.
	PlaceWaiting = "waiting"
	// PlaceFree is a number still paused for want of a place, with one for
	// it now: a person's resume or relink takes it.
	PlaceFree = "free"
)

// placesSQL is each waiting number of $1, and whether there is a place for it
// now: the numbers in use, less itself and every waiting number after it, are
// under the limit. So the numbers that do not wait go before every waiting
// one, and of those the earliest placed_at goes first.
const placesSQL = `SELECT d.id, c.max_devices IS NULL OR c.max_devices > (SELECT workspace_device_usage($1))
	    - row_number() OVER (ORDER BY coalesce(d.placed_at, d.created_at) DESC, d.id DESC)
	  FROM devices d LEFT JOIN workspace_capacity c ON c.tenant_id = d.tenant_id
	 WHERE d.tenant_id = $1 AND d.pause_cause = '` + PauseForNoPlace + `'`

// placesTx is PlaceWaiting or PlaceFree for each waiting number of tenant, in
// tx scoped to it. Deleted numbers must be hidden: inside withQuarantine they
// would count. An act that gives a place asks it with the workspace's row
// locked, as every act that takes one locks it.
func placesTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID) (map[uuid.UUID]string, error) {
	rows, err := tx.Query(ctx, placesSQL, tenant)
	if err != nil {
		return nil, err
	}
	out := map[uuid.UUID]string{}
	err = forEachRow(rows, func(row pgx.Rows) error {
		var id uuid.UUID
		var free bool
		if err := row.Scan(&id, &free); err != nil {
			return err
		}
		out[id] = PlaceWaiting
		if free {
			out[id] = PlaceFree
		}
		return nil
	})
	return out, err
}

// fillPlacesTx sets the Place of the waiting ones among devices, all of
// tenant. With none it asks nothing.
func fillPlacesTx(ctx context.Context, tx pgx.Tx, tenant string, devices []Device) error {
	if !slices.ContainsFunc(devices, func(d Device) bool { return d.PauseCause == PauseForNoPlace }) {
		return nil
	}
	id, err := uuid.Parse(tenant)
	if err != nil {
		return err
	}
	places, err := placesTx(ctx, tx, id)
	if err != nil {
		return err
	}
	for i, d := range devices {
		if d.PauseCause != PauseForNoPlace {
			continue
		}
		device, err := uuid.Parse(d.ID)
		if err != nil {
			return err
		}
		devices[i].Place = places[device]
	}
	return nil
}

// noPlaceTx reports whether a pause with cause may not be lifted for want of a
// place. The caller holds the workspace's row, then the number's, and read
// cause from it.
func noPlaceTx(ctx context.Context, tx pgx.Tx, tenant, device uuid.UUID, cause string) (bool, error) {
	if cause != PauseForNoPlace {
		return false, nil
	}
	places, err := placesTx(ctx, tx, tenant)
	return places[device] != PlaceFree, err
}

// nextPlaceTx is what the next number to come back finds: PlaceWaiting with
// the workspace at its capacity or over it, else "". used and capacity are
// what it counted, capacity nil for no limit. Deleted numbers must be hidden,
// as for placesTx.
func nextPlaceTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID) (place string, used int64, capacity *int64, err error) {
	err = tx.QueryRow(ctx, `SELECT (SELECT max_devices FROM workspace_capacity WHERE tenant_id = $1), workspace_device_usage($1)`,
		tenant).Scan(&capacity, &used)
	if err == nil && capacity != nil && used >= *capacity {
		place = PlaceWaiting
	}
	return place, used, capacity, err
}

// Package store is the Postgres implementation of the persistence interfaces
// declared by the domain packages.
//
// The direction of the dependency matters: this package imports internal/wa to
// get its types, and internal/wa never imports this one. That is what lets the
// device supervisor be tested against a fake with no database at all, and it is
// wired together in cmd/whatserverd rather than by either side reaching for the
// other.
package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/obs"
	"whatserver2/internal/pg"
	"whatserver2/internal/wa"
)

// Devices persists device rows.
type Devices struct{ pool *pgxpool.Pool }

// NewDevices returns a device store backed by pool.
func NewDevices(pool *pgxpool.Pool) *Devices { return &Devices{pool: pool} }

var _ wa.Store = (*Devices)(nil)

// ErrNotFound is returned when a device row does not exist for this tenant.
// Note that row-level security makes "belongs to another tenant" and "does not
// exist" indistinguishable here, which is the intended behaviour.
var ErrNotFound = errors.New("store: device not found")

// Device is a row from the devices table.
type Device struct {
	ID              string
	TenantID        string
	ArchiveTenantID string
	Identity        wa.Identity
	Label           string
	Status          wa.Status
	StatusReason    string
	ReceiptMode     wa.ReceiptMode
	Paused          bool
	// PauseCause is why a paused number is paused (PauseByPerson,
	// PauseForMove, PauseForDeletion, PauseForNoReader or
	// PauseForNoPlace), and empty for a live one.
	PauseCause string
	// Place is whether there is a place in the plan now for a number paused
	// for want of one (PlaceWaiting or PlaceFree), and empty for any other.
	// Resolve, Get and List read it.
	Place     string
	CreatedAt time.Time
	// LastConnectedAt is when this device last reached "online", not when it
	// went offline. Zero for a device that has never connected.
	LastConnectedAt time.Time
	// Epoch is the archive key generation this device seals under. Zero means
	// no key, which is fatal to ingest on purpose.
	Epoch int
}

// SetReceiptMode records what a device tells the other side.
//
// Persisted so the choice survives a restart: the mode is applied on connect,
// and a device that came back in the loud posture because nobody wrote the
// switch down would be a surprising way to stop being invisible.
func (d *Devices) SetReceiptMode(ctx context.Context, tenantID, deviceID string,
	mode wa.ReceiptMode) error {
	return pg.InTenantTx(ctx, d.pool, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE devices SET receipt_mode = $3 WHERE id = $1 AND tenant_id = $2`,
			deviceID, tenantID, string(mode))
		if err != nil {
			return fmt.Errorf("store: set receipt mode: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (d *Devices) SetStatus(ctx context.Context, tenantID, deviceID string, status wa.Status, reason string) error {
	return pg.InTenantTx(ctx, d.pool, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE devices
			   SET status = $2, status_reason = $3,
			       last_connected_at = CASE WHEN $2 = 'online' THEN now() ELSE last_connected_at END
			 WHERE id = $1`, deviceID, string(status), reason)
		if err != nil {
			return fmt.Errorf("store: set device status: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%w: %s", ErrNotFound, deviceID)
		}
		return nil
	})
}

// SetIdentity records the LID and phone number learned from pairing.
//
// Each half is written only when present, using COALESCE so a later event that
// carries just one identifier cannot blank out the other. That mirrors the
// merge rule in wa.Identity and matters because LID may arrive without a phone
// number and, for some accounts, a phone number never arrives at all.
//
// A half learned after the number was linked (a LID seen after pairing, or
// a phone number learned later: spec 15.12) records item.identity_updated
// in the same transaction, inside a savepoint: a failed insert is logged
// with ids only and recorded for contract status, and the identity's write
// still commits (the daily catch-up then covers the number). A write that
// may learn a half takes the workspace's row first, as every writer of
// item_events does.
func (d *Devices) SetIdentity(ctx context.Context, tenantID, deviceID string, id wa.Identity) error {
	pn, lid := identityArgs(id)
	tenant, err := uuid.Parse(tenantID)
	if err != nil {
		return fmt.Errorf("store: set device identity: %w", err)
	}
	failed := false
	err = pg.InTenantTx(ctx, d.pool, tenantID, func(tx pgx.Tx) error {
		failed = false
		var may bool
		err := tx.QueryRow(ctx, `SELECT ($2::text IS NOT NULL AND lid IS NULL) OR ($3::text IS NOT NULL AND pn IS NULL)
			FROM devices WHERE id = $1`, deviceID, lid, pn).Scan(&may)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: %s", ErrNotFound, deviceID)
		}
		if err != nil {
			return fmt.Errorf("store: set device identity: %w", err)
		}
		if may {
			if _, err := lockWorkspaceTx(ctx, tx, tenant); err != nil {
				return err
			}
		}
		var learned, placed bool
		var device uuid.UUID
		err = tx.QueryRow(ctx, `
			UPDATE devices
			   SET lid       = COALESCE($2, lid),
			       pn        = COALESCE($3, pn),
			       push_name = CASE WHEN $4 <> '' THEN $4 ELSE push_name END
			 WHERE id = $1
			RETURNING (old.lid IS NULL AND new.lid IS NOT NULL) OR (old.pn IS NULL AND new.pn IS NOT NULL),
			          new.placed_at IS NOT NULL, new.id`, deviceID, lid, pn, id.PushName).Scan(&learned, &placed, &device)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: %s", ErrNotFound, deviceID)
		}
		if err != nil {
			return fmt.Errorf("store: set device identity: %w", err)
		}
		if !learned {
			return nil
		}
		return identityLearnedTx(ctx, tx, tenant, device, placed, func() { failed = true })
	})
	if err == nil && failed {
		d.recordEventFailure(ctx)
	}
	return err
}

// recordEventFailure records, for contract status, an event that could not
// be written beside the act that made it.
func (d *Devices) recordEventFailure(ctx context.Context) {
	if err := NewContract(d.pool).RecordError(context.WithoutCancel(ctx), ContractErrorEventRecord); err != nil {
		obs.LoggerFrom(ctx).Warn("contract: could not record an ERROR", "error", err)
	}
}

// Create inserts a device that has not been paired yet.
func (d *Devices) Create(ctx context.Context, tenantID, label string, mode wa.ReceiptMode) (Device, error) {
	return d.CreateWithID(ctx, tenantID, "", label, mode)
}

// CreateWithID lets the caller choose the identifier.
//
// Pairing does, and has to: a key grant binds to the device, so the grants are
// sealed before this row exists. Asking for an id first and sealing afterwards
// would leave a device that exists with no key for the length of a round trip,
// and the first message can arrive inside that window. An empty id keeps the
// database's own uuidv7.
func (d *Devices) CreateWithID(ctx context.Context, tenantID, id, label string,
	mode wa.ReceiptMode) (Device, error) {
	dev := Device{TenantID: tenantID, ArchiveTenantID: tenantID, Label: label, Status: wa.StatusNew, ReceiptMode: mode}
	var chosen *uuid.UUID
	if id != "" {
		// As in Get; nor does the error say it, since the caller logs that.
		parsed, err := uuid.Parse(id)
		if err != nil {
			return Device{}, errors.New("store: the device id asked for is not one")
		}
		chosen = &parsed
	}
	err := pg.InTenantTx(ctx, d.pool, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO devices (id, tenant_id, label, status, receipt_mode)
			VALUES (coalesce($4::uuid, uuidv7()), $1, $2, 'new', $3)
			RETURNING id::text`, tenantID, label, string(mode), chosen).Scan(&dev.ID)
	})
	if err != nil {
		return Device{}, fmt.Errorf("store: create device: %w", err)
	}
	return dev, nil
}

// ErrAmbiguous means an id prefix matched more than one device.
var ErrAmbiguous = errors.New("store: that id prefix matches more than one device")

// Resolve turns a full id or a unique prefix into a device.
//
// Prefixes are accepted because the listing shows a short form, the way git
// shows short hashes. Displaying an identifier that cannot then be typed back
// is a trap, and the alternative — printing full UUIDs in a table — makes the
// listing unreadable.
//
// A prefix matching several devices is an error rather than a guess: picking
// one would eventually send a message from the wrong account.
func (d *Devices) Resolve(ctx context.Context, tenantID, idOrPrefix string) (Device, error) {
	if idOrPrefix == "" {
		return Device{}, fmt.Errorf("%w: no device id given", ErrNotFound)
	}
	// A full uuid resolves directly; anything shorter is treated as a prefix.
	if _, err := uuid.Parse(idOrPrefix); err == nil {
		return d.Get(ctx, tenantID, idOrPrefix)
	}

	var matches []Device
	err := pg.InTenantTx(ctx, d.pool, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, selectDevices+` AND id::text LIKE $1 || '%' LIMIT 5`, idOrPrefix)
		if err != nil {
			return err
		}
		if err := forEachRow(rows, func(row pgx.Rows) error {
			var dev Device
			if err := scanDevice(row, &dev); err != nil {
				return err
			}
			matches = append(matches, dev)
			return nil
		}); err != nil {
			return err
		}
		return fillPlacesTx(ctx, tx, tenantID, matches)
	})
	if err != nil {
		return Device{}, fmt.Errorf("store: resolve device: %w", err)
	}

	switch len(matches) {
	case 0:
		return Device{}, fmt.Errorf("%w: %s", ErrNotFound, idOrPrefix)
	case 1:
		return matches[0], nil
	default:
		ids := make([]string, 0, len(matches))
		for _, m := range matches {
			ids = append(ids, m.ID)
		}
		return Device{}, fmt.Errorf("%w: %q matches %s", ErrAmbiguous, idOrPrefix, strings.Join(ids, ", "))
	}
}

// Get loads one device.
func (d *Devices) Get(ctx context.Context, tenantID, deviceID string) (Device, error) {
	// The parsed id goes to Postgres, never the text a client typed: Postgres
	// logs a value it cannot read, and uuid.Parse takes forms Postgres does not.
	id, err := uuid.Parse(deviceID)
	if err != nil {
		return Device{}, fmt.Errorf("%w: %s", ErrNotFound, deviceID)
	}
	var dev Device
	err = pg.InTenantTx(ctx, d.pool, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, selectDevices+` AND id = $1`, id)
		if err := scanDevice(row, &dev); err != nil {
			return err
		}
		one := []Device{dev}
		err := fillPlacesTx(ctx, tx, tenantID, one)
		dev = one[0]
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Device{}, fmt.Errorf("%w: %s", ErrNotFound, deviceID)
	}
	if err != nil {
		return Device{}, fmt.Errorf("store: get device: %w", err)
	}
	return dev, nil
}

// List returns every device for a tenant, newest first.
func (d *Devices) List(ctx context.Context, tenantID string) ([]Device, error) {
	var out []Device
	err := pg.InTenantTx(ctx, d.pool, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, selectDevices+` ORDER BY created_at DESC`)
		if err != nil {
			return err
		}
		if err := forEachRow(rows, func(row pgx.Rows) error {
			var dev Device
			if err := scanDevice(row, &dev); err != nil {
				return err
			}
			out = append(out, dev)
			return nil
		}); err != nil {
			return err
		}
		return fillPlacesTx(ctx, tx, tenantID, out)
	})
	if err != nil {
		return nil, fmt.Errorf("store: list devices: %w", err)
	}
	return out, nil
}

// Delete removes a device row.
func (d *Devices) Delete(ctx context.Context, tenantID, deviceID string) error {
	return pg.InTenantTx(ctx, d.pool, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM devices WHERE id = $1`, deviceID)
		if err != nil {
			return fmt.Errorf("store: delete device: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%w: %s", ErrNotFound, deviceID)
		}
		return nil
	})
}

// selectDevices reads live numbers only. Row-level security already hides an
// excluded one (0050); the filter says so here too, so a caller that runs
// inside the quarantine scope still never mistakes one for a live number.
const selectDevices = `
	SELECT id::text, tenant_id::text, coalesce(lid,''), coalesce(pn,''),
	       push_name, label, status, status_reason, receipt_mode,
	       created_at, last_connected_at, current_epoch, paused, coalesce(pause_cause, ''), archive_tenant_id::text
	  FROM devices
	 WHERE deleted_at IS NULL`

// scanner is satisfied by both pgx.Row and pgx.Rows.
type scanner interface{ Scan(dest ...any) error }

func scanDevice(s scanner, dev *Device) error {
	var lid, pn string
	var connected *time.Time
	if err := s.Scan(&dev.ID, &dev.TenantID, &lid, &pn,
		&dev.Identity.PushName, &dev.Label, &dev.Status, &dev.StatusReason,
		&dev.ReceiptMode, &dev.CreatedAt, &connected, &dev.Epoch, &dev.Paused, &dev.PauseCause, &dev.ArchiveTenantID); err != nil {
		return err
	}
	if connected != nil {
		dev.LastConnectedAt = *connected
	}
	// Parsing is best effort: a malformed JID in the database should surface
	// the device as unpaired rather than fail the whole listing.
	dev.Identity.LID = parseJID(lid)
	dev.Identity.PN = parseJID(pn)
	return nil
}

// Rename updates the internal label without changing the WhatsApp profile.
func (d *Devices) Rename(ctx context.Context, tenantID, deviceID, label string) error {
	label = strings.TrimSpace(label)
	if label == "" || len([]rune(label)) > 100 {
		return errors.New("device name must contain 1 to 100 characters")
	}
	return pg.InTenantTx(ctx, d.pool, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE devices SET label=$2 WHERE id=$1`, deviceID, label)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// Why a number is paused (devices.pause_cause, 0051).
const (
	// PauseByPerson is a person's or an API key's stop, and an owner's
	// recovery with a free place, which leaves the number paused until
	// someone resumes it.
	PauseByPerson = "person"
	// PauseForMove is Wappie's own pause around a move to Personal.
	PauseForMove = "move"
	// PauseForDeletion is an excluded number's.
	PauseForDeletion = "deletion"
	// PauseForNoReader is Wappie's own pause of a number nobody can read
	// any more (0057): the release of a held removal writes it. A stop
	// keeps it, and only a number whose key a person holds is resumed.
	PauseForNoReader = "no_reader"
	// PauseForNoPlace is an owner's recovery with no free place in the plan
	// (0060): Wappie's own pause. A stop keeps it, and the number is resumed
	// or linked again only while there is a place for it (places.go).
	PauseForNoPlace = "no_place"
)

// keepsCause reports whether a stop leaves a number paused with cause as it
// is, the pause Wappie's still: stoppedCauseSQL's rule.
func keepsCause(cause string) bool { return cause == PauseForNoReader || cause == PauseForNoPlace }

// ErrNoReader is a resume of a number Wappie paused because nobody could
// read it, while no person holds its key.
var ErrNoReader = errors.New("store: nobody holds this number's key")

// noReaderTx reports whether a pause with cause may not be lifted: it is
// for no reader, and still no person holds the number's key (keyHeldSQL,
// the relink's own rule). The caller holds the number's row and read cause
// from it, in a statement before this one.
func noReaderTx(ctx context.Context, tx pgx.Tx, device, cause string) (bool, error) {
	if cause != PauseForNoReader {
		return false, nil
	}
	var held bool
	err := tx.QueryRow(ctx, `SELECT `+keyHeldSQL("dv")+` FROM devices dv WHERE dv.id = $1`, device).Scan(&held)
	return !held, err
}

// stoppedCauseSQL is the pause_cause a stop leaves on a number that is
// paused already: cause, an SQL expression, but for a pause for no reader or
// for no place, which stays, so a stop then a start still asks for a key
// holder or a place.
func stoppedCauseSQL(cause string) string {
	return `CASE WHEN paused AND pause_cause IN ('` + PauseForNoReader + `', '` + PauseForNoPlace + `') THEN pause_cause ELSE ` + cause + ` END`
}

// SetPaused is durable: automatic supervision and restart both respect it.
// A pause counts in pause_seq, as every pause does, so a transfer's undo
// leaves it standing. A pause here is a person's (PauseByPerson), but one
// for no reader or no place keeps its cause; a resume clears the cause, and
// is ErrNoReader for a number paused for no reader while no person holds its
// key, and ErrCapacity for one that waits for a place.
func (d *Devices) SetPaused(ctx context.Context, tenantID, deviceID string, paused bool) error {
	cause := ""
	if paused {
		cause = PauseByPerson
	}
	return d.setPaused(ctx, tenantID, deviceID, paused, cause)
}

// RestorePause pauses a number again with the cause it had: a resume that
// failed puts back the pause it took away (a move's stays a move's). A
// number that was not paused before is paused as a person's, since the
// person's own resume is what stopped it.
func (d *Devices) RestorePause(ctx context.Context, tenantID, deviceID, cause string) error {
	if cause == "" {
		cause = PauseByPerson
	}
	return d.setPaused(ctx, tenantID, deviceID, true, cause)
}

// errWorkspaceFirst is a resume that found a pause for no place without the
// workspace's row, which goes before the number's: it starts over with it.
var errWorkspaceFirst = errors.New("store: this resume takes the workspace's row first")

func (d *Devices) setPaused(ctx context.Context, tenantID, deviceID string, paused bool, cause string) error {
	err := d.setPausedLocking(ctx, tenantID, deviceID, paused, cause, false)
	if errors.Is(err, errWorkspaceFirst) {
		err = d.setPausedLocking(ctx, tenantID, deviceID, paused, cause, true)
	}
	return err
}

// setPausedLocking is setPaused's transaction. Only a resume of a number
// paused for no place takes the workspace's row (workspace): every other
// waits for another pause alone, as before.
func (d *Devices) setPausedLocking(ctx context.Context, tenantID, deviceID string, paused bool, cause string, workspace bool) error {
	return pg.InTenantTx(ctx, d.pool, tenantID, func(tx pgx.Tx) error {
		if workspace {
			if _, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id=$1 FOR UPDATE`, tenantID); err != nil {
				return err
			}
		}
		if !paused {
			// The lock the update below takes, no stronger: a resume waits
			// for another pause, not for a message being stored.
			var was string
			err := tx.QueryRow(ctx, `SELECT coalesce(pause_cause, '') FROM devices WHERE id=$1 FOR NO KEY UPDATE`, deviceID).Scan(&was)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			if none, err := noReaderTx(ctx, tx, deviceID, was); err != nil {
				return err
			} else if none {
				return ErrNoReader
			}
			if was == PauseForNoPlace {
				if !workspace {
					return errWorkspaceFirst
				}
				tenant, err := uuid.Parse(tenantID)
				if err != nil {
					return err
				}
				device, err := uuid.Parse(deviceID)
				if err != nil {
					return err
				}
				if none, err := noPlaceTx(ctx, tx, tenant, device, was); err != nil {
					return err
				} else if none {
					return ErrCapacity
				}
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE devices SET paused=$2, pause_cause=CASE WHEN $2 THEN `+stoppedCauseSQL("$3")+` END,
			pause_seq=pause_seq+CASE WHEN $2 THEN 1 ELSE 0 END WHERE id=$1`, deviceID, paused, cause)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// DeleteUnpaired never destroys a device that managed to pair while its browser
// cancelled. It also makes cleanup safe when a timeout event was not delivered.
func (d *Devices) DeleteUnpaired(ctx context.Context, tenantID, deviceID string) error {
	return pg.InTenantTx(ctx, d.pool, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM devices WHERE id=$1 AND lid IS NULL AND pn IS NULL AND last_connected_at IS NULL`, deviceID)
		return err
	})
}

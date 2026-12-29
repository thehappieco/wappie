package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/obs"
)

// IdentityRetention is how long a platform pin and a security event stay
// once nothing needs them. Migration 0059's guards hold the same 13 months.
const IdentityRetention = ClosingRetention

// The bounds of one pass, for each of the two tables: what is left goes with
// the next hour's.
const (
	identityTrimBatch  = 1000
	identityTrimBudget = time.Minute
)

// trimPinsSQL deletes up to $2 pins past $1, by the rule of 0059's guard: no
// account, and no closing but one carried out that long ago. It also leaves
// a sub whose sign-in ticket lives or ended within the hour: the pin is in
// use, though it is old and no account exists yet. A sign-in that spends its
// ticket right now holds its pin's row (readTicket), which is skipped.
const trimPinsSQL = `DELETE FROM platform_key_pins WHERE ctid = ANY (ARRAY(
	SELECT p.ctid FROM platform_key_pins p
	WHERE p.pinned_at + $1::interval < now()
	  AND NOT EXISTS (SELECT 1 FROM platform_identities i WHERE i.sub = p.sub)
	  AND NOT EXISTS (SELECT 1 FROM contract_closings c WHERE c.sub = p.sub
	      AND (c.forgotten_at IS NULL OR c.seen_at + $1::interval >= now()))
	  AND NOT EXISTS (SELECT 1 FROM platform_login_tickets t WHERE t.sub = p.sub AND t.expires_at > now() - interval '1 hour')
	LIMIT $2 FOR UPDATE OF p SKIP LOCKED))`

// trimEventsSQL deletes up to $2 security events past $1. The first
// condition is the one the index on created_at serves, with now(), since
// clock_timestamp() would read the whole table; the second is the guard's,
// which at a change of the clock's hour may differ from it.
const trimEventsSQL = `DELETE FROM security_events WHERE ctid = ANY (ARRAY(
	SELECT e.ctid FROM security_events e
	WHERE e.created_at < now() - $1::interval AND e.created_at + $1::interval < now()
	ORDER BY e.created_at LIMIT $2 FOR UPDATE SKIP LOCKED))`

// TrimIdentityRecords deletes the platform pins and the security events past
// IdentityRetention (docs/platform-sign-in.md), in batches. A failure with
// the one does not stop the other.
func TrimIdentityRecords(ctx context.Context, pool *pgxpool.Pool) (pins, events int64, err error) {
	return trimIdentityRecords(ctx, pool, identityTrimBatch, identityTrimBudget)
}

func trimIdentityRecords(ctx context.Context, pool *pgxpool.Pool, batch int64, budget time.Duration) (pins, events int64, err error) {
	trim := func(sql string) (n int64, err error) {
		for until := time.Now().Add(budget); ; {
			tag, err := pool.Exec(ctx, sql, IdentityRetention, batch)
			if err != nil {
				return n, err
			}
			n += tag.RowsAffected()
			if tag.RowsAffected() < batch || !time.Now().Before(until) {
				return n, nil
			}
		}
	}
	pins, perr := trim(trimPinsSQL)
	if perr != nil {
		perr = fmt.Errorf("store: trim platform pins: %w", perr)
	}
	events, eerr := trim(trimEventsSQL)
	if eerr != nil {
		eerr = fmt.Errorf("store: trim security events: %w", eerr)
	}
	if pins+events > 0 {
		obs.LoggerFrom(ctx).Info("identity records past retention removed", "pins", pins, "security_events", events)
	}
	return pins, events, errors.Join(perr, eerr)
}

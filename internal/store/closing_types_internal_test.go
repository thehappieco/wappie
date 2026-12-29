package store

import (
	"context"
	"testing"
	"time"

	"whatserver2/internal/migrate"
	"whatserver2/internal/pgtest"
)

// The hold date reads the same in Go and in SQL, whatever the session's time
// zone.
func TestClosingHoldDateIsOne(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	var at time.Time
	if err := pool.QueryRow(context.Background(), `SELECT `+closingHoldSQL).Scan(&at); err != nil || !at.Equal(ClosingHoldDate) {
		t.Fatalf("in SQL it is %s, in Go %s: %v", at, ClosingHoldDate, err)
	}
}

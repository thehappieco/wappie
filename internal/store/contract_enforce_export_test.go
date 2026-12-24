package store

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// enforceMode puts the contract at enforce by SQL, from any mode, with the
// dry run read for the stored generation (one of its own while none is
// stored): what only an operator's switch will write. A test that needs the
// read mark to be the generation's stores its first document before.
func enforceMode(t testing.TB, pool *pgxpool.Pool) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `UPDATE contract_state SET mode = 'enforce', mode_changed_at = clock_timestamp(),
		events_from = coalesce(events_from, clock_timestamp()), events_paused_at = NULL,
		apply_read_generation = coalesce(generation, gen_random_uuid()), apply_read_at = clock_timestamp(),
		apply_read_by = 'test', apply_read_digest = sha256('test')`); err != nil {
		t.Fatal(err)
	}
}

// EnforceModeForTest is enforceMode for the package's outside tests.
func EnforceModeForTest(t testing.TB, pool *pgxpool.Pool) {
	t.Helper()
	enforceMode(t, pool)
}

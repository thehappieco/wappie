package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/migrate"
	"whatserver2/internal/pgtest"
	"whatserver2/internal/store"
)

// The usage reports kept (0053's contract_usage_reports) go past their 8
// hours whatever the modes (the platform's decision 0068's ceiling): with
// usage off nothing is sent, and only the hourly maintenance's trim deletes
// them.

// The workspaces of the trim tests: low and high by id, the key order.
var (
	trimLow  = uuid.MustParse("00000000-0000-7000-8000-000000000001")
	trimHigh = uuid.MustParse("ffffffff-ffff-7fff-bfff-ffffffffffff")
)

// keepReports writes n reports of ws from seq from, measured age ago by the
// database's clock, in one statement.
func keepReports(t *testing.T, pool *pgxpool.Pool, ws uuid.UUID, from, n int, age time.Duration) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `INSERT INTO contract_usage_reports (workspace_id, usage_seq, measured_at, body, sent_at)
		SELECT $1, s, clock_timestamp() - $4::interval, '{}', clock_timestamp() - $4::interval
		FROM generate_series($2::bigint, $2::bigint + $3::bigint - 1) s`, ws, from, n, age); err != nil {
		t.Fatal(err)
	}
}

// reportCount is how many reports of ws are kept.
func reportCount(t *testing.T, pool *pgxpool.Pool, ws uuid.UUID) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM contract_usage_reports WHERE workspace_id = $1`, ws).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// With the contract, entitlements and usage off, so that no report is
// sent, the trim deletes every report past UsageKeep and keeps every one
// under it.
func TestTrimUsageReportsWhileUsageOff(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.Fresh(t, migrate.Run)
	c := store.NewContract(pool)
	if st, err := c.State(ctx); err != nil || st.Mode != store.ContractOff {
		t.Fatalf("the contract: %+v %v", st, err)
	}
	if st, err := c.EntState(ctx); err != nil || st.UsageEffective() != store.UsageOff {
		t.Fatalf("usage: %+v %v", st, err)
	}
	for _, ws := range []uuid.UUID{trimLow, trimHigh} {
		keepReports(t, pool, ws, 1, 50, store.UsageKeep+time.Minute)
		keepReports(t, pool, ws, 51, 30, 40*24*time.Hour)
		keepReports(t, pool, ws, 81, 20, store.UsageKeep-time.Minute)
	}
	n, err := c.TrimUsageReports(ctx)
	if err != nil || n != 160 {
		t.Fatalf("the trim: %d %v, want 160", n, err)
	}
	for _, ws := range []uuid.UUID{trimLow, trimHigh} {
		reports, err := c.UsageReports(ctx, ws)
		if err != nil {
			t.Fatal(err)
		}
		if len(reports) != 20 || reports[0].Seq != 100 || reports[19].Seq != 81 {
			t.Fatalf("%s keeps %d reports, want seqs 81 to 100", ws, len(reports))
		}
	}
	if n, err := c.TrimUsageReports(ctx); err != nil || n != 0 {
		t.Fatalf("a trim again: %d %v", n, err)
	}
}

// The trim, and the sender's own (UsageSent's), take the reports they
// delete in key order: waiting on the first, they hold no later one. A
// trim and a send waiting on the same row then both go through once it is
// released, with no deadlock.
func TestTrimUsageReportsLocksInKeyOrder(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.Fresh(t, migrate.Run)
	c := store.NewContract(pool)
	old := store.UsageKeep + time.Minute
	hold := `SELECT 1 FROM contract_usage_reports WHERE workspace_id = $1 FOR UPDATE`
	trim := func() error {
		_, err := c.TrimUsageReports(ctx)
		return err
	}
	var seq int64
	send := func() error {
		seq++
		return c.UsageSent(ctx, store.UsageMeasure{Workspace: trimHigh, Seq: 1000 + seq, MeasuredAt: time.Now()}, []byte(`{}`),
			true, time.Hour, time.Minute, "")
	}
	for _, call := range []struct {
		name string
		fn   func() error
	}{{"the trim", trim}, {"a send", send}} {
		name, fn := call.name, call.fn
		// high first: first in the heap.
		keepReports(t, pool, trimHigh, 1, 1, old)
		keepReports(t, pool, trimLow, 1, 1, old)
		if !heldBy(t, pool, hold, trimLow, hold, trimHigh, fn) {
			t.Errorf("%s held a later report while it waited on the first", name)
		}
		if n := reportCount(t, pool, trimLow) + reportCount(t, pool, trimHigh); n != int(seq) {
			t.Fatalf("%s left %d reports, want the %d sent", name, n, seq)
		}
	}

	// Both at once, behind a held report: each waits, neither deadlocks.
	keepReports(t, pool, trimHigh, 1, 100, old)
	keepReports(t, pool, trimLow, 1, 100, old)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT 1 FROM contract_usage_reports WHERE workspace_id = $1 AND usage_seq = 1 FOR UPDATE`, trimLow); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() { done <- trim() }()
	go func() { done <- send() }()
	deadline := time.Now().Add(20 * time.Second)
	for {
		// The second waits on the first's tuple lock, not on the holder.
		var waiting int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("waited 20 s for the trim and the send to wait on the held report (%d waiting)", waiting)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatalf("after the held report: %v (SQLSTATE %s)", err, sqlState(err))
		}
	}
	if n := reportCount(t, pool, trimLow) + reportCount(t, pool, trimHigh); n != int(seq) {
		t.Fatalf("%d reports left, want the %d sent", n, seq)
	}
}

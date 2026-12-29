package store

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestIntegrationsReadSerializesWithAct: as the numbers read
// (TestNumbersReadSerializesWithAct), the integrations read takes its seq
// under the record's lock: an act holding the record makes it wait, and
// once the act commits it runs again and shows the act at a higher seq; a
// read holding the record makes the act wait, and the act's seq comes
// above the read's (DS3).
func TestIntegrationsReadSerializesWithAct(t *testing.T) {
	ctx := context.Background()
	w := newSettingsWorld(t)

	act, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = act.Rollback(ctx) }()
	actSeq, err := actSeqTx(ctx, act, w.ws)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := act.Exec(ctx, `UPDATE tenants SET mcp_ai = true WHERE id = $1`, w.ws); err != nil {
		t.Fatal(err)
	}
	type read struct {
		in  ContractIntegrations
		ok  bool
		err error
	}
	done := make(chan read, 1)
	go func() {
		in, ok, err := w.c.IntegrationsOf(ctx, w.ws)
		done <- read{in, ok, err}
	}()
	until(t, "the read to wait on the act", func() bool { return blocking(t, w.pool, act.Conn().PgConn().PID()) })
	if err := act.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil || !r.ok || r.in.Seq <= actSeq || !r.in.Local || r.in.Switches.AI == nil || !*r.in.Switches.AI {
		t.Fatalf("the read after the act at %d: %+v %v %v", actSeq, r.in, r.ok, r.err)
	}
	var stateSeq int64
	if err := w.pool.QueryRow(ctx, `SELECT state_seq FROM contract_sections WHERE workspace_id = $1 AND section = 'integrations'`,
		w.ws).Scan(&stateSeq); err != nil || stateSeq != r.in.Seq {
		t.Fatalf("the section's state_seq: %d %v, the read's %d", stateSeq, err, r.in.Seq)
	}

	// The read holds the record; the act waits and takes a higher seq.
	taken, release := make(chan struct{}), make(chan struct{})
	integrationsSeqTaken = func() {
		close(taken)
		<-release
	}
	defer func() { integrationsSeqTaken = nil }()
	go func() {
		in, ok, err := w.c.IntegrationsOf(ctx, w.ws)
		done <- read{in, ok, err}
	}()
	<-taken
	integrationsSeqTaken = nil
	conn, err := w.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	pid := conn.Conn().PgConn().PID()
	acted := make(chan error, 1)
	var secondSeq int64
	go func() {
		acted <- pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			var err error
			secondSeq, err = actSeqTx(ctx, tx, w.ws)
			return err
		})
	}()
	until(t, "the act to wait on the read", func() bool { return blocked(t, w.pool, pid) })
	close(release)
	r = <-done
	if err := <-acted; err != nil || r.err != nil || !r.ok || secondSeq <= r.in.Seq {
		t.Fatalf("an act after a read at %d: %d %v %v", r.in.Seq, secondSeq, err, r.err)
	}

	// A parked section is not read.
	if _, err := w.pool.Exec(ctx, `UPDATE contract_sections SET parked_at = clock_timestamp() WHERE workspace_id = $1 AND section = 'integrations'`,
		w.ws); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := w.c.IntegrationsOf(ctx, w.ws); err != nil || ok {
		t.Fatalf("a parked section: %v %v", ok, err)
	}
}

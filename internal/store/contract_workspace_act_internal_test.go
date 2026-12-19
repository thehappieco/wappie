package store

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/migrate"
	"whatserver2/internal/pgtest"
)

// workspaceAct's shared machinery (R4/R5, step 1): a tightening in a
// workspace Wappie has no tenants row of is ran with nothing written (the
// platform's conformance fix 1), a widening there is not_found; and every
// act's sections go due in one sorted statement, each named once.

// actWorkspace records a team workspace with no tenants row, its sections
// due in an hour, and returns it.
func actWorkspace(ctx context.Context, t *testing.T, c *Contract) uuid.UUID {
	t.Helper()
	ws := uuid.New()
	if _, err := c.pool.Exec(ctx, `INSERT INTO contract_workspaces (workspace_id, kind) VALUES ($1, 'team')`, ws); err != nil {
		t.Fatal(err)
	}
	if _, err := c.pool.Exec(ctx, `UPDATE contract_sections SET due_at = clock_timestamp() + interval '1 hour',
		parked_at = clock_timestamp() WHERE workspace_id = $1`, ws); err != nil {
		t.Fatal(err)
	}
	return ws
}

// actCommand takes a Wappie row of kind in section for ws, with no result.
func actCommand(ctx context.Context, t *testing.T, c *Contract, ws uuid.UUID, cseq int, kind, section string) ContractRun {
	t.Helper()
	var gen uuid.UUID
	if err := c.pool.QueryRow(ctx, `SELECT generation FROM contract_state`).Scan(&gen); err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	if _, err := c.pool.Exec(ctx, `INSERT INTO contract_commands (id, generation, cseq, workspace_id, wseq, kind, section, actor, issued_at,
		body, body_key, signed_at) VALUES ($1, $2, $3, $4, $3, $5, $6, $7, clock_timestamp(), '{}', $8, clock_timestamp())`,
		id, gen, cseq, ws, kind, section, uuid.New(), make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	return ContractRun{ID: id, Workspace: ws}
}

// dueNow are ws's sections due now and not parked, sorted.
func dueNow(ctx context.Context, t *testing.T, c *Contract, ws uuid.UUID) []string {
	t.Helper()
	rows, err := c.pool.Query(ctx, `SELECT section FROM contract_sections WHERE workspace_id = $1
		AND due_at <= clock_timestamp() AND parked_at IS NULL ORDER BY section`, ws)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestWorkspaceActTighteningWithoutTenant(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.Fresh(t, migrate.Run)
	c := NewContract(pool)
	if _, err := c.SetMode(ctx, ContractObserve); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE contract_state SET generation = $1`, uuid.New()); err != nil {
		t.Fatal(err)
	}
	called := false
	body := func(pgx.Tx) (actWrite, error) {
		called = true
		return ran(), nil
	}

	// A tightening: ran, at the act's seq, nothing of body run, its
	// section and the one named beside it due now, parks released.
	ws := actWorkspace(ctx, t, c)
	run := actCommand(ctx, t, c, ws, 1, kc.OpItemRename, SectionMCP)
	act, err := c.workspaceAct(ctx, run, []string{SectionMCP, SectionIntegrations, SectionMCP}, true, body)
	if err != nil || act.Open || act.Result.Outcome != CommandRan || act.Result.StateSeq == nil || *act.Result.StateSeq != act.Seq {
		t.Fatalf("the tightening: %+v %v", act, err)
	}
	if called {
		t.Fatal("the tightening ran its body with no tenants row")
	}
	var outcome string
	var code *string
	if err := pool.QueryRow(ctx, `SELECT outcome, code FROM contract_commands WHERE id = $1`, run.ID).Scan(&outcome, &code); err != nil ||
		outcome != CommandRan || code != nil {
		t.Fatalf("the ledger: %q %v %v", outcome, code, err)
	}
	if got := dueNow(ctx, t, c, ws); !slices.Equal(got, []string{SectionIntegrations, SectionMCP}) {
		t.Fatalf("due after the tightening: %v", got)
	}

	// A widening there: not_found, its section due all the same.
	ws = actWorkspace(ctx, t, c)
	run = actCommand(ctx, t, c, ws, 2, kc.OpItemRename, SectionNumbers)
	act, err = c.workspaceAct(ctx, run, []string{SectionNumbers}, false, body)
	if err != nil || act.Result.Outcome != CommandRefused || act.Result.Code != kc.CodeNotFound {
		t.Fatalf("the widening: %+v %v", act, err)
	}
	if called {
		t.Fatal("the widening ran its body with no tenants row")
	}
	if got := dueNow(ctx, t, c, ws); !slices.Equal(got, []string{SectionNumbers}) {
		t.Fatalf("due after the widening: %v", got)
	}

	// A closed team: team_closed before the tightening's ran, as with a
	// tenants row; a widening there stays not_found.
	ws = actWorkspace(ctx, t, c)
	if _, err := pool.Exec(ctx, `UPDATE contract_workspaces SET status = 'closed' WHERE workspace_id = $1`, ws); err != nil {
		t.Fatal(err)
	}
	run = actCommand(ctx, t, c, ws, 3, kc.OpItemRename, SectionMCP)
	if act, err := c.workspaceAct(ctx, run, []string{SectionMCP}, true, body); err != nil ||
		act.Result.Outcome != CommandRefused || act.Result.Code != kc.CodeTeamClosed {
		t.Fatalf("the tightening in a closed team: %+v %v", act, err)
	}
	if called {
		t.Fatal("the tightening in a closed team ran its body")
	}
	wide := actCommand(ctx, t, c, ws, 4, kc.OpItemRename, SectionNumbers)
	if act, err := c.workspaceAct(ctx, wide, []string{SectionNumbers}, false, body); err != nil ||
		act.Result.Outcome != CommandRefused || act.Result.Code != kc.CodeNotFound {
		t.Fatalf("the widening in a closed team: %+v %v", act, err)
	}

	// The same row again: finished, nothing written.
	if _, err := c.workspaceAct(ctx, run, []string{SectionMCP}, true, body); !errors.Is(err, ErrCommandFinished) {
		t.Fatalf("the row again: %v", err)
	}
}

// TestActSectionsDueTx: the sections named go due now, parks released,
// each once and in key order, a missing row written; none named writes
// nothing.
func TestActSectionsDueTx(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.Fresh(t, migrate.Run)
	c := NewContract(pool)
	ws := actWorkspace(ctx, t, c)
	if _, err := pool.Exec(ctx, `DELETE FROM contract_sections WHERE workspace_id = $1 AND section = 'mcp'`, ws); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		return actSectionsDueTx(ctx, tx, ws)
	}); err != nil {
		t.Fatal(err)
	}
	if got := dueNow(ctx, t, c, ws); len(got) != 0 {
		t.Fatalf("due after none named: %v", got)
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		return actSectionsDueTx(ctx, tx, ws, SectionNumbers, SectionMCP, SectionNumbers, SectionIntegrations)
	}); err != nil {
		t.Fatal(err)
	}
	if got := dueNow(ctx, t, c, ws); !slices.Equal(got, []string{SectionIntegrations, SectionMCP, SectionNumbers}) {
		t.Fatalf("due after three named: %v", got)
	}
}

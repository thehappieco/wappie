package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/migrate"
	"whatserver2/internal/pgtest"
	"whatserver2/internal/store"
)

// whatserverd bootstrap and a person's whatserverd invite are refused with
// the contract at enforce, exit 1 and nothing written; a service's
// invitation works, and below enforce all of them do.
func TestManagedCommands(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	commandEnv(t, pool, filepath.Join(t.TempDir(), "deletions.ledger"))
	ctx := context.Background()
	var team uuid.UUID
	if err := pool.QueryRow(ctx, `INSERT INTO tenants (name) VALUES ('Unnamed') RETURNING id`).Scan(&team); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) error {
		return runCommand(args, func(serveOptions) error { return errors.New("a command line served") })
	}
	refused := func(want string, args ...string) {
		t.Helper()
		before := countRows(t, pool)
		err := run(args...)
		var exit exitError
		if err == nil || !strings.Contains(err.Error(), want) || errors.As(err, &exit) && exit.code != 1 {
			t.Fatalf("%v: %v, want %q", args, err, want)
		}
		if after := countRows(t, pool); after != before {
			t.Fatalf("%v: refused, and written: %v, was %v", args, after, before)
		}
	}
	works := func(args ...string) {
		t.Helper()
		if err := run(args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	for _, set := range []string{`mode = 'off'`, `mode = 'observe', events_from = clock_timestamp()`} {
		execSQL(t, pool, `UPDATE contract_state SET `+set)
		works("bootstrap", "-tenant", "Made with "+set)
		works("invite", "-tenant", team.String(), "-role", "member")
	}
	execSQL(t, pool, `UPDATE contract_state SET mode = 'enforce', apply_read_generation = gen_random_uuid(),
		apply_read_at = clock_timestamp(), apply_read_by = 'test', apply_read_digest = sha256('test')`)
	refused("bootstrap: workspaces come from The Happie Co while the contract is at enforce; create it there", "bootstrap", "-tenant", "Late")
	for _, role := range []string{"owner", "admin", "member"} {
		refused("invite: people join through The Happie Co's console (a service invitation still works: -role service)",
			"invite", "-tenant", team.String(), "-role", role)
	}
	works("invite", "-tenant", team.String(), "-role", store.RoleService)

	// A mode that cannot be read makes no workspace.
	execSQL(t, pool, `ALTER TABLE contract_state RENAME TO contract_state_away`)
	refused("bootstrap: read the contract's state", "bootstrap", "-tenant", "Unread")
}

// countRows is how many tenants, invitations and API keys there are.
func countRows(t *testing.T, pool *pgxpool.Pool) [3]int {
	t.Helper()
	var n [3]int
	if err := pool.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM tenants), (SELECT count(*) FROM invites),
		(SELECT count(*) FROM api_keys)`).Scan(&n[0], &n[1], &n[2]); err != nil {
		t.Fatal(err)
	}
	return n
}

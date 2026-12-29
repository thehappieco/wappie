package migrate

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/pg"
	"whatserver2/internal/pgtest"
)

// A migration runs with no app.tenant_id set, so any DELETE or UPDATE it makes
// against a table under row-level security matches nothing at all — silently,
// reporting success. The next statement then fails on rows the migration
// believed it had removed, or worse, does not fail and leaves them behind.
//
// The rule covers what a statement READS as well as what it writes, and that
// half was missing. A backfill of the shape "UPDATE a SET x = (SELECT ... FROM
// b)" needs the policy off on both: with it left on for b, the subquery returns
// nothing, the UPDATE runs against no rows or writes nulls, and the migration
// reports success. 0010_order_by_time is exactly that shape and its backfill
// matched nothing on the live archive — found only because 0012 was about to
// repeat it. It self-healed, which is why nobody noticed for two phases.
//
// This cost a failed boot the first time. It is invisible in CI because test
// databases are empty, which is exactly why it is checked as text rather than
// left to a test that would have to seed a realistic database at an
// intermediate schema version to notice.
//
// The fix at every call site is the same: disable the policy for the length of
// the change, and turn it back on.
func TestMigrationsDoNotWriteThroughRowLevelSecurity(t *testing.T) {
	migrations, err := Load()
	if err != nil {
		t.Fatal(err)
	}

	// Tables that carry a tenant policy at some point in the history, and
	// user_passkeys, whose policy is the account's (app.user_id), which a
	// migration has no more of than it has a workspace. Written out because
	// a migration file cannot be asked what the schema looked like when it
	// ran.
	protected := []string{
		"messages", "chats", "contacts", "media", "receipts", "events",
		"content_keys", "devices", "users", "device_archive_keys",
		"device_key_grants", "tenant_archive_keys", "tenant_key_grants",
		"user_passkeys", "contract_held_grants", "contract_held_permissions",
		"contract_tokens", "contract_token_pins", "contract_token_perms", "contract_token_removed",
	}

	// Already applied everywhere, so it cannot be edited, and it turns out not
	// to matter: 0004 deduplicates receipts and then adds a primary key over
	// the same columns. The delete silently matched nothing, and the constraint
	// that follows would have failed loudly if there had been anything to
	// remove. It did not fail, so there was not. Recorded rather than hidden,
	// because the next one might not have a constraint behind it.
	known := map[string]bool{
		"0004_receipt_identity/receipts": true,
		// Applied everywhere, so it cannot be edited: the files are
		// checksummed and changing one fails the next boot. Its backfill of
		// chats.last_ts reads FROM messages with the policy still on and
		// therefore matched nothing. Harmless in the end — the GREATEST in the
		// insert path repairs one chat per message, and the live archive has
		// no chat left with a missing timestamp — but recorded rather than
		// quietly excluded, because the next one may have nothing behind it.
		"0010_order_by_time/messages": true,
	}

	for _, m := range migrations {
		body := stripComments(m.SQL)
		for _, stmt := range writeStatements(body) {
			for _, table := range protected {
				// Mentioned anywhere in the statement: written, joined,
				// or read in a subquery. All three need the policy off.
				if !regexp.MustCompile(`(?i)\b` + table + `\b`).MatchString(stmt.text) {
					continue
				}
				if known[fmt.Sprintf("%04d_%s/%s", m.Version, m.Name, table)] {
					continue
				}
				disable := regexp.MustCompile(
					`(?i)ALTER\s+TABLE\s+` + table + `\s+DISABLE\s+ROW\s+LEVEL\s+SECURITY`)
				off := disable.FindStringIndex(body)
				if off == nil || off[0] > stmt.at {
					t.Errorf("%04d_%s has a write statement touching %s, which is under "+
						"row-level security, without disabling the policy first — the "+
						"statement will match no rows, silently",
						m.Version, m.Name, table)
				}
			}
		}
	}
}

// writeStatement is one DELETE or UPDATE, whole, with where it starts.
type writeStatement struct {
	at   int
	text string
}

// startsWrite matches a statement that BEGINS with a write.
//
// Anchored on the statement rather than searched for anywhere in it, because
// "UPDATE" appears in plenty of things that write nothing: "ON CONFLICT DO
// UPDATE SET" in an upsert, and "CREATE TRIGGER ... BEFORE UPDATE ON chats" in
// every table that has a touch trigger. Matching those made the guard report
// five migrations that are correct, which is the failure mode that gets a
// guard deleted.
var startsWrite = regexp.MustCompile(`(?is)^\s*(DELETE\s+FROM|UPDATE)\s+[a-z_]`)

// writeStatements returns each top-level write in the file, as the whole
// statement up to its terminating semicolon.
//
// The whole statement, because the tables a backfill READS are what the guard
// above was missing, and they sit after the write target — in a FROM, a JOIN or
// a subquery.
func writeStatements(body string) []writeStatement {
	var out []writeStatement
	at := 0
	for _, stmt := range strings.SplitAfter(body, ";") {
		if startsWrite.MatchString(stmt) {
			out = append(out, writeStatement{at: at, text: stmt})
		}
		at += len(stmt)
	}
	return out
}

// stripComments removes -- comments so the prose in a migration cannot trip the
// patterns above. Every one of these files explains itself at length.
func stripComments(sql string) string {
	var out strings.Builder
	for line := range strings.SplitSeq(sql, "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	return out.String()
}

// The two tables 0050 adds hold who was told what about which number, and
// what happened to it: both force their policy, so a query outside a
// workspace sees none of their rows and a workspace sees only its own.
func TestDeletionTablesForceRowLevelSecurity(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.Fresh(t, Run)
	for _, table := range []string{"device_notices", "item_events", "devices"} {
		var enabled, forced bool
		if err := pool.QueryRow(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class
			WHERE relname=$1 AND relnamespace=current_schema()::regnamespace`, table).Scan(&enabled, &forced); err != nil {
			t.Fatal(err)
		}
		if !enabled || !forced {
			t.Errorf("%s: row-level security %v, forced %v", table, enabled, forced)
		}
	}
	tenants := make([]uuid.UUID, 2)
	for i, name := range []string{"one", "two"} {
		if err := pool.QueryRow(ctx, `INSERT INTO tenants(name) VALUES ($1) RETURNING id`, name).Scan(&tenants[i]); err != nil {
			t.Fatal(err)
		}
		reader := person(t, pool, tenants[i], name+"@example.test", "member")
		if err := pg.InTenantTx(ctx, pool, tenants[i].String(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO device_notices(tenant_id,device_id,user_id,kind,raised_by_kind)
				VALUES ($1,$2,$3,'number_deleted','person')`, tenants[i], uuid.New(), reader); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO item_events(event_id,tenant_id,type,item_id,dedupe_key,occurred_at,actor_kind,deleted_at,purge_after)
				VALUES (uuidv7(),$1,'deleted',$2,$3,clock_timestamp(),'person',clock_timestamp(),clock_timestamp()+interval '30 days')`,
				tenants[i], uuid.New(), "deleted:"+name)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	count := func(table string, tenant *uuid.UUID) int {
		t.Helper()
		var n int
		query := func(q interface {
			QueryRow(context.Context, string, ...any) pgx.Row
		}) error {
			// table is one of two literals in this test, never input.
			return q.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n)
		}
		var err error
		if tenant == nil {
			err = query(pool)
		} else {
			err = pg.InTenantTx(ctx, pool, tenant.String(), func(tx pgx.Tx) error { return query(tx) })
		}
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, table := range []string{"device_notices", "item_events"} {
		if n := count(table, nil); n != 0 {
			t.Errorf("%s: %d rows visible with no workspace set", table, n)
		}
		for i := range tenants {
			if n := count(table, &tenants[i]); n != 1 {
				t.Errorf("%s: workspace %d sees %d rows, want its own one", table, i, n)
			}
		}
	}
	// WITH CHECK: a workspace cannot write a row in another's name.
	err := pg.InTenantTx(ctx, pool, tenants[0].String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO item_events(event_id,tenant_id,type,item_id,dedupe_key,occurred_at,actor_kind,ledgered_at)
			VALUES (uuidv7(),$1,'sync_paused',$2,'sync_paused:x',clock_timestamp(),'person',clock_timestamp())`, tenants[1], uuid.New())
		return err
	})
	if sqlState(err) != "42501" {
		t.Fatalf("an event written in another workspace's name: %v", err)
	}
}

// TestContractTablesRLS is the plan's TB14. The self-hosted mailer's queue
// names who is mailed about which number: it forces its policy, like
// item_events, so a workspace sees and writes only its own rows, and its
// keys hold each mail to an event of its workspace and a member of it. The
// contract's three tables carry no policy on purpose, as tenants and
// platform_identities carry none: they are read before a workspace is
// known or across all of them (a sign-in's sub, the follower's page, the
// senders' queues), and hold no content.
func TestContractTablesRLS(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.Fresh(t, Run)
	rls := func(table string) (enabled, forced bool) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class
			WHERE relname=$1 AND relnamespace=current_schema()::regnamespace`, table).Scan(&enabled, &forced); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		return enabled, forced
	}
	if enabled, forced := rls("item_mails"); !enabled || !forced {
		t.Errorf("item_mails: row-level security %v, forced %v", enabled, forced)
	}
	// 0051's three, 0052's settings tables, 0053's entitlements and usage
	// tables, 0054's trial key and link checks, 0055's Cloud state and
	// documents and 0057's holds, services, acts, closings and persons'
	// notices, and what 0061 keeps outside a workspace: a selector finds the
	// workspace before any is known, and the stops, dates, queues and counts
	// name a token's selector or id only. None carries row-level security (0053's to 0057's headers and 0061's),
	// nor do the columns 0058 adds to two of them and to sessions, which has
	// none either.
	// The envelopes and flags a hold keeps do (TestHeldTablesRLS), and a
	// token's row, pin, permissions and removed instances.
	for _, table := range []string{"contract_state", "contract_accounts", "contract_workspaces",
		"contract_settings_state", "contract_commands", "contract_command_wseq", "contract_sections", "contract_persons",
		"contract_ent_state", "contract_ent_docs", "contract_ent_refusals", "contract_ent_brakes",
		"contract_usage_seq", "contract_usage", "contract_usage_reports",
		"contract_trial_key", "contract_trial_key_state", "contract_link_checks",
		"contract_cloud_state", "contract_cloud_sections",
		"contract_holds", "contract_kept_services", "contract_service_inviters", "contract_operator_acts",
		"contract_closings", "contract_person_notices", "sessions",
		"contract_token_state", "contract_token_selectors", "contract_token_sticky", "contract_token_stops",
		"contract_token_dates", "contract_token_stops_let_go", "contract_token_refusals_out", "contract_token_held_out",
		"contract_token_used", "contract_token_refusals", "key_retirements"} {
		if enabled, forced := rls(table); enabled || forced {
			t.Errorf("%s: row-level security %v, forced %v; it is read across workspaces", table, enabled, forced)
		}
	}
	for _, table := range []string{"contract_tokens", "contract_token_pins", "contract_token_perms", "contract_token_removed"} {
		if enabled, forced := rls(table); !enabled || !forced {
			t.Errorf("%s: row-level security %v, forced %v; it is a workspace's own", table, enabled, forced)
		}
	}

	tenants, readers, events := make([]uuid.UUID, 2), make([]uuid.UUID, 2), make([]uuid.UUID, 2)
	for i, name := range []string{"one", "two"} {
		if err := pool.QueryRow(ctx, `INSERT INTO tenants(name) VALUES ($1) RETURNING id`, name).Scan(&tenants[i]); err != nil {
			t.Fatal(err)
		}
		readers[i] = person(t, pool, tenants[i], name+"@example.test", "member")
		if err := pg.InTenantTx(ctx, pool, tenants[i].String(), func(tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, `INSERT INTO item_events(event_id,tenant_id,type,item_id,dedupe_key,occurred_at,actor_kind,deleted_at,purge_after)
				VALUES (uuidv7(),$1,'deleted',$2,$3,clock_timestamp(),'person',clock_timestamp(),clock_timestamp()+interval '30 days')
				RETURNING event_id`, tenants[i], uuid.New(), "deleted:"+name).Scan(&events[i]); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO item_mails(event_id,tenant_id,user_id,role) VALUES ($1,$2,$3,'owner')`, events[i], tenants[i], readers[i])
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	var none int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM item_mails`).Scan(&none); err != nil || none != 0 {
		t.Errorf("item_mails: %d rows visible with no workspace set (%v)", none, err)
	}
	for i := range tenants {
		var own int
		if err := pg.InTenantTx(ctx, pool, tenants[i].String(), func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM item_mails`).Scan(&own)
		}); err != nil || own != 1 {
			t.Errorf("item_mails: workspace %d sees %d rows, want its own one (%v)", i, own, err)
		}
	}
	// WITH CHECK: a workspace cannot queue a mail in another's name.
	err := pg.InTenantTx(ctx, pool, tenants[0].String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO item_mails(event_id,tenant_id,user_id,role)
			SELECT event_id, $1, (SELECT id FROM users LIMIT 1), 'reader' FROM item_events LIMIT 1`, tenants[1])
		return err
	})
	if sqlState(err) != "42501" {
		t.Fatalf("a mail queued in another workspace's name: %v", err)
	}
	// The keys, which no policy can bypass: another workspace's event, and
	// someone who is not a member, are refused.
	for _, c := range []struct {
		name        string
		event, user uuid.UUID
	}{{"another workspace's event", events[1], readers[0]}, {"someone who is not a member", events[0], readers[1]}} {
		err := pg.InTenantTx(ctx, pool, tenants[0].String(), func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO item_mails(event_id,tenant_id,user_id,role) VALUES ($1,$2,$3,'reader')`, c.event, tenants[0], c.user)
			return err
		})
		if sqlState(err) != "23503" {
			t.Fatalf("a mail about %s: %v", c.name, err)
		}
	}
	// A member removed from the team is mailed no more about it: a mail
	// waiting for them goes with the membership (README 9.1).
	var left int
	if err := pg.InTenantTx(ctx, pool, tenants[0].String(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, tenants[0], readers[0]); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM item_mails`).Scan(&left)
	}); err != nil || left != 0 {
		t.Fatalf("a removed member's waiting mails: %d left (%v)", left, err)
	}
}

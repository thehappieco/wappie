package store_test

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/blob"
	"whatserver2/internal/ledger"
	"whatserver2/internal/store"
)

// The end of a closing: the other workspaces cleaned, and the person deleted.

// bucketKeys is a bucket's keys.
type bucketKeys []string

func (b bucketKeys) List(_ context.Context, prefix, _ string, fn func(blob.ObjectInfo) error) error {
	for _, k := range b {
		if strings.HasPrefix(k, prefix) {
			if err := fn(blob.ObjectInfo{Key: k, Size: 1}); err != nil {
				return err
			}
		}
	}
	return nil
}

// settles marks every event as told to the platform, and exports the rest to
// a ledger, which it returns.
func (w *applyWorld) settles(t *testing.T) (path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "deletion-ledger.jsonl")
	for _, id := range w.tenants(t) {
		if _, err := store.ExportLedger(context.Background(), w.pool, id, &ledger.File{Path: path}); err != nil {
			t.Fatal(err)
		}
		w.in(t, id, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `UPDATE item_events SET settled_at = clock_timestamp(), outcome = 'accepted' WHERE settled_at IS NULL AND parked_at IS NULL`)
			return err
		})
	}
	return path
}

func (w *applyWorld) tenants(t *testing.T) []uuid.UUID {
	t.Helper()
	rows, err := w.pool.Query(context.Background(), `SELECT id FROM tenants ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

// purged takes p's closing past the purge of its numbers, by the real steps.
func (w *applyWorld) purged(t *testing.T, p applyPerson) {
	t.Helper()
	w.waits(t, p, "0 days")
	w.approved(t, p, true)
	var ids []uuid.UUID
	w.in(t, p.personal, func(tx pgx.Tx) error {
		rows, err := tx.Query(context.Background(), `SELECT id FROM devices WHERE deleted_at IS NOT NULL`)
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	for _, d := range ids {
		if res, err := w.purge(d, p, store.PurgeOptions{}); err != nil || !res.Final {
			t.Fatalf("the purge of %s: %+v %v", d, res, err)
		}
	}
	w.settles(t)
	w.answers(t, p)
}

// cleans cleans every other workspace.
func (w *applyWorld) cleans(t *testing.T, p applyPerson) (losses []store.ClosingLoss) {
	t.Helper()
	traces, err := w.c.ClosingTraces(context.Background(), p.sub)
	if err != nil {
		t.Fatal(err)
	}
	for _, one := range traces {
		r, err := w.c.CleanClosing(context.Background(), p.sub, one.Workspace)
		if err != nil {
			t.Fatalf("clean %+v: %v", one, err)
		}
		losses = append(losses, r.Loss)
	}
	return losses
}

func (w *applyWorld) files(t *testing.T, workspace uuid.UUID, b bucketKeys) *store.ClosingFiles {
	t.Helper()
	f, err := w.c.ClosingFiles(context.Background(), workspace, b)
	if err != nil {
		t.Fatal(err)
	}
	return &f
}

func (w *applyWorld) forgets(t *testing.T, p applyPerson) store.ClosingEnd {
	t.Helper()
	end, err := w.c.ForgetClosing(context.Background(), p.sub, w.files(t, p.personal, nil))
	if err != nil {
		t.Fatalf("the forgetting: %v", err)
	}
	return end
}

func (w *applyWorld) forgotten(t *testing.T, p applyPerson) {
	t.Helper()
	if end := w.forgets(t, p); !end.Forgotten || end.Scrubbed || len(end.Blockers) != 0 {
		t.Fatalf("not forgotten: %+v", end)
	}
	for table, id := range map[string]uuid.UUID{"user_logins WHERE user_id": p.user, "platform_identities WHERE sub": p.sub, "tenants WHERE id": p.personal} {
		var n int
		if err := w.pool.QueryRow(context.Background(), `SELECT count(*) FROM `+table+` = $1`, id).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s: %d rows left, %v", table, n, err)
		}
	}
}

// ends revokes p's assistants of the database, whose readers were told.
func (w *applyWorld) told(t *testing.T) {
	t.Helper()
	w.exec(t, `UPDATE mcp_connections SET reader_notified_at = clock_timestamp() WHERE status IN ('revoked', 'expired') AND reader_notified_at IS NULL`)
}

// Each thing left refuses the forgetting by its name, and nothing is
// written; with it gone, the person is forgotten.
func TestForgetEachBlocker(t *testing.T) {
	type world struct {
		*applyWorld
		p     applyPerson
		team  uuid.UUID
		files *store.ClosingFiles
	}
	for _, c := range []struct {
		name string
		do   func(t *testing.T, w *world) (undo func())
		want []store.ClosingBlocker
	}{
		{"an old answer", func(t *testing.T, w *world) func() {
			w.exec(t, `UPDATE contract_accounts SET answer_at = answer_at - interval '301 seconds' WHERE sub = $1`, w.p.sub)
			return func() { w.answers(t, w.p) }
		}, []store.ClosingBlocker{store.BlockerNotAllowed}},
		{"observe", func(t *testing.T, w *world) func() {
			w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
			return func() { w.exec(t, `UPDATE contract_state SET mode = 'enforce'`) }
		}, []store.ClosingBlocker{store.BlockerNotAllowed}},
		{"an unsettled generation", func(t *testing.T, w *world) func() {
			w.settle(t, "unread")
			return func() { w.settle(t, "") }
		}, []store.ClosingBlocker{store.BlockerNotAllowed}},
		{"no approval", func(t *testing.T, w *world) func() {
			w.exec(t, `UPDATE contract_closings SET approved_at = NULL, approved_by = NULL`)
			return func() { w.approved(t, w.p, true) }
		}, []store.ClosingBlocker{store.BlockerNotAllowed}},
		{"before its date", func(t *testing.T, w *world) func() {
			w.exec(t, `UPDATE contract_closings SET purge_due_at = purge_due_at + interval '1 hour'`)
			return func() { w.exec(t, `UPDATE contract_closings SET purge_due_at = purge_due_at - interval '1 hour'`) }
		}, []store.ClosingBlocker{store.BlockerNotAllowed}},
		{"an active account", func(t *testing.T, w *world) func() {
			w.enabled(t, w.p, true)
			return func() { w.enabled(t, w.p, false) }
		}, []store.ClosingBlocker{store.BlockerNotAllowed}},
		{"a number deleted and not purged", func(t *testing.T, w *world) func() {
			d := w.number(t, w.p.personal)
			excludeNumber(t, w.pool, w.p.personal, d)
			return func() {
				w.in(t, w.p.personal, func(tx pgx.Tx) error {
					_, err := tx.Exec(context.Background(), `DELETE FROM devices WHERE id = $1`, d)
					return err
				})
			}
		}, []store.ClosingBlocker{store.BlockerNumbersLeft}},
		{"a live number", func(t *testing.T, w *world) func() {
			d := w.number(t, w.p.personal)
			return func() {
				w.in(t, w.p.personal, func(tx pgx.Tx) error {
					_, err := tx.Exec(context.Background(), `DELETE FROM devices WHERE id = $1`, d)
					return err
				})
			}
		}, []store.ClosingBlocker{store.BlockerNumbersLeft}},
		{"a file the database knows", func(t *testing.T, w *world) func() {
			w.in(t, w.p.personal, func(tx pgx.Tx) error {
				_, err := tx.Exec(context.Background(), `INSERT INTO storage_objects (tenant_id, object_key, bytes) VALUES ($1, $2, 3)`, w.p.personal, w.p.personal.String()+"/ab/abcd")
				return err
			})
			return func() {
				w.in(t, w.p.personal, func(tx pgx.Tx) error {
					_, err := tx.Exec(context.Background(), `DELETE FROM storage_objects`)
					return err
				})
			}
		}, []store.ClosingBlocker{store.BlockerObjectsLeft}},
		{"a file nobody knows", func(t *testing.T, w *world) func() {
			w.files = w.applyWorld.files(t, w.p.personal, bucketKeys{w.p.personal.String() + "/ab/abcd"})
			return func() { w.files = w.applyWorld.files(t, w.p.personal, nil) }
		}, []store.ClosingBlocker{store.BlockerFilesLeft}},
		{"an old look at the bucket", func(t *testing.T, w *world) func() {
			w.files.At = w.files.At.Add(-11 * time.Minute)
			return func() { w.files = w.applyWorld.files(t, w.p.personal, nil) }
		}, []store.ClosingBlocker{store.BlockerFilesLeft}},
		{"another workspace's look", func(t *testing.T, w *world) func() {
			w.files.Workspace = w.team
			return func() { w.files.Workspace = w.p.personal }
		}, []store.ClosingBlocker{store.BlockerFilesLeft}},
		{"no look", func(t *testing.T, w *world) func() {
			was := w.files
			w.files = nil
			return func() { w.files = was }
		}, []store.ClosingBlocker{store.BlockerFilesLeft}},
		{"an event the ledger has not", func(t *testing.T, w *world) func() {
			w.in(t, w.p.personal, func(tx pgx.Tx) error {
				_, err := tx.Exec(context.Background(), `UPDATE item_events SET ledgered_at = NULL`)
				return err
			})
			return func() { w.settles(t) }
		}, []store.ClosingBlocker{store.BlockerEventsLeft}},
		{"an event the platform has not", func(t *testing.T, w *world) func() {
			w.in(t, w.p.personal, func(tx pgx.Tx) error {
				_, err := tx.Exec(context.Background(), `UPDATE item_events SET settled_at = NULL, outcome = NULL WHERE type = 'purged'`)
				return err
			})
			return func() { w.settles(t) }
		}, []store.ClosingBlocker{store.BlockerEventsLeft}},
		{"a live assistant", func(t *testing.T, w *world) func() {
			id := w.connection(t, w.p.personal, w.p.user, w.at(t, "0 seconds"))
			return func() { w.exec(t, `DELETE FROM mcp_connections WHERE id = $1`, id) }
		}, []store.ClosingBlocker{store.BlockerAssistantsLeft}},
		{"an assistant whose reader is not told", func(t *testing.T, w *world) func() {
			id := w.connection(t, w.p.personal, w.p.user, w.at(t, "0 seconds"))
			w.exec(t, `UPDATE mcp_connections SET status = 'revoked', revoked_at = clock_timestamp() - interval '23 hours' WHERE id = $1`, id)
			return func() {
				w.exec(t, `UPDATE mcp_connections SET revoked_at = clock_timestamp() - interval '25 hours' WHERE id = $1`, id)
			}
		}, []store.ClosingBlocker{store.BlockerAssistantsLeft}},
		{"live billing", func(t *testing.T, w *world) func() {
			w.exec(t, `CREATE TABLE cloud_stripe_events (tenant_id uuid, processed_at timestamptz)`)
			w.exec(t, `INSERT INTO cloud_stripe_events VALUES ($1, NULL)`, w.p.personal)
			return func() { w.exec(t, `UPDATE cloud_stripe_events SET processed_at = now()`) }
		}, []store.ClosingBlocker{store.BlockerBillingLive}},
		{"a move", func(t *testing.T, w *world) func() {
			release, err := store.NewDevices(w.pool).HoldMove(context.Background(), w.p.personal, uuid.New())
			if err != nil {
				t.Fatal(err)
			}
			return release
		}, []store.ClosingBlocker{store.BlockerMoving}},
		{"a team", func(t *testing.T, w *world) func() {
			w.join(t, w.team, applyMember{w.p.user, "member", ""})
			return func() {
				w.in(t, w.team, func(tx pgx.Tx) error {
					_, err := tx.Exec(context.Background(), `DELETE FROM workspace_memberships WHERE user_id = $1`, w.p.user)
					return err
				})
			}
		}, []store.ClosingBlocker{store.BlockerStillMember, store.BlockerTracesLeft}},
		{"a trace", func(t *testing.T, w *world) func() {
			w.exec(t, `UPDATE tenants SET mcp_switched_by = $2 WHERE id = $1`, w.team, w.p.user)
			return func() { w.cleans(t, w.p) }
		}, []store.ClosingBlocker{store.BlockerTracesLeft}},
		{"a refusal of the database", func(t *testing.T, w *world) func() {
			w.exec(t, `CREATE FUNCTION refuse_it() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no' USING ERRCODE = 'WC001'; END $$`)
			w.exec(t, `CREATE TRIGGER refuse_it BEFORE DELETE ON contract_closings FOR EACH ROW EXECUTE FUNCTION refuse_it()`)
			w.exec(t, `CREATE TRIGGER refuse_it BEFORE DELETE ON user_logins FOR EACH ROW EXECUTE FUNCTION refuse_it()`)
			return func() { w.exec(t, `DROP TRIGGER refuse_it ON user_logins`) }
		}, []store.ClosingBlocker{store.BlockerRefused}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &world{applyWorld: newApplyWorld(t)}
			w.p = w.person(t)
			w.team = w.applyWorld.team(t, "Vendas", applyMember{w.person(t).user, "owner", ""})
			w.put(t, w.p, docSpec{})
			w.exec(t, `UPDATE contract_workspaces SET named_at = clock_timestamp() - interval '1 hour'`)
			w.exec(t, `UPDATE contract_state SET events_from = clock_timestamp() - interval '1 hour'`)
			w.number(t, w.p.personal)
			w.purged(t, w.p)
			w.files = w.applyWorld.files(t, w.p.personal, nil)
			undo := c.do(t, w)
			sum := w.checksum(t)
			end, err := w.c.ForgetClosing(context.Background(), w.p.sub, w.files)
			if err != nil || end.Forgotten || end.Scrubbed || !slices.Equal(end.Blockers, c.want) {
				t.Fatalf("the forgetting: %+v %v, want %v", end, err, c.want)
			}
			if w.checksum(t) != sum {
				t.Fatal("a refused forgetting wrote")
			}
			undo()
			if end, err := w.c.ForgetClosing(context.Background(), w.p.sub, w.files); err != nil || !end.Forgotten {
				t.Fatalf("then: %+v %v", end, err)
			}
		})
	}
}

// A person whose home is a team's workspace, and one whose home is their
// own, both go, under a role row security binds.
func TestForgetFindsTheHome(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	var bound bool
	if err := w.pool.QueryRow(ctx, `SELECT NOT rolsuper AND NOT rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&bound); err != nil || !bound {
		t.Fatalf("the role is not bound by row security: %v", err)
	}
	team := w.team(t, "Vendas", applyMember{w.person(t).user, "owner", ""})
	inTeam := applyPerson{user: uuid.New(), sub: uuid.New()}
	w.in(t, team, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO users (id, tenant_id, email, public_key, role, auth_source) VALUES ($1, $2, $3, $4, 'member', 'platform')`,
			inTeam.user, team, inTeam.user.String()[:8]+"@example.com", randBytes(t, 32))
		return err
	})
	w.exec(t, `INSERT INTO platform_identities (sub, user_id, email, linked_from) VALUES ($1, $2, 'casa@id.test', 'legacy')`, inTeam.sub, inTeam.user)
	if err := w.pool.QueryRow(ctx, `SELECT id FROM tenants WHERE personal_owner_id = $1`, inTeam.user).Scan(&inTeam.personal); err != nil {
		t.Fatal(err)
	}
	for _, p := range []applyPerson{inTeam, w.person(t)} {
		w.number(t, p.personal)
		service := w.service(t, p.personal, p.user, w.at(t, "0 seconds"))
		w.purged(t, p)
		w.cleans(t, p)
		w.forgotten(t, p)
		home := p.personal
		if p == inTeam {
			home = team
		}
		if n := w.count(t, home, `SELECT count(*) FROM users WHERE id = $1`, p.user); n != 0 {
			t.Fatal("the person is still there")
		}
		if n := w.count(t, p.personal, `SELECT count(*) FROM users WHERE id = $1`, service); n != 0 {
			t.Fatal("the service account of the personal workspace is still there")
		}
	}
	if n := w.count(t, team, `SELECT count(*) FROM workspace_memberships`); n != 1 {
		t.Fatalf("the team has %d members, want its owner", n)
	}
}

// traces is every column of every table, as table.column, whose rows any
// scope of the world can read hold one of the needles, with what holds it.
func (w *applyWorld) traces(t *testing.T, scopes []uuid.UUID, users []uuid.UUID, needles map[string]string) map[string]string {
	t.Helper()
	ctx := context.Background()
	rows, err := w.pool.Query(ctx, `SELECT c.relname FROM pg_class c WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind IN ('r', 'p') ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(tables) < 50 {
		t.Fatalf("the tables: %d %v", len(tables), err)
	}
	var words []string
	for word := range needles {
		words = append(words, word)
	}
	out := map[string]string{}
	look := func(tenant, user uuid.UUID) {
		if err := pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true), set_config('app.user_id', $2, true),
				set_config('app.device_quarantine', 'on', true)`, tenant.String(), user.String()); err != nil {
				return err
			}
			for _, table := range tables {
				rows, err := tx.Query(ctx, `SELECT DISTINCT e.key, w FROM `+pgx.Identifier{table}.Sanitize()+` x,
					jsonb_each_text(to_jsonb(x)) e, unnest($1::text[]) w WHERE strpos(lower(e.value), w) > 0`, words)
				if err != nil {
					return err
				}
				var column, word string
				if _, err := pgx.ForEachRow(rows, []any{&column, &word}, func() error {
					name := table + "." + column
					if !strings.Contains(out[name], needles[word]) {
						out[name] += needles[word] + " "
					}
					return nil
				}); err != nil {
					return fmt.Errorf("%s: %w", table, err)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range scopes {
		look(id, uuid.Nil)
	}
	for _, id := range users {
		look(uuid.Nil, id)
	}
	return out
}

// needlesOf are the words a scan looks for a person by, plain and as bytea
// shows them.
func needlesOf(p applyPerson, addresses ...string) map[string]string {
	out := map[string]string{}
	for what, id := range map[string]uuid.UUID{"user": p.user, "sub": p.sub, "workspace": p.personal} {
		out[id.String()], out[hex.EncodeToString(id[:])], out[hex.EncodeToString([]byte(id.String()))] = what, what, what
	}
	for _, a := range addresses {
		a = strings.ToLower(a)
		out[a], out[hex.EncodeToString([]byte(a))] = "address", "address"
	}
	return out
}

// Nothing of a forgotten person is in any column of any table, nor their
// address in the ledger's file, but the ids on the list.
func TestForgetLeavesNothingBehind(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	sessionStore(t, w.pool)
	owner, p := w.person(t), w.person(t)
	past := w.at(t, "-2 days")
	team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
	other := w.team(t, "Suporte", applyMember{owner.user, "owner", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}, {id: other, role: "owner"}}})
	w.put(t, p, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	w.apply(t, p)
	w.exec(t, `UPDATE contract_workspaces SET named_at = clock_timestamp() - interval '1 hour'`)
	w.exec(t, `UPDATE contract_state SET events_from = clock_timestamp() - interval '1 hour'`)

	address, idAddress := p.user.String()[:8]+"@example.com", p.sub.String()[:8]+"@id.test"
	w.in(t, p.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE users SET name = 'Ana Souza', avatar = 'data:image/png;base64,AAAA', locale = 'pt' WHERE id = $1`, p.user)
		return err
	})

	// The person's own workspace.
	mine, moved, pending := w.number(t, p.personal), w.number(t, team), w.number(t, p.personal)
	w.reads(t, p.personal, mine, p.user)
	w.messages(t, p.personal, mine, 3)
	w.linked(t, p.personal, mine, 7)
	w.in(t, p.personal, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE devices SET pn = NULL, lid = NULL, last_connected_at = NULL WHERE id = $1`, pending); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO reader_preferences (tenant_id, user_id, device_id) VALUES ($1, $2, $3)`, p.personal, p.user, mine)
		return err
	})
	w.keychain(t, p.personal, p.user, past)
	w.service(t, p.personal, p.user, past)
	w.connection(t, p.personal, p.user, past)
	w.exec(t, `UPDATE tenants SET mcp_switched_by = $2, mcp_switched_at = now(), avatar = 'x' WHERE id = $1`, p.personal, p.user)
	for _, q := range []string{
		`INSERT INTO contract_link_checks (workspace_id, act, answered) VALUES ($1, 'link', true)`,
		`INSERT INTO contract_usage_seq (workspace_id, usage_seq) VALUES ($1, 5) ON CONFLICT DO NOTHING`,
		`INSERT INTO contract_usage_reports (workspace_id, usage_seq, measured_at, body) VALUES ($1, 5, now(), '{}')`,
		`INSERT INTO contract_ent_docs (workspace_id) VALUES ($1) ON CONFLICT DO NOTHING`,
		`INSERT INTO contract_ent_brakes (workspace_id, platform_told, by_kind) VALUES ($1, true, 'operator')`,
		`INSERT INTO contract_ent_refusals (generation, seq, workspace_id, code) VALUES (gen_random_uuid(), 1, $1, 'invalid_document')`,
		`INSERT INTO contract_command_wseq (workspace_id, producer, generation, wseq, id) VALUES ($1, 'wappie', gen_random_uuid(), 1, gen_random_uuid())`,
		`INSERT INTO contract_cloud_sections (workspace_id, section, doc_seq, measured_at, truncated, accepts, data) VALUES ($1, 'installations', 1, now(), false, '{}', '{}')`,
	} {
		w.exec(t, q, p.personal)
	}

	// A number that came from the team, while it was theirs alone.
	w.reads(t, team, moved, p.user)
	w.flags(t, team, moved, p.user, true, true, true)
	w.in(t, team, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE devices SET paused = true, pause_cause = 'person' WHERE id = $1`, moved)
		return err
	})
	if _, err := store.NewDevices(w.pool).TransferPersonal(ctx, team, p.user, moved, p.personal); err != nil {
		t.Fatalf("the move: %v", err)
	}
	w.join(t, team, applyMember{owner.user, "owner", ""})

	// What they did and had in the team, where every number has another
	// reader.
	kept, gone := w.number(t, team), w.number(t, team)
	for _, d := range []uuid.UUID{kept, gone} {
		w.reads(t, team, d, owner.user)
		w.reads(t, team, d, p.user)
	}
	item := w.keychain(t, team, p.user, past)
	assistant := w.connection(t, team, p.user, past)
	w.aiConnection(t, team, owner.user, item, past)
	w.key(t, team, p.user, uuid.Nil, past)
	w.key(t, team, p.user, p.user, past)
	w.service(t, team, p.user, past)
	w.invite(t, team, p.user, past)
	w.session(t, p.user, team, past, uuid.Nil)
	theirs := w.connection(t, team, owner.user, past)
	w.in(t, team, func(tx pgx.Tx) error {
		for _, q := range []string{
			`UPDATE device_key_grants SET granted_by = $2 WHERE tenant_id = $1`,
			`UPDATE devices SET deleted_by = $2, deleted_at = clock_timestamp(), purge_after = clock_timestamp() + interval '30 days', paused = true WHERE tenant_id = $1 AND id = '` + gone.String() + `'`,
			`UPDATE devices SET paused = true, pause_cause = coalesce(pause_cause, 'person'), paused_at = clock_timestamp(), paused_by_kind = 'person', paused_by_user = $2 WHERE tenant_id = $1`,
			`INSERT INTO device_notices (tenant_id, device_id, user_id, kind, raised_by_kind, raised_by, until)
				SELECT $1, id, '` + owner.user.String() + `', 'number_deleted', 'person', $2, purge_after FROM devices WHERE deleted_at IS NOT NULL`,
			`INSERT INTO mcp_outbound (id, tenant_id, connection_id, device_id, chat_key, kind, status, client_ref, decided_by)
				VALUES (gen_random_uuid(), $1, '` + assistant.String() + `', '` + kept.String() + `', 'c', 'send', 'sent', 'aaaaaaaaaaaaaaaaaaaaaa', $2),
				       (gen_random_uuid(), $1, '` + theirs.String() + `', '` + kept.String() + `', 'c', 'send', 'sent', 'bbbbbbbbbbbbbbbbbbbbbb', $2)`,
			`INSERT INTO ai_usage_daily (tenant_id, day, authorization_id, device_id, feature, provider, model, keychain_id, origin, requester_id, items)
				VALUES ($1, current_date, '` + assistant.String() + `', '` + kept.String() + `', 'audio', 'google', 'm', gen_random_uuid(), 'console', $2, 1),
				       ($1, current_date, '` + theirs.String() + `', '` + kept.String() + `', 'audio', 'google', 'm', gen_random_uuid(), 'console', $2, 4)`,
			`INSERT INTO mcp_connection_seen (tenant_id, user_id, connection_id) VALUES ($1, $2, '` + theirs.String() + `')`,
		} {
			if _, err := tx.Exec(ctx, q, team, p.user); err != nil {
				return fmt.Errorf("%s: %w", q, err)
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO item_events (event_id, tenant_id, type, item_id, dedupe_key, occurred_at, actor_kind, actor_sub, actor_user_id,
				reader_subs, reader_user_ids, ledgered_at, settled_at, outcome)
			VALUES (gen_random_uuid(), $1, 'linked', $2, 'k', clock_timestamp(), 'person', $3, $4, ARRAY[$3, $5]::uuid[], ARRAY[$4, $6]::uuid[],
				clock_timestamp(), clock_timestamp(), 'accepted')`, team, kept, p.sub, p.user, owner.sub, owner.user)
		return err
	})
	// A team they had left before, with a removal that ended.
	w.in(t, other, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO contract_holds (id, workspace_id, user_id, sub, role, opened_by, operator, strands, closed_at, closed_as)
			VALUES (gen_random_uuid(), $1, $2, $3, 'member', 'operator', 'ana', 1, clock_timestamp(), 'gone')`, other, p.user, p.sub); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO workspace_member_history (tenant_id, user_id, email) VALUES ($1, $2, $3)`, other, p.user, address)
		return err
	})

	// The person's own rows.
	passkey, session := uuid.New(), w.session(t, p.user, p.personal, past, uuid.Nil)
	if err := pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.user_id', $1, true)`, p.user.String()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO user_passkeys (id, user_id, credential_id, credential, label, rp_id, prf_salt, wrapped_usk)
			VALUES ($1, $2, $3, '{}', 'Telefone', 'wappie.test', $4, $5)`, passkey, p.user, randBytes(t, 16), randBytes(t, 32), randBytes(t, 61)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE sessions SET passkey_id = $1 WHERE id = $2`, passkey, session)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w.exec(t, `INSERT INTO platform_wraps (user_id, product_key_id, wrap) VALUES ($1, 'wappie:1', '\x03'::bytea || $2::bytea)`, p.user, randBytes(t, 60))
	w.exec(t, `INSERT INTO contract_person_notices (user_id, kind, at, counts) VALUES ($1, 'credentials_revoked', clock_timestamp(), '{}')`, p.user)
	w.exec(t, `INSERT INTO platform_login_tickets (ticket_hash, kind, sub, product_key_id, product_key, email, name, expires_at)
		VALUES ($1, 'link', $2, 'wappie:1', $3, $4, 'Ana Souza', clock_timestamp())`, randBytes(t, 32), p.sub, randBytes(t, 32), idAddress)
	w.exec(t, `INSERT INTO email_signup_verifications (token_hash, email, expires_at, completed_at) VALUES ($1, $2, clock_timestamp(), clock_timestamp())`, randBytes(t, 32), address)
	w.exec(t, `INSERT INTO invites (invite_id, tenant_id, created_by, expires_at, email) VALUES ($1, $2, $3, clock_timestamp(), $4)`, randBytes(t, 32), other, owner.user, address)
	w.exec(t, `INSERT INTO platform_key_pins (sub, product_key_id, product_key) VALUES ($1, 'wappie:1', $2)`, p.sub, randBytes(t, 32))
	w.exec(t, `INSERT INTO security_events (kind, user_id, sub) VALUES ('platform_linked', $1, $2)`, p.user, p.sub)
	w.exec(t, `INSERT INTO contract_persons (sub) VALUES ($1) ON CONFLICT DO NOTHING`, p.sub)

	scopes, needles := append(w.tenants(t), p.personal), needlesOf(p, address, idAddress, "Ana Souza")
	before := w.traces(t, scopes, []uuid.UUID{p.user}, needles)
	if len(before) < 45 {
		t.Fatalf("the fixture names the person in %d columns only: %v", len(before), before)
	}

	w.waits(t, p, "0 days")
	w.approved(t, p, true)
	for _, d := range []uuid.UUID{mine, moved} {
		w.in(t, p.personal, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DELETE FROM whatsmeow_device WHERE jid IN (SELECT wa_leftover->>'jid' FROM devices)`)
			return err
		})
		if res, err := w.purge(d, p, store.PurgeOptions{}); err != nil || !res.Final {
			t.Fatalf("the purge: %+v %v", res, err)
		}
	}
	path := w.settles(t)
	w.told(t)
	w.answers(t, p)
	w.cleans(t, p)
	if left, err := w.c.ClosingTraces(ctx, p.sub); err != nil || len(left) != 0 {
		t.Fatalf("cleaned, there is left %+v %v", left, err)
	}
	w.told(t)
	w.forgotten(t, p)
	var seen time.Time
	if err := w.pool.QueryRow(ctx, `SELECT subscribed_at FROM contract_accounts WHERE sub = $1`, p.sub).Scan(&seen); err != nil {
		t.Fatal(err)
	}
	if removed, err := w.c.ForgetIntent(ctx, p.sub, seen); err != nil || !removed {
		t.Fatalf("the unsubscribe: %v %v", removed, err)
	}
	if _, err := w.c.TrimCommands(ctx); err != nil {
		t.Fatal(err)
	}

	allowed := map[string]string{
		// 13 months.
		"contract_closings.sub": "sub ", "contract_holds.sub": "sub ",
		// The next migration trims them.
		"platform_key_pins.sub": "sub ", "security_events.sub": "sub ", "security_events.user_id": "user ",
		// The team's events, for their 30 days.
		"item_events.actor_sub": "sub ", "item_events.reader_subs": "sub ", "item_events.reader_user_ids": "user ", "item_events.to_tenant_id": "workspace ",
	}
	for column, what := range w.traces(t, scopes, []uuid.UUID{p.user}, needles) {
		if allowed[column] != what {
			t.Errorf("%s still holds the %s", column, what)
		}
		delete(allowed, column)
	}
	for column := range allowed {
		t.Errorf("%s is on the list and holds nothing: the fixture misses it", column)
	}
	if n := w.count(t, team, `SELECT count(*) FROM item_events x WHERE type IN ('linked', 'identity_updated') AND (actor_sub = $1 OR $1 = ANY (reader_subs) OR $2 = ANY (reader_user_ids))`,
		p.sub, p.user); n != 0 {
		t.Errorf("%d events kept for a number's life name the person", n)
	}
	file, err := os.ReadFile(path)
	if err != nil || len(file) == 0 {
		t.Fatalf("the ledger: %v", err)
	}
	for word, what := range needles {
		if strings.Contains(strings.ToLower(string(file)), word) && what != "workspace" {
			t.Errorf("the ledger's file holds the %s", what)
		}
	}
	if c, _ := w.closing(t, p); c.user != nil || c.workspace != nil {
		t.Errorf("the closing keeps ids: %+v", c)
	}
}

// Every foreign key to users has its place in the closing.
func TestEveryKeyToUsersIsListed(t *testing.T) {
	w := newApplyWorld(t)
	rows, err := w.pool.Query(context.Background(), `SELECT c.conrelid::regclass::text || '.' || a.attname || ' ' || c.confdeltype::text FROM pg_constraint c
		JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
		WHERE c.contype = 'f' AND c.confrelid = 'users'::regclass ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	real, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(real) < 30 {
		t.Fatalf("the keys: %v %v", real, err)
	}
	listed := store.UserKeysForTest()
	for _, k := range real {
		name, rule, _ := strings.Cut(k, " ")
		end, ok := listed[name]
		// CASCADE, SET NULL and NO ACTION, as the closing counts on them.
		want := map[string][]string{"c": {"delete", "stops", "person"}, "n": {"null"}, "a": {"service"}}[rule]
		if !ok || !slices.Contains(want, end) {
			t.Errorf("%s (on delete %s) is listed as %q", name, rule, end)
		}
		delete(listed, name)
	}
	for name := range listed {
		t.Errorf("%s is listed and is no key to users", name)
	}

	// The same of the tables with a workspace's rows that its deletion does
	// not take.
	if rows, err = w.pool.Query(context.Background(), `SELECT c.relname FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid
		WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind = 'r' AND a.attname IN ('workspace_id', 'tenant_id') AND NOT a.attisdropped
		  AND NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = c.oid AND k.contype = 'f' AND a.attnum = ANY (k.conkey)
			AND k.confrelid <> 'users'::regclass AND k.confdeltype = 'c')
		ORDER BY 1`); err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	// Each kept until its own time: 30 days, 13 months; the home of users
	// and user_logins goes with them.
	kept := append(store.ContractRowsForTest(), "contract_commands", "contract_operator_acts", "users", "user_logins")
	slices.Sort(kept)
	if !slices.Equal(tables, kept) {
		t.Errorf("the tables no cascade reaches: %v, want %v", tables, kept)
	}
}

// scrubbed is a world whose p, removed from the team before the closing, has
// an open hold there and is otherwise gone; h is the hold and sealed what it
// kept.
func scrubbed(t *testing.T, before func(w *heldWorld)) (w *heldWorld, h store.Hold, sealed []string) {
	t.Helper()
	w = newHeldWorld(t)
	w.lists(t, w.p, "member")
	w.apply(t, w.p)
	if before != nil {
		before(w)
	}
	h, _ = w.removed(t, w.p)
	sealed = w.kept(t, h)
	if len(sealed) != 2 {
		t.Fatalf("the hold keeps %v", sealed)
	}
	w.number(t, w.p.personal)
	w.purged(t, w.p)
	w.cleans(t, w.p)
	want := []store.ClosingBlocker{store.BlockerHoldOpen}
	if end := w.forgets(t, w.p); end.Forgotten || !end.Scrubbed || !slices.Equal(end.Blockers, want) {
		t.Fatalf("with an open hold: %+v", end)
	}
	return w, h, sealed
}

// An open hold in another workspace keeps the account that opens its keys,
// disabled and with no name or address, and nothing else; released, the
// person is forgotten, however late.
func TestForgetWithAHoldElsewhere(t *testing.T) {
	var key, wrap []byte
	w, h, sealed := scrubbed(t, func(w *heldWorld) {
		wrap = append([]byte{3}, randBytes(t, 60)...)
		w.exec(t, `INSERT INTO platform_wraps (user_id, product_key_id, wrap) VALUES ($1, 'wappie:1', $2)`, w.p.user, wrap)
		w.session(t, w.p.user, w.p.personal, w.at(t, "-1 hour"), uuid.Nil)
		w.in(t, w.p.personal, func(tx pgx.Tx) error {
			return tx.QueryRow(context.Background(), `UPDATE users SET name = 'Ana Souza', avatar = 'x', locale = 'pt' WHERE id = $1 RETURNING public_key`, w.p.user).Scan(&key)
		})
	})
	same := func(when string) {
		t.Helper()
		if got := w.kept(t, h); !slices.Equal(got, sealed) {
			t.Fatalf("%s the hold keeps %v, want %v", when, got, sealed)
		}
	}
	same("scrubbed,")
	var name, avatar, email, status, by, linked string
	var locale *string
	var gotKey, gotWrap []byte
	w.in(t, w.p.personal, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT u.name, u.avatar, u.locale, u.email, u.status, u.disabled_by, u.public_key, pi.email, pw.wrap FROM users u
			JOIN platform_identities pi ON pi.user_id = u.id JOIN platform_wraps pw ON pw.user_id = u.id WHERE u.id = $1`, w.p.user).
			Scan(&name, &avatar, &locale, &email, &status, &by, &gotKey, &linked, &gotWrap)
	})
	if name != "" || avatar != "" || locale != nil || email != "closed-"+w.p.user.String()+"@invalid" || linked != email || status != "disabled" || by != "contract" {
		t.Fatalf("the account: %q %q %v %q %q %s by %s", name, avatar, locale, email, linked, status, by)
	}
	if !slices.Equal(gotKey, key) || !slices.Equal(gotWrap, wrap) {
		t.Fatal("the account's key changed")
	}
	left := w.traces(t, append(w.tenants(t), w.p.personal), []uuid.UUID{w.p.user},
		needlesOf(w.p, "Ana Souza", w.p.user.String()[:8]+"@example.com", w.p.sub.String()[:8]+"@id.test"))
	for column, what := range left {
		if strings.Contains(what, "address") || strings.HasPrefix(column, "sessions.") || strings.HasPrefix(column, "tenants.") {
			t.Errorf("%s still holds the %s", column, what)
		}
	}

	// The closed document, a new one too, has nothing left to do.
	at := w.at(t, "0 seconds")
	w.put(t, w.p, docSpec{status: "closed", disabled: &at})
	if r := w.apply(t, w.p); r.Held != "" || r.Changed() {
		t.Fatalf("an apply: %+v", r)
	}
	if a := w.plan(t).Actions; len(a) != 1 || a[0].Kind != store.PlanHoldOpen {
		t.Fatalf("a dry run: %+v", a)
	}
	if r, err := w.c.ExcludeClosingNumber(context.Background(), w.p.sub); err != nil || r.Number != nil {
		t.Fatalf("a next number: %+v %v", r, err)
	}
	w.answers(t, w.p)

	// Again, and a year and two months later, it is as it was.
	sum := w.checksum(t)
	if end := w.forgets(t, w.p); end.Forgotten || !end.Scrubbed {
		t.Fatalf("again: %+v", end)
	}
	if w.checksum(t) != sum {
		t.Fatal("the second one wrote")
	}
	w.exec(t, `UPDATE contract_closings SET seen_at = seen_at - interval '14 months', confirmed_at = confirmed_at - interval '14 months',
		purge_due_at = purge_due_at - interval '14 months', approved_at = approved_at - interval '14 months'`)
	w.exec(t, `UPDATE contract_holds SET opened_at = opened_at - interval '15 months'`)
	if _, _, err := store.Housekeeping(context.Background(), w.pool, time.Hour); err != nil {
		t.Fatal(err)
	}
	same("14 months later,")
	w.answers(t, w.p)
	if _, err := w.c.ReleaseHold(context.Background(), h.ID, "ana", 1); err != nil {
		t.Fatalf("the release: %v", err)
	}
	w.cleans(t, w.p)
	w.settles(t)
	w.answers(t, w.p)
	w.forgotten(t, w.p)
}

// The platform opens the account of a scrubbed person again: they are back
// with an empty personal workspace, their team and its keys, and an older
// linked account takes its address at the next sign-in.
func TestScrubbedPersonComesBack(t *testing.T) {
	w, h, sealed := scrubbed(t, func(w *heldWorld) {
		w.exec(t, `ALTER TABLE platform_identities DISABLE TRIGGER USER`)
		w.exec(t, `UPDATE platform_identities SET linked_from = 'legacy' WHERE sub = $1`, w.p.sub)
		w.exec(t, `ALTER TABLE platform_identities ENABLE TRIGGER USER`)
		w.exec(t, `INSERT INTO platform_wraps (user_id, product_key_id, wrap) VALUES ($1, 'wappie:1', '\x03'::bytea || $2::bytea)`, w.p.user, randBytes(t, 60))
		w.in(t, w.p.personal, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `UPDATE users SET auth_hash = 'h', kdf_salt = $2, kdf_params = '{}', wrapped_usk = 'w', recovery_wrap = 'r', recovery_hash = 'r' WHERE id = $1`,
				w.p.user, randBytes(t, 16))
			return err
		})
	})
	if n := w.count(t, w.p.personal, `SELECT count(*) FROM users WHERE id = $1 AND num_nonnulls(auth_hash, kdf_salt, kdf_params, wrapped_usk, recovery_wrap, recovery_hash) = 0`,
		w.p.user); n != 1 {
		t.Fatal("the old password is still there")
	}
	at := w.at(t, "0 seconds")
	w.put(t, w.p, docSpec{disabled: &at, teams: []docTeam{{id: w.team, role: "member"}}})
	r := w.apply(t, w.p)
	if status, _ := w.account(t, w.p); status != "active" || r.Held != "" {
		t.Fatalf("active again: %s, held %q, %v", status, r.Held, kinds(r))
	}
	if _, found := w.closing(t, w.p); found {
		t.Fatal("the closing did not end")
	}
	if role, _ := w.membership(t, w.p.personal, w.p.user); role != "owner" {
		t.Fatalf("their role in their workspace: %q", role)
	}
	if role, _ := w.membership(t, w.team, w.p.user); role != "member" {
		t.Fatalf("their role in the team: %q", role)
	}
	if got := w.live(t, w.p); !slices.Equal(got, sealed) || len(w.open(t)) != 0 {
		t.Fatalf("the keys of hold %s: %v, want %v", h.ID, got, sealed)
	}
	users := store.NewUsers(w.pool)
	ident, err := users.PlatformIdentity(context.Background(), w.p.sub)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"nova@example.com", "outra@example.com"} {
		if err := users.SyncPlatformEmail(context.Background(), ident, address); err != nil {
			t.Fatal(err)
		}
		// A linked older account keeps the address it has.
		if n := w.count(t, w.p.personal, `SELECT count(*) FROM users WHERE id = $1 AND email = 'nova@example.com'`, w.p.user); n != 1 {
			t.Fatalf("after a sign-in as %s, the account has another address", address)
		}
	}
	w.signIn(t, w.p, w.p.personal, w.at(t, "0 seconds"))
	if r := w.apply(t, w.p); len(r.Actions) != 0 {
		t.Fatalf("a second apply: %v", kinds(r))
	}
}

// Back, and closed again before they signed in, the person's new closing is
// one like any other, though the account still has the emptied address.
func TestScrubbedPersonClosesAgain(t *testing.T) {
	ctx := context.Background()
	w, _, _ := scrubbed(t, nil)
	at := w.at(t, "0 seconds")
	w.put(t, w.p, docSpec{disabled: &at})
	w.apply(t, w.p)
	w.waits(t, w.p, "0 days")
	if r := w.row(t, w.p); r.State != store.ClosingWaiting {
		t.Fatalf("the new closing: %+v", r)
	}
	if r, err := w.c.CancelClosing(ctx, w.p.sub, "ana", false); err != nil || !r.Enabled {
		t.Fatalf("its cancel: %+v %v", r, err)
	}
}

// Over 13 months after a closing the platform answers not_found, for ever.
// Neither the hold's release nor the end of the closing waits for it then,
// and nothing else goes by it.
func TestForgetOutlivesThePlatformsRecord(t *testing.T) {
	w, h, _ := scrubbed(t, nil)
	p := w.p
	notFound := func() {
		t.Helper()
		if err := w.c.Unfollowed(context.Background(), p.sub); err != nil {
			t.Fatal(err)
		}
	}
	release := func(id uuid.UUID) error { _, err := w.c.ReleaseHold(context.Background(), id, "ana", 1); return err }
	outlived := func(what string, want bool) {
		t.Helper()
		if got, err := w.c.HoldOutlived(context.Background(), h.ID); err != nil || got != want {
			t.Fatalf("%s: outlived %v %v, want %v", what, got, err, want)
		}
		if !want {
			w.unchanged(t, what, store.ErrHoldNoAnswer, func() error { return release(h.ID) })
			if end := w.forgets(t, p); !slices.Contains(end.Blockers, store.BlockerNotAllowed) {
				t.Fatalf("%s: the end %+v", what, end)
			}
		}
	}
	notFound()
	outlived("in the first 13 months", false)
	w.exec(t, `UPDATE contract_closings SET seen_at = seen_at - interval '13 months 1 day', confirmed_at = confirmed_at - interval '13 months',
		purge_due_at = purge_due_at - interval '13 months', approved_at = approved_at - interval '13 months'`)
	w.exec(t, `UPDATE contract_holds SET opened_at = opened_at - interval '14 months'`)
	w.exec(t, `UPDATE contract_accounts SET status = 'active'`)
	outlived("a stored document that is not closed", false)
	w.exec(t, `UPDATE contract_accounts SET status = 'closed' WHERE sub = $1`, p.sub)
	name := func(email string) {
		w.in(t, p.personal, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `UPDATE users SET email = $2 WHERE id = $1`, p.user, email)
			return err
		})
	}
	name("ana@example.com")
	if got, err := w.c.HoldOutlived(context.Background(), h.ID); err != nil || got {
		t.Fatalf("an account that is not emptied: outlived %v %v", got, err)
	}
	w.unchanged(t, "an account that is not emptied", store.ErrHoldNoAnswer, func() error { return release(h.ID) })
	name("closed-" + p.user.String() + "@invalid")
	outlived("over 13 months", true)
	w.settle(t, "unread")
	w.unchanged(t, "an unsettled generation", store.ErrHoldUnsettled, func() error { return release(h.ID) })
	if end := w.forgets(t, p); !slices.Contains(end.Blockers, store.BlockerNotAllowed) {
		t.Fatalf("an unsettled generation: %+v", end)
	}
	w.settle(t, "")
	if end := w.forgets(t, p); !end.Scrubbed || end.Forgotten {
		t.Fatalf("with the hold open: %+v", end)
	}
	if err := release(h.ID); err != nil {
		t.Fatalf("the release: %v", err)
	}
	w.settles(t)
	w.cleans(t, p)
	w.forgotten(t, p)
}

// An operator lifts a hold older than what the closings are kept for.
func TestForgetLeavesAnOldHoldLiftable(t *testing.T) {
	ctx := context.Background()
	w, h, sealed := scrubbed(t, nil)
	w.exec(t, `UPDATE contract_holds SET opened_at = opened_at - interval '15 months'`)
	w.exec(t, `UPDATE contract_closings SET seen_at = seen_at - interval '14 months', confirmed_at = confirmed_at - interval '14 months'`)
	if _, _, err := store.Housekeeping(ctx, w.pool, time.Hour); err != nil {
		t.Fatal(err)
	}
	at := w.at(t, "0 seconds")
	w.put(t, w.p, docSpec{disabled: &at, teams: []docTeam{{id: w.team, role: "member"}}})
	if _, err := w.c.LiftHold(ctx, h.ID, "ana"); err != nil {
		t.Fatalf("the lift: %v", err)
	}
	if got := w.live(t, w.p); !slices.Equal(got, sealed) {
		t.Fatalf("the keys: %v, want %v", got, sealed)
	}
	if r := w.apply(t, w.p); r.Held != "" {
		t.Fatalf("the apply: %+v", r)
	}
}

func TestCancelRefusedAfterTheScrub(t *testing.T) {
	ctx := context.Background()
	w, _, _ := scrubbed(t, nil)
	for _, partly := range []bool{false, true} {
		w.unchanged(t, "a cancel", store.ErrClosingScrubbed, func() error {
			_, err := w.c.CancelClosing(ctx, w.p.sub, "ana", partly)
			return err
		})
	}
}

// Two teams keep their numbers, their keys and what other people did in
// them; only the person's own assistants and saved AI keys go, as counted
// before. It runs on one connection, whose triggers have their plans.
func TestForgetKeepsTheTeam(t *testing.T) {
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	config := w.pool.Config()
	config.MaxConns = 1
	one, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(one.Close)
	keys := store.NewKeys(one)
	past := w.at(t, "-2 days")
	type fixture struct{ team, device, mine, theirs uuid.UUID }
	var teams []fixture
	for _, name := range []string{"Vendas", "Suporte"} {
		f := fixture{team: w.team(t, name, applyMember{owner.user, "owner", ""}, applyMember{p.user, "admin", ""})}
		f.device = w.number(t, f.team)
		w.reads(t, f.team, f.device, p.user)
		fingerprint, err := keys.ArchiveKeyFingerprintAt(context.Background(), f.team, f.device, 1)
		if err != nil {
			t.Fatal(err)
		}
		w.flags(t, f.team, f.device, owner.user, true, true, true)
		if err := keys.PutGrant(context.Background(), store.Grant{TenantID: f.team, DeviceID: f.device, UserID: owner.user, Epoch: 1,
			SealedDSK: []byte("sealed"), Fingerprint: fingerprint}, &p.user); err != nil {
			t.Fatal(err)
		}
		w.messages(t, f.team, f.device, 3)
		item := w.keychain(t, f.team, p.user, past)
		f.mine, f.theirs = w.aiConnection(t, f.team, p.user, item, past), w.connection(t, f.team, owner.user, past)
		w.in(t, f.team, func(tx pgx.Tx) error {
			for i, c := range []uuid.UUID{f.mine, f.theirs, f.theirs} {
				if _, err := tx.Exec(context.Background(), `INSERT INTO mcp_outbound (id, tenant_id, connection_id, device_id, chat_key, kind, status, client_ref, decided_by)
					VALUES (gen_random_uuid(), $1, $2, $3, 'c', 'send', 'sent', $4, $5)`, f.team, c, f.device, fmt.Sprintf("%022d", i), p.user); err != nil {
					return err
				}
			}
			for _, u := range []struct {
				c, by uuid.UUID
				n     int
			}{{f.mine, p.user, 1}, {f.mine, owner.user, 2}, {f.theirs, p.user, 4}, {f.theirs, owner.user, 8}} {
				if _, err := tx.Exec(context.Background(), `INSERT INTO ai_usage_daily (tenant_id, day, authorization_id, device_id, feature, provider, model, keychain_id, origin, requester_id, items)
					VALUES ($1, current_date, $2, $3, 'audio', 'google', 'm', $4, 'console', $5, $6)`, f.team, u.c, f.device, item, u.by, u.n); err != nil {
					return err
				}
			}
			return nil
		})
		teams = append(teams, f)
	}
	w.closes(t, p)
	for _, f := range teams {
		w.in(t, f.team, func(tx pgx.Tx) error {
			for _, table := range []string{"device_key_grants", "device_permissions", "workspace_memberships"} {
				if _, err := tx.Exec(context.Background(), `DELETE FROM `+table+` WHERE user_id = $1`, p.user); err != nil {
					return err
				}
			}
			return nil
		})
	}
	w.exec(t, `DELETE FROM contract_closings`)
	w.exec(t, `UPDATE contract_holds SET closed_at = clock_timestamp(), closed_as = 'gone' WHERE closed_at IS NULL`)
	w.purged(t, p)
	w.told(t)

	state := func(f fixture) (out string) {
		t.Helper()
		w.in(t, f.team, func(tx pgx.Tx) error {
			return tx.QueryRow(context.Background(), `SELECT concat_ws(' ',
				(SELECT string_agg(user_id || ':' || device_id || ':' || epoch || ':' || encode(sealed_dsk, 'hex'), ',' ORDER BY user_id) FROM device_key_grants),
				(SELECT string_agg(to_jsonb(d)::text, ',') FROM devices d), (SELECT count(*) FROM messages), (SELECT count(*) FROM device_archive_keys),
				(SELECT string_agg(user_id || role, ',' ORDER BY user_id) FROM workspace_memberships),
				(SELECT count(*) FROM mcp_outbound WHERE connection_id = $1), (SELECT sum(items) FROM ai_usage_daily WHERE authorization_id = $1),
				(SELECT sum(items) FROM ai_usage_daily WHERE authorization_id = $1 AND requester_id = $2))`, f.theirs, owner.user).Scan(&out)
		})
		return out
	}
	was := []string{state(teams[0]), state(teams[1])}
	detail, err := w.c.ClosingOf(context.Background(), p.sub, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := store.NewContract(one)
	for i, f := range teams {
		r, err := c.CleanClosing(context.Background(), p.sub, f.team)
		if err != nil {
			t.Fatal(err)
		}
		// The saved key went with their removal, or with the account.
		want := store.ClosingLoss{Workspace: f.team, SavedKeys: r.Loss.SavedKeys, Assistants: 1, Sends: 1, Used: 2}
		if r.Loss != want || !slices.Contains(detail.Losses, r.Loss) {
			t.Errorf("the loss: %+v, shown %+v", r.Loss, detail.Losses)
		}
		if n := w.count(t, f.team, `SELECT (SELECT count(*) FROM mcp_connections WHERE id = $1) + (SELECT count(*) FROM mcp_outbound WHERE connection_id = $1)
			+ (SELECT count(*) FROM ai_usage_daily WHERE authorization_id = $1)`, f.mine); n != 0 {
			t.Errorf("their assistant has %d rows left", n)
		}
		if got := state(f); got != was[i] {
			t.Errorf("the team changed:\n%s\nwas\n%s", got, was[i])
		}
	}
	end, err := c.ForgetClosing(context.Background(), p.sub, w.files(t, p.personal, nil))
	if err != nil || !end.Forgotten {
		t.Fatalf("the forgetting: %+v %v", end, err)
	}
	for i, f := range teams {
		if got := state(f); got != was[i] {
			t.Errorf("the forgetting changed the team:\n%s\nwas\n%s", got, was[i])
		}
	}
}

// A clean is refused before its time, and where the person still is.
func TestCleanClosingRefusals(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
	w.exec(t, `UPDATE tenants SET mcp_switched_by = $2 WHERE id = $1`, team, p.user)
	w.number(t, p.personal)
	clean := func(workspace uuid.UUID) func() error {
		return func() error { _, err := w.c.CleanClosing(ctx, p.sub, workspace); return err }
	}
	w.waits(t, p, "0 days")
	w.unchanged(t, "not approved", store.ErrClosingWaits, clean(team))
	w.approved(t, p, true)
	w.unchanged(t, "not purged", store.ErrClosingWaits, clean(team))
	w.exec(t, `DELETE FROM contract_closings`)
	w.purged(t, p)
	w.unchanged(t, "their own workspace", store.ErrClosingMismatch, clean(p.personal))
	w.join(t, team, applyMember{p.user, "member", ""})
	w.unchanged(t, "still a member", store.ErrClosingWaits, clean(team))
	w.in(t, team, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM workspace_memberships WHERE user_id = $1`, p.user)
		return err
	})
	assistant := w.connection(t, team, p.user, w.at(t, "0 seconds"))
	w.unchanged(t, "an assistant lives", store.ErrClosingWaits, clean(team))
	w.exec(t, `UPDATE mcp_connections SET status = 'revoked', revoked_at = clock_timestamp() WHERE id = $1`, assistant)
	w.unchanged(t, "its reader is not told", store.ErrClosingWaits, clean(team))
	w.told(t)
	if err := clean(team)(); err != nil {
		t.Fatal(err)
	}
	if n := w.count(t, team, `SELECT count(*) FROM mcp_connections`); n != 0 {
		t.Fatal("the assistant is still there")
	}
}

// A file under the workspace's prefix that no row knows stops the
// forgetting and is counted; one another workspace owns or names does not.
func TestFileWithNoRowStopsTheForgetting(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	p := w.person(t)
	team := w.team(t, "Vendas", applyMember{w.person(t).user, "owner", ""})
	device := w.number(t, team)
	prefix := p.personal.String() + "/"
	w.messages(t, team, device, 2)
	w.in(t, team, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO storage_objects (tenant_id, object_key, bytes) VALUES ($1, $2, 1)`, team, prefix+"aa/owned"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO media (message_uid, tenant_id, media_type, object_key) SELECT uid, tenant_id, 'image', $1 FROM messages LIMIT 1`, prefix+"aa/named")
		if err != nil {
			return err
		}
		// Named by an attachment and not charged.
		_, err = tx.Exec(ctx, `DELETE FROM storage_objects WHERE object_key = $1`, prefix+"aa/named")
		return err
	})
	w.purged(t, p)
	stranger := team.String() + "/aa/other"
	known := bucketKeys{prefix + "aa/owned", prefix + "aa/named", stranger}
	const rows = `SELECT count(*) FROM storage_objects`
	charged := w.count(t, team, rows)
	f := w.files(t, p.personal, append(known, prefix+"bb/lost"))
	if f.Files != 3 || f.Left != 1 {
		t.Fatalf("the look: %+v", f)
	}
	if end, err := w.c.ForgetClosing(ctx, p.sub, f); err != nil || !slices.Equal(end.Blockers, []store.ClosingBlocker{store.BlockerFilesLeft}) {
		t.Fatalf("with a lost file: %+v %v", end, err)
	}
	if f = w.files(t, p.personal, known); f.Files != 2 || f.Left != 0 {
		t.Fatalf("the look: %+v", f)
	}
	if end, err := w.c.ForgetClosing(ctx, p.sub, f); err != nil || !end.Forgotten {
		t.Fatalf("without: %+v %v", end, err)
	}
	if n := w.count(t, team, rows); n != charged {
		t.Fatalf("the team has %d files, had %d", n, charged)
	}
}

// The sweep of orphan service accounts beside the forgetting, in either
// order: neither fails and the person goes.
func TestForgetBesideSweep(t *testing.T) {
	for _, sweepFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("sweep first %v", sweepFirst), func(t *testing.T) {
			w := newApplyWorld(t)
			p := w.person(t)
			at := w.at(t, "-1 hour")
			service := w.service(t, p.personal, p.user, at)
			w.number(t, p.personal)
			w.purged(t, p)
			w.key(t, p.personal, p.user, service, at)
			w.in(t, p.personal, func(tx pgx.Tx) error {
				_, err := tx.Exec(context.Background(), `DELETE FROM workspace_memberships WHERE user_id = $1`, service)
				return err
			})
			f := w.files(t, p.personal, nil)
			var end store.ClosingEnd
			forget := func() (err error) { end, err = w.c.ForgetClosing(context.Background(), p.sub, f); return err }
			sweep := func() error { _, err := w.c.SweepOrphanServices(context.Background()); return err }
			calls := []func() error{forget, sweep}
			if sweepFirst {
				slices.Reverse(calls)
			}
			if errs := inOrder(t, w.pool, p.personal, calls[0], calls[1:]...); errs[0] != nil || errs[1] != nil || !end.Forgotten {
				t.Fatalf("%v, %+v", errs, end)
			}
		})
	}
}

// A write in a team that names the person, not committed when the
// forgetting begins, is waited for and seen.
func TestForgetBesideATeamWriter(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	p := w.person(t)
	team := w.team(t, "Vendas", applyMember{w.person(t).user, "owner", ""})
	w.number(t, p.personal)
	w.purged(t, p)
	f := w.files(t, p.personal, nil)
	tx, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // committed below
	var pid int
	if err := tx.QueryRow(ctx, `UPDATE tenants SET mcp_switched_by = $2 WHERE id = $1 RETURNING pg_backend_pid()`, team, p.user).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	type result struct {
		end store.ClosingEnd
		err error
	}
	done := make(chan result, 1)
	go func() { end, err := w.c.ForgetClosing(ctx, p.sub, f); done <- result{end, err} }()
	waitBlockedOn(t, w.pool, pid, 1)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.err != nil || !slices.Equal(r.end.Blockers, []store.ClosingBlocker{store.BlockerTracesLeft}) {
		t.Fatalf("beside the write: %+v %v", r.end, r.err)
	}
	w.cleans(t, p)
	w.forgotten(t, p)
	if _, err := w.pool.Exec(ctx, `UPDATE tenants SET mcp_switched_by = $2 WHERE id = $1`, team, p.user); err == nil {
		t.Fatal("a write after it names nobody and went through")
	}
}

// The forgotten person's subscription is the sweep's, whose signed
// unsubscribe finishes the closing; one an older release's sweep removed is
// finished by the repair, and an open one by neither.
func TestForgottenClosingIsUnsubscribed(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	p, open := w.person(t), w.person(t)
	w.waits(t, open, "0 days")
	w.purged(t, p)
	w.forgotten(t, p)
	orphans, err := w.c.Orphans(ctx, 0, 10)
	if err != nil || len(orphans) != 1 || orphans[0].Sub != p.sub {
		t.Fatalf("the sweep's work: %+v %v", orphans, err)
	}
	done := func(want bool) {
		t.Helper()
		if n, err := w.c.FinishClosings(ctx); err != nil || n != 0 {
			t.Fatalf("the repair: %d %v", n, err)
		}
		var got bool
		if err := w.pool.QueryRow(ctx, `SELECT unsubscribed_at IS NOT NULL FROM contract_closings WHERE sub = $1`, p.sub).Scan(&got); err != nil || got != want {
			t.Fatalf("unsubscribed %v %v, want %v", got, err, want)
		}
	}
	if removed, err := w.c.ForgetIntent(ctx, p.sub, orphans[0].SubscribedAt.Add(-time.Second)); err != nil || removed {
		t.Fatalf("another intent: %v %v", removed, err)
	}
	done(false)
	if removed, err := w.c.ForgetIntent(ctx, p.sub, orphans[0].SubscribedAt); err != nil || !removed {
		t.Fatalf("the unsubscribe: %v %v", removed, err)
	}
	done(true)
	w.exec(t, `UPDATE contract_closings SET unsubscribed_at = NULL`)
	if n, err := w.c.FinishClosings(ctx); err != nil || n != 1 {
		t.Fatalf("the repair: %d %v", n, err)
	}
	done(true)
}

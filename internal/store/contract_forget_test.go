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

// leavesKey leaves p's key of a team's number behind their membership, which
// nothing should: a key that nobody gave, and no other trace.
func (w *applyWorld) leavesKey(t *testing.T, team uuid.UUID, p applyPerson) {
	t.Helper()
	device := w.number(t, team)
	w.join(t, team, applyMember{p.user, "member", ""})
	w.in(t, team, func(tx pgx.Tx) error {
		if _, err := tx.Exec(context.Background(), `INSERT INTO device_key_grants (tenant_id, device_id, user_id, epoch, sealed_dsk) VALUES ($1, $2, $3, 1, 'k')`,
			team, device, p.user); err != nil {
			return err
		}
		_, err := tx.Exec(context.Background(), `DELETE FROM workspace_memberships WHERE user_id = $1`, p.user)
		return err
	})
	if n := w.count(t, team, `SELECT count(*) FROM device_key_grants WHERE user_id = $1`, p.user); n != 1 {
		t.Fatalf("%d keys left behind, want 1", n)
	}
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
		{"a team number's key", func(t *testing.T, w *world) func() {
			w.leavesKey(t, w.team, w.p)
			return func() {
				w.in(t, w.team, func(tx pgx.Tx) error {
					_, err := tx.Exec(context.Background(), `DELETE FROM device_key_grants WHERE user_id = $1`, w.p.user)
					return err
				})
			}
		}, []store.ClosingBlocker{store.BlockerTracesLeft}},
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

// everywhere is a world whose p left a trace in every table that can name a
// person, with the closing's numbers purged and every other workspace
// cleaned: only the forgetting is left to do.
type everywhere struct {
	*applyWorld
	p                applyPerson
	team, kept, mine uuid.UUID
	scopes           []uuid.UUID
	needles          map[string]string
	// ledger is its file.
	ledger string
}

// left is what still holds a trace.
func (w *everywhere) left(t *testing.T) map[string]string {
	t.Helper()
	return w.traces(t, w.scopes, []uuid.UUID{w.p.user}, w.needles)
}

// only checks that the traces left are the listed ones, each of them there.
func (w *everywhere) only(t *testing.T, allowed map[string]string) {
	t.Helper()
	for column, what := range w.left(t) {
		if allowed[column] != what {
			t.Errorf("%s still holds the %s", column, what)
		}
		delete(allowed, column)
	}
	for column := range allowed {
		t.Errorf("%s is on the list and holds nothing: the fixture misses it", column)
	}
}

// newEverywhere makes one; held has the closing leave an open hold in a
// team whose number p alone read.
func newEverywhere(t *testing.T, held bool) *everywhere {
	t.Helper()
	w := newApplyWorld(t)
	ctx := context.Background()
	sessionStore(t, w.pool)
	owner, p := w.person(t), w.person(t)
	past := w.at(t, "-2 days")
	team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
	other := w.team(t, "Suporte", applyMember{owner.user, "owner", ""})
	owners, places := []docTeam{{id: team, role: "owner"}, {id: other, role: "owner"}}, []docTeam{{id: team, role: "owner"}}
	if held {
		alone := w.team(t, "Compras", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
		w.reads(t, alone, w.number(t, alone), p.user)
		owners, places = append(owners, docTeam{id: alone, role: "owner"}), append(places, docTeam{id: alone, role: "member"})
	}
	w.put(t, owner, docSpec{teams: owners})
	w.put(t, p, docSpec{teams: places})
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
	w.exec(t, `INSERT INTO contract_kept_services (tenant_id, user_id, sub) VALUES ($1, $2, $3)`, team, w.service(t, team, owner.user, past), p.sub)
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
	if len(before) < 46 {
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
	return &everywhere{applyWorld: w, p: p, team: team, kept: kept, mine: mine, scopes: scopes, needles: needles, ledger: path}
}

// Nothing of a forgotten person is in any column of any table, nor their
// address in the ledger's file, but the ids on the list.
func TestForgetLeavesNothingBehind(t *testing.T) {
	ctx := context.Background()
	w := newEverywhere(t, false)
	p, team := w.p, w.team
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

	w.only(t, map[string]string{
		// 13 months.
		"contract_closings.sub": "sub ", "contract_holds.sub": "sub ",
		"platform_key_pins.sub": "sub ", "security_events.sub": "sub ", "security_events.user_id": "user ",
		// The team's events, for their 30 days.
		"item_events.actor_sub": "sub ", "item_events.reader_subs": "sub ", "item_events.reader_user_ids": "user ", "item_events.to_tenant_id": "workspace ",
	})
	if n := w.count(t, team, `SELECT count(*) FROM contract_kept_services WHERE sub = $1`, uuid.Nil); n != 1 {
		t.Errorf("%d service accounts are kept for nobody, want 1", n)
	}
	if n := w.count(t, team, `SELECT count(*) FROM item_events x WHERE type IN ('linked', 'identity_updated') AND (actor_sub = $1 OR $1 = ANY (reader_subs) OR $2 = ANY (reader_user_ids))`,
		p.sub, p.user); n != 0 {
		t.Errorf("%d events kept for a number's life name the person", n)
	}
	file, err := os.ReadFile(w.ledger)
	if err != nil || len(file) == 0 {
		t.Fatalf("the ledger: %v", err)
	}
	for word, what := range w.needles {
		if strings.Contains(strings.ToLower(string(file)), word) && what != "workspace" {
			t.Errorf("the ledger's file holds the %s", what)
		}
	}
	if c, _ := w.closing(t, p); c.user != nil || c.workspace != nil {
		t.Errorf("the closing keeps ids: %+v", c)
	}

	// Over 13 months later the housekeeping leaves only what is the team's
	// events'.
	const ago = ` - interval '13 months 1 day'`
	w.exec(t, `ALTER TABLE platform_key_pins DISABLE TRIGGER USER; ALTER TABLE security_events DISABLE TRIGGER USER;
		UPDATE platform_key_pins SET pinned_at = pinned_at`+ago+`; UPDATE security_events SET created_at = created_at`+ago+`;
		ALTER TABLE platform_key_pins ENABLE TRIGGER USER; ALTER TABLE security_events ENABLE TRIGGER USER;
		UPDATE contract_closings SET seen_at = seen_at`+ago+`, unsubscribed_at = unsubscribed_at`+ago+`;
		UPDATE contract_holds SET closed_at = closed_at`+ago)
	if _, _, err := store.Housekeeping(ctx, w.pool, time.Hour); err != nil {
		t.Fatal(err)
	}
	w.only(t, map[string]string{
		"item_events.actor_sub": "sub ", "item_events.reader_subs": "sub ", "item_events.reader_user_ids": "user ", "item_events.to_tenant_id": "workspace ",
	})
}

// With an open hold elsewhere, what is left of the person is the account
// that opens its keys, the hold, and what stays of a forgotten one too.
func TestScrubLeavesTheAccountAlone(t *testing.T) {
	w := newEverywhere(t, true)
	if end := w.forgets(t, w.p); !end.Scrubbed || end.Forgotten || !slices.Equal(end.Blockers, []store.ClosingBlocker{store.BlockerHoldOpen}) {
		t.Fatalf("with an open hold: %+v", end)
	}
	w.only(t, map[string]string{
		// The account: its id, its home and the address in place of theirs,
		// both made of ids.
		"users.id": "user ", "users.tenant_id": "workspace ", "users.email": "user ",
		"user_logins.user_id": "user ", "user_logins.tenant_id": "workspace ", "user_logins.email": "user ",
		"platform_identities.sub": "sub ", "platform_identities.user_id": "user ", "platform_identities.email": "user ",
		"platform_wraps.user_id": "user ",
		// What the platform says of it, and the closing.
		"contract_accounts.sub": "sub ", "contract_accounts.doc": "sub ", "contract_persons.sub": "sub ",
		"contract_closings.user_id": "user ", "contract_closings.personal_workspace": "workspace ",
		// The hold, sealed as it was.
		"contract_holds.user_id": "user ", "contract_held_grants.granted_by": "user ", "item_events.person_sub": "sub ",
		// And what stays of a forgotten one.
		"contract_closings.sub": "sub ", "contract_holds.sub": "sub ",
		"platform_key_pins.sub": "sub ", "security_events.sub": "sub ", "security_events.user_id": "user ",
		"item_events.actor_sub": "sub ", "item_events.reader_subs": "sub ", "item_events.reader_user_ids": "user ", "item_events.to_tenant_id": "workspace ",
	})
}

// What is another person's stays, though it names the address, or an
// account, that goes.
func TestForgetKeepsWhatIsAnothers(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	owner, p, other := w.person(t), w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
	address, idAddress := p.user.String()[:8]+"@example.com", p.sub.String()[:8]+"@id.test"
	w.exec(t, `INSERT INTO invites (invite_id, tenant_id, created_by, expires_at, email)
		VALUES ($1, $3, $4, clock_timestamp() + interval '1 day', $5), ($2, $3, $4, clock_timestamp(), $5)`,
		randBytes(t, 32), randBytes(t, 32), team, owner.user, address)
	// The address p has at the platform is what another account signs in by.
	w.in(t, other.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE users SET email = $2 WHERE id = $1`, other.user, idAddress)
		return err
	})
	for _, a := range []string{address, idAddress} {
		w.exec(t, `INSERT INTO email_signup_verifications (token_hash, email, expires_at, completed_at) VALUES ($1, $2, clock_timestamp(), clock_timestamp())`, randBytes(t, 32), a)
		w.exec(t, `INSERT INTO invites (invite_id, tenant_id, created_by, expires_at, email, revoked_at) VALUES ($1, $2, $3, clock_timestamp(), $4, clock_timestamp())`,
			randBytes(t, 32), team, owner.user, a)
	}
	service, alone := w.service(t, p.personal, p.user, w.at(t, "-1 hour")), w.service(t, p.personal, p.user, w.at(t, "-1 hour"))
	w.join(t, team, applyMember{service, "service", ""})
	w.purged(t, p)
	w.cleans(t, p)
	w.forgotten(t, p)
	for what, c := range map[string]struct {
		got, want int
	}{
		"live invitations to the address":      {w.count(t, team, `SELECT count(*) FROM invites WHERE email = $1 AND expires_at > clock_timestamp()`, address), 1},
		"ended invitations to the address":     {w.count(t, team, `SELECT count(*) FROM invites WHERE email = $1 AND expires_at <= clock_timestamp()`, address), 0},
		"the other account":                    {w.count(t, other.personal, `SELECT count(*) FROM users WHERE id = $1 AND email = $2`, other.user, idAddress), 1},
		"verifications of the address":         {w.count(t, team, `SELECT count(*) FROM email_signup_verifications WHERE email = $1`, address), 0},
		"verifications of the other account":   {w.count(t, team, `SELECT count(*) FROM email_signup_verifications WHERE email = $1`, idAddress), 1},
		"invitations of the other account":     {w.count(t, team, `SELECT count(*) FROM invites WHERE email = $1`, idAddress), 1},
		"the service account the team has too": {w.count(t, p.personal, `SELECT count(*) FROM users WHERE id = $1`, service), 1},
		"its place in the team":                {w.count(t, team, `SELECT count(*) FROM workspace_memberships WHERE user_id = $1`, service), 1},
		"the one of the workspace alone":       {w.count(t, p.personal, `SELECT count(*) FROM users WHERE id = $1`, alone), 0},
	} {
		if c.got != c.want {
			t.Errorf("%s: %d, want %d", what, c.got, c.want)
		}
	}
}

// The keys' retirement keeps its report for 13 months, with who made each
// key. A person forgotten goes from it: by their sub, by their address, and
// with every row of their personal workspace. Another's rows stay, and so
// do the counts.
func TestForgetTakesThePersonOutOfTheRetirements(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
	w.exec(t, `INSERT INTO key_retirements (revoked, services_removed, services_kept, by, report) VALUES (4, 0, 2, 'wappie', jsonb_build_object(
		'keys', jsonb_build_array(
			jsonb_build_object('workspace', $1::text, 'prefix', 'aaaaaaaa', 'name', 'by sub', 'creator', $2::text),
			jsonb_build_object('workspace', $1::text, 'prefix', 'bbbbbbbb', 'name', 'by address', 'creator', $3::text),
			jsonb_build_object('workspace', $1::text, 'prefix', 'cccccccc', 'name', 'another person''s', 'creator', $4::text),
			jsonb_build_object('workspace', $5::text, 'prefix', 'dddddddd', 'name', 'personal', 'creator', $2::text)),
		'kept', jsonb_build_array(
			jsonb_build_object('workspace', $1::text, 'user_id', $6::text, 'reason', 'sole_reader'),
			jsonb_build_object('workspace', $5::text, 'user_id', $6::text, 'reason', 'sole_reader'))))`,
		team.String(), p.sub.String(), p.user.String()[:8]+"@example.com", owner.sub.String(), p.personal.String(), uuid.NewString())
	// One past its 13 months, with no keys left.
	w.exec(t, `INSERT INTO key_retirements (applied_at, revoked, services_removed, services_kept, by, report)
		VALUES (clock_timestamp() - interval '14 months', 0, 0, 0, 'wappie', '{"kept": []}')`)
	w.purged(t, p)
	w.cleans(t, p)
	w.forgotten(t, p)
	var keys, old string
	var kept, revoked int
	if err := w.pool.QueryRow(ctx, `SELECT (SELECT string_agg(concat_ws('=', e->>'name', e->>'creator'), ';' ORDER BY e->>'prefix')
			FROM jsonb_array_elements(report->'keys') e), jsonb_array_length(report->'kept'), revoked,
			(SELECT report::text FROM key_retirements ORDER BY applied_at LIMIT 1)
		FROM key_retirements ORDER BY applied_at DESC LIMIT 1`).Scan(&keys, &kept, &revoked, &old); err != nil {
		t.Fatal(err)
	}
	if want := "by sub=;by address=;another person's=" + owner.sub.String(); keys != want || kept != 1 || revoked != 4 || old != `{"kept": []}` {
		t.Fatalf("the reports: %q, kept %d, revoked %d, the old one %s; want %q", keys, kept, revoked, old, want)
	}
}

// A platform token of the personal workspace goes with it: its row, its
// perms and its hidden identity in the forgetting, its dropped instances at
// the next retention. Its selector stays until its created_at + 365 days: it
// names a workspace that is no more, and no person. A token the person made
// in a team stays the team's, with the ids its record names (the platform's
// decision 0056 lets them last), and acts no more
// (TestAtEnforceTheDocumentsDecideATokensPeople).
func TestForgetTakesThePersonalTokens(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
	token := func(tenant uuid.UUID) (id, identity uuid.UUID) {
		t.Helper()
		id, identity = uuid.New(), uuid.New()
		w.in(t, tenant, func(tx pgx.Tx) error { //nolint:contextcheck // the world's helpers run on a context of their own
			for _, q := range []struct {
				sql  string
				args []any
			}{
				{`INSERT INTO contract_token_selectors (selector, token_id, tenant_id, hash, until)
					VALUES ($1, $2, $3, sha256('x'), clock_timestamp() + interval '1 year')`, []any{selectorOf(id), id, tenant}},
				{`INSERT INTO users (id, tenant_id, email, public_key, role, token_identity) VALUES ($1, $2, $3, sha256('identity'), 'service', true)`,
					[]any{identity, tenant, identity.String() + "@token.test"}},
				{`INSERT INTO contract_tokens (id, tenant_id, name, created_by, created_at, expires_at, identity_user_id)
					VALUES ($1, $2, 'Nightly', $3, clock_timestamp(), clock_timestamp() + interval '1 day', $4)`, []any{id, tenant, p.sub, identity}},
				{`INSERT INTO contract_token_removed (token_id, tenant_id, item, perm, granted_at, cause)
					VALUES ($1, $2, 'x', 'read', clock_timestamp(), 'dropped')`, []any{id, tenant}},
			} {
				if _, err := tx.Exec(ctx, q.sql, q.args...); err != nil {
					return fmt.Errorf("%s: %w", q.sql, err)
				}
			}
			return nil
		})
		return id, identity
	}
	mine, mineIs := token(p.personal)
	theirs, theirsIs := token(team)
	w.purged(t, p)
	w.cleans(t, p)
	w.forgotten(t, p)
	left := func(when string, tenant, id, identity uuid.UUID, want [4]int) {
		t.Helper()
		got := [4]int{
			w.count(t, tenant, `SELECT count(*) FROM contract_tokens WHERE id = $1`, id),
			w.count(t, tenant, `SELECT count(*) FROM users WHERE id = $1`, identity),
			w.count(t, tenant, `SELECT count(*) FROM contract_token_removed WHERE token_id = $1`, id),
			w.count(t, tenant, `SELECT count(*) FROM contract_token_selectors WHERE token_id = $1`, id),
		}
		if got != want {
			t.Errorf("%s: token, identity, dropped, selector %v, want %v", when, got, want)
		}
	}
	left("the personal workspace's, forgotten", p.personal, mine, mineIs, [4]int{0, 0, 1, 1})
	if _, err := store.NewTokens(w.pool).RetainTokens(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	left("the personal workspace's, after the retention", p.personal, mine, mineIs, [4]int{0, 0, 0, 1})
	left("the team's", team, theirs, theirsIs, [4]int{1, 1, 1, 1})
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
	// Cascades of the person that would take a team's last key with them.
	for _, name := range []string{"device_key_grants.user_id", "device_permissions.user_id", "reader_preferences.user_id", "workspace_memberships.user_id"} {
		if listed[name] != "stops" {
			t.Errorf("%s in another workspace does not stop the forgetting: %q", name, listed[name])
		}
	}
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
	// Each kept until its own time: 30 days, 13 months; a token's selector and
	// pin until its created_at + 365 days, whatever became of the workspace,
	// so that no old token acts again (their guards refuse an earlier
	// DELETE), and its dropped instances until RetainTokens finds the
	// workspace gone (TestForgetTakesThePersonalTokens); the home of users
	// and user_logins goes with them.
	kept := append(store.ContractRowsForTest(), "contract_commands", "contract_operator_acts",
		"contract_token_pins", "contract_token_removed", "contract_token_selectors", "users", "user_logins")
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
	pinAged(t, w.pool, w.p.sub, "wappie:1", "5 years")
	if _, _, err := store.Housekeeping(context.Background(), w.pool, time.Hour); err != nil {
		t.Fatal(err)
	}
	same("14 months later,")
	if len(pinsLeft(t, w.pool)) != 1 {
		t.Fatal("the pin of an account that an open hold keeps is gone")
	}
	w.answers(t, w.p)
	if _, err := w.c.ReleaseHold(context.Background(), h.ID, "ana", 1); err != nil {
		t.Fatalf("the release: %v", err)
	}
	w.cleans(t, w.p)
	w.settles(t)
	w.answers(t, w.p)
	w.forgotten(t, w.p)
	if _, _, err := store.Housekeeping(context.Background(), w.pool, time.Hour); err != nil {
		t.Fatal(err)
	}
	if left := pinsLeft(t, w.pool); len(left) != 0 {
		t.Fatalf("with the hold released and the person forgotten, 14 months after the closing: %v", left)
	}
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
	w.exec(t, `UPDATE contract_closings SET approved_at = NULL, approved_by = NULL WHERE sub = $1`, p.sub)
	sum := w.checksum(t)
	if end := w.forgets(t, p); end.Forgotten || end.Scrubbed || !slices.Contains(end.Blockers, store.BlockerNotAllowed) || w.checksum(t) != sum {
		t.Fatalf("with no approval: %+v", end)
	}
	w.exec(t, `UPDATE contract_closings SET approved_at = confirmed_at, approved_by = 'ana' WHERE sub = $1`, p.sub)
	opened := func(offset string) {
		w.exec(t, `UPDATE contract_holds SET opened_at = (SELECT confirmed_at FROM contract_closings WHERE sub = $1) + $2::interval WHERE sub = $1`, p.sub, offset)
	}
	opened("1 minute")
	w.unchanged(t, "a hold opened after the last answer", store.ErrHoldNoAnswer, func() error { return release(h.ID) })
	opened("-1 minute")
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
	w.leavesKey(t, team, p)
	w.unchanged(t, "a number's key of theirs", store.ErrClosingWaits, clean(team))
	w.in(t, team, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM device_key_grants WHERE user_id = $1`, p.user)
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

// The platform's own restore, once it keeps the closing of an emptied
// account no more, cannot take back what nothing could confirm again: the
// hold's release and the end still go. A closing it may have lost, one not
// emptied, and an answer that is not closed take the approval back.
func TestRestartKeepsAnEmptiedClosing(t *testing.T) {
	ctx := context.Background()
	aged := func(w *applyWorld, age string) {
		w.exec(t, `UPDATE contract_closings SET seen_at = seen_at - $1::interval, confirmed_at = confirmed_at - $1::interval,
			purge_due_at = purge_due_at - $1::interval, approved_at = approved_at - $1::interval`, age)
		w.exec(t, `UPDATE contract_holds SET opened_at = opened_at - $1::interval`, age)
	}
	stands := func(w *applyWorld, p applyPerson, what string, want bool) {
		t.Helper()
		if c, found := w.closing(t, p); !found || c.confirmed != want || c.approved != want {
			t.Fatalf("%s: %+v, want the approval to stand: %v", what, c, want)
		}
	}
	restart := func(w *applyWorld) {
		t.Helper()
		gen := uuid.New()
		w.restart(t, &gen)
		w.gen = gen
		w.settle(t, "")
	}

	w, h, _ := scrubbed(t, nil)
	aged(w.applyWorld, "14 months")
	if err := w.c.Unfollowed(ctx, w.p.sub); err != nil {
		t.Fatal(err)
	}
	// Another, as old and with its numbers purged, whose workspace is there.
	full := w.person(t)
	w.number(t, full.personal)
	w.purged(t, full)
	w.exec(t, `UPDATE contract_closings SET seen_at = seen_at - interval '14 months' WHERE sub = $1`, full.sub)
	restart(w.applyWorld)
	stands(w.applyWorld, w.p, "emptied, 14 months", true)
	stands(w.applyWorld, full, "not emptied", false)
	if err := w.c.Unfollowed(ctx, w.p.sub); err != nil {
		t.Fatal(err)
	}
	if _, err := w.c.ReleaseHold(ctx, h.ID, "ana", 1); err != nil {
		t.Fatalf("the release: %v", err)
	}
	w.settles(t)
	w.cleans(t, w.p)
	w.forgotten(t, w.p)

	w, _, _ = scrubbed(t, nil)
	aged(w.applyWorld, "89 days")
	restart(w.applyWorld)
	stands(w.applyWorld, w.p, "in no copy of 90 days ago", false)

	w, _, _ = scrubbed(t, nil)
	aged(w.applyWorld, "91 days")
	restart(w.applyWorld)
	stands(w.applyWorld, w.p, "emptied, 91 days", true)
	if end := w.forgets(t, w.p); !slices.Contains(end.Blockers, store.BlockerNotAllowed) {
		t.Fatalf("with no answer of the new generation: %+v", end)
	}
	w.put(t, w.p, docSpec{})
	stands(w.applyWorld, w.p, "an active answer", false)
}

// An older account's own password and recovery code are all that open its
// key when the platform keeps none: they stay, to the byte.
func TestScrubKeepsTheOnlyWraps(t *testing.T) {
	var was string
	read := func(w *heldWorld) (out string) {
		w.in(t, w.p.personal, func(tx pgx.Tx) error {
			return tx.QueryRow(context.Background(), `SELECT jsonb_build_array(auth_hash, kdf_salt, kdf_params, wrapped_usk, recovery_wrap, recovery_hash)::text
				FROM users WHERE id = $1 AND num_nonnulls(auth_hash, kdf_salt, kdf_params, wrapped_usk, recovery_wrap, recovery_hash) = 6`, w.p.user).Scan(&out)
		})
		return out
	}
	w, _, _ := scrubbed(t, func(w *heldWorld) {
		w.in(t, w.p.personal, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `UPDATE users SET auth_hash = 'h', kdf_salt = $2, kdf_params = '{}', wrapped_usk = 'w', recovery_wrap = 'r', recovery_hash = 'r' WHERE id = $1`,
				w.p.user, randBytes(t, 16))
			return err
		})
		was = read(w)
	})
	if got := read(w); got != was {
		t.Fatalf("the account's own wraps: %s, were %s", got, was)
	}
}

// Every column a clean answers for is a trace by itself: with nothing else
// in the team it stops the forgetting, and the clean takes it, with its row
// only where the row is the person's.
func TestCleanEachTrace(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	owner, third, p := w.person(t), w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	w.exec(t, `UPDATE contract_workspaces SET named_at = clock_timestamp() - interval '1 hour'`)
	w.exec(t, `UPDATE contract_state SET events_from = clock_timestamp() - interval '1 hour'`)
	past := w.at(t, "-2 days")
	device, gone := w.number(t, team), w.number(t, team)
	w.reads(t, team, device, owner.user)
	theirs, key := w.connection(t, team, owner.user, past), w.key(t, team, owner.user, uuid.Nil, past)
	service := w.service(t, team, owner.user, past)
	w.exec(t, `UPDATE mcp_connections SET status = 'revoked', revoked_at = clock_timestamp(), reader_notified_at = clock_timestamp()`)
	hold, own := uuid.New(), uuid.New()
	event := func(kind, key string, settled bool) string {
		return `INSERT INTO item_events (event_id, tenant_id, type, item_id, dedupe_key, occurred_at, actor_kind, ledgered_at, settled_at, outcome, ` + key + `)
			SELECT gen_random_uuid(), $1, '` + kind + `', '` + device.String() + `', gen_random_uuid()::text, clock_timestamp(), 'person', clock_timestamp(),
				` + map[bool]string{true: `clock_timestamp(), 'accepted'`, false: `NULL, NULL`}[settled] + `, `
	}
	one := func(q string, args ...any) {
		t.Helper()
		w.in(t, team, func(tx pgx.Tx) error {
			if _, err := tx.Exec(context.Background(), q, args...); err != nil {
				return fmt.Errorf("%s: %w", q, err)
			}
			return nil
		})
	}
	one(`UPDATE devices SET deleted_by = $2, deleted_at = clock_timestamp(), purge_after = clock_timestamp() + interval '30 days', paused = true WHERE id = $1`, gone, owner.user)
	one(`UPDATE devices SET paused = true, pause_cause = 'person', paused_at = clock_timestamp(), paused_by_kind = 'person' WHERE id = $1`, device)
	one(`INSERT INTO device_transfers (device_id, source_workspace_id, target_workspace_id, actor_id) VALUES ($1, $2, gen_random_uuid(), $3)`, gone, team, owner.user)
	one(`INSERT INTO mcp_outbound (id, tenant_id, connection_id, device_id, chat_key, kind, status, client_ref) VALUES (gen_random_uuid(), $1, $2, $3, 'c', 'send', 'sent', 'aaaaaaaaaaaaaaaaaaaaaa')`,
		team, theirs, device)
	one(`INSERT INTO device_notices (tenant_id, device_id, user_id, kind, raised_by_kind, until) VALUES ($1, $2, $3, 'number_deleted', 'person', clock_timestamp())`, team, gone, owner.user)
	one(`INSERT INTO ai_usage_daily (tenant_id, day, authorization_id, device_id, feature, provider, model, keychain_id, origin, requester_id, items)
		VALUES ($1, current_date, $2, $3, 'audio', 'google', 'm', gen_random_uuid(), 'console', $4, 4)`, team, theirs, device, owner.user)
	one(`INSERT INTO contract_holds (id, workspace_id, user_id, sub, role, opened_by, operator, strands) VALUES ($1, $2, $3, $4, 'member', 'operator', 'ana', 1)`, hold, team, third.user, third.sub)
	one(`INSERT INTO contract_held_grants (hold_id, tenant_id, device_id, epoch, sealed_dsk, created_at) VALUES ($1, $2, $3, 1, 'k', clock_timestamp())`, hold, team, device)
	one(`INSERT INTO contract_holds (id, workspace_id, sub, role, opened_by, operator, strands, closed_at, closed_as)
		VALUES ($1, $2, $3, 'member', 'operator', 'ana', 1, clock_timestamp(), 'gone')`, own, team, p.sub)
	one(`INSERT INTO contract_kept_services (tenant_id, user_id, sub) VALUES ($1, $2, $3)`, team, service, owner.sub)
	w.number(t, p.personal)
	w.purged(t, p)

	// Each sets the column with $1 the team and $2 the person, or their sub.
	bySub := []string{"contract_kept_services.sub", "item_events.actor_sub", "item_events.reader_subs"}
	traces := map[string]string{
		"mcp_connections.created_by": `INSERT INTO mcp_connections (tenant_id, request_id, api_key_id, created_by, client_name, redirect_host, device_count, reader_kid,
				status, expires_at, revoked_at, reader_notified_at)
			SELECT $1, gen_random_uuid()::text, '` + key.String() + `', $2, 'Claude', 'claude.ai', 1, '0123456789abcdef', 'revoked', clock_timestamp(), clock_timestamp(), clock_timestamp()`,
		"api_keys.acts_as":                 `INSERT INTO api_keys (tenant_id, prefix, key_hash, name, acts_as) VALUES ($1, 'aaaaaaaa', 'x', 'k', $2)`,
		"mcp_connection_seen.user_id":      `INSERT INTO mcp_connection_seen (tenant_id, user_id, connection_id) VALUES ($1, $2, '` + theirs.String() + `')`,
		"ai_keychain.user_id":              `INSERT INTO ai_keychain (id, tenant_id, user_id, provider, label, suffix, envelope) VALUES (gen_random_uuid(), $1, $2, 'google', 'Chave', 'abcd', '\x01')`,
		"workspace_member_history.user_id": `INSERT INTO workspace_member_history (tenant_id, user_id, email) VALUES ($1, $2, 'a@example.com')`,

		"tenants.mcp_switched_by":              `UPDATE tenants SET mcp_switched_by = $2 WHERE id = $1`,
		"api_keys.created_by":                  `UPDATE api_keys SET created_by = $2 WHERE tenant_id = $1 AND id = '` + key.String() + `'`,
		"devices.deleted_by":                   `UPDATE devices SET deleted_by = $2 WHERE tenant_id = $1 AND deleted_at IS NOT NULL`,
		"devices.paused_by_user":               `UPDATE devices SET paused_by_kind = 'person', paused_by_user = $2 WHERE tenant_id = $1 AND deleted_at IS NULL`,
		"device_key_grants.granted_by":         `UPDATE device_key_grants SET granted_by = $2 WHERE tenant_id = $1`,
		"device_transfers.actor_id":            `UPDATE device_transfers SET actor_id = $2 WHERE source_workspace_id = $1`,
		"mcp_outbound.decided_by":              `UPDATE mcp_outbound SET decided_by = $2 WHERE tenant_id = $1`,
		"device_notices.raised_by":             `UPDATE device_notices SET raised_by = $2 WHERE tenant_id = $1`,
		"item_events.actor_user_id":            event("linked", "actor_user_id", true) + `$2::uuid`,
		"contract_holds.user_id":               `UPDATE contract_holds SET user_id = $2 WHERE workspace_id = $1 AND closed_at IS NOT NULL`,
		"contract_held_grants.granted_by":      `UPDATE contract_held_grants SET granted_by = $2 WHERE tenant_id = $1`,
		"contract_service_inviters.invited_by": `UPDATE contract_service_inviters SET invited_by = $2 WHERE tenant_id = $1`,

		"ai_usage_daily.requester_id": `UPDATE ai_usage_daily SET requester_id = $2 WHERE tenant_id = $1`,
		"contract_kept_services.sub":  `UPDATE contract_kept_services SET sub = $2 WHERE tenant_id = $1`,
		"item_events.actor_sub":       event("linked", "actor_sub", true) + `$2::uuid`,
		"item_events.reader_subs":     event("linked", "reader_subs", true) + `ARRAY[$2]::uuid[]`,
		"item_events.reader_user_ids": event("identity_updated", "reader_user_ids", true) + `ARRAY[$2]::uuid[]`,
	}
	for name, end := range store.UserKeysForTest() {
		if _, there := traces[name]; !there && (end == "null" || end == "delete") {
			t.Errorf("%s has no case here", name)
		}
	}
	traced := func(name string, want ...string) {
		t.Helper()
		got, err := w.c.ClosingTraces(ctx, p.sub)
		if err != nil {
			t.Fatal(err)
		}
		var left []string
		for _, one := range got {
			left = append(left, one.Left...)
		}
		if !slices.Equal(left, want) {
			t.Errorf("%s: the traces are %v, want %v", name, left, want)
		}
	}
	blocked := func(name string) {
		t.Helper()
		w.answers(t, p)
		if end := w.forgets(t, p); end.Forgotten || !slices.Equal(end.Blockers, []store.ClosingBlocker{store.BlockerTracesLeft}) {
			t.Fatalf("%s: the forgetting: %+v", name, end)
		}
	}
	for name, set := range traces {
		table, _, _ := strings.Cut(name, ".")
		who := p.user
		if slices.Contains(bySub, name) {
			who = p.sub
		}
		traced("before "+name, []string(nil)...)
		one(set, team, who)
		rows := w.count(t, team, `SELECT count(*) FROM `+table)
		// The one name for whoever is in such an event.
		column := name
		if strings.HasPrefix(name, "item_events.reader_") {
			column = "item_events.actor_sub"
		}
		traced(name, column)
		blocked(name)
		if _, err := w.c.CleanClosing(ctx, p.sub, team); err != nil {
			t.Fatalf("%s: the clean: %v", name, err)
		}
		traced("after "+name, []string(nil)...)
		if store.UserKeysForTest()[name] == "delete" {
			rows--
		}
		if n := w.count(t, team, `SELECT count(*) FROM `+table); n != rows {
			t.Errorf("%s: %d rows after the clean, want %d", name, n, rows)
		}
	}

	// One still owed to the platform goes there as it was first.
	const owed = "an event the platform has not"
	one(event("linked", "actor_sub", false)+`$2::uuid`, team, p.sub)
	w.answers(t, p)
	if _, err := w.c.CleanClosing(ctx, p.sub, team); err != nil {
		t.Fatal(err)
	}
	if n := w.count(t, team, `SELECT count(*) FROM item_events WHERE settled_at IS NULL AND actor_sub = $1`, p.sub); n != 1 {
		t.Fatal("an event still owed lost its actor")
	}
	traced(owed, "item_events.actor_sub")
	blocked(owed)
	w.settles(t)
	if _, err := w.c.CleanClosing(ctx, p.sub, team); err != nil {
		t.Fatal(err)
	}
	traced(owed + ", settled")
	w.answers(t, p)
	w.forgotten(t, p)
}

// A saved AI key of the person that another member's assistant uses ends
// with the clean, and the assistant with it, told to its reader.
func TestCleanEndsWhoUsesTheirKey(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	// The console took them out of the team: the key stayed.
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
	past := w.at(t, "-2 days")
	item := w.keychain(t, team, p.user, past)
	uses, other := w.aiConnection(t, team, owner.user, item, past), w.aiConnection(t, team, owner.user, uuid.New(), past)
	w.number(t, p.personal)
	w.purged(t, p)
	r, err := w.c.CleanClosing(ctx, p.sub, team)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Ended) != 1 || r.Ended[0].ID != uses.String() || r.Loss.SavedKeys != 1 || r.Loss.Assistants != 0 {
		t.Fatalf("the clean: %+v, want %s ended", r, uses)
	}
	if got := w.reason(t, "mcp_connections", uses); got != "ai_key_deleted" || !w.revoked(t, "mcp_connections", uses) {
		t.Errorf("the assistant that used it: %q", got)
	}
	if w.revoked(t, "mcp_connections", other) {
		t.Error("an assistant with another key ended")
	}
	if n := w.count(t, team, `SELECT count(*) FROM ai_keychain`); n != 0 {
		t.Errorf("%d saved keys left", n)
	}
	w.answers(t, p)
	w.forgotten(t, p)
}

// The look through every workspace may take longer than an apply lives, and
// stops no sign-in meanwhile: it holds nothing that storing a document
// takes. Past its own time it says so, and nothing is written.
func TestForgetLooksBeforeItsLocks(t *testing.T) {
	ctx := context.Background()
	const budget = 3 * time.Second
	store.SetApplyLockTimeoutsForTest(t, 8*time.Second, 20*time.Second)
	w := newApplyWorld(t)
	p := w.person(t)
	w.number(t, p.personal)
	w.purged(t, p)
	f := w.files(t, p.personal, nil)
	forget := func() error { _, err := w.c.ForgetClosing(ctx, p.sub, f); return err }

	t.Run("out of time", func(t *testing.T) {
		store.SetApplyBudgetsForTest(t, time.Microsecond, budget)
		w.unchanged(t, "a look out of time", store.ErrClosingLook, forget)
	})

	store.SetApplyBudgetsForTest(t, time.Minute, budget)
	// Something the look reads in each workspace makes it wait.
	tx, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // let go below
	var pid int
	if _, err := tx.Exec(ctx, `LOCK TABLE workspace_member_history IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	// Another workspace, or there is nothing to look through.
	w.team(t, "Vendas", applyMember{w.person(t).user, "owner", ""})
	done := make(chan error, 1)
	began := time.Now()
	go func() { done <- forget() }()
	waitBlockedOn(t, w.pool, pid, 1)
	for _, row := range []string{`SELECT 1 FROM contract_state FOR UPDATE NOWAIT`, `SELECT 1 FROM contract_accounts FOR UPDATE NOWAIT`,
		`SELECT 1 FROM contract_workspaces FOR UPDATE NOWAIT`, `SELECT 1 FROM tenants FOR UPDATE NOWAIT`} {
		if _, err := w.pool.Exec(ctx, row); err != nil {
			t.Errorf("beside the look, %s: %v", row, err)
		}
	}
	time.Sleep(time.Until(began.Add(budget + 500*time.Millisecond)))
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("after a long look: %v", err)
	}
	if c, _ := w.closing(t, p); c.user != nil {
		t.Fatal("the person is not forgotten")
	}
}

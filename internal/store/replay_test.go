package store_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/ledger"
	"whatserver2/internal/store"
	"whatserver2/internal/tokentest"
	"whatserver2/internal/wa"
)

// The restore's replay (decision 0038's plan, section 9, and its test 17).
// A test cannot restore a snapshot, so each case builds the database a
// snapshot would hold and the ledger lines written after it, with the
// database's own clock for every date.

// dbTime evaluates a timestamptz expression on the database's clock.
func (w *delWorld) dbTime(t *testing.T, expr string, args ...any) time.Time {
	t.Helper()
	var at time.Time
	if err := w.pool.QueryRow(context.Background(), `SELECT `+expr, args...).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

// window is a deletion at the database's clock plus offset, with its 30
// days added there too.
func (w *delWorld) window(t *testing.T, offset string) (time.Time, time.Time) {
	t.Helper()
	at := w.dbTime(t, `clock_timestamp() + $1::interval`, offset)
	return at, w.dbTime(t, `$1::timestamptz + interval '30 days'`, at)
}

func (w *delWorld) line(kind string, device uuid.UUID, deletedAt, purgeAfter *time.Time, occurred time.Time) ledger.Line {
	l := ledger.Line{V: ledger.Version, EventID: uuid.New(), Type: kind, WorkspaceID: w.tenant, DeviceID: device,
		DeletedAt: deletedAt, PurgeAfter: purgeAfter, OccurredAt: occurred}
	if kind == ledger.TypeDeleted {
		l.DeletedBy = &w.owner
	}
	if kind == ledger.TypeRecovered {
		l.PurgeAfter = nil
	}
	return l
}

func (w *delWorld) replay(t *testing.T, lines []ledger.Line, opts store.ReplayOptions) (store.ReplayReport, error) {
	t.Helper()
	if opts.SnapshotTime.IsZero() {
		opts.SnapshotTime = w.dbTime(t, `clock_timestamp() - interval '90 days'`)
	}
	return store.ReplayLedger(context.Background(), w.pool, lines, opts)
}

// deviceRow is what the replay leaves of a number, read with the scope on.
type deviceRow struct {
	excluded               bool
	deletedAt, purgeAfter  *time.Time
	deletedBy              *uuid.UUID
	paused                 bool
	status, reason         string
	leftover, due, started bool
}

func (w *delWorld) row(t *testing.T, tenant, device uuid.UUID) (deviceRow, bool) {
	t.Helper()
	ctx := context.Background()
	var r deviceRow
	found := true
	inTenantTx(ctx, t, w.pool, tenant, func(tx pgx.Tx) error {
		return store.WithQuarantineForTest(ctx, tx, func() error {
			err := tx.QueryRow(ctx, `SELECT deleted_at IS NOT NULL, deleted_at, purge_after, deleted_by, paused, status, status_reason,
				wa_leftover IS NOT NULL, coalesce(purge_after <= clock_timestamp(), false), purge_started_at IS NOT NULL
				FROM devices WHERE id = $1`, device).Scan(&r.excluded, &r.deletedAt, &r.purgeAfter, &r.deletedBy, &r.paused, &r.status,
				&r.reason, &r.leftover, &r.due, &r.started)
			if errors.Is(err, pgx.ErrNoRows) {
				found = false
				return nil
			}
			return err
		})
	})
	return r, found
}

// replayed reads a number's replayed event rows: their event ids, by type.
func (w *delWorld) replayed(t *testing.T, tenant, device uuid.UUID) map[string][]uuid.UUID {
	t.Helper()
	ctx := context.Background()
	out := map[string][]uuid.UUID{}
	inTenantTx(ctx, t, w.pool, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT type, event_id FROM item_events WHERE item_id = $1 AND replayed_at IS NOT NULL AND ledgered_at IS NOT NULL ORDER BY seq`, device)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var kind string
			var id uuid.UUID
			if err := rows.Scan(&kind, &id); err != nil {
				return err
			}
			out[kind] = append(out[kind], id)
		}
		return rows.Err()
	})
	return out
}

func TestLedgerReplay(t *testing.T) {
	t.Run("a deletion after the snapshot", func(t *testing.T) {
		ctx := context.Background()
		w := newDelWorld(t)
		sessionStore(t, w.pool)
		device := w.number(t, "Vendas")
		key := w.keyBy(t, &w.owner, device)
		banned := w.number(t, "Banido")
		if err := w.devices.SetStatus(ctx, w.tenant.String(), banned.String(), wa.StatusBanned, "temporary"); err != nil {
			t.Fatal(err)
		}
		// The replay needs no owner, and works in a suspended workspace.
		if _, err := w.pool.Exec(ctx, `UPDATE tenants SET status = 'suspended' WHERE id = $1`, w.tenant); err != nil {
			t.Fatal(err)
		}
		inTenantTx(ctx, t, w.pool, w.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE workspace_memberships SET status = 'disabled' WHERE user_id = $1`, w.owner)
			return err
		})
		deletedAt, purgeAfter := w.window(t, "-1 hour")
		bannedAt, bannedUntil := w.window(t, "-50 minutes")
		lines := []ledger.Line{w.line(ledger.TypeDeleted, device, &deletedAt, &purgeAfter, deletedAt),
			w.line(ledger.TypeDeleted, banned, &bannedAt, &bannedUntil, bannedAt)}
		report, err := w.replay(t, lines, store.ReplayOptions{})
		if err != nil || len(report.Changes) != 2 {
			t.Fatalf("the replay: %v\n%s", err, report)
		}
		r, _ := w.row(t, w.tenant, device)
		if !r.excluded || !r.deletedAt.Equal(deletedAt) || !r.purgeAfter.Equal(purgeAfter) || !r.paused || r.status != "offline" ||
			r.reason != "deleted" || r.deletedBy == nil || *r.deletedBy != w.owner || r.due {
			t.Fatalf("the re-excluded number: %+v", r)
		}
		if b, _ := w.row(t, w.tenant, banned); !b.excluded || b.status != "banned" || b.reason != "temporary" {
			t.Fatalf("the banned number: %+v", b)
		}
		if ok, err := w.apiKeys.AllowsDevice(ctx, key, w.tenant, device); err != nil || ok {
			t.Fatalf("the restricted key still names the number: %v %v", ok, err)
		}
		if n := w.count(t, `SELECT count(*) FROM api_key_devices WHERE device_id = $1`, device); n != 0 {
			t.Fatalf("%d api_key_devices rows left", n)
		}
		if got := w.replayed(t, w.tenant, device); len(got["deleted"]) != 1 || got["deleted"][0] != lines[0].EventID {
			t.Fatalf("the replayed rows: %+v", got)
		}
		// Idempotent: a second replay changes nothing and writes nothing.
		again, err := w.replay(t, lines, store.ReplayOptions{})
		if err != nil || len(again.Changes) != 0 || again.Unchanged != 2 {
			t.Fatalf("a second replay: %v\n%s", err, again)
		}
		if got := w.replayed(t, w.tenant, device); len(got["deleted"]) != 1 {
			t.Fatalf("the second replay wrote rows: %+v", got)
		}
	})

	// A copy older than a deletion has the number's place in each platform
	// token too: its perms and its grants go, and each instance is kept off
	// for good, so the recovery the copy lacks gives a token nothing.
	t.Run("a number a platform token reads", func(t *testing.T) {
		w := newDelWorld(t)
		tw := tokentest.New(t, w.pool, w.tenant)
		device, other := tw.Number("Vendas"), tw.Number("Suporte")
		tok := tw.Token(tokentest.Read(device), tokentest.Send(device), tokentest.Read(other))
		identity := identityOf(t, tw, tok)
		has := func(what string, id uuid.UUID, perms, grants, removed int) {
			t.Helper()
			for q, want := range map[string]int{
				`SELECT count(*) FROM contract_token_perms WHERE device_id = $1`:                                        perms,
				`SELECT count(*) FROM device_key_grants WHERE device_id = $1 AND user_id = '` + identity.String() + `'`: grants,
				`SELECT count(*) FROM contract_token_removed WHERE item = $1::text AND cause = 'item_deleted'`:          removed,
			} {
				if n := w.count(t, q, id); n != want {
					t.Errorf("%s: %s: %d, want %d", what, q, n, want)
				}
			}
		}
		has("before", device, 2, 1, 0)
		deletedAt, purgeAfter := w.window(t, "-1 hour")
		if report, err := w.replay(t, []ledger.Line{w.line(ledger.TypeDeleted, device, &deletedAt, &purgeAfter, deletedAt)},
			store.ReplayOptions{}); err != nil || len(report.Changes) != 1 {
			t.Fatalf("the replay: %v\n%s", err, report)
		}
		has("the deleted number", device, 0, 0, 2)
		has("the other number", other, 1, 1, 0)
	})

	// The ledger may be an off-host copy that lacks its recovery: an owner has 7
	// days for it, and the report says so. One the ledger has as purged is due.
	t.Run("a deletion whose days are over", func(t *testing.T) {
		ctx := context.Background()
		w := newDelWorld(t)
		over, open, purged := w.number(t, "Passado"), w.number(t, "Aberto"), w.number(t, "Purgado")
		// The copy has the one deleted, as the ledger does.
		w.quarantine(t, over)
		overAt, overUntil := w.window(t, "-31 days")
		openAt, openUntil := w.window(t, "-29 days")
		w.scoped(t, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE devices SET deleted_at = $2, purge_after = $3 WHERE id = $1`, over, overAt, overUntil)
			return err
		})
		before := w.dbTime(t, `clock_timestamp() + interval '7 days'`)
		report, err := w.replay(t, []ledger.Line{w.line(ledger.TypeDeleted, over, &overAt, &overUntil, overAt),
			w.line(ledger.TypeDeleted, open, &openAt, &openUntil, openAt),
			w.line(ledger.TypeDeleted, purged, &overAt, &overUntil, overAt), w.line(ledger.TypePurged, purged, &overAt, &overUntil, overUntil)},
			store.ReplayOptions{LedgerAddsNothing: true})
		if err != nil || len(report.Changes) != 3 || strings.Count(report.String(), "7 days from this replay") != 2 || !strings.Contains(report.String(),
			"purge_due      "+purged.String()+" in "+w.tenant.String()+" deleted "+overAt.UTC().Format(time.RFC3339)+
				" purge after "+overUntil.UTC().Format(time.RFC3339)+", due: ") || strings.Count(report.String(), ", due: ") != 1 {
			t.Fatalf("the replay: %v\n%s", err, report)
		}
		for _, id := range []uuid.UUID{over, open} {
			if r, _ := w.row(t, w.tenant, id); !r.excluded || r.purgeAfter.Before(before) {
				t.Fatalf("%s has less than 7 days: %+v", id, r)
			}
			if res, err := store.PurgeDevice(ctx, w.pool, w.tenant, id, nil, store.PurgeOptions{}); !errors.Is(err, store.ErrNotDue) {
				t.Fatalf("the first pass: %+v %v", res, err)
			}
			if _, err := w.devices.Recover(ctx, w.tenant, w.owner, id); err != nil {
				t.Fatalf("the owner's recovery: %v", err)
			}
		}
		if res, err := store.PurgeDevice(ctx, w.pool, w.tenant, purged, nil, store.PurgeOptions{}); err != nil || !res.Final {
			t.Fatalf("the first pass over the purged one: %+v %v", res, err)
		}
	})

	t.Run("a purge after the snapshot", func(t *testing.T) {
		ctx := context.Background()
		w := newDelWorld(t)
		sessionStore(t, w.pool)
		device := w.number(t, "Vendas")
		jid := w.pn(ctx, t, device)
		if _, err := w.pool.Exec(ctx, `INSERT INTO whatsmeow_device VALUES ($1, 7)`, jid); err != nil {
			t.Fatal(err)
		}
		deletedAt, purgeAfter := w.window(t, "-31 days")
		purgedAt := w.dbTime(t, `$1::timestamptz + interval '1 hour'`, purgeAfter)
		deleted := w.line(ledger.TypeDeleted, device, &deletedAt, &purgeAfter, deletedAt)
		purged := w.line(ledger.TypePurged, device, &deletedAt, &purgeAfter, purgedAt)
		if _, err := w.replay(t, []ledger.Line{deleted, purged}, store.ReplayOptions{}); err != nil {
			t.Fatal(err)
		}
		r, _ := w.row(t, w.tenant, device)
		if !r.excluded || !r.due || !r.leftover || !r.deletedAt.Equal(deletedAt) {
			t.Fatalf("a purged number restored live: %+v", r)
		}
		if got := w.replayed(t, w.tenant, device); len(got["purged"]) != 1 || got["purged"][0] != purged.EventID {
			t.Fatalf("the replayed purge: %+v", got)
		}
		if _, err := w.devices.Recover(ctx, w.tenant, w.owner, device); !errors.Is(err, store.ErrRecoveryClosed) {
			t.Fatalf("recovering a purged number: %v", err)
		}
		// The first janitor pass purges it, and its session, and writes no
		// second purged row.
		res, err := store.PurgeDevice(ctx, w.pool, w.tenant, device, nil, store.PurgeOptions{})
		if err != nil || !res.Final || !res.SessionRemoved {
			t.Fatalf("the janitor's purge: %+v %v", res, err)
		}
		if rows := eventsOf(t, w.pool, w.tenant, device, "purged"); len(rows) != 1 {
			t.Fatalf("%d purged rows", len(rows))
		}
	})

	t.Run("an early purge and an account's closing", func(t *testing.T) {
		w := newDelWorld(t)
		early, closing := w.number(t, "Cedo"), w.number(t, "Fechada")
		// The restore was taken while a person had stopped one of them: the
		// exclusion's cause replaces theirs.
		w.pause(t, early, store.PauseActor{User: w.owner})
		deletedAt, purgeAfter := w.window(t, "-2 days")
		purgedAt := w.dbTime(t, `$1::timestamptz + interval '1 hour'`, deletedAt)
		closedAt := w.dbTime(t, `clock_timestamp() - interval '1 day'`)
		lines := []ledger.Line{
			// An operator's --now: the purge came a day after the deletion.
			w.line(ledger.TypeDeleted, early, &deletedAt, &purgeAfter, deletedAt),
			w.line(ledger.TypePurged, early, &deletedAt, &purgedAt, purgedAt),
			// An account's closing: a purge with no deletion before it.
			w.line(ledger.TypePurged, closing, &closedAt, &closedAt, closedAt),
		}
		if _, err := w.replay(t, lines, store.ReplayOptions{}); err != nil {
			t.Fatal(err)
		}
		for _, device := range []uuid.UUID{early, closing} {
			if r, _ := w.row(t, w.tenant, device); !r.excluded || !r.due {
				t.Fatalf("%s is not due at once: %+v", device, r)
			}
			if got := pauseCause(context.Background(), t, w.pool, w.tenant, device); got != store.PauseForDeletion {
				t.Fatalf("%s excluded by the replay: pause_cause %q", device, got)
			}
		}
	})

	t.Run("a recovery after the snapshot", func(t *testing.T) {
		ctx := context.Background()
		w := newDelWorld(t)
		device := w.number(t, "Vendas")
		w.reads(t, w.owner, device)
		// The snapshot was taken while the number was excluded, and is
		// restored after its old purge_after.
		q := w.quarantine(t, device)
		w.scoped(t, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `UPDATE devices SET deleted_at = deleted_at - interval '40 days',
				purge_after = deleted_at - interval '40 days' + interval '30 days' WHERE id = $1`, device)
			return err
		})
		r, _ := w.row(t, w.tenant, device)
		// An owner's override had stranded it in the snapshot: the other
		// owner's notice names its purge, as strandTx writes it.
		coOwner := w.person(t, "co-owner", "owner")
		w.scoped(t, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO device_notices (tenant_id, device_id, user_id, kind, label, hint, raised_by, raised_by_kind, until)
				VALUES ($1, $2, $3, 'number_stranded', 'Vendas', '…5678', $4, 'person', $5)`, w.tenant, device, coOwner, w.owner, *r.purgeAfter)
			return err
		})
		recoveredAt := w.dbTime(t, `$1::timestamptz + interval '1 day'`, *r.deletedAt)
		lines := []ledger.Line{w.line(ledger.TypeDeleted, device, r.deletedAt, r.purgeAfter, *r.deletedAt),
			w.line(ledger.TypeRecovered, device, r.deletedAt, nil, recoveredAt)}
		report, err := w.replay(t, lines, store.ReplayOptions{})
		if err != nil || len(report.Changes) != 1 || report.Changes[0].Action != store.ReplayRecovered {
			t.Fatalf("the replay: %v\n%s", err, report)
		}
		if after, _ := w.row(t, w.tenant, device); after.excluded || !after.paused {
			t.Fatalf("the recovered number: %+v (deleted %+v)", after, q)
		}
		// Paused as the owner's recovery leaves it (0051's pause_cause).
		if got := pauseCause(ctx, t, w.pool, w.tenant, device); got != store.PauseByPerson {
			t.Fatalf("the recovered number's pause_cause: %q", got)
		}
		if got := w.replayed(t, w.tenant, device); len(got["recovered"]) != 1 || got["recovered"][0] != lines[1].EventID {
			t.Fatalf("the replayed recovery: %+v", got)
		}
		// The stranded notice stays, naming no purge now.
		if got := w.noticesOfKind(t, coOwner, store.NoticeNumberStranded); len(got) != 1 || got[0].Until != nil {
			t.Fatalf("the recovered number's stranded notice: %+v", got)
		}
		// The first janitor pass finds nothing due.
		if due, n, _, err := w.devices.DueDeletions(ctx, w.tenant, 5); err != nil || n != 0 || len(due) != 0 {
			t.Fatalf("due after the replay: %+v %d %v", due, n, err)
		}
		// A swept pair: the database has no rows of an old deleted and
		// recovered pair, and a key was given the number since; the number
		// stays live and the key keeps it.
		swept := w.number(t, "Antigo")
		key := w.keyBy(t, &w.owner, swept)
		oldAt, oldUntil := w.window(t, "-80 days")
		oldBack := w.dbTime(t, `$1::timestamptz + interval '2 days'`, oldAt)
		report, err = w.replay(t, []ledger.Line{w.line(ledger.TypeDeleted, swept, &oldAt, &oldUntil, oldAt),
			w.line(ledger.TypeRecovered, swept, &oldAt, nil, oldBack)}, store.ReplayOptions{})
		if err != nil || len(report.Changes) != 0 {
			t.Fatalf("the swept pair: %v\n%s", err, report)
		}
		if ok, err := w.apiKeys.AllowsDevice(ctx, key, w.tenant, swept); err != nil || !ok {
			t.Fatalf("the key given since: %v %v", ok, err)
		}
	})

	t.Run("identity before capacity", func(t *testing.T) {
		ctx := context.Background()
		// The snapshot holds A excluded and B live with A's phone; the
		// ledger says B was deleted, then A recovered.
		w := newDelWorld(t)
		a := w.number(t, "A")
		pn := w.pn(ctx, t, a)
		qa := w.quarantine(t, a)
		b := linkedNumber(t, w.pool, w.tenant, "B", strings.TrimSuffix(pn, "@s.whatsapp.net"), "200000000000099")
		bAt, bUntil := w.window(t, "+1 minute")
		aBack := w.dbTime(t, `$1::timestamptz + interval '2 minutes'`, bAt)
		lines := []ledger.Line{
			w.line(ledger.TypeDeleted, a, &qa.DeletedAt, &qa.PurgeAfter, qa.DeletedAt),
			w.line(ledger.TypeDeleted, b, &bAt, &bUntil, bAt),
			w.line(ledger.TypeRecovered, a, &qa.DeletedAt, nil, aBack),
		}
		if report, err := w.replay(t, lines, store.ReplayOptions{}); err != nil {
			t.Fatalf("the replay: %v\n%s", err, report)
		}
		if ra, _ := w.row(t, w.tenant, a); ra.excluded {
			t.Fatalf("A: %+v", ra)
		}
		if rb, _ := w.row(t, w.tenant, b); !rb.excluded || !rb.deletedAt.Equal(bAt) {
			t.Fatalf("B: %+v", rb)
		}
	})

	t.Run("a recovery whose phone is in use", func(t *testing.T) {
		ctx := context.Background()
		w := newDelWorld(t)
		a := w.number(t, "A")
		pn := w.pn(ctx, t, a)
		qa := w.quarantine(t, a)
		linkedNumber(t, w.pool, w.tenant, "B", strings.TrimSuffix(pn, "@s.whatsapp.net"), "200000000000099")
		back := w.dbTime(t, `clock_timestamp()`)
		report, err := w.replay(t, []ledger.Line{w.line(ledger.TypeDeleted, a, &qa.DeletedAt, &qa.PurgeAfter, qa.DeletedAt),
			w.line(ledger.TypeRecovered, a, &qa.DeletedAt, nil, back)}, store.ReplayOptions{})
		if !errors.Is(err, store.ErrReplayRefused) || len(report.Refusals) != 1 {
			t.Fatalf("the replay: %v\n%s", err, report)
		}
		if ra, _ := w.row(t, w.tenant, a); !ra.excluded {
			t.Fatalf("A after a refused recovery: %+v", ra)
		}
	})

	t.Run("a move after the snapshot", func(t *testing.T) {
		ctx := context.Background()
		w := newDelWorld(t)
		moved, onlyMoved := w.number(t, "Movido"), w.number(t, "Só movido")
		reader := w.person(t, "ana", "member")
		w.reads(t, reader, moved)
		personal := uuid.MustParse(newTenant(t, w.pool, "personal"))
		movedAt := w.dbTime(t, `clock_timestamp() - interval '40 days'`)
		deletedAt, purgeAfter := w.window(t, "-35 days")
		purgedAt := w.dbTime(t, `$1::timestamptz + interval '1 hour'`, purgeAfter)
		move := func(device uuid.UUID) ledger.Line {
			l := w.line(ledger.TypeMovedOut, device, nil, nil, movedAt)
			l.ToWorkspaceID = &personal
			return l
		}
		inPersonal := func(l ledger.Line) ledger.Line { l.WorkspaceID = personal; l.DeletedBy = nil; return l }
		lines := []ledger.Line{move(moved), inPersonal(w.line(ledger.TypeDeleted, moved, &deletedAt, &purgeAfter, deletedAt)),
			inPersonal(w.line(ledger.TypePurged, moved, &deletedAt, &purgeAfter, purgedAt)), move(onlyMoved)}
		report, err := w.replay(t, lines, store.ReplayOptions{})
		if !errors.Is(err, store.ErrReplayRefused) || len(report.Refusals) != 2 {
			t.Fatalf("a snapshot from before the moves: %v\n%s", err, report)
		}
		// Which of them somebody must act on is said, before and after.
		if p, l := report.Refusals[0], report.Refusals[1]; !strings.Contains(p, "has it purged in "+personal.String()) || strings.Contains(p, "recover") ||
			!strings.Contains(l, "has it LIVE in "+personal.String()) || !strings.Contains(l, "an owner of that workspace must then recover it") ||
			strings.Contains(p+l, "by hand") {
			t.Fatalf("the refusals:\n%s", report)
		}
		for _, device := range []uuid.UUID{moved, onlyMoved} {
			if r, _ := w.row(t, w.tenant, device); r.excluded {
				t.Fatalf("a refused replay changed %s: %+v", device, r)
			}
		}
		report, err = w.replay(t, lines, store.ReplayOptions{LeaveExcluded: []uuid.UUID{moved, onlyMoved}})
		if err != nil || len(report.Changes) != 2 {
			t.Fatalf("with --leave-excluded: %v\n%s", err, report)
		}
		act := "; the ledger has it LIVE in " + personal.String() + ": an owner of this workspace must recover it before that date and move it again, or its history is purged"
		says := func(report store.ReplayReport) {
			t.Helper()
			if s := report.String(); strings.Count(s, "LIVE") != 1 || !strings.Contains(s, onlyMoved.String()) ||
				!strings.Contains(s[strings.Index(s, onlyMoved.String()):], act) {
				t.Fatalf("what to do for the live one:\n%s", s)
			}
		}
		says(report)
		again, err := w.replay(t, lines, store.ReplayOptions{LeaveExcluded: []uuid.UUID{moved, onlyMoved}, LedgerAddsNothing: true})
		if err != nil {
			t.Fatalf("again: %v\n%s", err, again)
		}
		says(again)
		if r, _ := w.row(t, w.tenant, moved); !r.excluded || !r.due {
			t.Fatalf("the moved and purged number in its team: %+v", r)
		}
		if got := w.replayed(t, w.tenant, moved); len(got["purged"]) != 1 {
			t.Fatalf("the purge's row in the team: %+v", got)
		}
		r, _ := w.row(t, w.tenant, onlyMoved)
		if !r.excluded || r.due || r.deletedAt == nil || !r.purgeAfter.Equal(w.dbTime(t, `$1::timestamptz + interval '30 days'`, *r.deletedAt)) {
			t.Fatalf("the moved number left excluded in its team: %+v", r)
		}
		// Nobody in the team reads either.
		for _, device := range []uuid.UUID{moved, onlyMoved} {
			if _, err := w.devices.Get(ctx, w.tenant.String(), device.String()); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the team still sees %s: %v", device, err)
			}
		}
	})

	// The copy holds the number deleted, the ledger says that deletion was
	// recovered and the number moved out then. Left excluded in its team it
	// gets a deletion of its own: the old one's days are over, and a purge
	// under it would be one the ledger has as undone.
	t.Run("a recovery and a move after the snapshot", func(t *testing.T) {
		ctx := context.Background()
		w := newDelWorld(t)
		device, earlier, ending := w.number(t, "Vendas"), w.number(t, "Antes"), w.number(t, "Acabando")
		personal := uuid.MustParse(newTenant(t, w.pool, "personal"))
		deletedAt, purgeAfter := w.window(t, "-40 days")
		// earlier and ending were left excluded so by the restores before, ten
		// days ago and 28, which no line has.
		leftAt, leftUntil := w.window(t, "-10 days")
		endingAt, endingUntil := w.window(t, "-28 days")
		w.scoped(t, func(tx pgx.Tx) error {
			for id, at := range map[uuid.UUID][]time.Time{device: {deletedAt, purgeAfter}, earlier: {leftAt, leftUntil}, ending: {endingAt, endingUntil}} {
				if _, err := tx.Exec(ctx, `UPDATE devices SET deleted_at = $2, purge_after = $3, paused = true, pause_cause = 'deletion' WHERE id = $1`, id, at[0], at[1]); err != nil {
					return err
				}
			}
			return nil
		})
		var lines []ledger.Line
		for _, id := range []uuid.UUID{device, earlier, ending} {
			move := w.line(ledger.TypeMovedOut, id, nil, nil, w.dbTime(t, `clock_timestamp() - interval '38 days'`))
			move.ToWorkspaceID = &personal
			lines = append(lines, w.line(ledger.TypeDeleted, id, &deletedAt, &purgeAfter, deletedAt),
				w.line(ledger.TypeRecovered, id, &deletedAt, nil, w.dbTime(t, `clock_timestamp() - interval '39 days'`)), move)
		}
		before := w.dbTime(t, `clock_timestamp()`)
		leave := store.ReplayOptions{LeaveExcluded: []uuid.UUID{device, earlier, ending}}
		report, err := w.replay(t, lines, leave)
		if err != nil || len(report.Changes) != 2 || report.Changes[0].DeviceID != device || report.Changes[1].DeviceID != ending || len(report.Left) != 1 || report.Unchanged != 1 ||
			!strings.Contains(report.String(), "stays_excluded "+earlier.String()+" in "+w.tenant.String()+
				" deleted "+leftAt.UTC().Format(time.RFC3339)+" purge after "+leftUntil.UTC().Format(time.RFC3339)) {
			t.Fatalf("the replay: %v\n%s", err, report)
		}
		for _, id := range []uuid.UUID{device, ending} {
			if r, _ := w.row(t, w.tenant, id); !r.excluded || r.due || r.deletedAt.Before(before) || !r.purgeAfter.Equal(r.deletedAt.Add(30*24*time.Hour)) {
				t.Fatalf("left excluded: %+v", r)
			}
		}
		if res, err := store.PurgeDevice(ctx, w.pool, w.tenant, device, nil, store.PurgeOptions{}); !errors.Is(err, store.ErrNotDue) {
			t.Fatalf("the janitor's purge: %+v %v", res, err)
		}
		// Purged later, it is purged in the ledger too, and in the next
		// restore, of a copy that has it live in Personal or in the team.
		if res, err := store.PurgeDevice(ctx, w.pool, w.tenant, device, nil, store.PurgeOptions{Now: true}); err != nil || !res.Final {
			t.Fatalf("-now: %+v %v", res, err)
		}
		path := filepath.Join(t.TempDir(), "ledger.jsonl")
		if _, err := store.ExportLedger(ctx, w.pool, w.tenant, &ledger.File{Path: path}); err != nil {
			t.Fatal(err)
		}
		devices, problems := ledger.Fold(append(lines[:3:3], readLedger(t, path)...))
		if len(problems) != 0 || len(devices) != 1 || devices[0].State != ledger.StatePurged {
			t.Fatalf("the ledger then: %+v %v", devices, problems)
		}
	})

	t.Run("lines it refuses", func(t *testing.T) {
		w := newDelWorld(t)
		device := w.number(t, "Vendas")
		deletedAt, purgeAfter := w.window(t, "-1 hour")
		short := w.dbTime(t, `$1::timestamptz + interval '1 day'`, deletedAt)
		report, err := w.replay(t, []ledger.Line{w.line(ledger.TypeDeleted, device, &deletedAt, &short, deletedAt)}, store.ReplayOptions{})
		if !errors.Is(err, store.ErrReplayRefused) || !strings.Contains(report.String(), "30 days") {
			t.Fatalf("a deleted line with a short window: %v\n%s", err, report)
		}
		later, laterUntil := w.window(t, "-30 minutes")
		report, err = w.replay(t, []ledger.Line{w.line(ledger.TypeDeleted, device, &deletedAt, &purgeAfter, deletedAt),
			w.line(ledger.TypeDeleted, device, &later, &laterUntil, later)}, store.ReplayOptions{})
		if !errors.Is(err, store.ErrReplayRefused) || !strings.Contains(report.String(), "lines were lost") {
			t.Fatalf("two deletions with no recovery: %v\n%s", err, report)
		}
		if r, _ := w.row(t, w.tenant, device); r.excluded {
			t.Fatalf("a refused replay changed the number: %+v", r)
		}
	})

	t.Run("the snapshot's own ledger", func(t *testing.T) {
		ctx := context.Background()
		// The ledger put back is the snapshot's own copy: nothing in it is
		// newer than what the restored database ledgered.
		w := newDelWorld(t)
		device := w.number(t, "Vendas")
		w.quarantine(t, device)
		path := filepath.Join(t.TempDir(), "ledger.jsonl")
		if _, err := store.ExportLedger(ctx, w.pool, w.tenant, &ledger.File{Path: path}); err != nil {
			t.Fatal(err)
		}
		lines := readLedger(t, path)
		report, err := w.replay(t, lines, store.ReplayOptions{})
		if !errors.Is(err, store.ErrLedgerAddsNothing) || report.LedgerNewest.After(report.RestoredNewest) {
			t.Fatalf("the snapshot's own ledger: %v\n%s", err, report)
		}
		// Nor anything newer than the snapshot's stamp.
		report, err = w.replay(t, lines, store.ReplayOptions{SnapshotTime: w.dbTime(t, `clock_timestamp() + interval '1 hour'`)})
		if !errors.Is(err, store.ErrLedgerAddsNothing) {
			t.Fatalf("a ledger older than the snapshot: %v\n%s", err, report)
		}
		if report, err := w.replay(t, lines, store.ReplayOptions{LedgerAddsNothing: true}); err != nil || report.Unchanged != 1 {
			t.Fatalf("with --ledger-adds-nothing: %v\n%s", err, report)
		}
	})

	t.Run("a dry run", func(t *testing.T) {
		w := newDelWorld(t)
		device := w.number(t, "Vendas")
		deletedAt, purgeAfter := w.window(t, "-1 hour")
		report, err := w.replay(t, []ledger.Line{w.line(ledger.TypeDeleted, device, &deletedAt, &purgeAfter, deletedAt)},
			store.ReplayOptions{DryRun: true})
		if err != nil || len(report.Changes) != 1 || report.Changes[0].Action != store.ReplayExcluded {
			t.Fatalf("the dry run: %v\n%s", err, report)
		}
		if r, _ := w.row(t, w.tenant, device); r.excluded {
			t.Fatalf("a dry run changed the number: %+v", r)
		}
		if n := len(readEvents(t, w.pool, w.tenant, device)); n != 0 {
			t.Fatalf("a dry run wrote %d rows", n)
		}
	})

	t.Run("a dry run meets the real run's refusals", func(t *testing.T) {
		ctx := context.Background()
		// The fixture of "a recovery whose phone is in use": only running
		// the step finds that the phone is taken.
		w := newDelWorld(t)
		a := w.number(t, "A")
		pn := w.pn(ctx, t, a)
		qa := w.quarantine(t, a)
		linkedNumber(t, w.pool, w.tenant, "B", strings.TrimSuffix(pn, "@s.whatsapp.net"), "200000000000099")
		back := w.dbTime(t, `clock_timestamp()`)
		var migrations string
		if err := w.pool.QueryRow(ctx, `SELECT string_agg(version::text, ',' ORDER BY version) FROM schema_migrations`).Scan(&migrations); err != nil {
			t.Fatal(err)
		}
		events := len(readEvents(t, w.pool, w.tenant, a))
		report, err := w.replay(t, []ledger.Line{w.line(ledger.TypeDeleted, a, &qa.DeletedAt, &qa.PurgeAfter, qa.DeletedAt),
			w.line(ledger.TypeRecovered, a, &qa.DeletedAt, nil, back)}, store.ReplayOptions{DryRun: true})
		if !errors.Is(err, store.ErrReplayRefused) || len(report.Refusals) != 1 || !strings.Contains(report.Refusals[0], "linked again") {
			t.Fatalf("the dry run: %v\n%s", err, report)
		}
		if ra, _ := w.row(t, w.tenant, a); !ra.excluded || !ra.deletedAt.Equal(qa.DeletedAt) {
			t.Fatalf("A after a dry run: %+v", ra)
		}
		if n := len(readEvents(t, w.pool, w.tenant, a)); n != events {
			t.Fatalf("a dry run left %d event rows, there were %d", n, events)
		}
		var after string
		if err := w.pool.QueryRow(ctx, `SELECT string_agg(version::text, ',' ORDER BY version) FROM schema_migrations`).Scan(&after); err != nil || after != migrations {
			t.Fatalf("a dry run changed schema_migrations: %v", err)
		}
	})

	t.Run("a phone linked again after a confirmed logout", func(t *testing.T) {
		// The deletion's logout was confirmed, so the number kept no
		// fingerprint; the phone was then linked again under the same JID
		// (another registration id), and the snapshot holds that session.
		// Neither the replay nor the purge it leaves due may take it.
		w := newDelWorld(t)
		sessionStore(t, w.pool)
		relinked := func(t *testing.T, label string) (uuid.UUID, string, store.Quarantined) {
			t.Helper()
			ctx := context.Background()
			device := w.number(t, label)
			jid := w.pn(ctx, t, device)
			if _, err := w.pool.Exec(ctx, `INSERT INTO whatsmeow_device VALUES ($1, 7)`, jid); err != nil {
				t.Fatal(err)
			}
			q := w.quarantine(t, device)
			if _, err := w.pool.Exec(ctx, `DELETE FROM whatsmeow_device WHERE jid = $1`, jid); err != nil {
				t.Fatal(err)
			}
			if rec, err := w.devices.RecordUnlink(ctx, w.tenant, device, q.DeletedAt, true); err != nil || !rec.Unlinked {
				t.Fatalf("the confirmed logout: %+v %v", rec, err)
			}
			for _, sql := range []string{`INSERT INTO whatsmeow_device VALUES ($1, 8)`,
				`INSERT INTO whatsmeow_privacy_tokens VALUES ($1, 'them@s.whatsapp.net', '\x01', 1)`} {
				if _, err := w.pool.Exec(ctx, sql, jid); err != nil {
					t.Fatal(err)
				}
			}
			return device, jid, q
		}
		survives := func(t *testing.T, device uuid.UUID, jid string) {
			t.Helper()
			ctx := context.Background()
			if r, _ := w.row(t, w.tenant, device); !r.excluded || !r.due || r.leftover {
				t.Fatalf("after the replay: %+v", r)
			}
			res, err := store.PurgeDevice(ctx, w.pool, w.tenant, device, nil, store.PurgeOptions{})
			if err != nil || !res.Final || res.SessionRemoved {
				t.Fatalf("the janitor's purge: %+v %v", res, err)
			}
			var sessions, tokens int
			if err := w.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM whatsmeow_device WHERE jid = $1 AND registration_id = 8),
				(SELECT count(*) FROM whatsmeow_privacy_tokens WHERE our_jid = $1)`, jid).Scan(&sessions, &tokens); err != nil || sessions != 1 || tokens != 1 {
				t.Fatalf("the phone linked again: %d sessions, %d tokens %v", sessions, tokens, err)
			}
		}

		// Restored excluded by the deletion the ledger then purged.
		same, sameJID, q := relinked(t, "Mesma")
		purgedAt := w.dbTime(t, `clock_timestamp()`)
		if report, err := w.replay(t, []ledger.Line{w.line(ledger.TypeDeleted, same, &q.DeletedAt, &q.PurgeAfter, q.DeletedAt),
			w.line(ledger.TypePurged, same, &q.DeletedAt, &q.PurgeAfter, purgedAt)}, store.ReplayOptions{}); err != nil {
			t.Fatalf("the replay: %v\n%s", err, report)
		}
		survives(t, same, sameJID)

		// Restored excluded by a deletion the ledger says was recovered,
		// then deleted again and purged.
		again, againJID, q0 := relinked(t, "Outra")
		recoveredAt := w.dbTime(t, `$1::timestamptz + interval '1 minute'`, q0.DeletedAt)
		d1 := w.dbTime(t, `$1::timestamptz + interval '2 minutes'`, q0.DeletedAt)
		p1 := w.dbTime(t, `$1::timestamptz + interval '30 days'`, d1)
		purgedAt = w.dbTime(t, `$1::timestamptz + interval '3 minutes'`, q0.DeletedAt)
		if report, err := w.replay(t, []ledger.Line{w.line(ledger.TypeDeleted, again, &q0.DeletedAt, &q0.PurgeAfter, q0.DeletedAt),
			w.line(ledger.TypeRecovered, again, &q0.DeletedAt, nil, recoveredAt),
			w.line(ledger.TypeDeleted, again, &d1, &p1, d1), w.line(ledger.TypePurged, again, &d1, &p1, purgedAt)}, store.ReplayOptions{}); err != nil {
			t.Fatalf("the replay: %v\n%s", err, report)
		}
		if r, _ := w.row(t, w.tenant, again); !r.deletedAt.Equal(d1) {
			t.Fatalf("the number deleted again: %+v", r)
		}
		survives(t, again, againJID)
	})

	t.Run("a recovery of a number whose purge had started", func(t *testing.T) {
		w := newDelWorld(t)
		device := w.number(t, "Vendas")
		q := w.quarantine(t, device)
		w.scoped(t, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `UPDATE devices SET purge_started_at = clock_timestamp() WHERE id = $1`, device)
			return err
		})
		back := w.dbTime(t, `clock_timestamp()`)
		report, err := w.replay(t, []ledger.Line{w.line(ledger.TypeDeleted, device, &q.DeletedAt, &q.PurgeAfter, q.DeletedAt),
			w.line(ledger.TypeRecovered, device, &q.DeletedAt, nil, back)}, store.ReplayOptions{})
		if !errors.Is(err, store.ErrReplayRefused) || len(report.Refusals) != 1 || !strings.Contains(report.Refusals[0], "purge had started") {
			t.Fatalf("the replay: %v\n%s", err, report)
		}
		if r, _ := w.row(t, w.tenant, device); !r.excluded || !r.started {
			t.Fatalf("a number whose purge had started: %+v", r)
		}
	})

	// The way out the refusal names: the rest of the number is held back
	// under a deletion of its own, the other numbers are replayed, and -now
	// purges it for good, in the ledger too.
	t.Run("what a started purge left, held back", func(t *testing.T) {
		ctx := context.Background()
		w := newDelWorld(t)
		device, other := w.number(t, "Vendas"), w.number(t, "Outro")
		q := w.quarantine(t, device)
		w.scoped(t, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE devices SET purge_started_at = clock_timestamp(), purge_after = clock_timestamp() WHERE id = $1`, device)
			return err
		})
		back := w.dbTime(t, `clock_timestamp()`)
		otherAt, otherUntil := w.window(t, "-1 hour")
		lines := []ledger.Line{w.line(ledger.TypeDeleted, device, &q.DeletedAt, &q.PurgeAfter, q.DeletedAt),
			w.line(ledger.TypePurged, device, &q.DeletedAt, &q.PurgeAfter, back),
			w.line(ledger.TypeRecovered, device, &q.DeletedAt, nil, back),
			w.line(ledger.TypeDeleted, other, &otherAt, &otherUntil, otherAt)}
		report, err := w.replay(t, lines, store.ReplayOptions{})
		if !errors.Is(err, store.ErrReplayRefused) || len(report.Refusals) != 1 || !strings.Contains(report.Refusals[0], "--leave-excluded "+device.String()) ||
			!strings.Contains(report.Refusals[0], "purge-deleted -device "+device.String()+" -now") {
			t.Fatalf("the refusal: %v\n%s", err, report)
		}
		report, err = w.replay(t, lines, store.ReplayOptions{LeaveExcluded: []uuid.UUID{device}})
		if err != nil || len(report.Changes) != 2 || !strings.Contains(report.String(), "purges what is left") {
			t.Fatalf("the replay: %v\n%s", err, report)
		}
		if r, _ := w.row(t, w.tenant, device); !r.excluded || !r.started || r.due || r.deletedAt.Equal(q.DeletedAt) || !r.purgeAfter.Equal(store.ClosingHoldDate) {
			t.Fatalf("what is left: %+v", r)
		}
		if r, _ := w.row(t, w.tenant, other); !r.excluded || !r.deletedAt.Equal(otherAt) {
			t.Fatalf("the other number: %+v", r)
		}
		// Run again, it changes nothing and still names it.
		report, err = w.replay(t, lines, store.ReplayOptions{})
		if err != nil || len(report.Changes) != 0 || !strings.Contains(report.String(), "purge-deleted -device "+device.String()+" -now") {
			t.Fatalf("a second replay: %v\n%s", err, report)
		}
		if _, err := w.devices.Recover(ctx, w.tenant, w.owner, device); !errors.Is(err, store.ErrRecoveryClosed) {
			t.Fatalf("a recovery: %v", err)
		}
		if res, err := store.PurgeDevice(ctx, w.pool, w.tenant, device, nil, store.PurgeOptions{Now: true}); err != nil || !res.Final {
			t.Fatalf("-now: %+v %v", res, err)
		}
		path := filepath.Join(t.TempDir(), "ledger.jsonl")
		if _, err := store.ExportLedger(ctx, w.pool, w.tenant, &ledger.File{Path: path}); err != nil {
			t.Fatal(err)
		}
		devices, problems := ledger.Fold(append(lines[:3:3], readLedger(t, path)...))
		if len(problems) != 0 || len(devices) != 1 || devices[0].State != ledger.StatePurged {
			t.Fatalf("the ledger then: %+v %v", devices, problems)
		}
	})

	// Recovered in truth, after an earlier restore, and deleted again: the copy
	// has only what the first deletion's purge left of it.
	t.Run("a started purge, and a new deletion since", func(t *testing.T) {
		ctx := context.Background()
		w := newDelWorld(t)
		device := w.number(t, "Vendas")
		q := w.quarantine(t, device)
		w.scoped(t, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE devices SET purge_started_at = clock_timestamp(), purge_after = clock_timestamp() WHERE id = $1`, device)
			return err
		})
		back := w.dbTime(t, `clock_timestamp()`)
		at, until := w.window(t, "0 seconds")
		lines := []ledger.Line{w.line(ledger.TypeDeleted, device, &q.DeletedAt, &q.PurgeAfter, q.DeletedAt),
			w.line(ledger.TypeRecovered, device, &q.DeletedAt, nil, back), w.line(ledger.TypeDeleted, device, &at, &until, at)}
		report, err := w.replay(t, lines, store.ReplayOptions{})
		if !errors.Is(err, store.ErrReplayRefused) || len(report.Refusals) != 1 || !strings.Contains(report.Refusals[0], "restore a snapshot from before that purge") ||
			!strings.Contains(report.Refusals[0], "--leave-excluded "+device.String()) {
			t.Fatalf("the refusal: %v\n%s", err, report)
		}
		if r, _ := w.row(t, w.tenant, device); !r.deletedAt.Equal(q.DeletedAt) {
			t.Fatalf("a refused replay changed the number: %+v", r)
		}
		report, err = w.replay(t, lines, store.ReplayOptions{LeaveExcluded: []uuid.UUID{device}})
		if err != nil || len(report.Changes) != 1 || !report.Changes[0].HalfPurged || !strings.Contains(report.String(), "its purge had started, so nothing recovers it") {
			t.Fatalf("the replay: %v\n%s", err, report)
		}
		if r, _ := w.row(t, w.tenant, device); !r.started || r.due || !r.deletedAt.Equal(at) || !r.purgeAfter.Equal(until) {
			t.Fatalf("what is left: %+v", r)
		}
		// Run again without the flag, it still says so.
		report, err = w.replay(t, lines, store.ReplayOptions{})
		if err != nil || len(report.Left) != 1 || !report.Left[0].HalfPurged || !strings.Contains(report.String(), "its purge had started, so nothing recovers it") {
			t.Fatalf("a second replay: %v\n%s", err, report)
		}
	})

	t.Run("a deletion the ledger lacks", func(t *testing.T) {
		// The restored row is excluded by a deletion the ledger does not
		// have, while it has a later deleted and recovered pair of the
		// number: kept excluded, as restored, and reported.
		w := newDelWorld(t)
		device := w.number(t, "Vendas")
		q := w.quarantine(t, device)
		later, laterUntil := w.window(t, "+1 hour")
		back := w.dbTime(t, `$1::timestamptz + interval '1 minute'`, later)
		report, err := w.replay(t, []ledger.Line{w.line(ledger.TypeDeleted, device, &later, &laterUntil, later),
			w.line(ledger.TypeRecovered, device, &later, nil, back)}, store.ReplayOptions{})
		if err != nil || len(report.Left) != 1 || report.Left[0].DeviceID != device || report.Left[0].Action != store.ReplayKept || len(report.Changes) != 0 || !strings.Contains(report.String(), "kept") ||
			!strings.Contains(report.String(), "purge after "+q.PurgeAfter.UTC().Format(time.RFC3339)) {
			t.Fatalf("the replay: %v\n%s", err, report)
		}
		if r, _ := w.row(t, w.tenant, device); !r.excluded || !r.deletedAt.Equal(q.DeletedAt) {
			t.Fatalf("the number kept excluded: %+v", r)
		}
	})

	t.Run("recoveries over the workspace's plan", func(t *testing.T) {
		// The replay recovers with no capacity check, and reports a
		// workspace its recoveries left over its plan.
		w := newDelWorld(t)
		a, b := w.number(t, "A"), w.number(t, "B")
		qa, qb := w.quarantine(t, a), w.quarantine(t, b)
		w.capacity(t, 1)
		back := w.dbTime(t, `clock_timestamp()`)
		report, err := w.replay(t, []ledger.Line{
			w.line(ledger.TypeDeleted, a, &qa.DeletedAt, &qa.PurgeAfter, qa.DeletedAt), w.line(ledger.TypeRecovered, a, &qa.DeletedAt, nil, back),
			w.line(ledger.TypeDeleted, b, &qb.DeletedAt, &qb.PurgeAfter, qb.DeletedAt), w.line(ledger.TypeRecovered, b, &qb.DeletedAt, nil, back),
		}, store.ReplayOptions{})
		if err != nil || len(report.Changes) != 2 || len(report.OverCapacity) != 1 || report.OverCapacity[0] != w.tenant ||
			!strings.Contains(report.String(), "over its plan") {
			t.Fatalf("the replay: %v\n%s", err, report)
		}
		for _, device := range []uuid.UUID{a, b} {
			if r, _ := w.row(t, w.tenant, device); r.excluded {
				t.Fatalf("%s was not recovered: %+v", device, r)
			}
		}
		// Within the plan, nothing is reported.
		w.capacity(t, 3)
		c := w.number2(t)
		qc := w.quarantine(t, c)
		back = w.dbTime(t, `clock_timestamp()`)
		report, err = w.replay(t, []ledger.Line{w.line(ledger.TypeDeleted, c, &qc.DeletedAt, &qc.PurgeAfter, qc.DeletedAt),
			w.line(ledger.TypeRecovered, c, &qc.DeletedAt, nil, back)}, store.ReplayOptions{})
		if err != nil || len(report.Changes) != 1 || len(report.OverCapacity) != 0 {
			t.Fatalf("a recovery within the plan: %v\n%s", err, report)
		}
		// Nor for a deleted number, which takes no place: three live ones
		// fill the plan, and a fourth waits for its purge.
		qc = w.quarantine(t, c)
		w.quarantine(t, w.number2(t))
		back = w.dbTime(t, `clock_timestamp()`)
		report, err = w.replay(t, []ledger.Line{w.line(ledger.TypeDeleted, c, &qc.DeletedAt, &qc.PurgeAfter, qc.DeletedAt),
			w.line(ledger.TypeRecovered, c, &qc.DeletedAt, nil, back)}, store.ReplayOptions{})
		if err != nil || len(report.Changes) != 1 || len(report.OverCapacity) != 0 {
			t.Fatalf("a recovery beside a deleted number: %v\n%s", err, report)
		}
	})
}

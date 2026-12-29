package store

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/ledger"
	"whatserver2/internal/pg"
)

// A restore puts back a database older than what happened since: numbers
// deleted, recovered, purged and moved after the snapshot. The replay
// (decision 0038's plan, section 9) brings it level with the deletion
// ledger before wappie-api starts, so no number deleted in the meantime is
// readable again, none recovered is purged by the first janitor pass, and
// none that moved to Personal is back in its team.
//
// It folds the whole ledger first, per number and by cause, and decides
// nothing by whether an event is in the restored database: event rows live
// 30 days and backups up to 90. It looks for each number in every
// workspace, since a move changes a number's. It has its own path, not
// Quarantine's or Recover's: no owner, no role, no readers to acknowledge,
// no window and no capacity check, and the ledger's own dates. It applies
// every exclusion and purge before any recovery, workspace by workspace in
// one transaction each: a recovery may need the phone number another
// number's re-exclusion frees. Each change writes its event row with the
// ledger line's own event id, already ledgered and marked replayed, never
// to be sent. It sends no notice and purges nothing itself: a number the
// ledger says was purged is left due, and the first janitor pass purges it.
//
// What an account's closing deleted is excluded at the hold date and not on
// the ledger's: the restored copy may know nothing of the closing, and then
// no gate would stop its purge (closing_gate.go). One left excluded in the
// team it had not moved out of yet is held so too, and there no closing
// reaches it: an operator or an owner decides on it. What a person deleted can
// be recovered for 7 days after a replay: the end of a closing may have given it
// days that no line has, and a ledger copy from before the host was lost may
// lack its recovery (decideReplay). And every open closing of the copy needs a
// new confirmation and a new approval: an operator may have cancelled it since.

var (
	// ErrReplayRefused is a replay that did not finish: its report says
	// why, and wappie-api must not start until it does.
	ErrReplayRefused = errors.New("store: the replay did not finish; read its report")
	// ErrLedgerAddsNothing is a ledger with nothing newer than the restored
	// database: most likely the snapshot's own copy, put back instead of a
	// newer one.
	ErrLedgerAddsNothing = errors.New("store: the ledger holds nothing newer than the restored database")
	// errReplayDryRun rolls back a dry run's transaction once its steps ran.
	errReplayDryRun = errors.New("store: a dry run changes nothing")
)

// ReplayOptions changes what ReplayLedger does.
type ReplayOptions struct {
	// DryRun runs every step, reports what it changed and what refused, and
	// rolls each workspace's transaction back.
	DryRun bool
	// SnapshotTime is the restored snapshot's stamp.
	SnapshotTime time.Time
	// LedgerAddsNothing goes on with a ledger that holds nothing newer than
	// the snapshot and the restored database's own events.
	LedgerAddsNothing bool
	// LeaveExcluded are numbers found in another workspace than their
	// ledger says (a snapshot from before a move): each is excluded where
	// it is, with the ledger's dates, or now and 30 days on for a number the
	// ledger has as live, held back when an account's closing deleted it,
	// and left due when the ledger says it was purged. Or numbers whose
	// purge had started under another deletion than the ledger's, or that
	// the ledger has as live: what is left of each is excluded by the
	// ledger's deletion, or held back. Or numbers not in the restored database
	// that the ledger has as live, or deleted, after a purge that was undone:
	// the replay goes on without them.
	LeaveExcluded []uuid.UUID
}

// deletionWindow is a deletion's 30 days, which its ledger line has too, and
// closingEndWindow the least that a closing's end leaves a number its person
// had deleted (giveBackTx), which no line has, and a replay any deleted one.
const (
	deletionWindow   = 30 * 24 * time.Hour
	closingEndWindow = 7 * 24 * time.Hour
)

// What a replay did to a number.
const (
	ReplayExcluded     = "excluded"
	ReplayPurgeDue     = "purge_due"
	ReplayRecovered    = "recovered"
	ReplayLeftExcluded = "left_excluded"
	// The two that wrote nothing: a number that stays excluded as the
	// restored database has it, by the ledger's own deletion or by one of
	// an earlier -leave-excluded, and one whose deletion the ledger does
	// not have.
	ReplayStaysExcluded = "stays_excluded"
	ReplayKept          = "kept"
)

// ReplayChange is one number the replay changed, or would, or one it leaves
// excluded as it was.
type ReplayChange struct {
	DeviceID, Workspace   uuid.UUID
	Action                string
	DeletedAt, PurgeAfter time.Time
	// Held: an account's closing deleted it, and nothing purges it before
	// an operator approves the closing, or, left excluded in a team, purges
	// it by hand. PurgeAfter is the ledger's then.
	Held bool
	// HalfPurged is what a started purge left of a number: nothing recovers
	// it.
	HalfPurged bool
	// LiveIn is the workspace the ledger has it live in, Nil for a number that
	// is live nowhere: this deletion is a restore's own, or one the ledger does
	// not have, and an owner undoes it.
	LiveIn uuid.UUID
	// Later is that PurgeAfter is 7 days from the replay, past the 30 days of
	// the deletion.
	Later bool
	// Team is that Workspace is no person's own: no closing reaches it.
	Team bool
	// Due is that the first janitor pass purges it.
	Due bool
}

// ReplayMissing is a number of the ledger that is in no workspace.
type ReplayMissing struct {
	DeviceID, Workspace uuid.UUID
	// State is the ledger's.
	State string
	// PurgeUndone is that a snapshot from before one of its purges has it.
	PurgeUndone bool
}

// ReplayReport is what a replay found and did.
type ReplayReport struct {
	// LedgerNewest is the ledger's newest line; RestoredNewest the later
	// of the snapshot's stamp and the restored database's newest ledgered
	// event.
	LedgerNewest, RestoredNewest time.Time
	Changes                      []ReplayChange
	// Unchanged counts numbers already as the ledger says.
	Unchanged int
	// Missing are numbers in no workspace: skipped. Those the ledger does not
	// have as purged come first.
	Missing []ReplayMissing
	// Left are the numbers that stay excluded as the restored database has
	// them, each with its purge date: ReplayStaysExcluded, which Unchanged
	// counts too, and ReplayKept.
	Left []ReplayChange
	// Refusals say why the replay did not finish.
	Refusals []string
	// OverCapacity are workspaces a recovery left over their plan.
	OverCapacity []uuid.UUID
	// Doubted counts the open closings whose confirmation and approval no
	// longer count.
	Doubted int64
}

// replayRow is a number as the restored database has it: live with no
// deletedAt.
type replayRow struct {
	tenant                uuid.UUID
	deletedAt, purgeAfter *time.Time
	purgeStarted          bool
	// now is when it was read, on the database's clock.
	now time.Time
}

func (r replayRow) due() bool { return r.purgeAfter != nil && !r.purgeAfter.After(r.now) }

type replayStep struct {
	device ledger.Device
	row    replayRow
	action string
	// reversal is the recovery a recovered number's event row takes.
	reversal ledger.Reversal
	// fresh is a number left excluded that the ledger has as live: its
	// deletion is the replay's own, of now, never one the ledger reversed.
	fresh bool
	// held is one that an account's closing deleted.
	held bool
	// until is the purge date of a number the ledger has as excluded.
	until time.Time
}

// later is that until is past the 30 days of its deletion.
func (s replayStep) later() bool {
	return s.device.State == ledger.StateExcluded && !s.held && s.until.After(s.device.PurgeAfter)
}

// decideReplay says what the replay makes of one number, or why it refuses:
// a pure function, which TestReplayRule runs over generated histories. leave
// is -leave-excluded for it, and team that the ledger's workspace is no
// person's own. A step with no action is a live number that stays so.
func decideReplay(d ledger.Device, row replayRow, leave, team bool) (step replayStep, refusal string) {
	// Nobody but a closing deletes a personal workspace's number with no
	// deleter's name.
	excluded := d.State == ledger.StateExcluded
	step = replayStep{device: d, row: row, held: excluded && d.DeletedBy == nil && !team}
	switch {
	case step.held:
		step.until = ClosingHoldDate
	case excluded:
		// The latest date it can have in truth, and never less than 7 days to
		// recover it. The end of a closing gives the numbers their person had
		// deleted in their own workspace their 30 days again, which an
		// approval may have cut short in the copy, and at least 7 from then.
		// No line has either, and neither has one a purge asked for at once:
		// its owner asks again. And a ledger copy from before the host was
		// lost may lack the recovery of any number.
		step.until = d.PurgeAfter
		if at := row.now.Add(closingEndWindow); at.After(step.until) {
			step.until = at
		}
	}
	same := excluded && row.deletedAt != nil && row.deletedAt.Equal(d.DeletedAt)
	// Part of its archive is gone from this copy, and may not be in truth: its
	// purge had started under a deletion that is not the ledger's.
	half := row.purgeStarted && !same && d.State != ledger.StatePurged
	away := row.tenant != d.Workspace
	if away && !leave {
		refusal = fmt.Sprintf("number %s is in workspace %s, and its ledger has it %s in %s (a snapshot from before a move): "+
			"pass --leave-excluded %s to exclude it where it is", d.DeviceID, row.tenant, ledgerHas(d.State), d.Workspace, d.DeviceID)
		switch {
		case half:
			refusal += "; its purge had started in the restored database: only a snapshot from before that purge has it whole"
		case d.State == ledger.StateLive:
			refusal += "; an owner of that workspace must then recover it before the date the report gives, and move it again, or its history is purged"
		}
		return step, refusal
	}
	reversal, ends := -1, false
	if row.deletedAt != nil {
		ends = row.purgeAfter.Before(row.now.Add(closingEndWindow))
		reversal = slices.IndexFunc(d.Reversed, func(r ledger.Reversal) bool { return r.DeletedAt.Equal(*row.deletedAt) })
	}
	switch {
	case same && !row.purgeAfter.Before(step.until):
		// One that the copy has on an earlier date, from an approval or a
		// purge now, goes back to its own below.
		step.action = ReplayStaysExcluded
	case excluded && half && !leave:
		return step, fmt.Sprintf("number %s: its purge had started in the restored database, "+
			"under another deletion than the ledger's, so part of its archive is gone from it: restore a snapshot from before that purge, "+
			"or pass --leave-excluded %s to exclude what is left of it by the ledger's deletion; nothing recovers it then", d.DeviceID, d.DeviceID)
	case away && d.State != ledger.StateLive:
		step.action = ReplayLeftExcluded
	case d.State == ledger.StatePurged:
		step.action = ReplayPurgeDue
	case excluded:
		step.action = ReplayExcluded
	case row.deletedAt == nil && !away:
		// Live, as the ledger says.
	case row.deletedAt != nil && reversal < 0 && !ends && !away:
		step.action = ReplayKept
	case row.deletedAt != nil && reversal < 0 && !ends:
		// An earlier -leave-excluded's: its days go on. With fewer than 7 left
		// in the copy it gets new ones, below, since the janitor would soon
		// purge a number the ledger has as live.
		step.action = ReplayStaysExcluded
	case away || reversal < 0 && !row.purgeStarted:
		step.action, step.fresh = ReplayLeftExcluded, true
	case row.purgeStarted && !leave:
		// A started purge has deleted rows already: recovering it would bring
		// the number back with part of its archive gone, which Recover never
		// allows either. Only a damaged ledger pairs the two, or a copy from
		// before an earlier restore. What is left takes a new deletion, so
		// that its purge is not one the ledger has as undone.
		return step, fmt.Sprintf("number %s: its purge had started in the restored database, "+
			"and the ledger has the number as live; it cannot be recovered: restore a snapshot from before that purge, "+
			"or pass --leave-excluded %s to hold back what is left of it, and once the replay finished purge that with "+
			"whatserverd devices purge-deleted -device %s -now", d.DeviceID, d.DeviceID, d.DeviceID)
	case row.purgeStarted:
		step.action, step.fresh = ReplayLeftExcluded, true
	default:
		step.action, step.reversal = ReplayRecovered, d.Reversed[reversal]
	}
	return step, ""
}

// refuseMissing is why the replay does not go on without a number that is in no
// workspace, or nothing. One the ledger has as purged is gone, and one with no
// purge undone was linked after the snapshot. The others an older snapshot has.
func refuseMissing(d ledger.Device, leave bool) string {
	if leave || !d.PurgeUndone || d.State == ledger.StatePurged {
		return ""
	}
	return fmt.Sprintf("number %s is in no workspace, and its ledger has it %s in %s: the snapshot is from after a purge of it that a restore undid: "+
		"restore a snapshot from before that purge, or pass --leave-excluded %s to go on without it; "+
		"its history is lost once no such snapshot is left", d.DeviceID, ledgerHas(d.State), d.Workspace, d.DeviceID)
}

// left is a number the replay leaves excluded as it was, for the report.
func (r replayRow) left(id uuid.UUID, action string, teams map[uuid.UUID]bool) ReplayChange {
	held := r.purgeAfter.Equal(ClosingHoldDate)
	c := ReplayChange{DeviceID: id, Workspace: r.tenant, Action: action, DeletedAt: *r.deletedAt, PurgeAfter: *r.purgeAfter,
		Held: held, HalfPurged: r.purgeStarted, Team: teams[r.tenant], Due: r.due()}
	if held {
		c.PurgeAfter = r.deletedAt.Add(deletionWindow)
	}
	return c
}

// ReplayLedger replays lines (ledger.Read's, deduplicated) over the
// restored database.
func ReplayLedger(ctx context.Context, pool *pgxpool.Pool, lines []ledger.Line, opts ReplayOptions) (ReplayReport, error) {
	var out ReplayReport
	devices, problems := ledger.Fold(lines)
	for _, p := range problems {
		out.Refusals = append(out.Refusals, p.String())
	}
	// A deletion's window is 30 days on the database's clock, as the
	// deletion wrote it: a damaged but parseable line would otherwise
	// purge a live number at the first janitor pass. A purge may be
	// earlier (an operator's --now, an account's closing).
	var deletedAt, purgeAfter []time.Time
	var deletedIDs []uuid.UUID
	for _, l := range lines {
		if l.Type == ledger.TypeDeleted {
			deletedAt, purgeAfter, deletedIDs = append(deletedAt, *l.DeletedAt), append(purgeAfter, *l.PurgeAfter), append(deletedIDs, l.EventID)
		}
		if l.OccurredAt.After(out.LedgerNewest) {
			out.LedgerNewest = l.OccurredAt
		}
	}
	if len(deletedAt) > 0 {
		var bad []int64
		if err := pool.QueryRow(ctx, `SELECT coalesce(array_agg(i ORDER BY i), '{}') FROM unnest($1::timestamptz[], $2::timestamptz[]) WITH ORDINALITY AS x(d, p, i)
			WHERE d + interval '30 days' <> p`, deletedAt, purgeAfter).Scan(&bad); err != nil {
			return out, err
		}
		for _, i := range bad {
			out.Refusals = append(out.Refusals, fmt.Sprintf("deleted line %s: its purge_after is not its deleted_at plus 30 days", deletedIDs[i-1]))
		}
	}
	if len(out.Refusals) > 0 {
		return out, ErrReplayRefused
	}

	restored, err := NewestLedgeredEvent(ctx, pool)
	if err != nil {
		return out, err
	}
	out.RestoredNewest = restored
	if opts.SnapshotTime.After(out.RestoredNewest) {
		out.RestoredNewest = opts.SnapshotTime
	}
	if !out.LedgerNewest.After(out.RestoredNewest) && !opts.LedgerAddsNothing {
		return out, ErrLedgerAddsNothing
	}

	// Where each number is now, in every workspace.
	tenants, err := allTenantIDs(ctx, pool)
	if err != nil {
		return out, err
	}
	ids := make([]uuid.UUID, len(devices))
	for i, d := range devices {
		ids[i] = d.DeviceID
	}
	// Every excluded number too, for the report: one the ledger has no line
	// of stays as it is.
	found := map[uuid.UUID]replayRow{}
	for _, tenant := range tenants {
		err := pg.InTenantTx(ctx, pool, tenant.String(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SET LOCAL transaction_read_only = on`); err != nil {
				return err
			}
			return withQuarantine(ctx, tx, func() error {
				rows, err := tx.Query(ctx, `SELECT id, deleted_at, purge_after, purge_started_at IS NOT NULL, clock_timestamp()
					FROM devices WHERE id = ANY($1) OR deleted_at IS NOT NULL`, ids)
				if err != nil {
					return err
				}
				defer rows.Close()
				for rows.Next() {
					var id uuid.UUID
					r := replayRow{tenant: tenant}
					if err := rows.Scan(&id, &r.deletedAt, &r.purgeAfter, &r.purgeStarted, &r.now); err != nil {
						return err
					}
					found[id] = r
				}
				return rows.Err()
			})
		})
		if err != nil {
			return out, err
		}
	}

	teams, err := teamIDs(ctx, pool)
	if err != nil {
		return out, err
	}

	// What each number needs.
	byTenant := map[uuid.UUID][]replayStep{}
	for _, d := range devices {
		row, ok := found[d.DeviceID]
		if !ok {
			if refusal := refuseMissing(d, slices.Contains(opts.LeaveExcluded, d.DeviceID)); refusal != "" {
				out.Refusals = append(out.Refusals, refusal)
			}
			out.Missing = append(out.Missing, ReplayMissing{DeviceID: d.DeviceID, Workspace: d.Workspace, State: d.State, PurgeUndone: d.PurgeUndone})
			continue
		}
		delete(found, d.DeviceID)
		step, refusal := decideReplay(d, row, slices.Contains(opts.LeaveExcluded, d.DeviceID), teams[d.Workspace])
		switch {
		case refusal != "":
			out.Refusals = append(out.Refusals, refusal)
		case step.action == "":
			out.Unchanged++
		case step.action == ReplayStaysExcluded:
			out.Unchanged++
			left := row.left(d.DeviceID, step.action, teams)
			if d.State == ledger.StateLive {
				left.LiveIn = d.Workspace
			}
			out.Left = append(out.Left, left)
		case step.action == ReplayKept:
			out.Left = append(out.Left, row.left(d.DeviceID, step.action, teams))
		default:
			byTenant[row.tenant] = append(byTenant[row.tenant], step)
		}
	}
	slices.SortStableFunc(out.Missing, func(a, b ReplayMissing) int {
		return cmp.Compare(gone(a.State), gone(b.State))
	})
	unknown := make([]ReplayChange, 0, len(found))
	for id, row := range found {
		unknown = append(unknown, row.left(id, ReplayKept, teams))
	}
	slices.SortFunc(unknown, func(a, b ReplayChange) int { return strings.Compare(a.DeviceID.String(), b.DeviceID.String()) })
	out.Left = append(out.Left, unknown...)
	if len(out.Refusals) > 0 {
		return out, ErrReplayRefused
	}

	err = pg.InTx(ctx, pool, func(tx pgx.Tx) (err error) {
		if out.Doubted, err = doubtRestoredTx(ctx, tx); err == nil && opts.DryRun {
			return errReplayDryRun
		}
		return err
	})
	if err != nil && !errors.Is(err, errReplayDryRun) {
		return out, fmt.Errorf("store: replay over the closings: %w", err)
	}

	order := make([]uuid.UUID, 0, len(byTenant))
	for tenant := range byTenant {
		order = append(order, tenant)
	}
	sort.Slice(order, func(i, j int) bool { return order[i].String() < order[j].String() })
	for _, tenant := range order {
		steps := byTenant[tenant]
		// Exclusions and purges first, recoveries after: a recovery may
		// need the identity another number's exclusion frees.
		sort.SliceStable(steps, func(i, j int) bool {
			return steps[i].action != ReplayRecovered && steps[j].action == ReplayRecovered
		})
		// A dry run runs the same steps in the same transaction and rolls
		// it back, so it meets every refusal the real replay would.
		var changes []ReplayChange
		over := false
		err := pg.InTenantTx(ctx, pool, tenant.String(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, tenant); err != nil {
				return err
			}
			recovered := false
			err := withQuarantine(ctx, tx, func() error {
				for _, s := range steps {
					c, err := replayStepTx(ctx, tx, tenant, s)
					if err != nil {
						return err
					}
					changes = append(changes, c)
					recovered = recovered || s.action == ReplayRecovered
				}
				return nil
			})
			if err == nil && recovered {
				// With deleted numbers hidden again: they take no place.
				var used int64
				var capacity *int64
				_, used, capacity, err = nextPlaceTx(ctx, tx, tenant)
				over = capacity != nil && used > *capacity
			}
			if err == nil && opts.DryRun {
				return errReplayDryRun
			}
			return err
		})
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			out.Refusals = append(out.Refusals, fmt.Sprintf("workspace %s: a recovered number's phone is linked again as another number there (%s); "+
				"nothing in that workspace was replayed", tenant, pgErr.ConstraintName))
			continue
		}
		if err != nil && !errors.Is(err, errReplayDryRun) {
			return out, fmt.Errorf("store: replay in workspace %s: %w", tenant, err)
		}
		for _, c := range changes {
			c.Team = teams[tenant]
			out.Changes = append(out.Changes, c)
		}
		if over {
			out.OverCapacity = append(out.OverCapacity, tenant)
		}
	}
	if len(out.Refusals) > 0 {
		return out, ErrReplayRefused
	}
	return out, nil
}

// replayPlacedSQL is a replayed recovery's placed_at: the recovery placed
// the number when it happened, and never earlier than it was placed.
const replayPlacedSQL = `UPDATE devices SET placed_at = greatest(placed_at, $2) WHERE id = $1`

// replayStepTx applies one step, in the workspace of tx, with excluded
// numbers visible.
func replayStepTx(ctx context.Context, tx pgx.Tx, tenant uuid.UUID, s replayStep) (ReplayChange, error) {
	d := s.device
	change := ReplayChange{DeviceID: d.DeviceID, Workspace: tenant, Action: s.action, HalfPurged: s.row.purgeStarted, Later: s.later()}
	if s.action == ReplayRecovered {
		// Paused as the owner's recovery leaves a number: theirs. Its
		// replayed row keeps no label: it takes the number's when it is
		// sent (replayedLabelsTx).
		tag, err := tx.Exec(ctx, `UPDATE devices SET deleted_at = NULL, deleted_by = NULL, purge_after = NULL, wa_leftover = NULL,
			pause_cause = 'person'
			WHERE id = $1 AND deleted_at = $2 AND purge_started_at IS NULL`,
			d.DeviceID, s.reversal.DeletedAt)
		if err != nil {
			return change, err
		}
		if tag.RowsAffected() == 0 {
			return change, fmt.Errorf("number %s changed during the replay, or its purge started: it was not recovered", d.DeviceID)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM device_notices WHERE device_id = $1 AND kind = 'number_deleted'`, d.DeviceID); err != nil {
			return change, err
		}
		if err := recoveredStrandedTx(ctx, tx, d.DeviceID); err != nil {
			return change, err
		}
		// The recovery placed the number when it happened (spec 15.5).
		if _, err := tx.Exec(ctx, replayPlacedSQL, d.DeviceID, s.reversal.OccurredAt); err != nil {
			return change, err
		}
		at := s.reversal.DeletedAt
		change.DeletedAt = at
		return change, recordEvent(ctx, tx, tenant, itemEvent{EventID: s.reversal.EventID, Replayed: true,
			Type: eventRecovered, ItemID: d.DeviceID, DedupeKey: dedupeKey(eventRecovered, d.DeviceID, at),
			OccurredAt: s.reversal.OccurredAt, ActorKind: actorPerson, DeletedAt: &at})
	}

	purge := d.State == ledger.StatePurged
	deletedAt, purgeAfter := d.DeletedAt, s.until
	if purge {
		purgeAfter = d.PurgeAfter
	}
	change.Held = s.held
	if s.fresh {
		change.LiveIn = d.Workspace
		if err := tx.QueryRow(ctx, `SELECT t, t + interval '30 days' FROM (SELECT clock_timestamp() AS t) now`).Scan(&deletedAt, &purgeAfter); err != nil {
			return change, err
		}
		if s.row.purgeStarted {
			change.Held, purgeAfter = true, ClosingHoldDate
		}
	}
	same := s.row.deletedAt != nil && s.row.deletedAt.Equal(deletedAt)
	// The fingerprint of the session the restore brought back, as
	// Quarantine takes it: only for a number restored live, whose session
	// is the one under its JID. A number restored excluded keeps the
	// fingerprint its deletion took. Once that logout was confirmed, or
	// when there was no session, whatever holds its JID now is a phone
	// linked again, perhaps in another workspace, which the purge must
	// never delete.
	var session *WASession
	present, err := sessionTableTx(ctx, tx)
	if err != nil {
		return change, err
	}
	if present && s.row.deletedAt == nil {
		var w WASession
		err := tx.QueryRow(ctx, `SELECT w.jid, w.registration_id FROM whatsmeow_device w JOIN devices d ON d.pn = w.jid WHERE d.id = $1`,
			d.DeviceID).Scan(&w.JID, &w.RegistrationID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return change, err
		}
		if err == nil {
			session = &w
		}
	}
	var jid *string
	var reg *int64
	if session != nil {
		jid, reg = &session.JID, &session.RegistrationID
	}
	if same {
		// Already excluded by this deletion: a purge only makes it due, an
		// earlier date goes back to until, and its fingerprint stays the
		// deletion's.
		err = tx.QueryRow(ctx, `UPDATE devices SET purge_after = CASE WHEN $3 THEN least(purge_after, $2, clock_timestamp()) ELSE $2 END
			WHERE id = $1 RETURNING deleted_at, purge_after, purge_after <= clock_timestamp()`, d.DeviceID, purgeAfter, purge).
			Scan(&change.DeletedAt, &change.PurgeAfter, &change.Due)
		if err != nil {
			return change, err
		}
	} else {
		// As a deletion excludes it: off every key restricted to it, its
		// assistants ended, paused, its dead status kept, and the
		// fingerprint above, which the purge removes; a number excluded by
		// another deletion keeps its own. No notice: nobody is told twice.
		rows, err := tx.Query(ctx, `SELECT DISTINCT c.id FROM mcp_connections c
			JOIN api_key_devices x ON x.api_key_id = c.api_key_id AND x.device_id = $2
			WHERE c.tenant_id = $1 AND c.status IN ('pending', 'active', 'reseal')`, tenant, d.DeviceID)
		if err != nil {
			return change, err
		}
		connections, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return change, err
		}
		for _, c := range connections {
			if _, err := endMCPConnectionTx(ctx, tx, tenant, c.String(), statusRevoked, ReasonAccessLost); err != nil {
				return change, err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM api_key_devices WHERE device_id = $1`, d.DeviceID); err != nil {
			return change, err
		}
		// And off every platform token, each instance kept off for good, as
		// quarantineTx does it: a recovery gives a token nothing back.
		if err := dropNumberTokensTx(ctx, tx, d.DeviceID, "item_deleted"); err != nil {
			return change, err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM device_notices WHERE device_id = $1 AND kind = 'sync_paused'`, d.DeviceID); err != nil {
			return change, err
		}
		err = tx.QueryRow(ctx, `UPDATE devices SET deleted_at = $2,
			purge_after = CASE WHEN $4 THEN least($3, clock_timestamp()) ELSE $3 END,
			deleted_by = (SELECT id FROM users WHERE id = $5), paused = true, pause_cause = 'deletion',
			status = CASE WHEN status IN ('logged_out', 'banned') THEN status ELSE 'offline' END,
			status_reason = CASE WHEN status IN ('logged_out', 'banned') THEN status_reason ELSE '`+reasonDeleted+`' END,
			wa_leftover = CASE WHEN deleted_at IS NOT NULL THEN wa_leftover
			                   WHEN $6::text IS NULL THEN NULL ELSE jsonb_build_object('jid', $6::text, 'registration_id', $7::bigint) END
			WHERE id = $1 RETURNING deleted_at, purge_after, purge_after <= clock_timestamp()`, d.DeviceID, deletedAt, purgeAfter, purge, d.DeletedBy, jid, reg).
			Scan(&change.DeletedAt, &change.PurgeAfter, &change.Due)
		if err != nil {
			return change, err
		}
	}
	if change.Held {
		change.PurgeAfter = deletedAt.Add(deletionWindow)
	}
	if s.fresh || d.State == ledger.StateExcluded && !s.held {
		// A notice the copy has of its deletion, or of the one this replaces,
		// names the new date.
		if _, err := tx.Exec(ctx, `UPDATE device_notices SET until = $2
			WHERE device_id = $1 AND kind IN ('`+NoticeNumberDeleted+`', '`+NoticeNumberStranded+`') AND until IS NOT NULL`, d.DeviceID, change.PurgeAfter); err != nil {
			return change, err
		}
	}
	if s.fresh {
		// No line to mirror: the exclusion is the restore's own.
		return change, nil
	}
	if !same && d.State == ledger.StateExcluded {
		var actor *uuid.UUID
		if d.DeletedBy != nil {
			if err := tx.QueryRow(ctx, `SELECT id FROM users WHERE id = $1`, *d.DeletedBy).Scan(&actor); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return change, err
			}
		}
		if err := recordEvent(ctx, tx, tenant, itemEvent{EventID: d.EventID, Replayed: true,
			Type: eventDeleted, ItemID: d.DeviceID, DedupeKey: dedupeKey(eventDeleted, d.DeviceID, d.DeletedAt),
			OccurredAt: d.OccurredAt, ActorKind: actorPerson, ActorUserID: actor, DeletedAt: &d.DeletedAt, PurgeAfter: &d.PurgeAfter}); err != nil {
			return change, err
		}
	}
	if purge {
		// The purge's row goes in now, so the janitor's purge of the number
		// finds it by its dedupe key and writes no second one.
		if err := recordEvent(ctx, tx, tenant, itemEvent{EventID: d.EventID, Replayed: true,
			Type: eventPurged, ItemID: d.DeviceID, DedupeKey: dedupeKey(eventPurged, d.DeviceID, d.DeletedAt),
			OccurredAt: d.OccurredAt, ActorKind: actorApp, DeletedAt: &d.DeletedAt, PurgeAfter: &d.PurgeAfter}); err != nil {
			return change, err
		}
	}
	return change, nil
}

// liveness is what the report says of a number left deleted that the ledger has
// as live: who must do what, or its history is purged.
func (c ReplayChange) liveness() string {
	if c.LiveIn == uuid.Nil {
		return ""
	}
	before := " before that date"
	if c.Held {
		before = ""
	}
	switch {
	case c.HalfPurged:
		return "; the ledger has it LIVE: only a snapshot from before that purge has it whole"
	case c.LiveIn != c.Workspace:
		return fmt.Sprintf("; the ledger has it LIVE in %s: an owner of this workspace must recover it%s and move it again, or its history is purged", c.LiveIn, before)
	}
	return "; the ledger has it LIVE, and not this deletion: an owner must recover it" + before + ", or its history is purged"
}

// ledgerHas is a state of the ledger's in the report's words.
func ledgerHas(state string) string {
	switch state {
	case ledger.StateLive:
		return "LIVE"
	case ledger.StateExcluded:
		return "deleted"
	}
	return state
}

// gone orders the missing numbers: those the ledger has as purged last.
func gone(state string) int {
	if state == ledger.StatePurged {
		return 1
	}
	return 0
}

// String is the report as the operator reads it.
func (r ReplayReport) String() string {
	var b strings.Builder
	stamp := func(t time.Time) string {
		if t.IsZero() {
			return "none"
		}
		return t.UTC().Format(time.RFC3339)
	}
	fmt.Fprintf(&b, "ledger's newest line      %s\nrestored database's newest %s\n", stamp(r.LedgerNewest), stamp(r.RestoredNewest))
	for _, c := range slices.Concat(r.Changes, r.Left) {
		fmt.Fprintf(&b, "%-14s %s in %s", c.Action, c.DeviceID, c.Workspace)
		if !c.DeletedAt.IsZero() {
			fmt.Fprintf(&b, " deleted %s", stamp(c.DeletedAt))
		}
		switch {
		case c.Held && c.HalfPurged:
			fmt.Fprintf(&b, " held back: its purge had started, so nothing recovers it; "+
				"whatserverd devices purge-deleted -device %s -now purges what is left, after the approval if a closing of its account is open", c.DeviceID)
		case c.Held && c.Team:
			fmt.Fprintf(&b, " held back: the closing of its account deleted it, and none reaches it there; "+
				"an owner recovers it, or whatserverd devices purge-deleted -device %s -now purges it, once it is logged out of WhatsApp", c.DeviceID)
		case c.Held:
			b.WriteString(" held back until an operator approves the closing of its account")
		case !c.PurgeAfter.IsZero():
			fmt.Fprintf(&b, " purge after %s", stamp(c.PurgeAfter))
			if c.Due {
				b.WriteString(", due: the first hourly pass purges it, unless a closing of its account waits")
			}
			if c.Later {
				b.WriteString(", 7 days from this replay: the ledger may lack its recovery, or the days a closing's end gave it")
			}
			if c.HalfPurged {
				b.WriteString("; its purge had started, so nothing recovers it")
			}
		}
		if c.Action == ReplayKept {
			b.WriteString("; the ledger does not have this deletion")
		}
		b.WriteString(c.liveness())
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "unchanged %d\n", r.Unchanged)
	for _, m := range r.Missing {
		fmt.Fprintf(&b, "missing   %s: in no workspace, skipped", m.DeviceID)
		switch {
		case m.State == ledger.StatePurged:
			b.WriteString("; the ledger has it purged")
		case m.PurgeUndone:
			fmt.Fprintf(&b, "; the ledger has it %s in %s: only a snapshot from before its purge has its history", ledgerHas(m.State), m.Workspace)
		default:
			fmt.Fprintf(&b, "; the ledger has it %s in %s: it was linked after the snapshot", ledgerHas(m.State), m.Workspace)
		}
		b.WriteString("\n")
	}
	if r.Doubted > 0 {
		fmt.Fprintf(&b, "closings  %d open ones need a new confirmation and a new approval: one may have been cancelled since the snapshot\n", r.Doubted)
	}
	for _, id := range r.OverCapacity {
		fmt.Fprintf(&b, "capacity  workspace %s is over its plan after the recoveries\n", id)
	}
	for _, reason := range r.Refusals {
		fmt.Fprintf(&b, "REFUSED   %s\n", reason)
	}
	return b.String()
}

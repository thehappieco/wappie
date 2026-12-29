package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/obs"
	"whatserver2/internal/pg"
)

// The contract's leader's writes (the plan's 4.4 and 4.7): the feed's
// pages, the restart a new generation or a gone asks for, the mode, and
// what contract status reads. Every write the leader makes to
// contract_state names what it read (compare-and-set), so a late commit of
// a leader that lost its lock changes nothing: the cursor never moves back
// and an old generation's documents are never stored after a restart.

// ContractPage is one signed feed answer, as the follower commits it
// (README 6.3).
type ContractPage struct {
	// After is the cursor the page was asked from, and SeenGeneration the
	// generation the follower held when it asked: nil while it held none
	// (the first observe, and after a gone).
	After          int64
	SeenGeneration *uuid.UUID
	// Generation and Confirmed are the page's.
	Generation uuid.UUID
	Confirmed  bool
	NextAfter  int64
	More       bool
	// PublishedThrough is trusted only when More is false.
	PublishedThrough time.Time
	// Docs are the page's documents, in its order.
	Docs []ContractDoc
	// Unreadable are the subs of the page's documents the follower could
	// not read (and logged at ERROR): Wappie does not hold their latest.
	Unreadable []uuid.UUID
}

// ContractPageResult is what committing a page did.
type ContractPageResult struct {
	// Committed: the cursor moved. False when the state was no longer the
	// one the page was asked from (another leader moved the cursor, or a
	// restart came in between): nothing was written, and the follower reads
	// the state again.
	Committed bool
	// Outcomes are its documents', in order (StoreDocuments').
	Outcomes []ContractDocOutcome
	// Vouched: its published_through was stored; Ahead: it was past the
	// database's clock by more than ContractClockSkew, and was not.
	Vouched, Ahead bool
	// Enforcing: the mode was enforce as the page was committed. The page may
	// have been asked for long before, in another mode.
	Enforcing bool
}

// The classes of the leader's ERRORs, as RecordError keeps them.
const (
	ContractErrorFeedSilent      = "feed_silent"
	ContractErrorPublishedAhead  = "published_through_ahead"
	ContractErrorDocumentInvalid = "document_invalid"
	ContractErrorKindChanged     = "kind_changed"
	ContractErrorRoundIncomplete = "round_incomplete"
	// ContractErrorAnswerConflict: an answer of the stored document's
	// version that says something else (storeAccountTx).
	ContractErrorAnswerConflict = "answer_conflict"
	// ContractErrorApplyFailed: one person's document, or one workspace's
	// record, that no apply at enforce could apply for ten minutes, or the
	// pass itself that could not go on for as long.
	ContractErrorApplyFailed = "apply_failed"
	// ContractErrorClosingContradicted: the platform answered about a
	// closing's account that it is not closed, or not as the stored document
	// says it.
	ContractErrorClosingContradicted = "closing_contradicted"
	// ContractErrorClosingRefused: the database refused to delete a closing's
	// person (BlockerRefused); ContractErrorClosingLook: the look before it
	// took too long (BlockerLook).
	ContractErrorClosingRefused = "closing_refused"
	ContractErrorClosingLook    = "closing_look"
	// ContractErrorSnapshotParked: a workspace's snapshot parked, after a
	// day of not_found or on an invalid_request; ContractErrorSnapshotInvalid:
	// one Wappie would not send (over README 8's limits, or not valid), or
	// sends without its tokens (over a limit by them alone).
	ContractErrorSnapshotParked  = "snapshot_parked"
	ContractErrorSnapshotInvalid = "snapshot_invalid"
	// ContractErrorEventParked: an event parked (conflict, invalid_request,
	// local_invalid, a day of not_found, its 29 days spent);
	// ContractErrorEventsRefused: a batch the platform refused whole;
	// ContractErrorEventActor: an event's person, or key's creator, with no
	// platform sub, sent with actor null.
	ContractErrorEventParked   = "event_parked"
	ContractErrorEventsRefused = "events_refused"
	ContractErrorEventActor    = "event_actor_unknown"
)

// ErrPageGeneration is a page of another generation than the one the
// follower held: the follower restarts (Restart) instead.
var ErrPageGeneration = errors.New("store: a feed page of another generation is a restart, not a page")

// CommitPage stores a signed feed page in one transaction (the plan's 4.7,
// step 2), contract_state locked first: when no generation is stored, the
// page's is adopted with its confirmation; its documents are stored as a
// feed's (newer only, refreshing nobody: storeDocsTx); then the cursor
// moves to the page's next_after, by compare-and-set on the cursor and the
// generation the page was asked with, generation_confirmed is stored, and,
// only when more is false, published_through, unless it is past the
// database's clock by more than ContractClockSkew (then it is kept as it
// was, and logged and recorded at ERROR). A document that cannot be stored
// (invalid, kind_changed) or read (Unreadable) never holds the page back:
// the others and the cursor commit, and that sub's version is forgotten,
// as a GET's not_found forgets it (Unfollowed), so the page's
// published_through does not vouch for the older document Wappie still
// holds, and the round PUTs the sub again.
func (c *Contract) CommitPage(ctx context.Context, p ContractPage) (ContractPageResult, error) {
	if p.SeenGeneration != nil && *p.SeenGeneration != p.Generation {
		return ContractPageResult{}, ErrPageGeneration
	}
	if p.NextAfter < p.After {
		return ContractPageResult{}, fmt.Errorf("store: a feed page's next_after %d is behind its cursor %d", p.NextAfter, p.After)
	}
	var res ContractPageResult
	err := retryDeadlock(ctx, func() error {
		res = ContractPageResult{}
		return pg.InTx(ctx, c.pool, func(tx pgx.Tx) error {
			state, err := lockStateTx(ctx, tx)
			if err != nil {
				return err
			}
			if state.FeedCursor != p.After || !sameGeneration(state.Generation, p.SeenGeneration) {
				return nil
			}
			if state.Generation == nil {
				if err := adoptGenerationTx(ctx, tx, p.Generation, p.Confirmed); err != nil {
					return err
				}
				g := p.Generation
				state.Generation = &g
			}
			if res.Outcomes, err = storeDocsTx(ctx, tx, state, ContractFeed, p.Docs); err != nil {
				return err
			}
			// The subs whose latest document Wappie does not hold.
			behind := slices.Clone(p.Unreadable)
			for i, o := range res.Outcomes {
				if o == ContractDocInvalid || o == ContractDocKindChanged {
					behind = append(behind, p.Docs[i].Sub)
				}
			}
			if err := forgetVersionsTx(ctx, tx, behind); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `SELECT $1::timestamptz > clock_timestamp() + $2::interval`,
				p.PublishedThrough, ContractClockSkew).Scan(&res.Ahead); err != nil {
				return err
			}
			res.Vouched = !p.More && !res.Ahead
			tag, err := tx.Exec(ctx, `UPDATE contract_state SET feed_cursor = $1, generation_confirmed = $2,
				published_through = CASE WHEN $3 THEN $4 ELSE published_through END,
				feed_read_at = clock_timestamp(), feed_error = NULL, feed_error_at = NULL, updated_at = clock_timestamp()
				WHERE feed_cursor = $5 AND generation = $6`,
				p.NextAfter, p.Confirmed, res.Vouched, p.PublishedThrough, p.After, p.Generation)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return fmt.Errorf("store: the feed's cursor moved under contract_state's lock")
			}
			res.Committed, res.Enforcing = true, state.Enforcing()
			class := ""
			if len(p.Unreadable) > 0 {
				class = ContractErrorDocumentInvalid
			}
			if !p.More && res.Ahead {
				obs.LoggerFrom(ctx).Error("contract: published_through ahead of the clock; the last trusted one is kept",
					"generation", p.Generation, "cursor", p.NextAfter)
				class = ContractErrorPublishedAhead
			}
			for _, o := range res.Outcomes {
				switch o {
				case ContractDocInvalid:
					class = ContractErrorDocumentInvalid
				case ContractDocKindChanged:
					class = ContractErrorKindChanged
				}
			}
			if class != "" {
				return recordErrorTx(ctx, tx, class)
			}
			return nil
		})
	})
	return res, err
}

// forgetVersionsTx forgets the stored version of each of subs, in sub
// order (DB23), as Unfollowed does, keeping each row's document and
// fresh_at.
func forgetVersionsTx(ctx context.Context, tx pgx.Tx, subs []uuid.UUID) error {
	if len(subs) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM contract_accounts WHERE sub = ANY ($1) ORDER BY sub FOR UPDATE`, subs); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE contract_accounts SET `+forgetVersionSQL+` WHERE sub = ANY ($1)`, subs)
	return err
}

func sameGeneration(a, b *uuid.UUID) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// Restart forgets what the stored generation said (README 7.4; the plan's
// 4.7, "The restart"), by compare-and-set on the generation and cursor the
// follower read: generation becomes gen (nil after a gone, and the first
// answer stored adopts the next) with its confirmation, the cursor 0,
// published_through and the round's generation unset; every account loses
// its version, fresh_at and last answer, keeping its document and its
// highest disabled_at, sessions_revoked_at and credentials_revoked_at;
// every recorded workspace gets wversion 0 (a restored platform's lower
// wversion is then applied, README 7.4 "forgets ... its stored versions")
// and no applied_wversion, keeping its status and applied_status (whose
// suspension a closed one's is), and a snapshot and event queue due now,
// with no accepted snapshot (the platform may hold none of this
// generation), nothing parked and no not_found run, and every workspace's
// events parked not_found are sent again (the plan's 4.7 and 4.11). The
// token feed, the command feed and the entitlements feed reset with it, in
// the same transaction (restartTx). The holds and the dry run
// read (apply_read_*) stay as they are. It reports whether it restarted:
// false when the state moved since it was read.
func (c *Contract) Restart(ctx context.Context, seenGeneration *uuid.UUID, seenCursor int64, gen *uuid.UUID, confirmed bool) (bool, error) {
	done := false
	err := retryDeadlock(ctx, func() error {
		done = false
		return pg.InTx(ctx, c.pool, func(tx pgx.Tx) error {
			state, err := lockStateTx(ctx, tx)
			if err != nil {
				return err
			}
			if state.FeedCursor != seenCursor || !sameGeneration(state.Generation, seenGeneration) {
				return nil
			}
			if err := restartTx(ctx, tx, state, gen, confirmed); err != nil {
				return err
			}
			done = true
			return nil
		})
	})
	return done, err
}

// RestartFromTokens is Restart for the token follower, which saw the reset
// first (a signed gone, a page or record of another generation, a rewound
// feed): by compare-and-set on the generation alone, since it does not know
// the account feed's cursor, with the same locks in the same order (DB25).
// It wakes every contract loop with "generation", so the other feeds'
// long-polls are cut and the round runs. One generation resets every feed:
// restartTx resets the account, token, command and entitlements feeds
// alike, whichever saw the reset first.
func (c *Contract) RestartFromTokens(ctx context.Context, seenGeneration uuid.UUID, gen *uuid.UUID, confirmed bool) (bool, error) {
	done := false
	err := retryDeadlock(ctx, func() error {
		done = false
		return pg.InTx(ctx, c.pool, func(tx pgx.Tx) error {
			state, err := lockStateTx(ctx, tx)
			if err != nil {
				return err
			}
			if state.Generation == nil || *state.Generation != seenGeneration {
				return nil
			}
			if err := restartTx(ctx, tx, state, gen, confirmed); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `SELECT pg_notify($1, 'generation')`, ContractModeChannel); err != nil {
				return err
			}
			done = true
			return nil
		})
	})
	return done, err
}

// restartTx is a restart's writes, in tx, which holds contract_state's lock
// and read state under it: contract_token_state's next (DB25 step 2),
// before DB23's workspace rows, then the tokens' rows, and the command
// feed's and the entitlements feed's last (restartCommandsTx:
// contract_settings_state after the records; restartEntitlementsTx). On
// another generation the closings no longer trust what they were told
// (doubtClosingsTx).
func restartTx(ctx context.Context, tx pgx.Tx, state ContractState, gen *uuid.UUID, confirmed bool) error {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM contract_token_state FOR UPDATE`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE contract_state SET generation = $1::uuid, generation_confirmed = $2 AND $1::uuid IS NOT NULL,
		feed_cursor = 0, published_through = NULL, round_generation = NULL, updated_at = clock_timestamp()`,
		gen, confirmed); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE contract_accounts SET `+forgetVersionSQL+`, fresh_at = NULL
		WHERE version IS NOT NULL OR fresh_at IS NOT NULL OR answer_at IS NOT NULL`); err != nil {
		return err
	}
	if !sameGeneration(state.Generation, gen) {
		if err := doubtClosingsTx(ctx, tx, nil); err != nil {
			return err
		}
	}
	// In id order (DB23), as every writer of these rows.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM contract_workspaces ORDER BY workspace_id FOR UPDATE`); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `UPDATE contract_workspaces w SET wversion = 0, applied_wversion = NULL,
		snapshot_due_at = clock_timestamp(), snapshot_tries = 0, snapshot_ok_at = NULL,
		events_due_at = CASE WHEN events_due_at IS NULL THEN NULL ELSE clock_timestamp() END, events_tries = 0,
		events_not_found_since = NULL, not_found_since = NULL, parked_at = NULL
		FROM (SELECT c.workspace_id, c.events_not_found_since IS NOT NULL AS refused FROM contract_workspaces c) was
		WHERE w.workspace_id = was.workspace_id
		RETURNING w.workspace_id, was.refused`)
	if err != nil {
		return err
	}
	var refused []uuid.UUID
	err = forEachRow(rows, func(row pgx.Rows) error {
		var id uuid.UUID
		var nf bool
		if err := row.Scan(&id, &nf); err != nil {
			return err
		}
		if nf {
			refused = append(refused, id)
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Rows are parked not_found only in a not_found run, which this
	// ends: in id order, after the records (DB23).
	if err := releaseWorkspacesTx(ctx, tx, refused); err != nil {
		return err
	}
	if err := restartTokensTx(ctx, tx, gen); err != nil {
		return err
	}
	if err := restartCommandsTx(ctx, tx, gen); err != nil {
		return err
	}
	return restartEntitlementsTx(ctx, tx)
}

// Recovered makes due now the snapshot and the event queue of every
// recorded workspace that is backing off, with their tries reset: the
// leader calls it on its first signed feed answer after a run of failures,
// so the snapshots and queues come back with the platform, not up to an
// hour later (the plan's 4.7, "Round 2, recovery"). It returns how many it
// woke.
func (c *Contract) Recovered(ctx context.Context) (int64, error) {
	var n int64
	err := pg.InTx(ctx, c.pool, func(tx pgx.Tx) error {
		// contract_state first, as the follower's writers of several of
		// these rows, then the rows in id order (DB23), locked and written
		// in one statement: a row that starts backing off meanwhile is never
		// locked out of order.
		if _, err := lockStateTx(ctx, tx); err != nil {
			return err
		}
		// Due now is the time now, as every due-now writer stamps it, so a
		// batch in flight that fails leaves it due (EventsFailed's Again).
		tag, err := tx.Exec(ctx, `UPDATE contract_workspaces w SET
			snapshot_due_at = clock_timestamp(), snapshot_tries = 0,
			events_due_at = CASE WHEN w.events_due_at IS NULL THEN NULL ELSE clock_timestamp() END, events_tries = 0
			FROM (`+lockWorkspacesSQL(`snapshot_tries > 0 OR events_tries > 0`)+`) l WHERE w.workspace_id = l.workspace_id`)
		n = tag.RowsAffected()
		return err
	})
	return n, err
}

// FeedFailed records that a feed call got no signed page: its class (an
// outcome, a refusal's code, a transport's class; never a message), and,
// kept from the first failure of the run, since when. A page's commit
// clears both.
func (c *Contract) FeedFailed(ctx context.Context, class string) error {
	_, err := c.pool.Exec(ctx, `UPDATE contract_state SET feed_error = $1,
		feed_error_at = coalesce(feed_error_at, clock_timestamp())`, class)
	return err
}

// RecordError keeps the class of a contract ERROR the leader logged, which
// contract status --check reports for a day: the service user cannot read
// the system journal, and the database is what every process shares.
func (c *Contract) RecordError(ctx context.Context, class string) error {
	_, err := c.pool.Exec(ctx, `UPDATE contract_state SET error_class = $1, error_at = clock_timestamp()`, class)
	return err
}

func recordErrorTx(ctx context.Context, tx pgx.Tx, class string) error {
	_, err := tx.Exec(ctx, `UPDATE contract_state SET error_class = $1, error_at = clock_timestamp()`, class)
	return err
}

// ContractModeChange is what a switch of mode did.
type ContractModeChange struct {
	From, To string
	// Changed: the mode was another; a switch to the mode it is in changes
	// nothing.
	Changed bool
	// At a switch to observe after an off period: ToSend counts the events
	// it will now send (written before the pause and not yet delivered, and
	// the deletions, recoveries and purges written while off); HeldBack the
	// pauses, strandings and moves written while off, never sent (the
	// plan's DB10, 4.4).
	ToSend, HeldBack int64
	// SettingsOff: a switch to off turned the settings part off with it.
	SettingsOff bool
	// TokensOff: a switch to off turned the token mode off with it, in its
	// transaction (step 7's plan, section 8): tokens are refused whenever
	// the contract is off, and turning the contract on again leaves them
	// off.
	TokensOff bool
}

// ErrContractMode is a mode Wappie does not know.
var ErrContractMode = errors.New("store: the contract's mode is off, observe or enforce")

// ErrContractModeStep is a switch that must go through observe, or through
// the dry run's digest.
var ErrContractModeStep = errors.New("store: this switch of the contract's mode is not one step")

// SetMode switches the contract's mode to off or observe in one
// transaction (the plan's 4.4) and wakes every process's contract loop.
// From off to observe: events_from is set the first time only, the off
// period that ends now joins events_off, and the round is due again
// (round_generation unset). From observe to off: the period starts
// (events_paused_at), and the token mode and the settings mode go off with
// it (contract_token_state, DB25 step 2, then contract_settings_state), so
// that switch never refuses for them. It waits for a sign-up in flight, which reads the
// state FOR SHARE, so the round that follows subscribes that account.
//
// From enforce to observe, the way back, only the mode moves: events,
// settings, tokens and the round go on as they were. A switch from enforce to off,
// and any to enforce, is ErrContractModeStep, with nothing written.
func (c *Contract) SetMode(ctx context.Context, mode string) (ContractModeChange, error) {
	switch mode {
	case ContractOff, ContractObserve:
	case ContractEnforce:
		return ContractModeChange{}, ErrContractModeStep
	default:
		return ContractModeChange{}, ErrContractMode
	}
	var out ContractModeChange
	err := pg.InTx(ctx, c.pool, func(tx pgx.Tx) error {
		if err := lockModeTx(ctx, tx); err != nil {
			return err
		}
		state, err := lockStateTx(ctx, tx)
		if err != nil {
			return err
		}
		out = ContractModeChange{From: state.Mode, To: mode}
		if state.Mode == mode {
			return nil
		}
		var paused *time.Time
		switch {
		case state.Enforcing() && mode == ContractOff:
			return ErrContractModeStep
		case state.Enforcing():
			_, err = tx.Exec(ctx, `UPDATE contract_state SET mode = 'observe', mode_changed_at = clock_timestamp(),
				updated_at = clock_timestamp()`)
		case mode == ContractObserve:
			paused = state.EventsPausedAt
			_, err = tx.Exec(ctx, `UPDATE contract_state SET mode = 'observe', mode_changed_at = clock_timestamp(),
				events_from = coalesce(events_from, clock_timestamp()),
				events_off = CASE WHEN events_paused_at IS NULL THEN events_off
				                  ELSE events_off + tstzmultirange(tstzrange(events_paused_at, clock_timestamp())) END,
				events_paused_at = NULL, round_generation = NULL, updated_at = clock_timestamp()`)
		default:
			_, err = tx.Exec(ctx, `UPDATE contract_state SET mode = $1, mode_changed_at = clock_timestamp(),
				events_paused_at = CASE WHEN events_from IS NULL THEN NULL ELSE clock_timestamp() END,
				updated_at = clock_timestamp()`, mode)
			if err == nil {
				out.TokensOff, err = tokensOffTx(ctx, tx)
			}
			if err == nil {
				out.SettingsOff, err = settingsOffTx(ctx, tx)
			}
		}
		if err != nil {
			return err
		}
		out.Changed = true
		if paused != nil {
			if out.ToSend, out.HeldBack, err = offPeriodCountsTx(ctx, tx, *paused); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `SELECT pg_notify($1, 'mode')`, ContractModeChannel)
		return err
	})
	if err != nil {
		return ContractModeChange{}, err
	}
	return out, nil
}

// lockModeTx is a switch of mode's first statement, before lockStateTx. The
// row's lock alone could wait for ever: each apply takes the row FOR SHARE,
// and later sharers pass a waiting writer. A table's lock queues in order,
// so new sharers wait behind the switch, which gets its turn once those in
// flight end. Plain reads go on.
func lockModeTx(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `LOCK TABLE contract_state IN EXCLUSIVE MODE`)
	return err
}

// offPeriodCountsTx counts, after a switch to observe that ended the off
// period begun at paused, the events now to send and the ones held back
// for good, workspace by workspace (item_events is each workspace's).
func offPeriodCountsTx(ctx context.Context, tx pgx.Tx, paused time.Time) (toSend, heldBack int64, err error) {
	rows, err := tx.Query(ctx, `SELECT w.workspace_id FROM contract_workspaces w JOIN tenants t ON t.id = w.workspace_id
		ORDER BY w.workspace_id`)
	if err != nil {
		return 0, 0, err
	}
	workspaces, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return 0, 0, err
	}
	for _, ws := range workspaces {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, ws.String()); err != nil {
			return 0, 0, err
		}
		var send, held int64
		if err := tx.QueryRow(ctx, `SELECT
				count(*) FILTER (WHERE `+eligibleEventSQL+`),
				count(*) FILTER (WHERE e.settled_at IS NULL AND e.parked_at IS NULL AND e.replayed_at IS NULL
				                   AND e.type IN ('sync_paused', 'stranded', 'moved_out', 'linked', 'identity_updated')
				                   AND e.created_at >= greatest(s.events_from, w.named_at) AND e.created_at >= $2)
			FROM item_events e CROSS JOIN contract_state s JOIN contract_workspaces w ON w.workspace_id = $1
			WHERE e.tenant_id = $1`, ws, paused).Scan(&send, &held); err != nil {
			return 0, 0, err
		}
		toSend += send
		heldBack += held
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', '', true)`); err != nil {
		return 0, 0, err
	}
	return toSend, heldBack, nil
}

// ContractWorkspaceStatus is one recorded workspace as contract status
// shows it: ids, times and counts.
type ContractWorkspaceStatus struct {
	ID            uuid.UUID
	Kind          string
	Status        string
	NamedAt       time.Time
	SnapshotOKAt  *time.Time
	SnapshotDueAt time.Time
	SnapshotTries int
	// SnapshotError is the class of the last snapshot not accepted, ""
	// once one is.
	SnapshotError string
	NotFoundSince *time.Time
	ParkedAt      *time.Time
	// Local: Wappie has a workspace of this id.
	Local bool
	// The workspace's events: eligible and not yet delivered, parked, and
	// folded into another. PendingSince is when the oldest pending one was
	// written, nil for none.
	Pending, Parked, Coalesced int64
	PendingSince               *time.Time
	// ParkedLatest is the newest park of its events, and ParkedCodes their
	// codes, each once, in order.
	ParkedLatest *time.Time
	ParkedCodes  []string
	// The event queue: its backoff, the class of its failure since
	// EventsErrorAt ("" once a batch is answered), and its not_found run.
	EventsDueAt         *time.Time
	EventsTries         int
	EventsError         string
	EventsErrorAt       *time.Time
	EventsNotFoundSince *time.Time
}

// ContractStatus is what whatserverd contract status reads, in one
// snapshot of the database, with its clock.
type ContractStatus struct {
	State ContractState
	Now   time.Time
	// Held is how many subs Wappie holds; Followed how many of them have a
	// document of the stored generation; Accounts how many rows there are
	// (subscriptions Wappie made, orphans included).
	Held, Followed, Accounts int64
	Workspaces               []ContractWorkspaceStatus
	// Invitations are the local teams with pending person invitations,
	// in id order: B2b reports how many stop being redeemable once a
	// document names their team (the plan's DB6).
	Invitations []ContractTeamInvitations
	// ApplyReadGeneration is the generation whose dry run an operator read,
	// at ApplyReadAt, by ApplyReadBy; nil while none was.
	ApplyReadGeneration *uuid.UUID
	ApplyReadAt         *time.Time
	ApplyReadBy         string
	// ApplyPending are the documents not wholly applied, as
	// CountPendingApply counts them, and ApplyPendingSince when the oldest
	// of them was stored. ApplyError is why it waits: ContractErrorApplyFailed
	// when the leader recorded one since then and the switch to the mode,
	// else what that document's apply_held says, "" for neither. Below
	// enforce nothing is applied, so they say nothing.
	ApplyPending      int
	ApplyPendingSince *time.Time
	ApplyError        string
	// ApplyWorkspaces are the workspaces whose name or closing is not
	// applied. A team's may stay, until a stored document has its name.
	ApplyWorkspaces int
	// ApplyClosings are the teams among them that are closed at the platform
	// and still open here, in id order.
	ApplyClosings []ContractClosingBehind
	// ApplyParts are the parts of documents that wait, the oldest first.
	ApplyParts []ContractApplyPart
	// AnswersBehind are the people whose last answer is of a version older
	// than the document that was stored when it came.
	AnswersBehind []ContractAnswerBehind
	// HoldsOpen are the held removals, the oldest since HoldsSince;
	// HoldsUntold those the platform was not told of, the ended ones too.
	HoldsOpen, HoldsUntold int
	HoldsSince             *time.Time
	// TeamsSuspended are the teams a document suspended.
	TeamsSuspended int
}

// ContractApplyPart is a part of sub's document that waits (apply_held).
type ContractApplyPart struct {
	Sub    uuid.UUID
	Reason string
	Since  time.Time
}

// ContractClosingBehind is a team whose closing, stored at Since, is not
// applied. Since is when Wappie first heard of the team where no stored
// document says the closing any more.
type ContractClosingBehind struct {
	Team  uuid.UUID
	Since time.Time
}

// ContractAnswerBehind is a held sub whose last answer, of Version at At, is
// older than the document stored at StoredAt, of Stored.
type ContractAnswerBehind struct {
	Sub             uuid.UUID
	Version, Stored int64
	At, StoredAt    time.Time
}

// ContractTeamInvitations is one local team's pending person invitations:
// a count only, and whether the team is recorded as a platform workspace,
// where they are paused already.
type ContractTeamInvitations struct {
	Team     uuid.UUID
	Pending  int64
	Recorded bool
}

// Status reads the contract's state, its counts and every recorded
// workspace, in one REPEATABLE READ transaction.
func (c *Contract) Status(ctx context.Context) (ContractStatus, error) {
	var out ContractStatus
	err := pgx.BeginTxFunc(ctx, c.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		if out.State, err = scanContractState(tx.QueryRow(ctx, `SELECT `+contractStateColumns+` FROM contract_state`)); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp(),
				(SELECT count(*) FROM platform_identities),
				(SELECT count(*) FROM platform_identities pi JOIN contract_accounts a ON a.sub = pi.sub
				   CROSS JOIN contract_state s WHERE a.version IS NOT NULL AND a.generation = s.generation),
				(SELECT count(*) FROM contract_accounts)`).Scan(&out.Now, &out.Held, &out.Followed, &out.Accounts); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT w.workspace_id, w.kind, coalesce(w.status, ''), w.named_at, w.snapshot_ok_at,
				w.snapshot_due_at, w.snapshot_tries, coalesce(w.snapshot_error, ''), w.not_found_since, w.parked_at, t.id IS NOT NULL,
				w.events_due_at, w.events_tries, coalesce(w.events_error, ''), w.events_error_at, w.events_not_found_since
			FROM contract_workspaces w LEFT JOIN tenants t ON t.id = w.workspace_id ORDER BY w.named_at, w.workspace_id`)
		if err != nil {
			return err
		}
		out.Workspaces, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ContractWorkspaceStatus, error) {
			var w ContractWorkspaceStatus
			err := row.Scan(&w.ID, &w.Kind, &w.Status, &w.NamedAt, &w.SnapshotOKAt, &w.SnapshotDueAt, &w.SnapshotTries,
				&w.SnapshotError, &w.NotFoundSince, &w.ParkedAt, &w.Local,
				&w.EventsDueAt, &w.EventsTries, &w.EventsError, &w.EventsErrorAt, &w.EventsNotFoundSince)
			return w, err
		})
		if err != nil {
			return err
		}
		for i := range out.Workspaces {
			w := &out.Workspaces[i]
			if !w.Local {
				continue
			}
			if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, w.ID.String()); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `SELECT
					count(*) FILTER (WHERE `+eligibleEventSQL+`),
					count(*) FILTER (WHERE e.parked_at IS NOT NULL),
					count(*) FILTER (WHERE e.outcome = 'coalesced' OR (e.coalesced_into IS NOT NULL AND e.settled_at IS NULL)),
					max(e.parked_at),
					coalesce(array_agg(DISTINCT e.reject_code ORDER BY e.reject_code) FILTER (WHERE e.parked_at IS NOT NULL), '{}'),
					min(e.created_at) FILTER (WHERE `+eligibleEventSQL+`)
				FROM item_events e CROSS JOIN contract_state s JOIN contract_workspaces w ON w.workspace_id = $1
				WHERE e.tenant_id = $1`, w.ID).Scan(&w.Pending, &w.Parked, &w.Coalesced, &w.ParkedLatest, &w.ParkedCodes, &w.PendingSince); err != nil {
				return err
			}
		}
		// tenants and invites carry no row-level security (0001, 0009).
		rows, err = tx.Query(ctx, `SELECT t.id, count(*),
				EXISTS (SELECT 1 FROM contract_workspaces w WHERE w.workspace_id = t.id AND w.kind = 'team')
			FROM tenants t JOIN invites i ON i.tenant_id = t.id
			WHERE t.kind = 'team' AND i.role <> 'service' AND i.completed_at IS NULL AND i.revoked_at IS NULL
			  AND i.expires_at > clock_timestamp()
			GROUP BY t.id ORDER BY t.id`)
		if err != nil {
			return err
		}
		out.Invitations, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ContractTeamInvitations, error) {
			var i ContractTeamInvitations
			err := row.Scan(&i.Team, &i.Pending, &i.Recorded)
			return i, err
		})
		if err != nil {
			return err
		}
		return applyStatusTx(ctx, tx, &out)
	})
	return out, err
}

// applyStatusTx reads the apply's and the holds' part of Status.
func applyStatusTx(ctx context.Context, tx pgx.Tx, out *ContractStatus) error {
	held := ""
	if err := tx.QueryRow(ctx, `SELECT s.apply_read_generation, s.apply_read_at, coalesce(s.apply_read_by, ''),
			p.n, p.since, coalesce(p.held, ''),
			(SELECT count(*) FROM contract_workspaces w LEFT JOIN tenants t ON t.id = w.workspace_id WHERE `+workspacePendingSQL+`),
			h.open, h.untold, h.since,
			(SELECT count(*) FROM contract_workspaces WHERE applied_status = 'closed')
		FROM contract_state s
		CROSS JOIN LATERAL (SELECT count(*) AS n, min(a.applied_at) AS since, (array_agg(a.apply_held ORDER BY a.applied_at, a.sub))[1] AS held
			FROM contract_accounts a JOIN platform_identities pi ON pi.sub = a.sub WHERE `+accountPendingSQL+`) p
		CROSS JOIN (SELECT count(*) FILTER (WHERE closed_at IS NULL) AS open, count(*) FILTER (WHERE told_at IS NULL) AS untold,
				min(opened_at) FILTER (WHERE closed_at IS NULL) AS since
			FROM contract_holds) h`).Scan(&out.ApplyReadGeneration, &out.ApplyReadAt, &out.ApplyReadBy,
		&out.ApplyPending, &out.ApplyPendingSince, &held, &out.ApplyWorkspaces,
		&out.HoldsOpen, &out.HoldsUntold, &out.HoldsSince, &out.TeamsSuspended); err != nil {
		return err
	}
	if out.ApplyPending > 0 {
		out.ApplyError = held
		if s := out.State; s.ErrorClass == ContractErrorApplyFailed && s.ErrorAt != nil && s.ErrorAt.After(s.ModeChangedAt) &&
			(out.ApplyPendingSince == nil || s.ErrorAt.After(*out.ApplyPendingSince)) {
			out.ApplyError = ContractErrorApplyFailed
		}
	}
	rows, err := tx.Query(ctx, `SELECT a.sub, a.apply_held, a.apply_held_since FROM contract_accounts a
		JOIN platform_identities pi ON pi.sub = a.sub CROSS JOIN contract_state s
		WHERE a.apply_held IS NOT NULL AND `+accountPendingSQL+` ORDER BY a.apply_held_since, a.sub`)
	if err != nil {
		return err
	}
	if out.ApplyParts, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ContractApplyPart]); err != nil {
		return err
	}
	rows, err = tx.Query(ctx, `SELECT w.workspace_id, coalesce((SELECT min(a.applied_at) FROM contract_accounts a
			JOIN platform_identities pi ON pi.sub = a.sub JOIN contract_state s ON s.generation = a.generation
			CROSS JOIN LATERAL jsonb_array_elements(a.doc->'workspaces') d
			WHERE (d->>'id')::uuid = w.workspace_id AND (d->>'wversion')::bigint = w.wversion), w.named_at)
		FROM contract_workspaces w JOIN tenants t ON t.id = w.workspace_id WHERE `+closingPendingSQL+` ORDER BY w.workspace_id`)
	if err != nil {
		return err
	}
	if out.ApplyClosings, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ContractClosingBehind]); err != nil {
		return err
	}
	// An answer from before the document was stored is only one the feed was
	// ahead of.
	rows, err = tx.Query(ctx, `SELECT a.sub, a.answer_version, a.version, a.answer_at, a.applied_at FROM contract_accounts a
		JOIN platform_identities pi ON pi.sub = a.sub JOIN contract_state s ON s.generation = a.generation
		WHERE a.answer_version < a.version AND a.answer_at >= a.applied_at ORDER BY a.sub`)
	if err != nil {
		return err
	}
	out.AnswersBehind, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ContractAnswerBehind])
	return err
}

// ContractPeople is what Wappie's rows say of the people and service
// accounts that enforce depends on.
type ContractPeople struct {
	// Suspended are the accounts a document suspended.
	Suspended int
	// The rest is read at enforce only.
	//
	// Ownerless are the platform's open teams with no active owner here,
	// Unlinked the people in its teams with no sub, UnknownInviters the
	// standing service accounts nobody knows the inviter of.
	Ownerless, Unlinked []uuid.UUID
	UnknownInviters     int
	// OrphanKeys are the orphan service accounts whose keys stay, since no
	// person reads their numbers, each an ApplyHeld of HeldOrphanLastKey.
	OrphanKeys []ApplyAction
}

// People reads ContractPeople as things are now, in one read-only
// transaction: what a dry run lists beside what it would do. Below enforce
// it reads Suspended alone: nothing uses the rest there, and it costs a dry
// run's walk over every workspace.
func (c *Contract) People(ctx context.Context) (ContractPeople, error) {
	var out ContractPeople
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM tenants ORDER BY id`)
		if err != nil {
			return err
		}
		workspaces, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return err
		}
		for _, ws := range workspaces {
			if err := scope(ctx, tx, ws, uuid.Nil); err != nil {
				return err
			}
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE tenant_id = $1 AND disabled_by = 'contract'`, ws).Scan(&n); err != nil {
				return err
			}
			out.Suspended += n
		}
		var mode string
		if err := tx.QueryRow(ctx, `SELECT mode FROM contract_state`).Scan(&mode); err != nil || mode != ContractEnforce {
			return err
		}
		found, err := planFindingsTx(ctx, tx, newPlanSim(), []uuid.UUID{})
		if err != nil {
			return err
		}
		people := map[uuid.UUID]bool{}
		for _, f := range found {
			switch f.Kind {
			case PlanTeamOwnerless:
				out.Ownerless = append(out.Ownerless, f.Workspace)
			case PlanUnlinkedMember:
				people[f.User] = true
			case PlanInviterUnknown:
				out.UnknownInviters++
			}
		}
		out.Unlinked = sortedIDs(people)
		orphans, err := planOrphansTx(ctx, tx, newPlanSim())
		if err != nil {
			return err
		}
		for _, o := range orphans {
			if o.Kind == ApplyHeld {
				out.OrphanKeys = append(out.OrphanKeys, o)
			}
		}
		return nil
	})
	return out, err
}

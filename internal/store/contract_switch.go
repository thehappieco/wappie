package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"whatserver2/internal/obs"
)

// The switch from observe to enforce, and the reading of a generation's dry
// run after the platform was restored (DS62). Both take the plan again
// under contract_state's table lock, and go on only when its digest is the
// one the operator read. Neither applies anything: the leader's pass does.

// ErrEnforceNotReady refuses the switch to enforce, or the reading of a dry
// run: nothing is written. The error is an *EnforceRefusal with the reasons.
var ErrEnforceNotReady = errors.New("store: the contract is not ready for enforce")

// Why the switch is refused, in the order they are given.
const (
	// EnforceMode: the contract is not at observe (for a reading, not at
	// enforce).
	EnforceMode = "mode"
	// EnforceUnconfirmed: no generation, or one not confirmed.
	EnforceUnconfirmed = "generation_unconfirmed"
	// EnforceRoundNotDone: not every person was asked about in it.
	EnforceRoundNotDone = "round_not_done"
	// EnforceFeedStale: the last page, or published_through, is older than
	// enforceFeedFor.
	EnforceFeedStale  = "feed_stale"
	EnforceFeedError  = "feed_error"
	EnforceRoundError = "round_error"
	// EnforcePersonMissing: a person has no document of the generation.
	EnforcePersonMissing = "person_missing"
	// EnforcePersonStale: a person's last answer is older than
	// enforceAnswerFor, or there is none.
	EnforcePersonStale = "person_stale"
	// EnforcePersonBehind: a person's last answer is not the stored
	// document's: the platform may have been restored.
	EnforcePersonBehind = "person_behind"
	// EnforceErrorSinceAsk: the leader recorded an ERROR after someone's
	// last answer.
	EnforceErrorSinceAsk = "error_since_ask"
	// EnforceAnotherPlan: the plan is no longer the one read.
	EnforceAnotherPlan = "digest"
)

const (
	enforceFeedFor   = 10 * time.Minute
	enforceAnswerFor = time.Hour
	// switchTries is how often a switch runs again after a row it writes
	// changed under it.
	switchTries = 5
)

// EnforceRefusal is a refused switch or reading.
type EnforceRefusal struct {
	Reasons []string
	// Plan is the plan as it is now, when only its digest differs.
	Plan *ApplyPlan
}

func (e *EnforceRefusal) Error() string {
	return ErrEnforceNotReady.Error() + ": " + strings.Join(e.Reasons, ", ")
}

func (e *EnforceRefusal) Unwrap() error { return ErrEnforceNotReady }

// SwitchToEnforce puts the contract at enforce, for the operator by, once
// everything enforce rests on is fresh and the plan taken again is the one
// whose digest the operator read. It writes the mode, that reading, and the
// operator's act, and clears the version markers and apply_last_at, so the
// first pass goes over everyone in the plan's order; the applied times
// stay, so a second switch ends nothing twice. It applies nothing. Already
// at enforce, it changes nothing. ErrApplyBusy when a lock does not come.
func (c *Contract) SwitchToEnforce(ctx context.Context, digest [32]byte, by string) (ContractModeChange, error) {
	out := ContractModeChange{From: ContractEnforce, To: ContractEnforce}
	err := c.planLocked(ctx, func(tx pgx.Tx, st applyState) error {
		out = ContractModeChange{From: st.mode, To: ContractEnforce}
		if st.mode == ContractEnforce {
			return nil
		}
		reasons, err := enforceGateTx(ctx, tx)
		if err != nil {
			return err
		}
		if len(reasons) > 0 {
			return &EnforceRefusal{Reasons: reasons}
		}
		if err := planIsTx(ctx, tx, st, digest); err != nil {
			return err
		}
		// The mode last of the row's: its CHECK asks for the reading.
		if err := markApplyReadTx(ctx, tx, *st.generation, digest, by); err != nil {
			return err
		}
		for _, q := range []string{
			`UPDATE contract_state SET mode = 'enforce', mode_changed_at = clock_timestamp(), updated_at = clock_timestamp()`,
			`SELECT 1 FROM contract_accounts ORDER BY sub FOR UPDATE`,
			`UPDATE contract_accounts SET applied_generation = NULL, applied_version = NULL, apply_last_at = NULL`,
			`SELECT 1 FROM contract_workspaces ORDER BY workspace_id FOR UPDATE`,
			`UPDATE contract_workspaces SET applied_wversion = NULL`,
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		if err := notifyModeTx(ctx, tx); err != nil {
			return err
		}
		out.Changed = true
		return recordOperatorActTx(ctx, tx, operatorAct{operator: by, act: "mode_enforce", mode: ContractEnforce, digest: digest[:]})
	})
	if err != nil {
		return ContractModeChange{}, err
	}
	return out, nil
}

// MarkPlanRead records, at enforce, that the operator by read the dry run
// of a new confirmed generation: from then on its removals need no hold,
// what is held goes back to whoever it lists, and holds may be released.
// It applies nothing, and wakes the leader. Refused, with nothing written,
// not at enforce, in a generation not confirmed, with a person missing from
// it, or when the plan taken again has another digest.
func (c *Contract) MarkPlanRead(ctx context.Context, digest [32]byte, by string) error {
	return c.planLocked(ctx, func(tx pgx.Tx, st applyState) error {
		var reasons []string
		if st.mode != ContractEnforce {
			reasons = append(reasons, EnforceMode)
		}
		if st.generation == nil || !st.confirmed {
			reasons = append(reasons, EnforceUnconfirmed)
		}
		var missing bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (`+heldPeopleSQL+` WHERE NOT `+personHasDocSQL+`)`).Scan(&missing); err != nil {
			return err
		}
		if missing {
			reasons = append(reasons, EnforcePersonMissing)
		}
		if len(reasons) > 0 {
			return &EnforceRefusal{Reasons: reasons}
		}
		if err := planIsTx(ctx, tx, st, digest); err != nil {
			return err
		}
		if err := markApplyReadTx(ctx, tx, *st.generation, digest, by); err != nil {
			return err
		}
		if err := notifyModeTx(ctx, tx); err != nil {
			return err
		}
		return recordOperatorActTx(ctx, tx, operatorAct{operator: by, act: "plan_read", mode: st.mode, digest: digest[:]})
	})
}

// planLocked runs fn in one REPEATABLE READ transaction whose snapshot is
// taken once it holds contract_state against every other writer: a document
// stored while it waited is in it. It runs again when a row it writes
// changed since.
func (c *Contract) planLocked(ctx context.Context, fn func(pgx.Tx, applyState) error) error {
	var err error
	for range switchTries {
		err = pgx.BeginTxFunc(ctx, c.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
			// SET, not set_config: a SELECT would take the snapshot here.
			if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '10s'`); err != nil {
				return err
			}
			if err := lockModeTx(ctx, tx); err != nil {
				return err
			}
			st, err := applyStateTx(ctx, tx, false, false)
			if err != nil {
				return err
			}
			return fn(tx, st)
		})
		var pgErr *pgconn.PgError
		if !isDeadlock(err) && (!errors.As(err, &pgErr) || pgErr.Code != "40001") {
			break
		}
		obs.LoggerFrom(ctx).Warn("store: a contract transaction met another; retrying")
	}
	if lockTimedOut(err) {
		return ErrApplyBusy
	}
	return err
}

// planIsTx takes the plan and refuses unless its digest is digest.
func planIsTx(ctx context.Context, tx pgx.Tx, st applyState, digest [32]byte) error {
	plan, err := planAllTx(ctx, tx, st)
	if err != nil {
		return err
	}
	if plan.Digest() != digest {
		return &EnforceRefusal{Reasons: []string{EnforceAnotherPlan}, Plan: &plan}
	}
	return nil
}

// heldPeopleSQL is the people Wappie holds (pi), each with what the
// contract stores of them (a), beside contract_state (s).
const heldPeopleSQL = `SELECT 1 FROM platform_identities pi CROSS JOIN contract_state s LEFT JOIN contract_accounts a ON a.sub = pi.sub`

// personHasDocSQL holds for one of them with a document of the stored
// generation that may be applied.
var personHasDocSQL = `coalesce(a.generation = s.generation AND ` + applicableDocSQL("a") + `, false)`

// enforceGateTx is every reason the switch is refused for but the digest.
func enforceGateTx(ctx context.Context, tx pgx.Tx) ([]string, error) {
	someone := func(where string) string { return `EXISTS (` + heldPeopleSQL + ` WHERE ` + where + `)` }
	gate := []struct{ reason, refused string }{
		{EnforceMode, `s.mode <> 'observe'`},
		{EnforceUnconfirmed, `s.generation IS NULL OR NOT s.generation_confirmed`},
		{EnforceRoundNotDone, `s.generation IS NULL OR s.round_generation IS DISTINCT FROM s.generation`},
		{EnforceFeedStale, `coalesce(s.feed_read_at < clock_timestamp() - $1::interval OR s.published_through < clock_timestamp() - $1::interval, true)`},
		{EnforceFeedError, `s.feed_error IS NOT NULL`},
		{EnforceRoundError, `s.round_error IS NOT NULL`},
		{EnforcePersonMissing, someone(`NOT ` + personHasDocSQL)},
		{EnforcePersonStale, someone(`a.answer_at IS NULL OR a.answer_at < clock_timestamp() - $2::interval`)},
		{EnforcePersonBehind, someone(`NOT a.answer_agrees`)},
		{EnforceErrorSinceAsk, someone(`s.error_at > a.answer_at`)},
	}
	columns := make([]string, len(gate))
	refused := make([]bool, len(gate))
	into := make([]any, len(gate))
	for i, g := range gate {
		columns[i], into[i] = `(`+g.refused+`)`, &refused[i]
	}
	if err := tx.QueryRow(ctx, `SELECT `+strings.Join(columns, ", ")+` FROM contract_state s`, enforceFeedFor, enforceAnswerFor).Scan(into...); err != nil {
		return nil, err
	}
	var out []string
	for i, g := range gate {
		if refused[i] {
			out = append(out, g.reason)
		}
	}
	return out, nil
}

// markApplyReadTx records who read the generation's dry run.
func markApplyReadTx(ctx context.Context, tx pgx.Tx, generation uuid.UUID, digest [32]byte, by string) error {
	if by == "" {
		return errNoOperator
	}
	_, err := tx.Exec(ctx, `UPDATE contract_state SET apply_read_generation = $1, apply_read_at = clock_timestamp(), apply_read_by = $2,
		apply_read_digest = $3, updated_at = clock_timestamp()`, generation, by, digest[:])
	return err
}

// notifyModeTx wakes every process's contract loop at the commit.
func notifyModeTx(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_notify($1, 'mode')`, ContractModeChannel)
	return err
}

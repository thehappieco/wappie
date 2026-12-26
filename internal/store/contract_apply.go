package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"whatserver2/internal/obs"
	"whatserver2/internal/pg"
)

// Applying the stored account documents at enforce (DS61). Observe stores
// each document and compares it with Wappie's tables (contract_observe.go);
// enforce makes the tables say what the document says, by sub and by
// workspace:
//
//   - a team the document lists is created here if missing (EnsureTeams),
//     and the person is in it with the document's role;
//   - a person's membership in a recorded workspace the document does not
//     list goes, with every effect of a removal (contract_apply_loss.go),
//     and what it would destroy is held (contract_holds.go);
//   - a team's name and closure follow its wversion (ApplyWorkspace);
//   - the account's status, sessions and recovery apply to the person
//     (contract_apply_account.go), and so does a closing
//     (contract_apply_closing.go).
//
// Every apply asks the mode first and refuses unless it is enforce
// (ErrApplyNeedsEnforce). An absence is never a removal: a sub with no
// document of the stored generation is left as it is.
//
// Each step compares the document with the tables under the locks, so a
// pass run again changes nothing; the applied_* markers only spare needless
// passes. One transaction per account, its locks in this order:
// contract_state (shared), the account's row, the workspaces' records in id
// order, their tenants rows in id order, the person's users row, the holds,
// each workspace's rows, and contract_sections last.

// How long an apply waits and lives. It holds contract_state shared, and
// storing a document waits for it, so a long wait would stop every sign-in.
var (
	// applyLockTimeout bounds each lock an apply waits for.
	applyLockTimeout = 2 * time.Second
	// workspaceLockTimeout bounds the wait for one workspace's row, which a
	// running move holds to its commit.
	workspaceLockTimeout = 500 * time.Millisecond
	// applyBudget bounds one apply's whole transaction.
	applyBudget = 10 * time.Second
	// closingLookBudget bounds the look through every workspace that comes
	// before a forgetting's apply (applyAfterTx).
	closingLookBudget = 5 * time.Minute
	// operatorLockTimeout bounds each lock an operator's command waits for.
	operatorLockTimeout = 5 * time.Second
)

// ErrApplyNeedsEnforce refuses an apply while the contract is not at
// enforce: nothing is written.
var ErrApplyNeedsEnforce = errors.New("store: applying the platform's documents needs the contract at enforce")

// ErrApplyBusy is an apply that gave up waiting for a row, or spent its
// budget: nothing is written, and the next pass tries again.
var ErrApplyBusy = errors.New("store: another change holds a row this apply needs")

// The kinds of what an apply does, or a plan would do (ApplyAction.Kind).
const (
	ApplyTeamCreated   = "team_created"
	ApplyTeamRenamed   = "team_renamed"
	ApplyTeamClosed    = "team_closed"
	ApplyTeamReopened  = "team_reopened"
	ApplyMemberAdded   = "member_added"
	ApplyRoleChanged   = "role_changed"
	ApplyMemberEnabled = "member_enabled"
	ApplyMemberLost    = "member_lost"
	ApplyHoldOpened    = "hold_opened"
	// ApplyHoldSavedKeys: an open hold's saved AI keys went, its person's
	// account being closed. The hold stays.
	ApplyHoldSavedKeys      = "hold_saved_keys"
	ApplyHoldReturned       = "hold_returned"
	ApplyHoldGone           = "hold_gone"
	ApplyAccountSuspended   = "account_suspended"
	ApplyAccountEnabled     = "account_enabled"
	ApplyOperatorDisable    = "operator_disable"
	ApplySessionsEnded      = "sessions_ended"
	ApplyCredentialsStopped = "credentials_stopped"
	ApplyServiceRemoved     = "service_removed"
	ApplyServiceKept        = "service_kept"
	ApplyClosingSeen        = "closing_seen"
	// ApplyClosingEnded: a document that is not closed ended the closing.
	ApplyClosingEnded      = "closing_ended"
	ApplyOrphanKeysRevoked = "orphan_keys_revoked"
	// ApplyHeld is a part left for a later pass; Reason says why.
	ApplyHeld = "held"
)

// Why part of a document is left for a later pass
// (contract_accounts.apply_held). A held removal is not one: it is applied.
const (
	// HeldWorkspaceMoving: a number is moving out of the workspace.
	HeldWorkspaceMoving = "workspace_moving"
	// HeldWorkspaceBusy: another transaction holds the workspace's row.
	HeldWorkspaceBusy = "workspace_busy"
	// HeldReturnUnsettled: the document lists a held person again in a
	// generation that is not settled (applyState.settled).
	HeldReturnUnsettled = "return_unsettled"
	// HeldNoTenant: a team the document lists has no workspace yet.
	HeldNoTenant = "no_tenant"
	// HeldEnableUnproven: the document says active without the disable
	// Wappie saw.
	HeldEnableUnproven = "enable_unproven"
	// HeldPersonalMismatch: the document's personal workspace is not the
	// person's local one, or an open closing's record names another, with
	// deleted numbers; neither is touched.
	HeldPersonalMismatch = "personal_mismatch"
)

// HeldOrphanLastKey is why the orphan sweep leaves a service account's key
// envelopes: no person reads their numbers, which the action counts. The
// sweep says so each time; it is no account's apply_held.
const HeldOrphanLastKey = "orphan_last_key"

// heldOrder is which reason an account records when several hold.
var heldOrder = []string{HeldWorkspaceMoving, HeldWorkspaceBusy, HeldReturnUnsettled, HeldNoTenant, HeldEnableUnproven,
	HeldPersonalMismatch}

// ApplyAction is one thing an apply did, or a plan would do, by ids, codes
// and counts only. Only the fields its kind uses are set.
type ApplyAction struct {
	Kind      string
	Sub       uuid.UUID
	User      uuid.UUID
	Workspace uuid.UUID
	// Local and Platform are the two roles: before and after for
	// role_changed, Platform for member_added, Local for member_lost.
	Local, Platform string
	// Count is the numbers a member_lost strands, a HeldOrphanLastKey names
	// or a closing_ended brings back, or the sessions of a sessions_ended.
	Count int64
	// Reason is an ApplyHeld's, or why a member_lost or hold_opened is held
	// (holdReasons), "" when it is not.
	Reason string
	// Hold is the hold a member_lost or a hold_* speaks of.
	Hold uuid.UUID
	// Lost is what a member_lost, an account_suspended or a
	// credentials_stopped took, or an orphan_keys_revoked.
	Lost LossCounts
	// Services and Window are a credentials_stopped's: the service accounts
	// removed or kept, and how many of the whole were made after the
	// recovery by a session from before it.
	Services, Window int64
	// WVersion is the wversion a team_created or team_renamed takes the
	// name from (docNameTx): the name itself is no action's.
	WVersion int64
}

// ApplyCounts are an apply's counts, as its log line gives them.
type ApplyCounts struct {
	Added, Roles, Enabled, Lost, Held, Returned        int64
	TeamsCreated, Renamed, Closed, Reopened            int64
	Sessions, Keys, Connections, Keychain, Invites     int64
	ServicesRemoved, ServicesKept, OrphanKeys, Strands int64
}

// MembershipLoss is one membership an apply ended, for its caller to act on
// after the commit: the person's sockets, the relinks to cancel, and the
// alert for a new hold (Nil when the removal is not held).
type MembershipLoss struct {
	Workspace, User, Hold uuid.UUID
	Relinks               []uuid.UUID
}

// ApplyResult is what one account's or one workspace's apply did, or its
// plan would do.
type ApplyResult struct {
	Sub       uuid.UUID
	Workspace uuid.UUID
	// Version is the document's applied (or planned).
	Version int64
	Actions []ApplyAction
	// Ended are the connections ended, for their readers to be told.
	Ended []EndedConnection
	// Losses are the memberships ended.
	Losses []MembershipLoss
	// Held is the reason recorded for what was left, "" for none.
	Held   string
	Counts ApplyCounts
	// OperatorDisable: an operator's disable stands over an active
	// document.
	OperatorDisable bool
}

// Absorb adds o's actions, losses, ended connections and counts to r: a
// workspace's part to its account's, for one log line.
func (r *ApplyResult) Absorb(o ApplyResult) {
	r.Actions = append(r.Actions, o.Actions...)
	r.Ended = append(r.Ended, o.Ended...)
	r.Losses = append(r.Losses, o.Losses...)
	c, d := &r.Counts, o.Counts
	c.Added += d.Added
	c.Roles += d.Roles
	c.Enabled += d.Enabled
	c.Lost += d.Lost
	c.Held += d.Held
	c.Returned += d.Returned
	c.TeamsCreated += d.TeamsCreated
	c.Renamed += d.Renamed
	c.Closed += d.Closed
	c.Reopened += d.Reopened
	c.Sessions += d.Sessions
	c.Keys += d.Keys
	c.Connections += d.Connections
	c.Keychain += d.Keychain
	c.Invites += d.Invites
	c.ServicesRemoved += d.ServicesRemoved
	c.ServicesKept += d.ServicesKept
	c.OrphanKeys += d.OrphanKeys
	c.Strands += d.Strands
}

// Changed reports whether the result holds any action but one left for
// later or an operator's disable that stands.
func (r ApplyResult) Changed() bool {
	return slices.ContainsFunc(r.Actions, func(a ApplyAction) bool {
		return a.Kind != ApplyHeld && a.Kind != ApplyOperatorDisable
	})
}

func (r *ApplyResult) add(a ApplyAction) {
	if a.Sub == uuid.Nil {
		a.Sub = r.Sub
	}
	r.Actions = append(r.Actions, a)
	c := &r.Counts
	switch a.Kind {
	case ApplyMemberAdded:
		c.Added++
	case ApplyRoleChanged:
		c.Roles++
	case ApplyMemberEnabled:
		c.Enabled++
	case ApplyMemberLost:
		c.Lost++
		c.Strands += a.Count
		if a.Reason != "" {
			c.Held++
		}
	case ApplySessionsEnded:
		c.Sessions += a.Count
	case ApplyHoldReturned:
		c.Returned++
	case ApplyTeamCreated:
		c.TeamsCreated++
	case ApplyTeamRenamed:
		c.Renamed++
	case ApplyTeamClosed:
		c.Closed++
	case ApplyTeamReopened:
		c.Reopened++
	case ApplyServiceRemoved:
		c.ServicesRemoved++
	case ApplyServiceKept:
		c.ServicesKept++
	case ApplyOrphanKeysRevoked:
		c.OrphanKeys += a.Lost.Keys
		return
	}
	c.Sessions += a.Lost.Sessions
	c.Keys += a.Lost.Keys
	c.Connections += a.Lost.Connections
	c.Keychain += a.Lost.Keychain
	c.Invites += a.Lost.Invites
}

// applyState is contract_state as an apply holds it.
type applyState struct {
	// apply is false for a plan, which writes and locks nothing.
	apply      bool
	mode       string
	generation *uuid.UUID
	confirmed  bool
	// read is the generation whose dry run an operator read.
	read *uuid.UUID
	// anew: a plan that takes every workspace's version marker as null.
	anew bool
	// sim is what a plan's earlier steps changed; nil in an apply.
	sim *planSim
}

// settled reports whether the stored generation is confirmed and its own dry
// run was read. Until then every removal is held, no held key goes back and
// none is destroyed.
func (s applyState) settled() bool {
	return s.confirmed && s.generation != nil && sameGeneration(s.generation, s.read)
}

// applyStateTx reads contract_state, shared for an apply, so neither the
// documents nor the mode change under it while two applies may run; gate
// refuses any mode but enforce.
func applyStateTx(ctx context.Context, tx pgx.Tx, apply, gate bool) (applyState, error) {
	st := applyState{apply: apply}
	lock := ""
	if apply {
		lock = " FOR SHARE"
	}
	if err := tx.QueryRow(ctx, `SELECT mode, generation, generation_confirmed, apply_read_generation FROM contract_state`+lock).
		Scan(&st.mode, &st.generation, &st.confirmed, &st.read); err != nil {
		return st, err
	}
	if gate && st.mode != ContractEnforce {
		return st, ErrApplyNeedsEnforce
	}
	if !apply {
		st.sim = newPlanSim()
	}
	return st, nil
}

// applyTx runs fn as an apply: one transaction that lives at most
// applyBudget, waits at most wait for each lock, contract_state's first
// included, and is run again after a deadlock. gate refuses any mode but
// enforce. What ran out of time is ErrApplyBusy.
func (c *Contract) applyTx(ctx context.Context, wait time.Duration, gate bool, fn func(context.Context, pgx.Tx, applyState) error) error {
	return c.applyAfterTx(ctx, wait, gate, nil, fn)
}

// applyAfterTx is applyTx with look, unless nil, run first in the same
// transaction: before contract_state and every other lock of an apply, and
// for closingLookBudget (ErrClosingLook past it), so that a long one stops
// nobody's sign-in.
func (c *Contract) applyAfterTx(ctx context.Context, wait time.Duration, gate bool, look func(context.Context, pgx.Tx) error,
	fn func(context.Context, pgx.Tx, applyState) error) error {
	whole := applyBudget
	if look != nil {
		whole += closingLookBudget
	}
	err := retryDeadlock(ctx, func() error {
		err := inTime(ctx, whole, ErrApplyBusy, func(ctx context.Context) error {
			return pg.InTx(ctx, c.pool, func(tx pgx.Tx) error {
				if err := setLockTimeoutTx(ctx, tx, wait); err != nil {
					return err
				}
				if look != nil {
					if err := inTime(ctx, closingLookBudget, ErrClosingLook, func(ctx context.Context) error {
						if err := look(ctx, tx); err != nil {
							return err
						}
						return scope(ctx, tx, uuid.Nil, uuid.Nil)
					}); err != nil {
						return err
					}
				}
				return inTime(ctx, applyBudget, ErrApplyBusy, func(ctx context.Context) error {
					st, err := applyStateTx(ctx, tx, true, gate)
					if err != nil {
						return err
					}
					return fn(ctx, tx, st)
				})
			})
		})
		if lockTimedOut(err) {
			return ErrApplyBusy
		}
		return err
	})
	if errors.Is(err, ErrApplyBusy) {
		obs.LoggerFrom(ctx).Warn("contract apply: another change holds a row; nothing is written")
	}
	return err
}

// inTime runs fn for at most d. A failure once that is spent, and not the
// caller's own time, is spent.
func inTime(ctx context.Context, d time.Duration, spent error, fn func(context.Context) error) error {
	bounded, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	err := fn(bounded)
	if err != nil && bounded.Err() != nil && ctx.Err() == nil {
		return spent
	}
	return err
}

// setLockTimeoutTx bounds each lock tx waits for from here on.
func setLockTimeoutTx(ctx context.Context, tx pgx.Tx, wait time.Duration) error {
	_, err := tx.Exec(ctx, `SELECT set_config('lock_timeout', $1, true)`, strconv.FormatInt(wait.Milliseconds(), 10)+"ms")
	return err
}

// lockTimedOut reports a statement that gave up waiting for a lock.
func lockTimedOut(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "55P03"
}

// lockTenantTx locks a workspace's row for an apply, in a savepoint of its
// own with workspaceLockTimeout, then asks again whether a number is moving
// out of it. It returns "" with the row locked, or why the apply does
// without it, with the row let go. A workspace that is not here locks
// nothing.
func lockTenantTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) (left string, err error) {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return "", err
	}
	if err := setLockTimeoutTx(ctx, sp, workspaceLockTimeout); err != nil {
		return "", err
	}
	_, err = sp.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, id)
	if lockTimedOut(err) {
		return HeldWorkspaceBusy, sp.Rollback(ctx)
	}
	if err != nil {
		return "", err
	}
	moving, err := moveRunningTx(ctx, sp, id)
	if err != nil {
		return "", err
	}
	if moving {
		return HeldWorkspaceMoving, sp.Rollback(ctx)
	}
	// A setting made in a savepoint outlives its release.
	if err := setLockTimeoutTx(ctx, sp, applyLockTimeout); err != nil {
		return "", err
	}
	return "", sp.Commit(ctx)
}

// applicableDocSQL holds for a contract_accounts row (alias a) whose
// document may be applied: it has a version, and is closed or names exactly
// one personal workspace, first. Any other is no document (unstorable
// refuses one since 0057; an older one may still be stored). applicable is
// the same in Go.
func applicableDocSQL(a string) string {
	return `(` + a + `.doc IS NOT NULL AND ` + a + `.version IS NOT NULL AND (` + a + `.doc->>'status' = 'closed' OR
		(` + a + `.doc->'workspaces'->0->>'kind' = 'personal' AND
		 jsonb_array_length(jsonb_path_query_array(` + a + `.doc, '$.workspaces[*] ? (@.kind == "personal")')) = 1)))`
}

// teamListedSQL holds for a recorded workspace (alias w) that an applicable
// document of the stored generation lists as a team. Records are never
// deleted: a team only a replaced document named is not created.
var teamListedSQL = `EXISTS (SELECT 1 FROM contract_accounts la
		JOIN contract_state ls ON ls.generation = la.generation
		CROSS JOIN LATERAL jsonb_array_elements(la.doc->'workspaces') lw
		WHERE ` + applicableDocSQL("la") + ` AND lw->>'kind' = 'team' AND (lw->>'id')::uuid = w.workspace_id)`

// workspacePendingSQL holds for a recorded workspace (alias w, beside its
// tenants row t, if any) whose wversion is ahead of the one applied, or a
// listed team Wappie has none of.
var workspacePendingSQL = `((t.id IS NOT NULL AND w.wversion > coalesce(w.applied_wversion, -1))
		   OR (w.kind = 'team' AND t.id IS NULL AND ` + teamListedSQL + `))`

// accountPendingSQL holds for a contract_accounts row (alias a, beside
// contract_state s) whose document is not wholly applied: a marker differs,
// or a part waits.
var accountPendingSQL = applicableDocSQL("a") + ` AND a.generation = s.generation AND (a.apply_held IS NOT NULL
		   OR a.applied_generation IS DISTINCT FROM a.generation OR a.applied_version IS DISTINCT FROM a.version
		   OR a.applied_disabled_at IS DISTINCT FROM a.disabled_at
		   OR a.applied_sessions_revoked_at IS DISTINCT FROM a.sessions_revoked_at
		   OR a.applied_credentials_revoked_at IS DISTINCT FROM a.credentials_revoked_at)`

// ApplyNeeded reports whether an apply of sub would find anything: its
// document is not wholly applied, or a workspace it lists has a wversion
// ahead of the one applied. It is a plain read that takes no lock, so a
// person with nothing pending never waits for another's apply.
func (c *Contract) ApplyNeeded(ctx context.Context, sub uuid.UUID) (bool, error) {
	var needed bool
	err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM contract_accounts a
			JOIN platform_identities pi ON pi.sub = a.sub CROSS JOIN contract_state s
			WHERE a.sub = $1 AND `+accountPendingSQL+`)
		OR EXISTS (SELECT 1 FROM contract_accounts a
			JOIN platform_identities pi ON pi.sub = a.sub JOIN contract_state s ON s.generation = a.generation
			CROSS JOIN LATERAL jsonb_array_elements(a.doc->'workspaces') d
			JOIN contract_workspaces w ON w.workspace_id = (d->>'id')::uuid
			LEFT JOIN tenants t ON t.id = w.workspace_id
			WHERE a.sub = $1 AND `+applicableDocSQL("a")+` AND w.wversion > coalesce(w.applied_wversion, -1)
			  AND (t.id IS NOT NULL OR w.kind = 'team'))`, sub).Scan(&needed)
	return needed, err
}

// PendingApply lists what the leader's pass applies next, at most limit of
// each: the held subs whose document is not wholly applied, least recently
// applied first; and, in id order, the recorded workspaces whose wversion
// is ahead of the one applied (a personal one only once it exists here) and
// the teams a document lists that Wappie has no workspace of. It leaves out
// the subs and workspaces of tried, so a pass goes past those it took that
// stay pending: a person who was busy or whose apply failed, a held part, a
// team whose new name no stored document has yet.
func (c *Contract) PendingApply(ctx context.Context, limit int, tried ...uuid.UUID) (subs, workspaces []uuid.UUID, err error) {
	rows, err := c.pool.Query(ctx, `SELECT a.sub FROM contract_accounts a
		JOIN platform_identities pi ON pi.sub = a.sub CROSS JOIN contract_state s
		WHERE `+accountPendingSQL+` AND NOT a.sub = ANY (coalesce($2, '{}'::uuid[]))
		ORDER BY a.apply_last_at NULLS FIRST, a.sub LIMIT $1`, limit, tried)
	if err != nil {
		return nil, nil, err
	}
	if subs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID]); err != nil {
		return nil, nil, err
	}
	rows, err = c.pool.Query(ctx, `SELECT w.workspace_id FROM contract_workspaces w LEFT JOIN tenants t ON t.id = w.workspace_id
		WHERE `+workspacePendingSQL+` AND NOT w.workspace_id = ANY (coalesce($2, '{}'::uuid[]))
		ORDER BY w.workspace_id LIMIT $1`, limit, tried)
	if err != nil {
		return nil, nil, err
	}
	workspaces, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	return subs, workspaces, err
}

// CountPendingApply is how many held subs' documents are not wholly applied.
func (c *Contract) CountPendingApply(ctx context.Context) (int, error) {
	var n int
	err := c.pool.QueryRow(ctx, `SELECT count(*) FROM contract_accounts a
		JOIN platform_identities pi ON pi.sub = a.sub CROSS JOIN contract_state s WHERE `+accountPendingSQL).Scan(&n)
	return n, err
}

// PendingWorkspacesOf lists the workspaces sub's document names whose
// wversion is ahead of the one applied, and that Wappie has, in id order:
// the caller of ApplyAccount applies them before the account.
func (c *Contract) PendingWorkspacesOf(ctx context.Context, sub uuid.UUID) ([]uuid.UUID, error) {
	rows, err := c.pool.Query(ctx, `SELECT w.workspace_id FROM contract_workspaces w JOIN tenants t ON t.id = w.workspace_id
		WHERE w.wversion > coalesce(w.applied_wversion, -1) AND w.workspace_id IN (
			SELECT (x->>'id')::uuid FROM contract_accounts a JOIN contract_state s ON s.generation = a.generation
			 CROSS JOIN LATERAL jsonb_array_elements(a.doc->'workspaces') x
			 WHERE a.sub = $1 AND `+applicableDocSQL("a")+`)
		ORDER BY w.workspace_id`, sub)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// closingPendingSQL holds for a recorded team (alias w, beside its tenants
// row t) that is closed at the platform and still open here, its closing not
// applied: whoever is in it still has it.
const closingPendingSQL = `w.kind = 'team' AND w.status = 'closed' AND w.wversion > coalesce(w.applied_wversion, -1) AND t.status = 'active'`

// ClosingPending reports whether a team sub's document names is closed at
// the platform and still open here (closingPendingSQL). A plain read, as
// ApplyNeeded.
func (c *Contract) ClosingPending(ctx context.Context, sub uuid.UUID) (bool, error) {
	var closing bool
	err := c.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM contract_accounts a
		JOIN contract_state s ON s.generation = a.generation
		CROSS JOIN LATERAL jsonb_array_elements(a.doc->'workspaces') d
		JOIN contract_workspaces w ON w.workspace_id = (d->>'id')::uuid
		JOIN tenants t ON t.id = w.workspace_id
		WHERE a.sub = $1 AND `+applicableDocSQL("a")+` AND `+closingPendingSQL+`)`, sub).Scan(&closing)
	return closing, err
}

// ApplyAccount applies sub's stored document in one transaction. The caller
// first creates the teams it lists (EnsureTeams) and applies the workspaces
// that are ahead (PendingWorkspacesOf, ApplyWorkspace). A sub with no
// document of the stored generation, or that Wappie does not hold, applies
// nothing. After it returns, the caller tells the readers of Ended and acts
// on Losses.
func (c *Contract) ApplyAccount(ctx context.Context, sub uuid.UUID) (ApplyResult, error) {
	var out ApplyResult
	err := c.applyTx(ctx, applyLockTimeout, true, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		var err error
		out, err = applyAccountTx(ctx, tx, st, sub)
		return err
	})
	if err != nil {
		// Rolled back: nothing of it is returned for a caller to act on.
		return ApplyResult{Sub: sub}, err
	}
	logHolds(ctx, out)
	return out, nil
}

// logHolds logs each hold a committed apply opened or ended.
func logHolds(ctx context.Context, r ApplyResult) {
	for _, a := range r.Actions {
		switch a.Kind {
		case ApplyHoldOpened:
			obs.LoggerFrom(ctx).Warn("contract hold: opened", "hold", a.Hold, "workspace", a.Workspace, "for", a.Reason, "stranded", a.Count)
		case ApplyHoldReturned:
			obs.LoggerFrom(ctx).Info("contract hold: closed", "hold", a.Hold, "workspace", a.Workspace, "as", HoldReturned, "grants", a.Count)
		}
	}
}

// applyDocWorkspace is one workspace of a stored document, as the apply
// reads it.
type applyDocWorkspace struct {
	ID   uuid.UUID `json:"id"`
	Kind string    `json:"kind"`
	Role string    `json:"role"`
}

// applyDoc is the part of a stored document the apply reads.
type applyDoc struct {
	Status string `json:"status"`
	// DisabledAt is the document's own, which an enable is judged by; the
	// row's disabled_at is the highest ever seen.
	DisabledAt *time.Time          `json:"disabled_at"`
	Workspaces []applyDocWorkspace `json:"workspaces"`
}

// applicable is applicableDocSQL's rule of the workspaces.
func (d applyDoc) applicable() bool {
	if d.Status == "closed" {
		return true
	}
	for i, w := range d.Workspaces {
		if (w.Kind == "personal") != (i == 0) {
			return false
		}
	}
	return len(d.Workspaces) > 0
}

// role is the document's role in the workspace id, "" when it does not list
// it. A closed account is in none.
func (d applyDoc) role(id uuid.UUID) string {
	if d.Status == "closed" {
		return ""
	}
	for _, w := range d.Workspaces {
		if w.ID == id {
			return w.Role
		}
	}
	return ""
}

// applyAccountRow is contract_accounts' row of the sub applied.
type applyAccountRow struct {
	generation                                                 *uuid.UUID
	version                                                    *int64
	raw                                                        []byte
	disabledAt, sessionsAt, credentialsAt                      *time.Time
	appliedDisabledAt, appliedSessionsAt, appliedCredentialsAt *time.Time
	// The last signed answer, for a hold's release.
	answerAt      *time.Time
	answerVersion *int64
	answerAgrees  *bool
}

// accountTx reads sub's row, locked for an apply, and its document: nil
// when there is none of the stored generation that may be applied.
func accountTx(ctx context.Context, tx pgx.Tx, st applyState, sub uuid.UUID) (applyAccountRow, *applyDoc, error) {
	lock := ""
	if st.apply {
		lock = " FOR UPDATE"
	}
	var a applyAccountRow
	err := tx.QueryRow(ctx, `SELECT generation, version, doc, disabled_at, sessions_revoked_at, credentials_revoked_at,
			applied_disabled_at, applied_sessions_revoked_at, applied_credentials_revoked_at, answer_at, answer_version, answer_agrees
		FROM contract_accounts WHERE sub = $1`+lock, sub).Scan(&a.generation, &a.version, &a.raw, &a.disabledAt, &a.sessionsAt,
		&a.credentialsAt, &a.appliedDisabledAt, &a.appliedSessionsAt, &a.appliedCredentialsAt, &a.answerAt, &a.answerVersion, &a.answerAgrees)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, nil, nil
	}
	if err != nil || a.raw == nil || a.version == nil || a.generation == nil || !sameGeneration(a.generation, st.generation) {
		return a, nil, err
	}
	var doc applyDoc
	if err := json.Unmarshal(a.raw, &doc); err != nil {
		return a, nil, fmt.Errorf("store: a stored document: %w", err)
	}
	if !doc.applicable() {
		return a, nil, nil
	}
	return a, &doc, nil
}

// applyMembership is one of the person's local memberships.
type applyMembership struct {
	role, status string
	// deadline: a membership with an expiry, which the apply never
	// touches.
	deadline bool
}

// applyFacts is what Wappie knows of a workspace the apply decides on.
type applyFacts struct {
	recorded, local bool
	kind            string
}

// applyRun is one account's apply, or its plan. An apply runs its steps
// twice: a look, which writes nothing and only finds which workspaces they
// write in, and then, with those locked, the run itself.
type applyRun struct {
	tx         pgx.Tx
	st         applyState
	sub, user  uuid.UUID
	acct       applyAccountRow
	doc        applyDoc
	closed     bool
	identity   uuid.UUID
	userStatus string
	disabledBy string
	email      string
	personal   uuid.UUID
	members    map[uuid.UUID]applyMembership
	facts      map[uuid.UUID]applyFacts
	// record is the sub's closing, nil for none.
	record *Closing

	// looking is the look; wanted is what it, or a plan, found.
	looking bool
	wanted  map[uuid.UUID]bool
	// locked are the workspaces the run may write in; left, why each other
	// one the look found waits.
	locked map[uuid.UUID]bool
	left   map[uuid.UUID]string

	held map[heldPart]bool
	// timesWait: a workspace that a revocation time needs was left, so the
	// three applied times stay as they were and the next pass takes them
	// again. The steps that end what a time names set it, whenever reach
	// refuses them a workspace.
	timesWait bool

	// before and recovery are what the document's disabled_at and
	// credentials_revoked_at end, read before any step (targets); a return
	// adds to recovery (recoverSaved).
	before, recovery *credentialTargets
	// ended are the things a step ended by name; lost and demoted, the
	// workspaces where the person's membership or their old role went, and
	// what they had with it.
	ended, lost, demoted map[uuid.UUID]bool

	changed map[uuid.UUID]bool
	losses  int
	out     *ApplyResult
}

type heldPart struct {
	reason    string
	workspace uuid.UUID
}

// applyAccountTx is one sub's apply (st.apply) or plan, in tx, which holds
// contract_state as applyStateTx read it.
func applyAccountTx(ctx context.Context, tx pgx.Tx, st applyState, sub uuid.UUID) (ApplyResult, error) {
	out := ApplyResult{Sub: sub}
	acct, doc, err := accountTx(ctx, tx, st, sub)
	if err != nil || doc == nil {
		return out, err
	}
	r := &applyRun{tx: tx, st: st, sub: sub, acct: acct, doc: *doc, closed: doc.Status == "closed", out: &out,
		held: map[heldPart]bool{}, changed: map[uuid.UUID]bool{}, locked: map[uuid.UUID]bool{}, left: map[uuid.UUID]string{},
		wanted: map[uuid.UUID]bool{}}
	out.Version = *acct.version
	if r.record, err = closingTx(ctx, tx, sub, st.apply); err != nil {
		return out, err
	}
	err = tx.QueryRow(ctx, `SELECT user_id FROM platform_identities WHERE sub = $1`, sub).Scan(&r.user)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if err := tx.QueryRow(ctx, `SELECT tenant_id FROM user_logins WHERE user_id = $1`, r.user).Scan(&r.identity); err != nil {
		return out, fmt.Errorf("store: the person's identity workspace: %w", err)
	}
	if err := r.read(ctx, false); err != nil {
		return out, err
	}
	if st.apply {
		if err := r.lock(ctx); err != nil {
			return out, err
		}
	} else {
		st.sim.person(r)
	}
	if err := r.run(ctx); err != nil {
		return out, err
	}
	if !st.apply {
		if err := r.heldByMoves(ctx); err != nil {
			return out, err
		}
	}
	for _, reason := range heldOrder {
		for h := range r.held {
			if h.reason == reason && out.Held == "" {
				out.Held = reason
			}
		}
	}
	if !st.apply {
		return out, st.sim.unproven(ctx, r)
	}
	return out, r.mark(ctx)
}

// read reads what the steps decide on: the person's account, locked with
// lock, their memberships and personal workspace, and each workspace these
// or the document name. The lock is the weaker one a change of status takes:
// it orders this with a sign-in and with every other change of the row, and
// not with a row that only names the person, as the last ones of a move of
// theirs do.
func (r *applyRun) read(ctx context.Context, lock bool) error {
	if err := scope(ctx, r.tx, r.identity, uuid.Nil); err != nil {
		return err
	}
	q := `SELECT status, coalesce(disabled_by, ''), email FROM users WHERE id = $1`
	if lock {
		q += ` FOR NO KEY UPDATE`
	}
	if err := r.tx.QueryRow(ctx, q, r.user).Scan(&r.userStatus, &r.disabledBy, &r.email); err != nil {
		return fmt.Errorf("store: the person's account: %w", err)
	}
	if err := scope(ctx, r.tx, uuid.Nil, r.user); err != nil {
		return err
	}
	rows, err := r.tx.Query(ctx, `SELECT tenant_id, role, status, expires_at IS NOT NULL FROM workspace_memberships WHERE user_id = $1`, r.user)
	if err != nil {
		return err
	}
	r.members = map[uuid.UUID]applyMembership{}
	ids := []uuid.UUID{}
	err = forEachRow(rows, func(row pgx.Rows) error {
		var id uuid.UUID
		var m applyMembership
		if err := row.Scan(&id, &m.role, &m.status, &m.deadline); err != nil {
			return err
		}
		r.members[id] = m
		ids = append(ids, id)
		return nil
	})
	if err != nil {
		return err
	}
	if err := r.tx.QueryRow(ctx, `SELECT coalesce((SELECT id FROM tenants WHERE personal_owner_id = $1), $2)`,
		r.user, uuid.Nil).Scan(&r.personal); err != nil {
		return err
	}
	for _, w := range r.doc.Workspaces {
		ids = append(ids, w.ID)
	}
	rows, err = r.tx.Query(ctx, `SELECT DISTINCT q.id, cw.workspace_id IS NOT NULL, t.id IS NOT NULL, coalesce(t.kind, '')
		FROM unnest($1::uuid[]) AS q(id)
		LEFT JOIN contract_workspaces cw ON cw.workspace_id = q.id
		LEFT JOIN tenants t ON t.id = q.id`, ids)
	if err != nil {
		return err
	}
	r.facts = map[uuid.UUID]applyFacts{}
	return forEachRow(rows, func(row pgx.Rows) error {
		var id uuid.UUID
		var f applyFacts
		if err := row.Scan(&id, &f.recorded, &f.local, &f.kind); err != nil {
			return err
		}
		r.facts[id] = f
		return nil
	})
}

// lock takes the workspaces the steps write in, and no other, then the
// person, and reads again under them. A workspace a number is moving out
// of, or whose row another transaction keeps, is left for the next pass and
// the rest goes on: a move holds both its workspaces' rows for up to two
// minutes, and a suspension must not wait for it.
func (r *applyRun) lock(ctx context.Context) error {
	look := *r
	look.looking, look.wanted, look.out = true, map[uuid.UUID]bool{}, &ApplyResult{Sub: r.sub}
	look.held, look.changed = map[heldPart]bool{}, map[uuid.UUID]bool{}
	if err := look.run(ctx); err != nil {
		return err
	}
	ids := []uuid.UUID{}
	for _, id := range sortedIDs(look.wanted) {
		moving, err := moveRunningTx(ctx, r.tx, id)
		if err != nil {
			return err
		}
		if moving {
			r.left[id] = HeldWorkspaceMoving
			continue
		}
		ids = append(ids, id)
	}
	if _, err := r.tx.Exec(ctx, lockWorkspacesSQL(`workspace_id = ANY ($1)`), ids); err != nil {
		return err
	}
	for _, id := range ids {
		left, err := lockTenantTx(ctx, r.tx, id)
		if err != nil {
			return err
		}
		if left != "" {
			r.left[id] = left
			continue
		}
		r.locked[id] = true
	}
	// A sign-in takes this lock and then the person's row.
	if err := lockPasskeyRegistration(ctx, r.tx, r.user); err != nil {
		return err
	}
	return r.read(ctx, true)
}

func sortedIDs(set map[uuid.UUID]bool) []uuid.UUID {
	ids := make([]uuid.UUID, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, compareIDs)
	return ids
}

// writes reports whether a step writes now: in an apply's run, not in its
// look nor in a plan. A step that needs no workspace's row (a person's
// status, their sessions and API keys) asks this alone.
func (r *applyRun) writes() bool { return r.st.apply && !r.looking }

// reach is asked by every step before it writes what a workspace's row
// guards, and the step goes on only when it is true: in a plan, and in a
// workspace the run holds. In the look it notes the workspace, which is how
// a step puts it in the lock set; for one the run left it records why. A
// plan notes it too (heldByMoves).
func (r *applyRun) reach(id uuid.UUID) bool {
	switch {
	case r.looking:
		r.wanted[id] = true
		return false
	case !r.st.apply:
		r.wanted[id] = true
		return true
	case r.locked[id]:
		return true
	case r.left[id] != "":
		r.hold(r.left[id], id)
	default:
		// The look did not see it: it came between the two reads.
		r.hold(HeldWorkspaceBusy, id)
	}
	return false
}

// heldByMoves adds to a plan the parts that wait now because a number is
// moving out of their workspace. The plan says them whole as well: they
// come with the first pass after the move, and whoever reads the plan
// answers for them.
func (r *applyRun) heldByMoves(ctx context.Context) error {
	for _, id := range sortedIDs(r.wanted) {
		moving, err := moveRunningTx(ctx, r.tx, id)
		if err != nil {
			return err
		}
		if moving {
			r.hold(HeldWorkspaceMoving, id)
		}
	}
	return nil
}

// hold records a part left for a later pass, once.
func (r *applyRun) hold(reason string, workspace uuid.UUID) {
	part := heldPart{reason, workspace}
	if !r.held[part] {
		r.held[part] = true
		r.out.add(ApplyAction{Kind: ApplyHeld, User: r.user, Workspace: workspace, Reason: reason})
	}
}

// inWorkspace scopes the transaction to a workspace's rows.
func (r *applyRun) inWorkspace(ctx context.Context, id uuid.UUID) error {
	return scope(ctx, r.tx, id, uuid.Nil)
}

// run is the account's steps, in the design's order. It runs twice in an
// apply (applyRun).
func (r *applyRun) run(ctx context.Context) error {
	r.ended, r.lost, r.demoted = map[uuid.UUID]bool{}, map[uuid.UUID]bool{}, map[uuid.UUID]bool{}
	if err := r.targets(ctx); err != nil {
		return err
	}
	if !r.canceled() {
		if err := r.status(ctx); err != nil {
			return err
		}
	}
	// After the person's status: their numbers come back to them as they are
	// now.
	if !r.closed {
		if err := r.endClosing(ctx); err != nil {
			return err
		}
	}
	if r.before != nil {
		if err := r.endBefore(ctx); err != nil {
			return err
		}
	}

	if !r.closed {
		if err := r.reopen(ctx, r.doc.Workspaces[0].ID); err != nil {
			return err
		}
		if personal := r.doc.Workspaces[0].ID; personal != r.personal {
			r.hold(HeldPersonalMismatch, personal)
		}
		teams := slices.Clone(r.doc.Workspaces[1:])
		slices.SortFunc(teams, func(a, b applyDocWorkspace) int { return compareIDs(a.ID, b.ID) })
		for _, w := range teams {
			if err := r.listed(ctx, w); err != nil {
				return err
			}
		}
	}
	// A person's membership in a recorded workspace the document does not
	// list goes; for a closed account, in every team. Never their own
	// personal workspace, a service's place, or one with a deadline.
	lost := map[uuid.UUID]bool{}
	for id, m := range r.members {
		f := r.facts[id]
		if id != r.personal && m.role != RoleService && !m.deadline && r.doc.role(id) == "" &&
			(f.recorded || r.closed && f.kind == "team") && !r.canceled() {
			lost[id] = true
		}
	}
	for _, id := range sortedIDs(lost) {
		if err := r.loss(ctx, id); err != nil {
			return err
		}
	}

	if risen(r.acct.sessionsAt, r.acct.appliedSessionsAt) {
		if err := r.endSessions(ctx, *r.acct.sessionsAt); err != nil {
			return err
		}
	}
	if r.recovery != nil {
		if err := r.stopCredentials(ctx); err != nil {
			return err
		}
	}
	if r.closed && !r.canceled() {
		return r.closing(ctx)
	}
	return nil
}

// risen reports whether a revocation time is set and later than the one
// applied, or none was.
func risen(at, applied *time.Time) bool {
	return at != nil && (applied == nil || at.After(*applied))
}

// listed applies one team the document lists: the person is in it, active,
// with the document's role, whatever it leaves the team without. A demotion
// ends their sessions there and expires the invitations they made. An
// enabled membership gets no access to numbers back. A service account and
// a membership with a deadline stay as they are.
func (r *applyRun) listed(ctx context.Context, w applyDocWorkspace) error {
	m, member := r.members[w.ID]
	switch {
	case member && (m.deadline || m.role == RoleService || m.role == w.Role && m.status == "active"):
		return nil
	case !r.facts[w.ID].local && r.st.apply:
		// EnsureTeams runs first; a team still missing waits.
		r.hold(HeldNoTenant, w.ID)
		return nil
	case !member:
		return r.join(ctx, w)
	}
	if !r.reach(w.ID) {
		return nil
	}
	r.changed[w.ID] = true
	if m.role != w.Role {
		r.out.add(ApplyAction{Kind: ApplyRoleChanged, User: r.user, Workspace: w.ID, Local: m.role, Platform: w.Role})
	}
	demotion := roleRank(w.Role) < roleRank(m.role)
	if demotion {
		r.demoted[w.ID] = true
	}
	if m.status != "active" {
		r.out.add(ApplyAction{Kind: ApplyMemberEnabled, User: r.user, Workspace: w.ID})
	}
	r.st.sim.place(w.ID, r.user, simPlace{role: w.Role})
	if !r.writes() {
		if demotion {
			return r.st.sim.demotionTakesTx(ctx, r.tx, w.ID, r.user)
		}
		return nil
	}
	if err := r.inWorkspace(ctx, w.ID); err != nil {
		return err
	}
	if _, err := r.tx.Exec(ctx, `UPDATE workspace_memberships SET role = $3, status = 'active' WHERE tenant_id = $1 AND user_id = $2`,
		w.ID, r.user, w.Role); err != nil {
		return err
	}
	if !demotion {
		return nil
	}
	if _, err := r.tx.Exec(ctx, `UPDATE sessions SET revoked_at = now() WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL`,
		w.ID, r.user); err != nil {
		return err
	}
	_, err := r.tx.Exec(ctx, `UPDATE invites SET expires_at = now() WHERE tenant_id = $1 AND created_by = $2
		AND completed_at IS NULL AND revoked_at IS NULL AND expires_at > now()`, w.ID, r.user)
	return err
}

// join puts the person in a team the document lists: a plain membership
// with no numbers, or, with their removal held, that membership and
// everything the hold kept. An unsettled document gives nothing back: an
// older one restored may list a person rightly removed since.
func (r *applyRun) join(ctx context.Context, w applyDocWorkspace) error {
	// The account's row, which every opening and end of this person's
	// holds takes, keeps the answer true.
	hold, err := openHoldOfTx(ctx, r.tx, w.ID, r.user)
	if err != nil {
		return err
	}
	if hold != uuid.Nil && !r.st.settled() {
		r.hold(HeldReturnUnsettled, w.ID)
		return nil
	}
	if !r.reach(w.ID) {
		return nil
	}
	r.changed[w.ID] = true
	r.out.add(ApplyAction{Kind: ApplyMemberAdded, User: r.user, Workspace: w.ID, Platform: w.Role})
	returned := ApplyAction{Kind: ApplyHoldReturned, User: r.user, Workspace: w.ID, Hold: hold}
	if r.writes() {
		if err := r.inWorkspace(ctx, w.ID); err != nil {
			return err
		}
		ended, err := readmitTx(ctx, r.tx, w.ID, r.user, w.Role, "")
		if err != nil {
			return err
		}
		if ended != nil {
			returned.Count = int64(ended.Restored)
		}
	}
	r.st.sim.place(w.ID, r.user, simPlace{role: w.Role, account: r.userStatus == "active"})
	if hold != uuid.Nil {
		r.out.add(returned)
		r.st.sim.back(hold, r.user)
	}
	return r.recoverSaved(ctx, w.ID)
}

// roleRank orders a person's roles: owner above admin above member.
func roleRank(role string) int {
	return slices.Index([]string{"member", "admin", "owner"}, role)
}

// loss applies the loss of one membership (applyMembershipLossTx).
func (r *applyRun) loss(ctx context.Context, id uuid.UUID) error {
	if !r.reach(id) {
		return nil
	}
	if err := r.inWorkspace(ctx, id); err != nil {
		return err
	}
	by := lossBy{generation: r.acct.generation, version: *r.acct.version, settled: r.st.settled(), closed: r.closed, ended: sortedIDs(r.over()), sim: r.st.sim}
	l, err := applyMembershipLossTx(ctx, r.tx, id, r.user, r.sub, r.email, by, r.writes())
	if err != nil {
		return err
	}
	if l.Moving {
		r.hold(HeldWorkspaceMoving, id)
		return nil
	}
	r.changed[id], r.lost[id] = true, true
	l.report(r.out, id, r.user)
	if r.st.sim != nil {
		return r.st.sim.lossTakesTx(ctx, r.tx, id, r.user, r.email)
	}
	r.losses++
	if applyFaultAfter > 0 && r.losses == applyFaultAfter && r.writes() {
		return errApplyFault
	}
	return nil
}

// applyFaultAfter makes an apply fail after its n-th lost membership, for
// the test of a pass that crashes midway (SetApplyFaultForTest); 0 never.
var applyFaultAfter int

var errApplyFault = errors.New("store: the apply's test fault")

// mark writes the applied markers, and what of the document waits. The
// version moves whatever waits; the three times only when no workspace they
// need does.
func (r *applyRun) mark(ctx context.Context) error {
	if _, err := r.tx.Exec(ctx, `UPDATE contract_accounts SET applied_generation = generation, applied_version = version,
			applied_disabled_at = CASE WHEN $3 THEN applied_disabled_at ELSE disabled_at END,
			applied_sessions_revoked_at = CASE WHEN $3 THEN applied_sessions_revoked_at ELSE sessions_revoked_at END,
			applied_credentials_revoked_at = CASE WHEN $3 THEN applied_credentials_revoked_at ELSE credentials_revoked_at END,
			apply_held = nullif($2, ''),
			apply_held_since = CASE WHEN $2 = '' THEN NULL WHEN apply_held = $2 THEN apply_held_since ELSE clock_timestamp() END,
			apply_last_at = clock_timestamp()
		WHERE sub = $1`, r.sub, r.out.Held, r.timesWait); err != nil {
		return err
	}
	return workspacesChangedTx(ctx, r.tx, sortedIDs(r.changed)...)
}

// workspacesChangedTx makes due now the snapshot of each recorded workspace
// of ids, and the sections that name its people, numbers and assistants.
// tx holds the records; ids are in order.
func workspacesChangedTx(ctx context.Context, tx pgx.Tx, ids ...uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `UPDATE contract_workspaces SET snapshot_due_at = clock_timestamp()
		WHERE workspace_id = ANY ($1) RETURNING workspace_id`, ids)
	if err != nil {
		return err
	}
	recorded, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	slices.SortFunc(recorded, compareIDs)
	for _, id := range recorded {
		if err := actSectionsDueTx(ctx, tx, id, SectionNumbers, SectionIntegrations, SectionMCP); err != nil {
			return err
		}
	}
	return nil
}

// EnsureTeams creates every team sub's document lists that Wappie has no
// workspace of, each in a transaction of its own. It returns the teams
// created; with an error, those created before it, each committed.
func (c *Contract) EnsureTeams(ctx context.Context, sub uuid.UUID) ([]uuid.UUID, error) {
	// Asked here too: with no team missing, no transaction below asks it.
	if s, err := c.State(ctx); err != nil {
		return nil, err
	} else if !s.Enforcing() {
		return nil, ErrApplyNeedsEnforce
	}
	rows, err := c.pool.Query(ctx, `SELECT DISTINCT (w->>'id')::uuid FROM contract_accounts a
		JOIN contract_state s ON s.generation = a.generation
		CROSS JOIN LATERAL jsonb_array_elements(a.doc->'workspaces') w
		WHERE a.sub = $1 AND `+applicableDocSQL("a")+` AND w->>'kind' = 'team'
		  AND NOT EXISTS (SELECT 1 FROM tenants t WHERE t.id = (w->>'id')::uuid)
		ORDER BY 1`, sub)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, err
	}
	var made []uuid.UUID
	for _, id := range ids {
		created := false
		err := c.applyTx(ctx, applyLockTimeout, true, func(ctx context.Context, tx pgx.Tx, st applyState) error {
			var err error
			if created, err = ensureTeamTx(ctx, tx, st, id); err != nil || !created {
				return err
			}
			return workspacesChangedTx(ctx, tx, id)
		})
		if err != nil {
			return made, err
		}
		if created {
			made = append(made, id)
		}
	}
	return made, nil
}

// teamFallbackName names a team whose documents give it no name.
const teamFallbackName = "Equipe"

// ensureTeamTx creates the team id when it is recorded, a document of the
// stored generation lists it, and Wappie has no workspace of it: the
// platform's id and name, suspended by the contract when its record is
// closed, with no workspace_capacity row (the platform's teams have no cap)
// and no avatar. The record's row, locked first, orders two subs that
// create the same team. A plan says whether it would.
func ensureTeamTx(ctx context.Context, tx pgx.Tx, st applyState, id uuid.UUID) (bool, error) {
	lock := ""
	if st.apply {
		lock = " FOR UPDATE"
	}
	var kind, status string
	err := tx.QueryRow(ctx, `SELECT kind, coalesce(status, '') FROM contract_workspaces WHERE workspace_id = $1`+lock, id).Scan(&kind, &status)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && kind != "team" {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var missing bool
	if err := tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM tenants WHERE id = $1) AND
			EXISTS (SELECT 1 FROM contract_workspaces w WHERE w.workspace_id = $1 AND `+teamListedSQL+`)`, id).
		Scan(&missing); err != nil || !missing || !st.apply {
		return missing, err
	}
	name, _, err := docNameTx(ctx, tx, id)
	if err != nil {
		return false, err
	}
	if name == "" {
		name = teamFallbackName
	}
	tenantStatus := "active"
	if status == "closed" {
		tenantStatus = "suspended"
	}
	tag, err := tx.Exec(ctx, `INSERT INTO tenants (id, name, kind, status) VALUES ($1, $2, 'team', $3) ON CONFLICT (id) DO NOTHING`,
		id, name, tenantStatus)
	if err != nil || tag.RowsAffected() == 0 {
		return false, err
	}
	if status == "closed" {
		_, err = tx.Exec(ctx, `UPDATE contract_workspaces SET applied_status = 'closed' WHERE workspace_id = $1`, id)
	}
	return true, err
}

// docNameTx is a workspace's name as the stored generation's documents give
// it at their highest wversion (README 6.2: a name moves only with a higher
// one), at most 200 characters, as tenants.name holds it, and that
// wversion; "" where that document leaves it null, and "", -1 where none
// lists the workspace.
func docNameTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) (name string, wversion int64, err error) {
	err = tx.QueryRow(ctx, `SELECT coalesce(w->>'name', ''), coalesce((w->>'wversion')::bigint, 0) FROM contract_accounts a
			JOIN contract_state s ON s.generation = a.generation
			CROSS JOIN LATERAL jsonb_array_elements(a.doc->'workspaces') w
			WHERE `+applicableDocSQL("a")+` AND (w->>'id')::uuid = $1
			ORDER BY coalesce((w->>'wversion')::bigint, 0) DESC, w->>'name' IS NULL, w->>'name' LIMIT 1`, id).Scan(&name, &wversion)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", -1, nil
	}
	if utf8.RuneCountInString(name) > 200 {
		name = string([]rune(name)[:200])
	}
	return name, wversion, err
}

// ApplyWorkspace applies one recorded workspace at its wversion, in one
// transaction: a team Wappie lacks is created; its name follows the
// documents (docNameTx); a closed team is suspended, its members and keys
// kept, and made active again only when the contract suspended it. A
// personal workspace is never renamed: its marker alone moves. The document
// that raised a team's wversion may be replaced before this runs, its new
// name with it: while the documents that list the team are all older, the
// marker stays at theirs, and the team stays pending until one of that
// wversion comes. ErrApplyBusy also says that a number is moving out of it.
func (c *Contract) ApplyWorkspace(ctx context.Context, id uuid.UUID) (ApplyResult, error) {
	var out ApplyResult
	err := c.applyTx(ctx, applyLockTimeout, true, func(ctx context.Context, tx pgx.Tx, st applyState) error {
		var err error
		out, err = applyWorkspaceTx(ctx, tx, st, id)
		return err
	})
	if err != nil {
		return ApplyResult{Workspace: id}, err
	}
	return out, nil
}

// applyWorkspaceTx is one workspace's apply (st.apply) or plan.
func applyWorkspaceTx(ctx context.Context, tx pgx.Tx, st applyState, id uuid.UUID) (ApplyResult, error) {
	out := ApplyResult{Workspace: id}
	created, err := ensureTeamTx(ctx, tx, st, id)
	if err != nil {
		return out, err
	}
	if created {
		_, at, err := docNameTx(ctx, tx, id)
		if err != nil {
			return out, err
		}
		out.add(ApplyAction{Kind: ApplyTeamCreated, Workspace: id, WVersion: at})
		if !st.apply {
			return out, nil
		}
	}
	lock := ""
	if st.apply {
		lock = " FOR UPDATE"
	}
	var kind, status, appliedStatus string
	var wversion, applied int64
	err = tx.QueryRow(ctx, `SELECT kind, coalesce(status, ''), wversion, coalesce(applied_wversion, -1), coalesce(applied_status, '')
		FROM contract_workspaces WHERE workspace_id = $1`+lock, id).Scan(&kind, &status, &wversion, &applied, &appliedStatus)
	if st.anew {
		applied = -1
	}
	if errors.Is(err, pgx.ErrNoRows) || err == nil && wversion <= applied {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if st.apply && kind == "team" {
		if left, err := lockTenantTx(ctx, tx, id); err != nil {
			return out, err
		} else if left != "" {
			return out, ErrApplyBusy
		}
	}
	var name, tenantStatus string
	err = tx.QueryRow(ctx, `SELECT name, status FROM tenants WHERE id = $1`, id).Scan(&name, &tenantStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		// A personal workspace is the sign-up's to create.
		return out, nil
	}
	if err != nil {
		return out, err
	}

	want, wantStatus := name, tenantStatus
	if kind == "team" {
		n, at, err := docNameTx(ctx, tx, id)
		if err != nil {
			return out, err
		}
		newer := at > applied
		if at >= 0 {
			wversion = min(wversion, max(at, applied))
		}
		if newer && n != "" && n != name {
			want = n
			out.add(ApplyAction{Kind: ApplyTeamRenamed, Workspace: id, WVersion: at})
		}
		switch {
		case status == "closed" && tenantStatus == "active":
			wantStatus, appliedStatus = "suspended", "closed"
			out.add(ApplyAction{Kind: ApplyTeamClosed, Workspace: id})
		case status == "open" && tenantStatus == "suspended" && appliedStatus == "closed":
			wantStatus, appliedStatus = "active", "open"
			out.add(ApplyAction{Kind: ApplyTeamReopened, Workspace: id})
		case status == "open" && appliedStatus == "closed":
			// An operator lifted the suspension already.
			appliedStatus = "open"
		}
	}
	if !st.apply {
		return out, nil
	}
	if want != name || wantStatus != tenantStatus {
		if _, err := tx.Exec(ctx, `UPDATE tenants SET name = $2, status = $3 WHERE id = $1`, id, want, wantStatus); err != nil {
			return out, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE contract_workspaces SET applied_wversion = $3, applied_status = nullif($2, '')
		WHERE workspace_id = $1`, id, appliedStatus, wversion); err != nil || len(out.Actions) == 0 {
		return out, err
	}
	return out, workspacesChangedTx(ctx, tx, id)
}

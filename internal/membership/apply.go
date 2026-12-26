package membership

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"whatserver2/internal/store"
)

// Applying the stored documents at enforce (DS61). The store applies
// (store.Contract.ApplyAccount and the rest, which refuse in any other
// mode); this file does what the process does around it: it ends the relinks
// of who lost a membership, wakes this process's sockets to check their
// access again, tells the readers of the connections that ended (best
// effort, and nothing waits for it: their 30-second re-tell is the
// backstop), and logs by ids, codes and counts only (DB22).
//
// A document is applied in two ways. Before it answers a person, a sign-in
// or an act's GET applies that person's own (applyNow), in whichever process
// serves them. Everything else is the leader's pass (apply_work.go), which
// storing a document wakes (wakeApply). Two at once are safe: both take the
// same row locks, and the second finds nothing to do.

// ApplyReaders tells a connection's reader that it ended, as the console's
// revoke does (*mcpauth.Handler's TellRevoked).
type ApplyReaders interface {
	TellRevoked(ctx context.Context, reader, id string)
}

// ApplySockets wakes the sockets open on this process to check their access
// again (*wsapi.Server's RevalidateAccess).
type ApplySockets interface {
	RevalidateAccess()
}

// ApplyRelinks ends the relink of a number that runs in this process, if one
// does (*relink.Running).
type ApplyRelinks interface {
	Cancel(device uuid.UUID) bool
}

// applier is what an apply of one person asks of the store
// (*store.Contract); the tests stand a fake in for it.
type applier interface {
	EnsureTeams(ctx context.Context, sub uuid.UUID) ([]uuid.UUID, error)
	PendingWorkspacesOf(ctx context.Context, sub uuid.UUID) ([]uuid.UUID, error)
	ApplyWorkspace(ctx context.Context, id uuid.UUID) (store.ApplyResult, error)
	ApplyAccount(ctx context.Context, sub uuid.UUID) (store.ApplyResult, error)
}

func (m *Members) engine() applier {
	if m.applier != nil {
		return m.applier
	}
	return m.Contract
}

// errNotApplied is a document stored and not applied yet: the tables may
// still give the person what it takes away.
var errNotApplied = errors.New("membership: the document is stored and not applied yet")

// workspaceStepError is an apply whose account step went through, and that
// a step before it failed: a team the document names was not created, or its
// own change (a name, a closing) not applied.
type workspaceStepError struct{ err error }

func (e workspaceStepError) Error() string { return e.err.Error() }
func (e workspaceStepError) Unwrap() error { return e.err }

// applyNow applies sub's stored document before its caller answers a person:
// a sign-in, a freshness GET. At off and observe it does nothing. With
// nothing pending for sub it takes no lock, so another's long change never
// keeps them waiting. It is errNotApplied when the account's step failed,
// and when a part of it waits for a workspace a number is moving out of or
// another change holds: the person may still be in it. A removal that is
// held is applied: its access is cut. A team's own change that waits, its
// new name say, is the leader's to apply and takes nothing from the person,
// so it refuses nobody, unless the team is closing: it is open to them
// until that is applied. In a maintenance start (NoApply) it plans instead,
// and is errNotApplied when the plan would do anything.
func (m *Members) applyNow(ctx context.Context, sub uuid.UUID) error {
	if !m.enforcing(ctx) {
		return nil
	}
	needed, err := m.Contract.ApplyNeeded(ctx, sub)
	if err != nil {
		m.log().Warn("contract apply: could not read what is pending", "sub", sub, "class", applyErrorClass(err))
		return errNotApplied
	}
	if !needed {
		return nil
	}
	if m.NoApply {
		plan, err := m.Contract.PlanAccount(ctx, sub)
		if err != nil {
			m.log().Warn("contract apply: could not plan a document in this maintenance start", "sub", sub, "class", applyErrorClass(err))
			return errNotApplied
		}
		if _, actions, _, _ := plan.Counts(); actions > 0 {
			m.log().Warn("contract apply: a document waits for the end of this maintenance start", "sub", sub, "actions", actions)
			return errNotApplied
		}
		return nil
	}
	res, err := m.Apply(ctx, sub)
	var step workspaceStepError
	switch {
	case errors.Is(err, store.ErrApplyNeedsEnforce):
		// The mode went back since this process read it.
		return nil
	case res.Held == store.HeldWorkspaceMoving, res.Held == store.HeldWorkspaceBusy:
		return errNotApplied
	case errors.As(err, &step):
		closing, err := m.Contract.ClosingPending(ctx, sub)
		if err != nil {
			m.log().Warn("contract apply: could not read what is pending", "sub", sub, "class", applyErrorClass(err))
		}
		if closing || err != nil {
			return errNotApplied
		}
	case err != nil:
		return errNotApplied
	}
	return nil
}

// wakeC is the leader's pass's wake (wakeApply), made on first use.
func (m *Members) wakeC() chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.applyWake == nil {
		m.applyWake = make(chan struct{}, 1)
	}
	return m.applyWake
}

// wakeApply asks the leader's loop in this process for a pass now. It never
// waits, so the feed never waits for an apply.
func (m *Members) wakeApply() { kick(m.wakeC()) }

// Apply applies sub's stored document: the teams it lists that Wappie lacks
// are created, the workspaces it names that are ahead are applied, then the
// account. A workspace that fails does not keep the account from being
// applied. The account's failure is returned, or else the first of a
// workspace (workspaceStepError), with what was committed. In any other mode
// than enforce it writes nothing: store.ErrApplyNeedsEnforce.
func (m *Members) Apply(ctx context.Context, sub uuid.UUID) (store.ApplyResult, error) {
	return m.apply(ctx, sub, nil)
}

// apply is Apply without the workspaces in tried, which the same pass takes
// by themselves.
func (m *Members) apply(ctx context.Context, sub uuid.UUID, tried map[uuid.UUID]bool) (store.ApplyResult, error) {
	res := store.ApplyResult{Sub: sub}
	err := m.applySteps(ctx, sub, tried, &res)
	// What a failed step wrote was rolled back, and the store returns nothing
	// of it; what is in res committed, so it is acted on whatever failed.
	m.applied(ctx, res)
	m.logApplied(res)
	if err != nil {
		m.applyFailed(ctx, err, "sub", sub)
	}
	return res, err
}

func (m *Members) applySteps(ctx context.Context, sub uuid.UUID, tried map[uuid.UUID]bool, res *store.ApplyResult) error {
	// over reports a failure after which nothing can go on; any other of a
	// workspace is kept, the first one, and the steps go on.
	var failed error
	over := func(err error) bool {
		if errors.Is(err, store.ErrApplyNeedsEnforce) || err != nil && ctx.Err() != nil {
			return true
		}
		if err != nil && failed == nil {
			failed = workspaceStepError{err}
		}
		return false
	}
	created, err := m.engine().EnsureTeams(ctx, sub)
	for _, id := range created {
		res.Absorb(store.ApplyResult{Actions: []store.ApplyAction{{Kind: store.ApplyTeamCreated, Sub: sub, Workspace: id}},
			Counts: store.ApplyCounts{TeamsCreated: 1}})
	}
	if over(err) {
		return err
	}
	ids, err := m.engine().PendingWorkspacesOf(ctx, sub)
	if over(err) {
		return err
	}
	for _, id := range ids {
		if tried[id] {
			continue
		}
		w, err := m.engine().ApplyWorkspace(ctx, id)
		if over(err) {
			return err
		}
		if err == nil {
			res.Absorb(w)
		}
	}
	a, err := m.engine().ApplyAccount(ctx, sub)
	if err != nil {
		return err
	}
	res.Absorb(a)
	res.Version, res.Held, res.OperatorDisable = a.Version, a.Held, a.OperatorDisable
	return failed
}

// applied acts on a committed result: it ends the relinks of who lost a
// membership, wakes this process's sockets when it changed anything, then
// has the readers of the connections it ended told. The numbers that came
// back with the end of a closing go to the deletion ledger at once, or a
// restore would delete them again.
func (m *Members) applied(ctx context.Context, res store.ApplyResult) {
	for _, a := range res.Actions {
		if a.Kind == store.ApplyClosingEnded && a.Workspace != uuid.Nil && m.Ledger != nil {
			m.Ledger(context.WithoutCancel(ctx), a.Workspace)
		}
	}
	if m.Relinks != nil {
		for _, l := range res.Losses {
			for _, device := range l.Relinks {
				m.Relinks.Cancel(device)
			}
		}
	}
	if res.Changed() {
		m.revalidate()
	}
	for _, e := range res.Ended {
		m.log().Info("mcp connection revoked", "connection", e.ID, "reason", "contract_apply")
	}
	m.tellReaders(ctx, res.Ended)
}

// tellReaders tells the readers of the connections that ended, beside its
// caller: a reader that does not answer keeps neither the next person of a
// pass nor whoever waits for a sign-in. Whoever waited may be gone; the
// readers are told all the same.
func (m *Members) tellReaders(ctx context.Context, ended []store.EndedConnection) {
	if m.Readers == nil || len(ended) == 0 {
		return
	}
	tell, cancel := context.WithTimeout(context.WithoutCancel(ctx), m.bound())
	go func() {
		defer cancel()
		for _, e := range ended {
			m.Readers.TellRevoked(tell, e.Reader, e.ID)
		}
	}()
}

func (m *Members) revalidate() {
	if m.Sockets != nil {
		m.Sockets.RevalidateAccess()
	}
}

// logApplied logs what an apply did, by ids and counts: what changed, a
// part left for later (once for as long as its reason stays, since a pass
// takes it again every time), and an operator's disable that stands.
func (m *Members) logApplied(res store.ApplyResult) {
	id := []any{"sub", res.Sub}
	if res.Sub == uuid.Nil {
		id = []any{"workspace", res.Workspace}
	}
	if c := res.Counts; res.Changed() {
		m.log().Info("contract apply: applied", append(id, "version", res.Version,
			"added", c.Added, "roles", c.Roles, "enabled", c.Enabled, "lost", c.Lost, "held", c.Held, "returned", c.Returned,
			"teams_created", c.TeamsCreated, "renamed", c.Renamed, "closed", c.Closed, "reopened", c.Reopened,
			"sessions", c.Sessions, "keys", c.Keys, "connections", c.Connections, "keychain", c.Keychain,
			"services_removed", c.ServicesRemoved, "services_kept", c.ServicesKept, "invites", c.Invites, "strands", c.Strands)...)
	}
	if m.saidHeld(res.Sub, res.Held) {
		m.log().Warn("contract apply: a part waits", "sub", res.Sub, "reason", res.Held)
	}
	if res.OperatorDisable {
		m.log().Warn("contract apply: operator disable stands", "sub", res.Sub)
	}
}

// saidHeld keeps why a part of sub's document waits, and reports whether
// that is new.
func (m *Members) saidHeld(sub uuid.UUID, reason string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if reason == "" {
		delete(m.heldSaid, sub)
		return false
	}
	if m.heldSaid[sub] == reason {
		return false
	}
	if m.heldSaid == nil {
		m.heldSaid = map[uuid.UUID]string{}
	}
	m.heldSaid[sub] = reason
	return true
}

// applyFailed logs an apply that failed. A refusal of the mode, and an
// apply that ended with its caller, are none; one that only waited for
// another change is no fault. attrs say what it was of.
func (m *Members) applyFailed(ctx context.Context, err error, attrs ...any) {
	switch {
	case errors.Is(err, store.ErrApplyNeedsEnforce), ctx.Err() != nil:
	case errors.Is(err, store.ErrApplyBusy):
		m.log().Info("contract apply: another change is in the way; it is tried again", attrs...)
	default:
		m.log().Warn("contract apply: failed; it is tried again", append(attrs, "class", applyErrorClass(err))...)
	}
}

// applyErrorClass is a failure's class for a log line, never its message: a
// database error's SQLSTATE, busy, timeout, or other.
func applyErrorClass(err error) string {
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, store.ErrApplyBusy):
		return "busy"
	case errors.As(err, &pgErr):
		return "sqlstate_" + pgErr.Code
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "timeout"
	}
	return "other"
}

// recordApplyFailed records, for contract status --check, that an apply
// keeps failing. The pass's context may be ending.
func (m *Members) recordApplyFailed(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := m.Contract.RecordError(ctx, store.ContractErrorApplyFailed); err != nil {
		m.log().Warn("contract: could not record an ERROR", "error", err)
	}
}

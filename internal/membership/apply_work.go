package membership

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/store"
)

// The leader's pass at enforce (DS61): everything stored and not yet
// applied, wherever it was stored. It starts when a document is stored in
// this process, when the mode changes, and every ApplyEvery; in any other
// mode than enforce it does nothing.

const (
	// applyEvery is how often the leader looks for documents not applied,
	// beside the wakes: another process's, a part that waited, a failure.
	applyEvery = time.Minute
	// applyLate is how long one item may fail before one ERROR, recorded for
	// contract status --check.
	applyLate = 10 * time.Minute
	// applyBatch is how many people, workspaces or holds a pass takes at once.
	applyBatch = 100
	// orphanSweepEvery is how often the orphan service accounts are swept,
	// beside the leader's start.
	orphanSweepEvery = time.Hour
)

// applies runs the passes until ctx ends. It stays alive in every mode, so
// a switch to enforce needs no restart and the way back stops it at once.
func (l *Leader) applies(ctx context.Context) {
	m := l.Members
	wake := m.wakeC()
	pass := l.newPass()
	enforcing := false
	for ctx.Err() == nil {
		state, err := m.Contract.State(ctx)
		if err == nil {
			enforcing = state.Enforcing()
		}
		switch {
		case err != nil:
			if ctx.Err() == nil {
				l.log().Warn("contract: could not read the contract's state", "error", err)
			}
			if enforcing {
				// No pass at all, as last read.
				pass.stopped(ctx, err)
			}
		case enforcing:
			if err := pass.run(ctx); err != nil && ctx.Err() == nil {
				l.log().Warn("contract apply: a pass could not go on; the next one does", "class", applyErrorClass(err))
			}
		default:
			pass = l.newPass()
		}
		select {
		case <-ctx.Done():
		case <-wake:
		case <-time.After(or(l.ApplyEvery, applyEvery)):
		}
	}
}

func (l *Leader) newPass() *applyPass {
	return &applyPass{m: l.Members, late: or(l.ApplyLate, applyLate)}
}

// ApplyPending is one pass at enforce, the orphan sweep included; in any
// other mode it does nothing. The leader runs it again and again (applies).
func (m *Members) ApplyPending(ctx context.Context) error {
	return (&applyPass{m: m, late: applyLate}).run(ctx)
}

// applyPass is the pass, with what one keeps for the next: what fails, and
// when the orphans are swept again.
type applyPass struct {
	m       *Members
	late    time.Duration
	failing map[applyItem]*applyFailing
	sweepAt time.Time
}

// applyItem is one thing a pass takes: a person or a workspace by id, or
// the holds, the orphans or the pass itself as a whole.
type applyItem struct {
	kind string
	id   uuid.UUID
}

const (
	itemPerson    = "sub"
	itemWorkspace = "workspace"
	itemHolds     = "holds"
	itemOrphans   = "orphans"
	itemPass      = "pass"
)

// applyFailing is a run of an item's failures: since when, and whether its
// ERROR was logged.
type applyFailing struct {
	since time.Time
	told  bool
}

// run is one pass: the workspaces that are ahead, the people whose document
// is not wholly applied, the open holds, then the orphan service accounts.
// Every person and workspace is taken once, whatever becomes of it, and
// one's failure never stops the next; what failed in the pass before goes
// last. A pass that cannot go on is a failure like an item's, which the next
// one that ends clears.
func (p *applyPass) run(ctx context.Context) error {
	err := p.pass(ctx)
	if errors.Is(err, store.ErrApplyNeedsEnforce) {
		// The mode is not enforce, or went back while the pass ran.
		return nil
	}
	p.stopped(ctx, err)
	return err
}

// stopped keeps the run of passes that could not go on; nil ends it.
func (p *applyPass) stopped(ctx context.Context, err error) {
	_ = p.outcome(ctx, applyItem{kind: itemPass}, err) //nolint:errcheck // it only says again that the context ended
}

func (p *applyPass) pass(ctx context.Context) error {
	m := p.m
	// taken is what this pass takes by itself: each workspace it took, and
	// those that failed before and wait for the end, which no person's apply
	// tries on the way. skip is what PendingApply leaves out.
	taken := map[uuid.UUID]bool{}
	var again []applyItem
	var skip []uuid.UUID
	for it := range p.failing {
		if it.kind == itemPerson || it.kind == itemWorkspace {
			again = append(again, it)
			skip = append(skip, it.id)
			taken[it.id] = true
		}
	}
	for {
		subs, workspaces, err := m.Contract.PendingApply(ctx, applyBatch, skip...)
		if err != nil {
			return err
		}
		kind, ids := itemWorkspace, workspaces
		if len(ids) == 0 {
			kind, ids = itemPerson, subs
		}
		if len(ids) == 0 {
			break
		}
		for _, id := range ids {
			if err := p.take(ctx, applyItem{kind, id}, taken); err != nil {
				return err
			}
		}
		skip = append(skip, ids...)
	}
	// Workspaces before people, as above.
	slices.SortFunc(again, func(a, b applyItem) int {
		if a.kind != b.kind {
			return strings.Compare(b.kind, a.kind)
		}
		return strings.Compare(a.id.String(), b.id.String())
	})
	for _, it := range again {
		if err := p.take(ctx, it, taken); err != nil {
			return err
		}
	}
	if err := p.holds(ctx); err != nil {
		return err
	}
	return p.orphans(ctx)
}

// take applies one person or one workspace. It returns an error only when
// the pass is over: its context ended, or the mode is not enforce.
func (p *applyPass) take(ctx context.Context, it applyItem, taken map[uuid.UUID]bool) error {
	m := p.m
	taken[it.id] = true
	var err error
	if it.kind == itemWorkspace {
		var res store.ApplyResult
		if res, err = m.engine().ApplyWorkspace(ctx, it.id); err == nil {
			m.applied(ctx, res)
			m.logApplied(res)
		} else {
			m.applyFailed(ctx, err, it.kind, it.id)
		}
	} else {
		_, err = m.apply(ctx, it.id, taken)
	}
	return p.outcome(ctx, it, err)
}

// holds ends the holds that end by themselves (store.RecheckHolds).
func (p *applyPass) holds(ctx context.Context) error {
	for more := true; more; {
		res, err := p.m.Contract.RecheckHolds(ctx, applyBatch)
		more = err == nil && len(res.Ended) == applyBatch
		if len(res.Ended) > 0 {
			p.m.revalidate()
		}
		if err != nil {
			p.m.applyFailed(ctx, err, "step", itemHolds)
		}
		if err := p.outcome(ctx, applyItem{kind: itemHolds}, err); err != nil {
			return err
		}
	}
	return nil
}

// orphans sweeps the orphan service accounts, at the leader's start and
// then every orphanSweepEvery, and says each time which envelopes stay
// because no person reads their numbers.
func (p *applyPass) orphans(ctx context.Context) error {
	if time.Now().Before(p.sweepAt) {
		return nil
	}
	m := p.m
	res, err := m.Contract.SweepOrphanServices(ctx)
	m.applied(ctx, res)
	for _, a := range res.Actions {
		switch a.Kind {
		case store.ApplyOrphanKeysRevoked:
			m.log().Info("contract apply: orphan service accounts swept", "workspace", a.Workspace, "keys", a.Lost.Keys,
				"grants", a.Lost.Grants, "keychain", a.Lost.Keychain)
		case store.ApplyHeld:
			m.log().Warn("contract apply: orphan service accounts left", "workspace", a.Workspace, "user", a.User,
				"reason", a.Reason, "numbers", a.Count)
		}
	}
	if err == nil {
		p.sweepAt = time.Now().Add(orphanSweepEvery)
	} else {
		m.applyFailed(ctx, err, "step", itemOrphans)
	}
	return p.outcome(ctx, applyItem{kind: itemOrphans}, err)
}

// outcome keeps an item's run of failures: one ERROR, recorded, once it has
// lasted late. It returns err only when the pass is over with it.
func (p *applyPass) outcome(ctx context.Context, it applyItem, err error) error {
	switch {
	case err == nil:
		delete(p.failing, it)
		return nil
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, store.ErrApplyNeedsEnforce):
		return err
	}
	f := p.failing[it]
	if f == nil {
		if p.failing == nil {
			p.failing = map[applyItem]*applyFailing{}
		}
		f = &applyFailing{since: time.Now()}
		p.failing[it] = f
	}
	if !f.told && time.Since(f.since) >= p.late {
		f.told = true
		p.m.log().Error("contract apply: keeps failing", "what", it.kind, "id", it.id, "since", f.since.UTC().Format(time.RFC3339),
			"class", applyErrorClass(err))
		p.m.recordApplyFailed(ctx)
	}
	return nil
}

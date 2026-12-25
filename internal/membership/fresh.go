package membership

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/store"
)

// Freshness per sub (README 7.1; the plan's DB8 and 4.9). A sub is fresh
// while the later of its last validated document, from a PUT or a GET, and
// the last trusted published_through (for a sub the platform follows in
// the stored generation) is under an hour old, on the database's clock.
// The acts README 7.1 and design 2.6 gate ask before their store
// transaction, never inside one: an act on a team's number RequireFresh, an
// act that widens access RequireWidening, an act that narrows who holds a
// number's key RequireBackups (the minute rule), and a move out of a team
// RequireMover. At off they do nothing, at observe they only log their
// verdicts (DB4; the owner's 15.1), and at enforce a refusal is returned.
// Each reads the mode once, first: one act never sees two.

// ErrMembershipsUnconfirmed is a hook's refusal at enforce: a party's
// memberships could not be confirmed with the platform
// (memberships_unconfirmed). No other mode returns it, but a state never
// read counts as enforce.
var ErrMembershipsUnconfirmed = errors.New("membership: the memberships could not be confirmed with the platform")

// ErrNotTheOnlyOwner is RequireMover's refusal at enforce: the platform's
// document does not list the mover in the team, or lists another owner
// beside them (decision 0043, which the local sole-owner check holds too).
var ErrNotTheOnlyOwner = errors.New("membership: the platform does not list the mover as the team's only owner")

// ErrMoverNotOwner is RequireMover's refusal at enforce of a mover the
// platform's document lists as the team's admin or member (owner_only).
var ErrMoverNotOwner = errors.New("membership: the platform does not list the mover as the team's owner")

// Freshness is what a gated act asks (wsapi, authapi, mcpauth; the plan's
// 4.12).
type Freshness interface {
	// RequireFresh: an act on a team's number (deleting, recovering or
	// stopping it, linking it, sending from it), gated in a recorded team
	// only.
	RequireFresh(ctx context.Context, act string, tenant uuid.UUID, parties ...Party) (Verdict, error)
	// RequireWidening: an act that widens access (sharing a key, raising a
	// permission, creating an API key, a service account, or an MCP or AI
	// connection), gated in every recorded workspace.
	RequireWidening(ctx context.Context, act string, tenant uuid.UUID, parties ...Party) (Verdict, error)
	// RequireBackups: an act that narrows who holds device's key, losing's
	// grant revoked or their Read withheld.
	RequireBackups(ctx context.Context, act string, tenant, device, losing uuid.UUID) (Verdict, error)
	// RequireMover: moving a number out of a team, by actor.
	RequireMover(ctx context.Context, tenant, actor uuid.UUID) (Verdict, error)
	// Binding reports whether refusals bind now (enforce): a hot path then
	// waits for its verdict, and otherwise checks in the background.
	Binding(ctx context.Context) bool
}

var _ Freshness = (*Members)(nil)

// How is how a party's freshness is checked.
type How int

const (
	// IfStale: the stored freshness, and a GET when it is over an hour
	// old (README 7.1).
	IfStale How = iota + 1
	// Always: a GET whatever the stored freshness (a transfer's actor, a
	// key's or a renewal's recipient).
	Always
	// Stored: the stored freshness only, and no call: the hot paths at
	// observe (sends, group administration, MCP sends), which never wait,
	// and typing at enforce, which is worth no call.
	Stored
)

// The acts' names in the logs, beside the socket's frame types.
const (
	ActTransfer = "device.transfer"
)

// Party is one person whose freshness an act needs: the actor first.
type Party struct {
	User uuid.UUID
	How  How
}

// Verdict is a hook's.
type Verdict struct {
	// Checked: the act is gated here (the contract on, in a recorded
	// team; in a recorded personal workspace, a widening act on the
	// actor's own status).
	Checked bool
	// Refuse: a party has no document that confirms it now, or a narrowing
	// act no confirmed backup. Below enforce it is only logged.
	Refuse bool
	// Reasons are, by user, the refusing parties', or the key holders' that
	// are not confirmed backups: no_sub, stale (Stored), account_disabled or
	// account_closed (a document that says so), not_a_member (a document
	// that does not list the team), no_document (a backup's), or the GET's
	// failure (refused:<code>, unverified, unavailable, throttled,
	// not_stored), or not_applied: at enforce, a GET's document that could
	// not be applied yet.
	Reasons map[uuid.UUID]string
	// Actor is the first party's document from this call's GET; nil when
	// none was read.
	Actor *store.ContractDoc
	// Mover is RequireMover's own reason, empty when the document lists
	// the actor as the team's only owner: no_document, not_a_member,
	// role_<role>, owners_<n>.
	Mover string

	// subs are the parties' subs; team, that the workspace is a team.
	subs map[uuid.UUID]uuid.UUID
	team bool
}

// actMode is the mode one act sees, read once: known, or err for a state
// this process never read.
type actMode struct {
	mode string
	err  error
}

func (m *Members) actMode(ctx context.Context) actMode {
	mode, err := m.mode(ctx)
	return actMode{mode, err}
}

// enforce reports whether refusals bind: a state never read counts as
// enforce, so the act fails closed.
func (a actMode) enforce() bool { return a.err != nil || a.mode == store.ContractEnforce }

// Binding is the Freshness interface's.
func (m *Members) Binding(ctx context.Context) bool { return m.enforcing(ctx) }

// Fresh says, for each sub, whether it is fresh now.
func (m *Members) Fresh(ctx context.Context, subs ...uuid.UUID) (map[uuid.UUID]bool, error) {
	return m.Contract.Fresh(ctx, store.FreshFor, subs...)
}

// RequireFresh is the freshness hook of an act on a team's number in
// tenant (the plan's 4.9 and 4.12), called before the act's store
// transaction, never inside one. It gates only while the contract is on
// (observe, and every mode after it) and only in a recorded team: README
// 7.1 lists these acts for a team's items, and a personal workspace never
// waits (the reply's Q5; design 2.6). Every party who is the team's person
// counts: a party with no sub, a stale Stored party, a party whose GET got
// no document (no answer, an unverified one, a signed refusal of any code),
// and a document, stored or a GET's, that is not active or does not list the
// team make the verdict a refusal, logged "freshness: would refuse"; a
// Stored party's staleness is logged "freshness: stale at act" and makes no
// call. A service identity, or someone of another workspace, is never a
// party (Contract.Persons). The parties' GETs run at once, within one
// call's bound. Only at enforce is a refusal returned, as
// ErrMembershipsUnconfirmed; below it the act goes on whatever the verdict,
// a failure to read included.
func (m *Members) RequireFresh(ctx context.Context, act string, tenant uuid.UUID, parties ...Party) (Verdict, error) {
	mode := m.actMode(ctx)
	v, err := m.requireFresh(ctx, mode, act, tenant, parties, false)
	return m.verdict(mode.enforce(), act, tenant, v, err)
}

// RequireWidening is RequireFresh for an act that widens access, which
// README 7.1 gates in every workspace: in a recorded team as RequireFresh,
// and in a recorded personal workspace, where nobody else's membership is
// at stake and an act never waits, on the actor's own stored status, with
// no call.
func (m *Members) RequireWidening(ctx context.Context, act string, tenant uuid.UUID, parties ...Party) (Verdict, error) {
	mode := m.actMode(ctx)
	v, err := m.requireFresh(ctx, mode, act, tenant, parties, true)
	return m.verdict(mode.enforce(), act, tenant, v, err)
}

// verdict is what a hook returns: below enforce the act goes on whatever
// the verdict, a failure to read included; at enforce a refusal is
// returned.
func (m *Members) verdict(enforce bool, act string, tenant uuid.UUID, v Verdict, err error) (Verdict, error) {
	if err != nil {
		m.log().Warn("freshness: could not check", "act", act, "tenant", tenant, "error", err)
		if enforce {
			return Verdict{Checked: true, Refuse: true}, ErrMembershipsUnconfirmed
		}
		return Verdict{}, nil
	}
	if v.Refuse && enforce {
		return v, ErrMembershipsUnconfirmed
	}
	return v, nil
}

// gate reads whether tenant is gated: the contract on, and the workspace
// recorded; its kind says how. A state never read is an error, never "not
// gated".
func (m *Members) gate(ctx context.Context, mode actMode, tenant uuid.UUID) (store.ContractWorkspace, bool, error) {
	if mode.err != nil || mode.mode == store.ContractOff {
		return store.ContractWorkspace{}, false, mode.err
	}
	return m.Contract.Workspace(ctx, tenant)
}

func (m *Members) requireFresh(ctx context.Context, mode actMode, act string, tenant uuid.UUID, parties []Party, widening bool) (Verdict, error) {
	if len(parties) == 0 {
		return Verdict{}, nil
	}
	began := time.Now()
	w, recorded, err := m.gate(ctx, mode, tenant)
	if err != nil || !recorded {
		return Verdict{}, err
	}
	if w.Kind != kc.KindTeam {
		if !widening {
			return Verdict{}, nil
		}
		return m.ownStatus(ctx, act, tenant, parties[0].User)
	}
	users := make([]uuid.UUID, len(parties))
	for i, p := range parties {
		users[i] = p.User
	}
	persons, err := m.Contract.Persons(ctx, tenant, users...)
	if err != nil {
		return Verdict{}, err
	}
	users = slices.DeleteFunc(users, func(u uuid.UUID) bool { return !persons[u] })
	subs, err := m.Contract.SubsOf(ctx, users...)
	if err != nil {
		return Verdict{}, err
	}
	known := make([]uuid.UUID, 0, len(subs))
	for _, sub := range subs {
		known = append(known, sub)
	}
	standing, err := m.Contract.Standing(ctx, store.FreshFor, known...)
	if err != nil {
		return Verdict{}, err
	}
	v := Verdict{Checked: true, Reasons: map[uuid.UUID]string{}, subs: subs, team: true}
	asking := map[uuid.UUID]bool{}
	var ask []uuid.UUID
	share := map[uuid.UUID]time.Time{}
	for _, p := range parties {
		if !persons[p.User] {
			continue
		}
		sub, linked := subs[p.User]
		st := standing[sub]
		switch {
		case !linked:
			v.Reasons[p.User] = "no_sub"
		case p.How == Stored && !st.Fresh:
			v.Reasons[p.User] = "stale"
			m.log().Info("freshness: stale at act", "act", act, "tenant", tenant, "sub", sub)
		case p.How == Always || (p.How != Stored && !st.Fresh):
			if !asking[p.User] {
				asking[p.User] = true
				ask = append(ask, sub)
				if mode.enforce() {
					share[sub] = began
				}
			}
			if p.How == Always {
				delete(share, sub)
			}
		case st.Status != "" && st.Status != kc.AccountActive:
			v.Reasons[p.User] = "account_" + st.Status
		case !st.Lists(tenant):
			// Removed from the team, by a document an earlier act's GET, a
			// sign-in or the feed stored.
			v.Reasons[p.User] = "not_a_member"
		}
	}
	answers := m.getAll(ctx, tenant, ask, share)
	for i, p := range parties {
		if !asking[p.User] {
			continue
		}
		a := answers[subs[p.User]]
		if a.err != nil {
			v.Reasons[p.User] = noDocument(a.err)
			continue
		}
		if i == 0 {
			doc := a.doc
			v.Actor = &doc
		}
		switch {
		case a.doc.Status != kc.AccountActive:
			v.Reasons[p.User] = "account_" + a.doc.Status
		case !listed(a.doc.Workspaces, tenant):
			// Removed from the team: the act is not theirs any more.
			v.Reasons[p.User] = "not_a_member"
		}
	}
	logged := map[uuid.UUID]bool{}
	for _, p := range parties {
		reason, ok := v.Reasons[p.User]
		if !ok || logged[p.User] {
			continue
		}
		logged[p.User] = true
		v.Refuse = true
		if reason != "stale" {
			m.log().Warn("freshness: would refuse", "act", act, "tenant", tenant, "user", p.User, "sub", subs[p.User], "reason", reason)
		}
	}
	return v, nil
}

// ownStatus is a widening act's hook in a recorded personal workspace:
// nobody else's membership is at stake and an act never waits there, so
// only the actor's stored document counts, with no call; one that is not
// active is a refusal. No sub, or no document stored, is nothing to check
// (fail-static).
func (m *Members) ownStatus(ctx context.Context, act string, tenant, actor uuid.UUID) (Verdict, error) {
	subs, err := m.Contract.SubsOf(ctx, actor)
	if err != nil {
		return Verdict{}, err
	}
	sub, linked := subs[actor]
	if !linked {
		return Verdict{}, nil
	}
	standing, err := m.Contract.Standing(ctx, store.FreshFor, sub)
	if err != nil {
		return Verdict{}, err
	}
	st := standing[sub]
	if st.Status == "" {
		return Verdict{}, nil
	}
	v := Verdict{Checked: true, Reasons: map[uuid.UUID]string{}, subs: subs}
	if st.Status != kc.AccountActive {
		v.Refuse, v.Reasons[actor] = true, "account_"+st.Status
		m.log().Warn("freshness: would refuse", "act", act, "tenant", tenant, "user", actor, "sub", sub, "reason", v.Reasons[actor])
	}
	return v, nil
}

// RequireBackups is the hook of an act that narrows who holds device's key
// in a recorded team: losing's grant revoked, or their Read withheld
// (README 7.1, "Acts that narrow who holds a key"; 0040 "No dormant keys":
// a removal never strands a number by a race). A remaining key holder
// counts as a backup only on a fresh document that is active and lists the
// team: one fresh within the minute (store.BackupFreshFor) as stored, any
// other's from a GET, outside every write transaction, all within one
// call's bound. A holder with no sub has no document, so is never a backup
// (README: "count a person as an item's backup only on a fresh document").
// When holders remain and none is a confirmed backup, the verdict is a
// refusal, logged "freshness: would refuse" (no_confirmed_backup, with each
// holder's reason). No holder left is Wappie's own last_device_reader,
// unchanged. Otherwise as RequireFresh: logged at observe, refused only at
// enforce.
func (m *Members) RequireBackups(ctx context.Context, act string, tenant, device, losing uuid.UUID) (Verdict, error) {
	mode := m.actMode(ctx)
	v, err := m.requireBackups(ctx, mode, act, tenant, device, losing)
	return m.verdict(mode.enforce(), act, tenant, v, err)
}

func (m *Members) requireBackups(ctx context.Context, mode actMode, act string, tenant, device, losing uuid.UUID) (Verdict, error) {
	w, recorded, err := m.gate(ctx, mode, tenant)
	if err != nil || !recorded || w.Kind != kc.KindTeam {
		return Verdict{}, err
	}
	holders, err := m.Contract.KeyHolders(ctx, tenant, device, losing)
	if err != nil {
		return Verdict{}, err
	}
	subs, err := m.Contract.SubsOf(ctx, holders...)
	if err != nil {
		return Verdict{}, err
	}
	known := make([]uuid.UUID, 0, len(subs))
	for _, u := range holders {
		if sub, ok := subs[u]; ok {
			known = append(known, sub)
		}
	}
	standing, err := m.Contract.Standing(ctx, store.BackupFreshFor, known...)
	if err != nil {
		return Verdict{}, err
	}
	v := Verdict{Checked: true, Reasons: map[uuid.UUID]string{}, subs: subs}
	var stale []uuid.UUID
	for _, u := range holders {
		sub, linked := subs[u]
		switch st := standing[sub]; {
		case !linked:
			v.Reasons[u] = "no_sub"
		case st.Fresh:
			if reason := notBackup(st.Status, st.Lists(tenant)); reason != "" {
				v.Reasons[u] = reason
			}
		default:
			stale = append(stale, sub)
		}
	}
	answers := m.getAll(ctx, tenant, stale, nil)
	for _, u := range holders {
		a, asked := answers[subs[u]]
		switch {
		case !asked:
		case a.err != nil:
			v.Reasons[u] = noDocument(a.err)
		default:
			if reason := notBackup(a.doc.Status, listed(a.doc.Workspaces, tenant)); reason != "" {
				v.Reasons[u] = reason
			}
		}
	}
	if len(holders) > 0 && len(v.Reasons) == len(holders) {
		v.Refuse = true
		why := make([]string, 0, len(holders))
		for _, u := range holders {
			who := "user " + u.String()
			if sub, ok := subs[u]; ok {
				who = sub.String()
			}
			why = append(why, who+":"+v.Reasons[u])
		}
		m.log().Warn("freshness: would refuse", "act", act, "tenant", tenant, "device", device, "losing", losing,
			"reason", "no_confirmed_backup", "holders", why)
	}
	return v, nil
}

// notBackup is why a key holder's document does not confirm them as a
// backup in a team, empty when it does: active, and listing the team.
func notBackup(status string, lists bool) string {
	switch {
	case status == "":
		return "no_document"
	case status != kc.AccountActive:
		return "account_" + status
	case !lists:
		return "not_a_member"
	}
	return ""
}

// listed says whether a document's workspaces name workspace.
func listed(ws []store.ContractDocWorkspace, workspace uuid.UUID) bool {
	return slices.ContainsFunc(ws, func(w store.ContractDocWorkspace) bool { return w.ID == workspace })
}

// hookCalls is how many of one act's GETs run at once.
const hookCalls = 4

// answer is one GET's.
type answer struct {
	doc store.ContractDoc
	err error
	// late is a GET that ran out of time after it waited for its place in
	// the budget: the platform had less than the whole bound to answer.
	late bool
}

// getAll asks for each of subs at once, at most hookCalls in flight, all
// within one call's bound: an act waits that long at most, however many it
// asks for. Each GET first takes its place in the hook's budget (budget.go),
// waiting for it within the bound, and one that gets none is no answer
// (throttled). An answer is stored on ctx, not on the bound, so one that
// came in time is kept however late in the window. A sub in share, with
// when its act began, may take another act's GET instead (shared).
func (m *Members) getAll(ctx context.Context, tenant uuid.UUID, subs []uuid.UUID, share map[uuid.UUID]time.Time) map[uuid.UUID]answer {
	out := make(map[uuid.UUID]answer, len(subs))
	if len(subs) == 0 {
		return out
	}
	deadline := time.Now().Add(m.bound())
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, hookCalls)
	for _, sub := range subs {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			var a answer
			began, shares := share[sub]
			switch {
			case !time.Now().Before(deadline):
				// The bound ran out while it waited for a slot.
				a.err = context.DeadlineExceeded
			case shares:
				a = m.shared(ctx, deadline, tenant, sub, began)
			default:
				a = m.ask(ctx, deadline, tenant, sub)
			}
			mu.Lock()
			out[sub] = a
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// ask is one act's GET for sub: its place in the budget, then the call. At
// enforce its document is applied before the verdict, so what it takes away
// is gone when the act goes on; one that could not be applied is no answer.
func (m *Members) ask(ctx context.Context, deadline time.Time, tenant, sub uuid.UUID) answer {
	waited, err := m.budget().take(ctx, deadline, tenant)
	if err != nil {
		return answer{err: err}
	}
	doc, err := m.fetch(ctx, deadline, sub)
	if err == nil {
		err = m.applyNow(ctx, sub)
	}
	return answer{doc: doc, err: err, late: waited && errors.Is(err, context.DeadlineExceeded)}
}

const (
	// staleRetry is how long a stale person whose GET got no document is
	// refused with the same reason and no other call, at enforce: every
	// send of a silent platform would otherwise wait its bound and spend
	// the budget.
	staleRetry = 10 * time.Second
	// flightBound bounds a shared GET and the storing of its document, which
	// no one act's end cuts.
	flightBound = 30 * time.Second
)

// flight is a GET that acts at enforce share: in flight until done closes;
// then its answer and when it ended (at), written under Members.mu first.
type flight struct {
	done   chan struct{}
	answer answer
	at     time.Time
}

// serves reports whether an act that began then takes f rather than make a
// GET: one in flight, one that got a document since the act began (the act
// read the freshness before it was stored), or one that got none under
// staleRetry ago. One the budget throttled asked nobody, one it left too
// little time says nothing of the platform, and one whose document was not
// applied yet may be applied the next moment, so none of them counts for the
// acts after it. The caller holds Members.mu.
func (f *flight) serves(began time.Time) bool {
	switch {
	case f.at.IsZero():
		return true
	case f.answer.err == nil:
		return f.at.After(began)
	case f.answer.late, errors.Is(f.answer.err, errThrottled), errors.Is(f.answer.err, errNotApplied):
		return false
	}
	return time.Since(f.at) < staleRetry
}

// shared is ask for a stale person at enforce (IfStale): the acts of one
// person share the GET in flight, so twenty sends at once cost one call,
// and are refused with no call while the last one got no document. The GET
// is nobody's own: it goes on when the act that began it ends.
func (m *Members) shared(ctx context.Context, deadline time.Time, tenant, sub uuid.UUID, began time.Time) answer {
	m.mu.Lock()
	f := m.flights[sub]
	if f == nil || !f.serves(began) {
		if m.flights == nil {
			m.flights = map[uuid.UUID]*flight{}
		}
		for s, old := range m.flights {
			if !old.at.IsZero() && time.Since(old.at) >= staleRetry {
				delete(m.flights, s)
			}
		}
		f = &flight{done: make(chan struct{})}
		m.flights[sub] = f
		go func() {
			call, cancel := context.WithTimeout(context.WithoutCancel(ctx), flightBound)
			defer cancel()
			a := m.ask(call, deadline, tenant, sub)
			m.mu.Lock()
			f.answer, f.at = a, time.Now()
			m.mu.Unlock()
			close(f.done)
		}()
	}
	m.mu.Unlock()
	select {
	case <-f.done:
		return f.answer
	case <-ctx.Done():
		return answer{err: ctx.Err()}
	}
}

// RequireMover is the hook of a move out of a team (README 7.1: "always
// with a fresh GET"): the actor's document is asked for whatever its
// freshness, as RequireFresh with Always, and must list them as the team's
// owner with an owner count of one (decision 0043: only a team's only
// owner moves a number out; the local sole-owner check decides it today).
// A document that does not, or no document, is logged "transfer: would
// refuse" (tenant, sub, reason); at enforce it is refused:
// ErrMembershipsUnconfirmed without a document, ErrMoverNotOwner with one
// that lists them as an admin or a member, and ErrNotTheOnlyOwner with one
// that lists another owner beside them, or not them at all.
func (m *Members) RequireMover(ctx context.Context, tenant, actor uuid.UUID) (Verdict, error) {
	mode := m.actMode(ctx)
	v, err := m.requireFresh(ctx, mode, ActTransfer, tenant, []Party{{User: actor, How: Always}}, false)
	if err != nil || !v.team {
		return m.verdict(mode.enforce(), ActTransfer, tenant, v, err)
	}
	v.Mover = mover(v, tenant, actor)
	if v.Mover != "" {
		m.log().Warn("transfer: would refuse", "tenant", tenant, "user", actor, "sub", v.subs[actor], "reason", v.Mover)
	}
	switch {
	case !mode.enforce():
		return v, nil
	case v.Actor == nil && v.Refuse:
		return v, ErrMembershipsUnconfirmed
	case strings.HasPrefix(v.Mover, "role_"):
		v.Refuse = true
		return v, ErrMoverNotOwner
	case v.Mover != "":
		v.Refuse = true
		return v, ErrNotTheOnlyOwner
	}
	return m.verdict(true, ActTransfer, tenant, v, nil)
}

// mover is RequireMover's reason, empty when the actor's document lists
// them as the only owner of tenant.
func mover(v Verdict, tenant, actor uuid.UUID) string {
	if v.Actor == nil {
		if reason := v.Reasons[actor]; reason != "" {
			return "no_document:" + reason
		}
		return "no_document"
	}
	var doc kc.AccountDoc
	if err := json.Unmarshal(v.Actor.Raw, &doc); err != nil {
		return "no_document:unreadable"
	}
	for _, w := range doc.Workspaces {
		if w.ID != tenant.String() {
			continue
		}
		switch {
		case w.Role != kc.RoleOwner:
			return "role_" + w.Role
		case w.Owners == nil || *w.Owners != 1:
			n := -1
			if w.Owners != nil {
				n = *w.Owners
			}
			return fmt.Sprintf("owners_%d", n)
		}
		return ""
	}
	return "not_a_member"
}

// noDocument is a GET's failure as a verdict's reason.
func noDocument(err error) string {
	var notStored errNotStored
	switch o := Classify(err); {
	case errors.As(err, &notStored):
		return "not_stored"
	case errors.Is(err, errThrottled):
		return "throttled"
	case errors.Is(err, errNotApplied):
		return "not_applied"
	case o == Refused:
		return "refused:" + RefusalCode(err)
	default:
		return o.String()
	}
}

package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The dry run (DS62): what a first pass at enforce would do, read in one
// REPEATABLE READ, read-only transaction, in any mode. It is the engine
// itself with applyState.apply false, so it can say nothing the engine
// would not do, and planSim tells its later steps what its earlier ones
// changed. An operator reads its lines and gives back their digest, which
// is what the switch to enforce, and the reading of a new generation,
// compute again and compare.

// The kinds of a plan's lines that are no action of the engine's: what a
// person must look at, and what stays as it is.
const (
	// PlanPersonMissing: a person with no document of this generation.
	PlanPersonMissing = "person_missing"
	// PlanTeamOwnerless: an open team that would have no active owner here.
	PlanTeamOwnerless = "team_ownerless"
	// PlanCredentialsUnproven: things made after a recovery (or a disable)
	// so old that the sessions which would say who made them are deleted.
	PlanCredentialsUnproven = "credentials_unproven"
	// PlanInviterUnknown: a standing service account nobody knows the
	// inviter of, so no recovery could stop it.
	PlanInviterUnknown = "service_inviter_unknown"
	// PlanUnlinkedMember: a person in a platform's team with no sub, whom
	// no document can list or remove.
	PlanUnlinkedMember = "unlinked_member"
	// PlanHoldOpen: a hold that stays open.
	PlanHoldOpen = "hold_open"
	// PlanKeptService: a service account kept only for its keys.
	PlanKeptService = "kept_service"
)

// planFindings are the kinds a person must look at.
var planFindings = []string{PlanPersonMissing, ApplyOperatorDisable, PlanTeamOwnerless, PlanInviterUnknown, PlanUnlinkedMember,
	PlanCredentialsUnproven, HeldOrphanLastKey}

// PlanPerson is one person a plan went over.
type PlanPerson struct {
	Sub, User uuid.UUID
	// Status is the document's.
	Status string
	// Personal is match, mismatch, or none for a document without one.
	Personal string
	// Teams are those the document lists.
	Teams int
}

// ApplyPlan is a dry run's result, by ids, codes and counts only.
type ApplyPlan struct {
	Generation *uuid.UUID
	Confirmed  bool
	// People are those with a document, and Actions every other line, in
	// the engine's order.
	People  []PlanPerson
	Actions []ApplyAction
}

// planSim is what a plan's earlier steps would have changed, and what its
// later steps ask: the rows still say otherwise.
type planSim struct {
	// ended are the sessions, API keys, connections, invitations and saved
	// AI keys that ended.
	ended map[uuid.UUID]bool
	// accounts are those suspended (false) or enabled (true).
	accounts map[uuid.UUID]bool
	// places are the memberships changed, by workspace and account.
	places map[uuid.UUID]map[uuid.UUID]simPlace
	// returned are the holds that gave their keys back, and to whom.
	returned map[uuid.UUID]uuid.UUID
	// stopped are the service accounts removed.
	stopped map[uuid.UUID]bool
	// was are the workspaces' people as the rows have them, read once.
	was map[uuid.UUID][]simMember

	people   []PlanPerson
	findings []ApplyAction
}

// simPlace is a membership as the plan leaves it.
type simPlace struct {
	gone bool
	role string
	// account: a person who joins has an active account.
	account bool
}

// simMember is a member of a workspace as humanStrandedTx and
// otherActiveOwnerTx see one.
type simMember struct {
	user              uuid.UUID
	role              string
	active, account   bool
	deadline, service bool
}

func newPlanSim() *planSim {
	return &planSim{ended: map[uuid.UUID]bool{}, accounts: map[uuid.UUID]bool{}, places: map[uuid.UUID]map[uuid.UUID]simPlace{},
		returned: map[uuid.UUID]uuid.UUID{}, stopped: map[uuid.UUID]bool{}, was: map[uuid.UUID][]simMember{}}
}

func (s *planSim) end(ids ...uuid.UUID) {
	if s == nil {
		return
	}
	for _, id := range ids {
		s.ended[id] = true
	}
}

func (s *planSim) place(workspace, user uuid.UUID, p simPlace) {
	if s == nil {
		return
	}
	if s.places[workspace] == nil {
		s.places[workspace] = map[uuid.UUID]simPlace{}
	}
	s.places[workspace][user] = p
}

func (s *planSim) account(user uuid.UUID, active bool) {
	if s != nil {
		s.accounts[user] = active
	}
}

func (s *planSim) back(hold, user uuid.UUID) {
	if s != nil {
		s.returned[hold] = user
	}
}

func (s *planSim) stop(service uuid.UUID) {
	if s != nil {
		s.stopped[service] = true
	}
}

// members are the workspace's, as the plan leaves them so far. tx is scoped
// to it.
func (s *planSim) members(ctx context.Context, tx pgx.Tx, workspace uuid.UUID) ([]simMember, error) {
	was, ok := s.was[workspace]
	if !ok {
		rows, err := tx.Query(ctx, `SELECT m.user_id, m.role, m.status = 'active', u.status = 'active', m.expires_at IS NOT NULL,
				u.role = 'service' OR EXISTS (SELECT 1 FROM mcp_connections c WHERE c.service_user_id = m.user_id)
			FROM workspace_memberships m JOIN users u ON u.id = m.user_id WHERE m.tenant_id = $1 ORDER BY m.user_id`, workspace)
		if err != nil {
			return nil, err
		}
		if was, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (simMember, error) {
			var m simMember
			err := row.Scan(&m.user, &m.role, &m.active, &m.account, &m.deadline, &m.service)
			return m, err
		}); err != nil {
			return nil, err
		}
		s.was[workspace] = was
	}
	places := maps.Clone(s.places[workspace])
	out := make([]simMember, 0, len(was)+len(places))
	for _, m := range was {
		if p, ok := places[m.user]; ok {
			delete(places, m.user)
			if p.gone {
				continue
			}
			m.role, m.active = p.role, true
		}
		out = append(out, m)
	}
	for user, p := range places {
		if !p.gone {
			out = append(out, simMember{user: user, role: p.role, active: true, account: p.account})
		}
	}
	for i := range out {
		if active, ok := s.accounts[out[i].user]; ok {
			out[i].account = active
		}
	}
	return out, nil
}

// owned is otherActiveOwnerTx after the plan's earlier steps.
func (s *planSim) owned(ctx context.Context, tx pgx.Tx, workspace, except uuid.UUID) (bool, error) {
	members, err := s.members(ctx, tx, workspace)
	return slices.ContainsFunc(members, func(m simMember) bool {
		return m.user != except && m.role == "owner" && m.active && m.account
	}), err
}

// stranded is humanStrandedTx after the plan's earlier steps.
func (s *planSim) stranded(ctx context.Context, tx pgx.Tx, workspace, user uuid.UUID) ([]uuid.UUID, error) {
	members, err := s.members(ctx, tx, workspace)
	if err != nil {
		return nil, err
	}
	readers, holds := []uuid.UUID{}, []uuid.UUID{}
	for _, m := range members {
		if m.active && m.account && !m.deadline && !m.service && m.role != RoleService {
			readers = append(readers, m.user)
		}
	}
	for hold, owner := range s.returned {
		if owner != user && slices.Contains(readers, owner) {
			holds = append(holds, hold)
		}
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT g.device_id
		FROM device_key_grants g
		JOIN device_archive_keys k ON k.device_id = g.device_id AND k.epoch = g.epoch AND k.retired_at IS NULL
		WHERE g.tenant_id = $1 AND g.user_id = $2
		  AND NOT EXISTS (SELECT 1 FROM device_key_grants h
			JOIN device_permissions p ON p.tenant_id = h.tenant_id AND p.device_id = h.device_id AND p.user_id = h.user_id AND p.can_read
			WHERE h.tenant_id = g.tenant_id AND h.device_id = g.device_id AND h.epoch = g.epoch
			  AND h.user_id <> g.user_id AND h.user_id = ANY ($3))
		  AND NOT `+returnedKeySQL("g", "$4")+`
		ORDER BY g.device_id`, workspace, user, readers, holds)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// humanStrandedAfterTx is humanStrandedTx, for a plan after its earlier
// steps.
func humanStrandedAfterTx(ctx context.Context, tx pgx.Tx, sim *planSim, tenant, user uuid.UUID) ([]uuid.UUID, error) {
	if sim != nil {
		return sim.stranded(ctx, tx, tenant, user)
	}
	return humanStrandedTx(ctx, tx, tenant, user, nil)
}

// lossTakesTx notes what a planned loss ends, by id: another person's loss
// may name the same key or invitation. tx is scoped to the workspace.
func (s *planSim) lossTakesTx(ctx context.Context, tx pgx.Tx, workspace, user uuid.UUID, email string) error {
	rows, err := tx.Query(ctx, `SELECT id FROM sessions WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL
		UNION SELECT id FROM mcp_connections WHERE tenant_id = $1 AND (service_user_id = $2 OR created_by = $2) AND status IN ('pending', 'active', 'reseal')
		UNION SELECT id FROM api_keys WHERE tenant_id = $1 AND revoked_at IS NULL AND (acts_as = $2 OR created_by = $2
			OR acts_as IN (SELECT service_user_id FROM mcp_connections WHERE tenant_id = $1 AND created_by = $2 AND status IN ('pending', 'active', 'reseal')))
		UNION SELECT id FROM invites WHERE tenant_id = $1 AND (created_by = $2 OR email = $3) AND completed_at IS NULL AND revoked_at IS NULL`,
		workspace, user, email)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	s.end(ids...)
	s.place(workspace, user, simPlace{gone: true})
	return err
}

// demotionTakesTx notes the invitations a planned demotion expires.
func (s *planSim) demotionTakesTx(ctx context.Context, tx pgx.Tx, workspace, user uuid.UUID) error {
	rows, err := tx.Query(ctx, `SELECT id FROM invites WHERE tenant_id = $1 AND created_by = $2 AND completed_at IS NULL AND revoked_at IS NULL`,
		workspace, user)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	s.end(ids...)
	return err
}

// person notes the person an account's plan goes over.
func (s *planSim) person(r *applyRun) {
	p := PlanPerson{Sub: r.sub, User: r.user, Status: r.doc.Status, Personal: "none"}
	if !r.closed {
		p.Personal, p.Teams = "match", len(r.doc.Workspaces)-1
		if r.doc.Workspaces[0].ID != r.personal {
			p.Personal = "mismatch"
		}
	}
	s.people = append(s.people, p)
}

// unproven notes, at the end of an account's plan, what the person made in
// the longest a session from before a time now applied could live after it
// (its SessionTTL starts up to a ticket's life after its sign-in was
// verified), when that time is over 30 days old: Housekeeping deletes a
// session 30 days after its end, and with it what would say that one from
// before the time made them (oldSessionMadeSQL). Those that some session
// still explains end, and are not counted.
func (s *planSim) unproven(ctx context.Context, r *applyRun) error {
	const lives = SessionTTL + PlatformTicketTTL
	const made = ` >= $2 AND clock_timestamp() > $2::timestamptz + interval '30 days'`
	within := func(tenant, at string) string {
		return at + made + ` AND ` + at + ` < $2::timestamptz + $3::interval AND NOT ` + oldSessionMadeSQL(tenant, at)
	}
	var found []credential
	read := func(query string, args ...any) error {
		more, err := credentialsOfTx(ctx, r.tx, query, args...)
		found = append(found, more...)
		return err
	}
	look := func(at time.Time, recovery bool) error {
		if err := read(`SELECT k.tenant_id, k.id, false FROM api_keys k
			WHERE (k.created_by = $1 OR k.acts_as = $1) AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > clock_timestamp())
			  AND NOT EXISTS (SELECT 1 FROM mcp_connections c WHERE c.api_key_id = k.id) AND `+within("k.tenant_id", "k.created_at")+`
			UNION SELECT c.tenant_id, c.id, false FROM mcp_connections c
			WHERE c.created_by = $1 AND c.status IN ('pending', 'active', 'reseal') AND `+within("c.tenant_id", "c.created_at")+`
			UNION SELECT i.tenant_id, i.id, false FROM invites i WHERE i.created_by = $1 AND i.completed_at IS NULL AND i.revoked_at IS NULL
			  AND i.expires_at > clock_timestamp() AND `+within("i.tenant_id", "i.created_at"), r.user, at, lives); err != nil || !recovery {
			return err
		}
		if err := read(`SELECT i.tenant_id, i.user_id, false FROM contract_service_inviters i WHERE i.invited_by = $1
			  AND NOT EXISTS (SELECT 1 FROM contract_kept_services k WHERE k.tenant_id = i.tenant_id AND k.user_id = i.user_id)
			  AND `+within("i.tenant_id", "i.invited_at"), r.user, at, lives); err != nil {
			return err
		}
		for ws := range r.members {
			if err := r.inWorkspace(ctx, ws); err != nil {
				return err
			}
			if err := read(`SELECT k.tenant_id, k.id, false FROM ai_keychain k WHERE k.user_id = $1 AND k.tenant_id = $4 AND k.deleted_at IS NULL
				  AND `+within("k.tenant_id", "k.created_at"), r.user, at, lives, ws); err != nil {
				return err
			}
		}
		return nil
	}
	if r.before != nil {
		if err := look(*r.acct.disabledAt, false); err != nil {
			return err
		}
	}
	if r.recovery != nil && risen(r.acct.credentialsAt, r.acct.appliedCredentialsAt) {
		if err := look(*r.acct.credentialsAt, true); err != nil {
			return err
		}
	}
	left := map[uuid.UUID]bool{}
	for _, c := range r.rest(found) {
		left[c.id] = true
	}
	if len(left) > 0 {
		s.findings = append(s.findings, ApplyAction{Kind: PlanCredentialsUnproven, Sub: r.sub, User: r.user, Count: int64(len(left))})
	}
	return nil
}

// PlanAll is what a first pass at enforce would do, with nothing written,
// in any mode.
func (c *Contract) PlanAll(ctx context.Context) (ApplyPlan, error) {
	var out ApplyPlan
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		st, err := applyStateTx(ctx, tx, false, false)
		if err != nil {
			return err
		}
		out, err = planAllTx(ctx, tx, st)
		return err
	})
	return out, err
}

// PlanAccount is what applying sub's document would do now: its teams that
// are ahead, then the account, with the markers and the settled generation
// as they are.
func (c *Contract) PlanAccount(ctx context.Context, sub uuid.UUID) (ApplyPlan, error) {
	var out ApplyPlan
	err := readOnly(ctx, c, func(tx pgx.Tx) error {
		st, err := applyStateTx(ctx, tx, false, false)
		if err != nil {
			return err
		}
		out = ApplyPlan{Generation: st.generation, Confirmed: st.confirmed}
		if err := planWorkspacesTx(ctx, tx, st, &out, `SELECT DISTINCT (x->>'id')::uuid FROM contract_accounts a
			JOIN contract_state s ON s.generation = a.generation CROSS JOIN LATERAL jsonb_array_elements(a.doc->'workspaces') x
			WHERE a.sub = $1 AND `+applicableDocSQL("a")+` ORDER BY 1`, sub); err != nil {
			return err
		}
		return planPersonTx(ctx, tx, st, &out, sub)
	})
	return out, err
}

// planWorkspacesTx plans the workspaces query lists.
func planWorkspacesTx(ctx context.Context, tx pgx.Tx, st applyState, out *ApplyPlan, query string, args ...any) error {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	for _, id := range ids {
		r, err := applyWorkspaceTx(ctx, tx, st, id)
		if err != nil {
			return err
		}
		out.Actions = append(out.Actions, r.Actions...)
	}
	return nil
}

// planPersonTx plans one person, or says that they have no document of the
// generation.
func planPersonTx(ctx context.Context, tx pgx.Tx, st applyState, out *ApplyPlan, sub uuid.UUID) error {
	st.sim.people, st.sim.findings = nil, nil
	r, err := applyAccountTx(ctx, tx, st, sub)
	if err != nil {
		return err
	}
	out.People = append(out.People, st.sim.people...)
	out.Actions = append(append(out.Actions, r.Actions...), st.sim.findings...)
	if len(st.sim.people) > 0 {
		return nil
	}
	missing := ApplyAction{Kind: PlanPersonMissing, Sub: sub}
	rows, err := tx.Query(ctx, `SELECT user_id FROM platform_identities WHERE sub = $1`, sub)
	if err != nil {
		return err
	}
	held, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err == nil && len(held) == 1 {
		missing.User = held[0]
		out.Actions = append(out.Actions, missing)
	}
	return err
}

// planAllTx is PlanAll in tx: the workspaces, the people, the open holds,
// the orphan service accounts, and then what a person must look at. It
// plans as if every version marker were null, which the switch makes them,
// and a confirmed generation as read, which reading this plan makes it.
func planAllTx(ctx context.Context, tx pgx.Tx, st applyState) (ApplyPlan, error) {
	st.apply, st.anew, st.sim = false, true, newPlanSim()
	if st.confirmed {
		st.read = st.generation
	}
	out := ApplyPlan{Generation: st.generation, Confirmed: st.confirmed}
	if err := planWorkspacesTx(ctx, tx, st, &out, `SELECT workspace_id FROM contract_workspaces ORDER BY workspace_id`); err != nil {
		return out, err
	}
	created := []uuid.UUID{}
	for _, a := range out.Actions {
		if a.Kind == ApplyTeamCreated {
			created = append(created, a.Workspace)
		}
	}
	rows, err := tx.Query(ctx, `SELECT sub FROM platform_identities ORDER BY sub`)
	if err != nil {
		return out, err
	}
	subs, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return out, err
	}
	for _, sub := range subs {
		if err := planPersonTx(ctx, tx, st, &out, sub); err != nil {
			return out, err
		}
	}
	holds, err := planHoldsTx(ctx, tx, st)
	if err != nil {
		return out, err
	}
	orphans, err := planOrphansTx(ctx, tx, st.sim)
	if err != nil {
		return out, err
	}
	found, err := planFindingsTx(ctx, tx, st.sim, created)
	out.Actions = append(append(append(out.Actions, holds...), orphans...), found...)
	return out, err
}

// planHoldsTx says how the pass would leave each open hold that no
// person's return ended.
func planHoldsTx(ctx context.Context, tx pgx.Tx, st applyState) ([]ApplyAction, error) {
	rows, err := tx.Query(ctx, `SELECT `+holdColumns+` FROM contract_holds WHERE closed_at IS NULL ORDER BY opened_at, id`)
	if err != nil {
		return nil, err
	}
	holds, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Hold, error) { return scanHold(row) })
	if err != nil {
		return nil, err
	}
	var out []ApplyAction
	for _, hold := range holds {
		if _, back := st.sim.returned[hold.ID]; back {
			continue
		}
		h := heldAccount{Hold: hold, st: st}
		if h.acct, h.doc, err = accountTx(ctx, tx, st, h.Sub); err != nil {
			return nil, err
		}
		if err := scope(ctx, tx, h.Workspace, uuid.Nil); err != nil {
			return nil, err
		}
		as, err := h.end(ctx, tx)
		if err != nil {
			return nil, err
		}
		user, err := h.person()
		if err != nil {
			return nil, err
		}
		a := ApplyAction{Kind: PlanHoldOpen, Hold: h.ID, Sub: h.Sub, User: user, Workspace: h.Workspace}
		switch as {
		case HoldReturned:
			a.Kind = ApplyHoldReturned
			st.sim.place(h.Workspace, a.User, simPlace{role: h.role(), account: true})
		case HoldGone:
			a.Kind = ApplyHoldGone
		}
		if as != "" {
			items, err := h.savedKeysEndTx(ctx, tx, as)
			if err != nil {
				return nil, err
			}
			a.Lost.Keychain = int64(len(items))
		} else if items, err := h.closedKeysTx(ctx, tx); err != nil {
			return nil, err
		} else if len(items) > 0 {
			went, err := h.savedKeysAction(int64(len(items)))
			if err != nil {
				return nil, err
			}
			out = append(out, *went)
		}
		out = append(out, a)
	}
	return out, nil
}

// planFindingsTx is what is left for a person to look at once the plan went
// over everyone, and the kept service accounts. created are the teams it
// creates.
func planFindingsTx(ctx context.Context, tx pgx.Tx, sim *planSim, created []uuid.UUID) ([]ApplyAction, error) {
	rows, err := tx.Query(ctx, `SELECT w.workspace_id, coalesce(w.status, '') FROM contract_workspaces w
		WHERE w.kind = 'team' AND (w.workspace_id = ANY ($1) OR EXISTS (SELECT 1 FROM tenants t WHERE t.id = w.workspace_id))
		ORDER BY w.workspace_id`, created)
	if err != nil {
		return nil, err
	}
	type team struct {
		id     uuid.UUID
		status string
	}
	teams, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (team, error) {
		var w team
		err := row.Scan(&w.id, &w.status)
		return w, err
	})
	if err != nil {
		return nil, err
	}
	var out []ApplyAction
	for _, w := range teams {
		if err := scope(ctx, tx, w.id, uuid.Nil); err != nil {
			return nil, err
		}
		if w.status != "closed" {
			if owned, err := sim.owned(ctx, tx, w.id, uuid.Nil); err != nil {
				return nil, err
			} else if !owned {
				out = append(out, ApplyAction{Kind: PlanTeamOwnerless, Workspace: w.id})
			}
		}
		members, err := sim.members(ctx, tx, w.id)
		if err != nil {
			return nil, err
		}
		people := map[uuid.UUID]string{}
		for _, m := range members {
			if m.active && m.account && !m.deadline && !m.service && m.role != RoleService {
				people[m.user] = m.role
			}
		}
		rows, err := tx.Query(ctx, `SELECT u.id FROM unnest($1::uuid[]) AS u(id)
			WHERE NOT EXISTS (SELECT 1 FROM platform_identities pi WHERE pi.user_id = u.id) ORDER BY u.id`, slices.Collect(maps.Keys(people)))
		if err != nil {
			return nil, err
		}
		unlinked, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return nil, err
		}
		for _, user := range unlinked {
			out = append(out, ApplyAction{Kind: PlanUnlinkedMember, Workspace: w.id, User: user, Local: people[user]})
		}
	}
	unknown, err := unknownInvitersTx(ctx, tx, sortedIDs(sim.ended))
	if err != nil {
		return nil, err
	}
	for _, s := range unknown {
		out = append(out, ApplyAction{Kind: PlanInviterUnknown, Workspace: s.Workspace, User: s.User, Lost: LossCounts{Keys: s.Keys}})
	}
	rows, err = tx.Query(ctx, `SELECT tenant_id, user_id FROM contract_kept_services ORDER BY tenant_id, user_id`)
	if err != nil {
		return nil, err
	}
	kept, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (ApplyAction, error) {
		a := ApplyAction{Kind: PlanKeptService}
		err := row.Scan(&a.Workspace, &a.User)
		return a, err
	})
	return append(out, kept...), err
}

// UnknownInviter is a standing service account whose inviter Wappie does
// not know.
type UnknownInviter struct {
	Workspace, User uuid.UUID
	// Keys are the live API keys acting as it.
	Keys int64
}

// standingServiceSQL holds for a membership (alias m) that is an active
// standing service account's: no deadline, and no connection's account.
const standingServiceSQL = `(m.role = 'service' AND m.status = 'active' AND m.expires_at IS NULL
	AND NOT EXISTS (SELECT 1 FROM mcp_connections c WHERE c.service_user_id = m.user_id))`

// unknownInvitersTx lists them, in id order; ended are keys not to count.
func unknownInvitersTx(ctx context.Context, tx pgx.Tx, ended []uuid.UUID) ([]UnknownInviter, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM tenants ORDER BY id`)
	if err != nil {
		return nil, err
	}
	workspaces, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, err
	}
	var out []UnknownInviter
	for _, ws := range workspaces {
		if err := scope(ctx, tx, ws, uuid.Nil); err != nil {
			return nil, err
		}
		rows, err := tx.Query(ctx, `SELECT m.user_id, (SELECT count(*) FROM api_keys k WHERE k.tenant_id = $1 AND k.acts_as = m.user_id
				AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > clock_timestamp()) AND k.id <> ALL ($2))
			FROM workspace_memberships m WHERE m.tenant_id = $1 AND `+standingServiceSQL+`
			  AND NOT EXISTS (SELECT 1 FROM contract_service_inviters i WHERE i.tenant_id = m.tenant_id AND i.user_id = m.user_id)
			  AND NOT EXISTS (SELECT 1 FROM contract_kept_services s WHERE s.tenant_id = m.tenant_id AND s.user_id = m.user_id)
			ORDER BY m.user_id`, ws, ended)
		if err != nil {
			return nil, err
		}
		found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (UnknownInviter, error) {
			u := UnknownInviter{Workspace: ws}
			err := row.Scan(&u.User, &u.Keys)
			return u, err
		})
		if err != nil {
			return nil, err
		}
		out = append(out, found...)
	}
	return out, nil
}

// planID is an id as a line prints it.
func planID(id uuid.UUID) string {
	if id == uuid.Nil {
		return "none"
	}
	return id.String()
}

// Line is the action as a dry run prints it, "" for one that no line
// names: every field its kind has, always.
func (a ApplyAction) Line() string {
	sub, user, ws, l := planID(a.Sub), planID(a.User), planID(a.Workspace), a.Lost
	switch a.Kind {
	case ApplyTeamCreated, ApplyTeamRenamed:
		// Another name comes with another wversion.
		return fmt.Sprintf("%s workspace=%s wversion=%d", a.Kind, ws, a.WVersion)
	case ApplyTeamClosed, ApplyTeamReopened, PlanTeamOwnerless:
		return fmt.Sprintf("%s workspace=%s", a.Kind, ws)
	case PlanPersonMissing, ApplyAccountEnabled, ApplyOperatorDisable, ApplyClosingSeen:
		return fmt.Sprintf("%s sub=%s user=%s", a.Kind, sub, user)
	case ApplyClosingEnded:
		return fmt.Sprintf("%s sub=%s user=%s workspace=%s numbers=%d", a.Kind, sub, user, ws, a.Count)
	case ApplyMemberAdded:
		return fmt.Sprintf("%s sub=%s user=%s workspace=%s role=%s", a.Kind, sub, user, ws, a.Platform)
	case ApplyRoleChanged:
		return fmt.Sprintf("%s sub=%s user=%s workspace=%s from=%s to=%s", a.Kind, sub, user, ws, a.Local, a.Platform)
	case ApplyMemberEnabled:
		return fmt.Sprintf("%s sub=%s user=%s workspace=%s", a.Kind, sub, user, ws)
	case ApplyMemberLost:
		return fmt.Sprintf("%s sub=%s user=%s workspace=%s role=%s held=%s stranded=%d sessions=%d keys=%d connections=%d grants=%d "+
			"permissions=%d keychain=%d invites=%d", a.Kind, sub, user, ws, a.Local, cmp.Or(a.Reason, "none"), a.Count, l.Sessions, l.Keys,
			l.Connections, l.Grants, l.Permissions, l.Keychain, l.Invites)
	case ApplyAccountSuspended:
		return fmt.Sprintf("%s sub=%s user=%s sessions=%d keys=%d connections=%d invites=%d", a.Kind, sub, user, l.Sessions, l.Keys,
			l.Connections, l.Invites)
	case ApplySessionsEnded, PlanCredentialsUnproven:
		return fmt.Sprintf("%s sub=%s user=%s count=%d", a.Kind, sub, user, a.Count)
	case ApplyCredentialsStopped:
		return fmt.Sprintf("%s sub=%s user=%s keys=%d connections=%d keychain=%d invites=%d services=%d window=%d", a.Kind, sub, user,
			l.Keys, l.Connections, l.Keychain, l.Invites, a.Services, a.Window)
	case ApplyServiceRemoved, ApplyServiceKept, PlanKeptService:
		return fmt.Sprintf("%s workspace=%s user=%s", a.Kind, ws, user)
	case ApplyHeld:
		if a.Reason == HeldOrphanLastKey {
			return fmt.Sprintf("%s workspace=%s user=%s numbers=%d", HeldOrphanLastKey, ws, user, a.Count)
		}
		return fmt.Sprintf("part_held sub=%s reason=%s workspace=%s", sub, a.Reason, ws)
	case PlanHoldOpen:
		return fmt.Sprintf("%s id=%s workspace=%s user=%s", a.Kind, planID(a.Hold), ws, user)
	case ApplyHoldSavedKeys:
		return fmt.Sprintf("%s id=%s workspace=%s user=%s keychain=%d", a.Kind, planID(a.Hold), ws, user, l.Keychain)
	case ApplyHoldReturned, ApplyHoldGone:
		as := HoldReturned
		if a.Kind == ApplyHoldGone {
			as = HoldGone
		}
		return fmt.Sprintf("hold_ends id=%s workspace=%s user=%s as=%s keychain=%d", planID(a.Hold), ws, user, as, l.Keychain)
	case PlanInviterUnknown:
		return fmt.Sprintf("%s workspace=%s user=%s keys=%d", a.Kind, ws, user, l.Keys)
	case PlanUnlinkedMember:
		return fmt.Sprintf("%s workspace=%s user=%s role=%s", a.Kind, ws, user, a.Local)
	case ApplyOrphanKeysRevoked:
		return fmt.Sprintf("orphan_service workspace=%s keys=%d grants=%d keychain=%d", ws, l.Keys, l.Grants, l.Keychain)
	case ApplyHoldOpened:
		// Its member_lost says it.
		return ""
	}
	return a.Kind
}

// Lines are the plan's lines, in byte order.
func (p ApplyPlan) Lines() []string {
	out := make([]string, 0, len(p.People)+len(p.Actions))
	for _, q := range p.People {
		out = append(out, fmt.Sprintf("person sub=%s user=%s status=%s personal=%s teams=%d", q.Sub, q.User, q.Status, q.Personal, q.Teams))
	}
	for _, a := range p.Actions {
		if line := a.Line(); line != "" {
			out = append(out, line)
		}
	}
	slices.Sort(out)
	return out
}

// Digest names the plan: the SHA-256 of its generation and every line.
func (p ApplyPlan) Digest() [32]byte {
	var b strings.Builder
	b.WriteString("wappie apply plan 1\ngeneration=" + p.generation() + "\n")
	for _, line := range p.Lines() {
		b.WriteString(line + "\n")
	}
	return sha256.Sum256([]byte(b.String()))
}

func (p ApplyPlan) generation() string {
	if p.Generation == nil {
		return "none"
	}
	return p.Generation.String()
}

// Counts are the plan's totals: the people gone over; what would be done;
// what would be held or stays held, a held removal in both; and what a
// person must look at first.
func (p ApplyPlan) Counts() (people, actions, held, findings int) {
	people = len(p.People)
	for _, a := range p.Actions {
		switch {
		case a.Line() == "" || a.Kind == PlanKeptService:
		case slices.Contains(planFindings, a.Kind) || a.Kind == ApplyHeld && a.Reason == HeldOrphanLastKey:
			findings++
			if a.Kind == PlanPersonMissing {
				people++
			}
		case a.Kind == ApplyHeld || a.Kind == PlanHoldOpen:
			held++
		default:
			actions++
			if a.Kind == ApplyMemberLost && a.Reason != "" {
				held++
			}
		}
	}
	return people, actions, held, findings
}

package store_test

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/store"
)

// The dry run (DS62): contract_plan.go. The expected lines are written by
// hand, and then what the first pass does is compared with them too.

// plan is the dry run of everyone.
func (w *applyWorld) plan(t *testing.T) store.ApplyPlan {
	t.Helper()
	p, err := w.c.PlanAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// unlinked is a person with no sub.
func (w *applyWorld) unlinked(t *testing.T) uuid.UUID {
	t.Helper()
	id, personal := uuid.New(), uuid.New()
	inTenantTx(context.Background(), t, w.pool, personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO users (id, tenant_id, email, public_key, role, auth_source) VALUES ($1, $2, $3, $4, 'owner', 'platform')`,
			id, personal, id.String()[:8]+"@example.com", randBytes(t, 32))
		return err
	})
	return id
}

// planned are a plan's lines but the people's.
func planned(p store.ApplyPlan) []string {
	return slices.DeleteFunc(p.Lines(), func(l string) bool { return strings.HasPrefix(l, "person ") })
}

// observing puts the contract back at observe, with no dry run read, and
// all the switch to enforce asks for fresh.
func (w *applyWorld) observing(t *testing.T) {
	t.Helper()
	w.exec(t, `UPDATE contract_state SET mode = 'observe', round_generation = generation, feed_read_at = clock_timestamp(),
		published_through = clock_timestamp(), feed_error = NULL, round_error = NULL, feed_error_at = NULL, round_error_at = NULL, error_at = NULL, error_class = NULL,
		apply_read_generation = NULL, apply_read_at = NULL, apply_read_by = NULL, apply_read_digest = NULL`)
	w.exec(t, `UPDATE contract_accounts SET answer_at = clock_timestamp()`)
}

// firstPass does what the leader's first pass at enforce does, and returns
// it as the lines of a dry run.
func (w *applyWorld) firstPass(t *testing.T) []string {
	t.Helper()
	ctx := context.Background()
	subs, workspaces, err := w.c.PendingApply(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	var did store.ApplyResult
	for _, id := range workspaces {
		r, err := w.c.ApplyWorkspace(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		did.Absorb(r)
	}
	for _, sub := range subs {
		r, err := w.applyErr(ctx, applyPerson{sub: sub})
		if err != nil {
			t.Fatal(err)
		}
		did.Absorb(r)
	}
	holds, err := w.c.RecheckHolds(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range holds.Ended {
		kind := store.ApplyHoldGone
		if e.Hold.ClosedAs == store.HoldReturned {
			kind = store.ApplyHoldReturned
		}
		did.Actions = append(did.Actions, store.ApplyAction{Kind: kind, Hold: e.Hold.ID, Workspace: e.Hold.Workspace, User: *e.Hold.User,
			Lost: store.LossCounts{Keychain: e.SavedKeys}})
	}
	did.Actions = append(did.Actions, holds.Emptied...)
	orphans, err := w.c.SweepOrphanServices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	did.Absorb(orphans)
	var lines []string
	for _, a := range did.Actions {
		if line := a.Line(); line != "" {
			lines = append(lines, line)
		}
	}
	slices.Sort(lines)
	return lines
}

// onlyLooks are the lines that say what a person must look at, or what
// stays: no pass reports them.
var onlyLooks = []string{store.PlanPersonMissing, store.PlanTeamOwnerless, store.PlanCredentialsUnproven, store.PlanInviterUnknown,
	store.PlanUnlinkedMember, store.PlanHoldOpen, store.PlanKeptService}

// planCase is one state and the lines its dry run has, but the people's.
type planCase struct {
	name    string
	arrange func(t *testing.T, w *applyWorld) []string
}

func planCases() []planCase {
	line := fmt.Sprintf
	return []planCase{
		{"nothing to do", func(t *testing.T, w *applyWorld) []string {
			owner := w.person(t)
			w.put(t, owner, docSpec{teams: []docTeam{{id: w.team(t, "Vendas", applyMember{owner.user, "owner", ""}), role: "owner"}}})
			return nil
		}},
		{"the teams themselves", func(t *testing.T, w *applyWorld) []string {
			owner := w.person(t)
			member := applyMember{owner.user, "owner", ""}
			renamed, closed, reopened, made := w.team(t, "Vendas", member), w.team(t, "Suporte", member), w.team(t, "Piloto", member), uuid.New()
			w.put(t, owner, docSpec{teams: []docTeam{{id: renamed, role: "owner"}, {id: closed, role: "owner"}, {id: reopened, role: "owner", status: "closed"}}})
			w.apply(t, owner)
			w.put(t, owner, docSpec{teams: []docTeam{{id: renamed, role: "owner", wversion: 2, name: strp("Vendas Sul")},
				{id: closed, role: "owner", wversion: 2, status: "closed"}, {id: reopened, role: "owner", wversion: 2},
				{id: made, role: "owner", name: strp("Nova")}}})
			return []string{
				line("team_renamed workspace=%s wversion=2", renamed), line("team_closed workspace=%s", closed),
				line("team_reopened workspace=%s", reopened), line("team_created workspace=%s wversion=1", made),
				line("member_added sub=%s user=%s workspace=%s role=owner", owner.sub, owner.user, made),
			}
		}},
		{"a place added, one enabled and a demotion", func(t *testing.T, w *applyWorld) []string {
			owner, p := w.person(t), w.person(t)
			o := applyMember{owner.user, "owner", ""}
			add, enable, demote := w.team(t, "Vendas", o), w.team(t, "Suporte", o, applyMember{p.user, "member", "disabled"}),
				w.team(t, "Piloto", o, applyMember{p.user, "admin", ""})
			w.put(t, owner, docSpec{teams: []docTeam{{id: add, role: "owner"}, {id: enable, role: "owner"}, {id: demote, role: "owner"}}})
			w.put(t, p, docSpec{teams: []docTeam{{id: add, role: "admin"}, {id: enable, role: "member"}, {id: demote, role: "member"}}})
			return []string{
				line("member_added sub=%s user=%s workspace=%s role=admin", p.sub, p.user, add),
				line("member_enabled sub=%s user=%s workspace=%s", p.sub, p.user, enable),
				line("role_changed sub=%s user=%s workspace=%s from=admin to=member", p.sub, p.user, demote),
			}
		}},
		{"a demotion, and the loss of whom they had invited", func(t *testing.T, w *applyWorld) []string {
			owner, a, b := w.person(t), w.person(t), w.person(t)
			if a.sub.String() > b.sub.String() {
				a, b = b, a
			}
			team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{a.user, "admin", ""}, applyMember{b.user, "member", ""})
			id := w.invite(t, team, a.user, w.at(t, "-1 minute"))
			w.exec(t, `UPDATE invites SET email = $2 WHERE id = $1`, id, b.user.String()[:8]+"@example.com")
			w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
			w.put(t, a, docSpec{teams: []docTeam{{id: team, role: "member"}}})
			w.put(t, b, docSpec{})
			return []string{
				line("role_changed sub=%s user=%s workspace=%s from=admin to=member", a.sub, a.user, team),
				line("member_lost sub=%s user=%s workspace=%s role=member held=none stranded=0 sessions=0 keys=0 connections=0 grants=0 "+
					"permissions=0 keychain=0 invites=0", b.sub, b.user, team),
			}
		}},
		{"two removed, each the other's only backup", func(t *testing.T, w *applyWorld) []string {
			owner, a, b := w.person(t), w.person(t), w.person(t)
			if a.sub.String() > b.sub.String() {
				a, b = b, a
			}
			team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{a.user, "member", ""}, applyMember{b.user, "member", ""})
			device := w.number(t, team)
			for _, p := range []applyPerson{a, b} {
				w.reads(t, team, device, p.user)
				w.session(t, p.user, team, w.at(t, "-1 hour"), uuid.Nil)
				w.put(t, p, docSpec{})
			}
			w.key(t, team, b.user, uuid.Nil, w.at(t, "-1 hour"))
			w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
			// The higher sub was gone over longer ago: before the switch
			// forgets that, a pass would take it first.
			w.exec(t, `UPDATE contract_accounts SET apply_last_at = clock_timestamp() - CASE WHEN sub = $1 THEN interval '2 hours' ELSE interval '1 hour' END`, b.sub)
			return []string{
				line("member_lost sub=%s user=%s workspace=%s role=member held=none stranded=0 sessions=1 keys=0 connections=0 grants=1 "+
					"permissions=1 keychain=0 invites=0", a.sub, a.user, team),
				line("member_lost sub=%s user=%s workspace=%s role=member held=strands stranded=1 sessions=1 keys=1 connections=0 grants=1 "+
					"permissions=1 keychain=0 invites=0", b.sub, b.user, team),
			}
		}},
		{"the only owner removed", func(t *testing.T, w *applyWorld) []string {
			owner, p := w.person(t), w.person(t)
			team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
			w.put(t, p, docSpec{teams: []docTeam{{id: team, role: "member"}}})
			w.put(t, owner, docSpec{})
			return []string{
				line("member_lost sub=%s user=%s workspace=%s role=owner held=last_owner stranded=0 sessions=0 keys=0 connections=0 grants=0 "+
					"permissions=0 keychain=0 invites=0", owner.sub, owner.user, team),
				line("team_ownerless workspace=%s", team),
			}
		}},
		{"an owner enabled before the other one goes", func(t *testing.T, w *applyWorld) []string {
			a, b := w.person(t), w.person(t)
			if a.sub.String() > b.sub.String() {
				a, b = b, a
			}
			team := w.team(t, "Vendas", applyMember{a.user, "owner", ""}, applyMember{b.user, "owner", ""})
			device := w.number(t, team)
			w.reads(t, team, device, a.user)
			w.reads(t, team, device, b.user)
			in, at := []docTeam{{id: team, role: "owner"}}, w.at(t, "-1 minute")
			w.put(t, a, docSpec{status: "disabled", disabled: &at, teams: in})
			w.apply(t, a)
			w.put(t, a, docSpec{disabled: &at, teams: in})
			w.put(t, b, docSpec{})
			return []string{
				line("account_enabled sub=%s user=%s", a.sub, a.user),
				line("member_lost sub=%s user=%s workspace=%s role=owner held=none stranded=0 sessions=0 keys=0 connections=0 grants=1 "+
					"permissions=1 keychain=0 invites=0", b.sub, b.user, team),
			}
		}},
		{"a returned hold's key, another reader's loss and an orphan", func(t *testing.T, w *applyWorld) []string {
			owner, a, b := w.person(t), w.person(t), w.person(t)
			if a.sub.String() > b.sub.String() {
				a, b = b, a
			}
			o := applyMember{owner.user, "owner", ""}
			team := w.team(t, "Vendas", o, applyMember{a.user, "member", ""}, applyMember{b.user, "member", ""})
			w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
			lost, orphaned := w.number(t, team), w.number(t, team)
			svc := w.service(t, team, owner.user, w.at(t, "-1 hour"))
			w.reads(t, team, lost, a.user)
			w.reads(t, team, orphaned, a.user)
			w.reads(t, team, lost, b.user)
			w.reads(t, team, orphaned, svc)
			w.put(t, a, docSpec{})
			w.settle(t, "unconfirmed")
			w.apply(t, a)
			w.settle(t, "")
			holds, err := w.c.Holds(context.Background(), true)
			if err != nil || len(holds) != 1 {
				t.Fatalf("the holds: %+v %v", holds, err)
			}
			w.in(t, team, func(tx pgx.Tx) error {
				_, err := tx.Exec(context.Background(), `DELETE FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, team, svc)
				return err
			})
			// Only the key a's return brings back covers both.
			w.put(t, a, docSpec{teams: []docTeam{{id: team, role: "member"}}})
			w.put(t, b, docSpec{})
			return []string{
				line("member_added sub=%s user=%s workspace=%s role=member", a.sub, a.user, team),
				line("hold_ends id=%s workspace=%s user=%s as=returned keychain=0", holds[0].ID, team, a.user),
				line("member_lost sub=%s user=%s workspace=%s role=member held=none stranded=0 sessions=0 keys=0 connections=0 grants=1 "+
					"permissions=1 keychain=0 invites=0", b.sub, b.user, team),
				line("orphan_service workspace=%s keys=0 grants=1 keychain=0", team),
			}
		}},
		{"a suspension", func(t *testing.T, w *applyWorld) []string {
			p := w.person(t)
			at := w.at(t, "-1 minute")
			w.session(t, p.user, p.personal, w.at(t, "-1 hour"), uuid.Nil)
			w.key(t, p.personal, p.user, uuid.Nil, w.at(t, "-1 hour"))
			w.invite(t, p.personal, p.user, w.at(t, "-1 hour"))
			w.put(t, p, docSpec{status: "disabled", disabled: &at})
			return []string{line("account_suspended sub=%s user=%s sessions=1 keys=1 connections=0 invites=1", p.sub, p.user)}
		}},
		{"an enable, one with no proof and an operator's disable", func(t *testing.T, w *applyWorld) []string {
			proven, unproven, operator := w.person(t), w.person(t), w.person(t)
			at := w.at(t, "-1 minute")
			for _, p := range []applyPerson{proven, unproven} {
				w.put(t, p, docSpec{status: "disabled", disabled: &at})
				w.apply(t, p)
			}
			w.disable(t, operator)
			w.put(t, proven, docSpec{disabled: &at})
			w.put(t, unproven, docSpec{})
			w.put(t, operator, docSpec{})
			return []string{
				line("account_enabled sub=%s user=%s", proven.sub, proven.user),
				line("part_held sub=%s reason=enable_unproven workspace=none", unproven.sub),
				line("operator_disable sub=%s user=%s", operator.sub, operator.user),
			}
		}},
		{"a recovery, and a key an old session made after it", func(t *testing.T, w *applyWorld) []string {
			p, other := w.person(t), w.person(t)
			team := w.team(t, "Vendas", applyMember{p.user, "owner", ""}, applyMember{other.user, "admin", ""})
			before, at, after := w.at(t, "-2 hours"), w.at(t, "-1 hour"), w.at(t, "-1 minute")
			w.session(t, p.user, team, before, uuid.Nil)
			w.key(t, team, p.user, uuid.Nil, before)
			w.key(t, team, p.user, uuid.Nil, after)
			svc := w.service(t, team, p.user, before)
			w.key(t, team, other.user, svc, before)
			alone := w.service(t, team, p.user, before)
			w.reads(t, team, w.number(t, team), alone)
			w.put(t, other, docSpec{teams: []docTeam{{id: team, role: "admin"}}})
			w.put(t, p, docSpec{sessions: &at, creds: &at, teams: []docTeam{{id: team, role: "owner"}}})
			return []string{
				line("sessions_ended sub=%s user=%s count=1", p.sub, p.user),
				line("credentials_stopped sub=%s user=%s keys=3 connections=0 keychain=0 invites=0 services=2 window=1", p.sub, p.user),
				line("service_removed workspace=%s user=%s", team, svc),
				line("service_kept workspace=%s user=%s", team, alone),
			}
		}},
		{"a closing", func(t *testing.T, w *applyWorld) []string {
			owner, p := w.person(t), w.person(t)
			team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "admin", ""})
			at := w.at(t, "-1 minute")
			w.session(t, p.user, p.personal, w.at(t, "-1 hour"), uuid.Nil)
			w.session(t, p.user, team, w.at(t, "-1 hour"), uuid.Nil)
			w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
			w.put(t, p, docSpec{status: "closed", disabled: &at})
			// The account's end comes first, so the team's loss finds no
			// session.
			return []string{
				line("account_suspended sub=%s user=%s sessions=2 keys=0 connections=0 invites=0", p.sub, p.user),
				line("closing_seen sub=%s user=%s", p.sub, p.user),
				line("member_lost sub=%s user=%s workspace=%s role=admin held=none stranded=0 sessions=0 keys=0 connections=0 grants=0 "+
					"permissions=0 keychain=0 invites=0", p.sub, p.user, team),
			}
		}},
		{"holds: one returned, one gone, one that stays", func(t *testing.T, w *applyWorld) []string {
			owner := w.person(t)
			team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
			w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
			back, gone, stays := w.person(t), w.person(t), w.person(t)
			for _, p := range []applyPerson{back, gone, stays} {
				w.join(t, team, applyMember{p.user, "member", ""})
				if p != gone {
					w.reads(t, team, w.number(t, team), p.user)
				}
				w.keychain(t, team, p.user, w.at(t, "-1 hour"))
				w.put(t, p, docSpec{})
			}
			w.settle(t, "unconfirmed")
			for _, p := range []applyPerson{back, gone, stays} {
				w.apply(t, p)
			}
			w.settle(t, "")
			w.put(t, back, docSpec{teams: []docTeam{{id: team, role: "admin"}}})
			holds, err := w.c.Holds(context.Background(), true)
			if err != nil || len(holds) != 3 {
				t.Fatalf("the holds: %+v %v", holds, err)
			}
			ids := map[uuid.UUID]uuid.UUID{}
			for _, h := range holds {
				ids[h.Sub] = h.ID
			}
			return []string{
				line("member_added sub=%s user=%s workspace=%s role=admin", back.sub, back.user, team),
				line("hold_ends id=%s workspace=%s user=%s as=returned keychain=0", ids[back.sub], team, back.user),
				line("hold_ends id=%s workspace=%s user=%s as=gone keychain=1", ids[gone.sub], team, gone.user),
				line("hold_open id=%s workspace=%s user=%s", ids[stays.sub], team, stays.user),
			}
		}},
		{"closings: a removal held by it, and one held before", func(t *testing.T, w *applyWorld) []string {
			owner := w.person(t)
			team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
			w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
			now, before := w.person(t), w.person(t)
			for _, p := range []applyPerson{now, before} {
				w.join(t, team, applyMember{p.user, "member", ""})
				w.reads(t, team, w.number(t, team), p.user)
				w.keychain(t, team, p.user, w.at(t, "-1 hour"))
			}
			w.put(t, before, docSpec{})
			w.apply(t, before)
			holds, err := w.c.Holds(context.Background(), true)
			if err != nil || len(holds) != 1 || holds[0].SavedKeys != 1 {
				t.Fatalf("the holds: %+v %v", holds, err)
			}
			at := w.at(t, "-1 minute")
			var want []string
			for _, p := range []applyPerson{now, before} {
				w.put(t, p, docSpec{status: "closed", disabled: &at})
				want = append(want, line("account_suspended sub=%s user=%s sessions=0 keys=0 connections=0 invites=0", p.sub, p.user),
					line("closing_seen sub=%s user=%s", p.sub, p.user))
			}
			return append(want,
				line("member_lost sub=%s user=%s workspace=%s role=member held=strands stranded=1 sessions=0 keys=0 connections=0 grants=1 "+
					"permissions=1 keychain=1 invites=0", now.sub, now.user, team),
				line("hold_saved_keys id=%s workspace=%s user=%s keychain=1", holds[0].ID, team, before.user),
				line("hold_open id=%s workspace=%s user=%s", holds[0].ID, team, before.user))
		}},
		{"service accounts with no membership", func(t *testing.T, w *applyWorld) []string {
			p := w.person(t)
			team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
			w.put(t, p, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
			at := w.at(t, "-1 hour")
			svc, shared, alone := w.service(t, team, p.user, at), w.number(t, team), w.number(t, team)
			w.key(t, team, p.user, svc, at)
			w.reads(t, team, shared, svc)
			w.reads(t, team, shared, p.user)
			w.reads(t, team, alone, svc)
			w.in(t, team, func(tx pgx.Tx) error {
				_, err := tx.Exec(context.Background(), `DELETE FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, team, svc)
				return err
			})
			return []string{
				line("orphan_service workspace=%s keys=1 grants=1 keychain=0", team),
				line("orphan_last_key workspace=%s user=%s numbers=1", team, svc),
			}
		}},
		{"another personal workspace", func(t *testing.T, w *applyWorld) []string {
			p := w.person(t)
			other := uuid.New()
			w.put(t, p, docSpec{personal: &other})
			return []string{line("part_held sub=%s reason=personal_mismatch workspace=%s", p.sub, other)}
		}},
	}
}

// TestPlanEqualsTheRun: in each state the dry run has the lines written
// here, and the first pass after the switch does those and nothing else.
func TestPlanEqualsTheRun(t *testing.T) {
	for _, c := range planCases() {
		t.Run(c.name, func(t *testing.T) {
			w := newApplyWorld(t)
			want := c.arrange(t, w)
			slices.Sort(want)
			w.observing(t)
			plan := w.plan(t)
			if got := planned(plan); !slices.Equal(got, want) {
				t.Fatalf("the dry run:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			if _, err := w.c.SwitchToEnforce(context.Background(), plan.Digest(), "ana"); err != nil {
				t.Fatal(err)
			}
			want = slices.DeleteFunc(want, func(l string) bool { return slices.Contains(onlyLooks, strings.Fields(l)[0]) })
			if got := w.firstPass(t); !slices.Equal(got, want) {
				t.Fatalf("the first pass:\n%s\nthe dry run:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
	// Not confirmed, it holds every removal and gives nothing back.
	w := newHeldWorld(t)
	w.lists(t, w.p, "")
	w.settle(t, "unconfirmed")
	want := []string{fmt.Sprintf("member_lost sub=%s user=%s workspace=%s role=member held=strands,unsettled stranded=1 sessions=0 keys=0 "+
		"connections=0 grants=1 permissions=1 keychain=0 invites=0", w.p.sub, w.p.user, w.team)}
	if got := planned(w.plan(t)); !slices.Equal(got, want) {
		t.Fatalf("not confirmed, the dry run: %v, want %v", got, want)
	}
	if got := w.firstPass(t); !slices.Equal(got, want) {
		t.Fatalf("not confirmed, the pass: %v, want %v", got, want)
	}
}

// TestPlanWritesNothing: no dry run changes a row, in any mode.
func TestPlanWritesNothing(t *testing.T) {
	for _, c := range planCases() {
		t.Run(c.name, func(t *testing.T) {
			w := newApplyWorld(t)
			c.arrange(t, w)
			for _, mode := range []string{"enforce", "observe", "off"} {
				w.exec(t, `UPDATE contract_state SET mode = $1, events_paused_at = CASE WHEN $1 = 'off' THEN clock_timestamp() END`, mode)
				sum := w.checksum(t)
				w.plan(t)
				for sub := range w.last {
					if _, err := w.c.PlanAccount(context.Background(), sub); err != nil {
						t.Fatal(err)
					}
				}
				if w.checksum(t) != sum {
					t.Fatalf("at %s a dry run wrote", mode)
				}
			}
		})
	}
}

// TestPlanNamesUnlinkedAndUnknown: a member with no sub, a service account
// with no known inviter, and things whose maker's sessions are deleted are
// findings.
func TestPlanNamesUnlinkedAndUnknown(t *testing.T) {
	w := newApplyWorld(t)
	owner, unlinked := w.person(t), w.unlinked(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{unlinked, "admin", ""})
	svc := w.service(t, team, owner.user, w.at(t, "-1 hour"))
	w.key(t, team, owner.user, svc, w.at(t, "-1 hour"))
	w.exec(t, `DELETE FROM contract_service_inviters`)
	// Made two days after a recovery of 40 days ago: nothing says any more
	// whether a session of before made it. One made since is no question.
	at := w.at(t, "-40 days")
	w.key(t, team, owner.user, uuid.Nil, w.at(t, "-38 days"))
	w.key(t, team, owner.user, uuid.Nil, w.at(t, "-1 hour"))
	w.put(t, owner, docSpec{creds: &at, teams: []docTeam{{id: team, role: "owner"}}})
	w.observing(t)
	plan := w.plan(t)
	want := []string{
		fmt.Sprintf("credentials_unproven sub=%s user=%s count=1", owner.sub, owner.user),
		fmt.Sprintf("service_inviter_unknown workspace=%s user=%s keys=1", team, svc),
		fmt.Sprintf("unlinked_member workspace=%s user=%s role=admin", team, unlinked),
	}
	if got := planned(plan); !slices.Equal(got, want) {
		t.Fatalf("the dry run: %v\nwant %v", got, want)
	}
	if people, actions, held, findings := plan.Counts(); people != 1 || actions != 0 || held != 0 || findings != 3 {
		t.Fatalf("%d people, %d actions, %d held, %d findings", people, actions, held, findings)
	}
}

// TestPeopleReadsLittleBelowEnforce: status reads People in every mode, and
// below enforce it uses, and pays for, the suspended accounts alone.
func TestPeopleReadsLittleBelowEnforce(t *testing.T) {
	ctx := context.Background()
	w := newApplyWorld(t)
	member, away, unlinked := w.person(t), w.person(t), w.unlinked(t)
	team := w.team(t, "Vendas", applyMember{member.user, "member", ""}, applyMember{unlinked, "member", ""})
	w.put(t, member, docSpec{teams: []docTeam{{id: team, role: "member"}}})
	past := w.at(t, "-1 hour")
	svc := w.service(t, team, member.user, past)
	orphan := w.service(t, team, member.user, past)
	w.key(t, team, member.user, orphan, past)
	w.reads(t, team, w.number(t, team), orphan)
	w.in(t, team, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM workspace_memberships WHERE user_id = $1`, orphan)
		return err
	})
	w.exec(t, `DELETE FROM contract_service_inviters WHERE user_id = $1`, svc)
	w.put(t, away, docSpec{status: "disabled", disabled: &past})
	w.apply(t, away)
	at, err := w.c.People(ctx)
	if err != nil || at.Suspended != 1 || !slices.Equal(at.Ownerless, []uuid.UUID{team}) || !slices.Equal(at.Unlinked, []uuid.UUID{unlinked}) ||
		at.UnknownInviters != 1 || len(at.OrphanKeys) != 1 {
		t.Fatalf("at enforce: %+v %v", at, err)
	}
	for _, mode := range []string{`mode = 'observe'`, `mode = 'off', events_paused_at = clock_timestamp()`} {
		w.exec(t, `UPDATE contract_state SET `+mode)
		got, err := w.c.People(ctx)
		if err != nil || !reflect.DeepEqual(got, store.ContractPeople{Suspended: 1}) {
			t.Fatalf("%s: %+v %v", mode, got, err)
		}
	}
}

// TestInviterSaidAfterARecovery: once an operator says who invited a
// service account, that person's recovery stops it, also when it was
// applied before, and ends nothing made since.
func TestInviterSaidAfterARecovery(t *testing.T) {
	for _, applied := range []bool{true, false} {
		t.Run(fmt.Sprintf("applied %v", applied), func(t *testing.T) {
			w := newApplyWorld(t)
			ctx := context.Background()
			owner, p := w.person(t), w.person(t)
			team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "admin", ""})
			svc := w.service(t, team, p.user, w.at(t, "-3 hours"))
			key := w.key(t, team, owner.user, svc, w.at(t, "-3 hours"))
			w.exec(t, `DELETE FROM contract_service_inviters`)
			at := w.at(t, "-1 hour")
			w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
			w.put(t, p, docSpec{sessions: &at, creds: &at, teams: []docTeam{{id: team, role: "admin"}}})
			if applied {
				w.firstPass(t)
			}
			since := w.key(t, team, p.user, uuid.Nil, w.at(t, "-1 minute"))
			// The operator's own: nothing to look at again.
			if err := w.c.SetServiceInviter(ctx, team, svc, nil, "ana"); err != nil {
				t.Fatal(err)
			}
			if subs, _, err := w.c.PendingApply(ctx, 10); err != nil || slices.Contains(subs, p.sub) == applied {
				t.Fatalf("pending %v %v", subs, err)
			}
			if err := w.c.SetServiceInviter(ctx, team, svc, &p.sub, "ana"); err != nil {
				t.Fatal(err)
			}
			removed := fmt.Sprintf("service_removed workspace=%s user=%s", team, svc)
			if plan := planned(w.plan(t)); !slices.Contains(plan, removed) {
				t.Fatalf("the dry run: %v", plan)
			}
			if did := w.firstPass(t); !slices.Contains(did, removed) {
				t.Fatalf("the pass: %v", did)
			}
			if role, _ := w.membership(t, team, svc); role != "" || !w.revoked(t, "api_keys", key) || w.revoked(t, "api_keys", since) {
				t.Fatalf("the service account is %q, its key ended %t, one made since %t", role, w.revoked(t, "api_keys", key), w.revoked(t, "api_keys", since))
			}
			if did := w.firstPass(t); len(did) != 0 {
				t.Fatalf("a second pass: %v", did)
			}
		})
	}
}

// TestPlanSimulatesEarlierLosses: what an earlier step of the plan takes,
// a later one does not count on, nor count again.
func TestPlanSimulatesEarlierLosses(t *testing.T) {
	w := newApplyWorld(t)
	a, b := w.person(t), w.person(t)
	if a.sub.String() > b.sub.String() {
		a, b = b, a
	}
	// a is suspended before b leaves: b is then the last owner and reader.
	team := w.team(t, "Vendas", applyMember{a.user, "owner", ""}, applyMember{b.user, "owner", ""})
	device := w.number(t, team)
	w.reads(t, team, device, a.user)
	w.reads(t, team, device, b.user)
	at := w.at(t, "-1 minute")
	w.put(t, a, docSpec{status: "disabled", disabled: &at, teams: []docTeam{{id: team, role: "owner"}}})
	w.put(t, b, docSpec{})
	want := []string{
		fmt.Sprintf("account_suspended sub=%s user=%s sessions=0 keys=0 connections=0 invites=0", a.sub, a.user),
		fmt.Sprintf("member_lost sub=%s user=%s workspace=%s role=owner held=last_owner,strands stranded=1 sessions=0 keys=0 connections=0 "+
			"grants=1 permissions=1 keychain=0 invites=0", b.sub, b.user, team),
		fmt.Sprintf("team_ownerless workspace=%s", team),
	}
	plan := w.plan(t)
	if got := planned(plan); !slices.Equal(got, want) {
		t.Fatalf("the dry run: %v\nwant %v", got, want)
	}
	if people, actions, held, findings := plan.Counts(); people != 2 || actions != 2 || held != 1 || findings != 1 {
		t.Fatalf("%d people, %d actions, %d held, %d findings", people, actions, held, findings)
	}
}

// TestPlanIgnoresTheMarkers: what a person changed at observe after the
// documents were applied is in the dry run of everyone, and not in the plan
// of one person, whose markers say applied.
func TestPlanIgnoresTheMarkers(t *testing.T) {
	w := newApplyWorld(t)
	owner := w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner", name: strp("Vendas")}}})
	w.apply(t, owner)
	w.exec(t, `UPDATE tenants SET name = 'Outro' WHERE id = $1`, team)
	w.in(t, team, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE workspace_memberships SET role = 'admin' WHERE tenant_id = $1`, team)
		return err
	})
	role := fmt.Sprintf("role_changed sub=%s user=%s workspace=%s from=admin to=owner", owner.sub, owner.user, team)
	want := []string{role, fmt.Sprintf("team_renamed workspace=%s wversion=1", team)}
	if got := planned(w.plan(t)); !slices.Equal(got, want) {
		t.Fatalf("the dry run: %v\nwant %v", got, want)
	}
	one, err := w.c.PlanAccount(context.Background(), owner.sub)
	if err != nil || slices.ContainsFunc(one.Actions, func(a store.ApplyAction) bool { return a.Kind == store.ApplyTeamRenamed }) {
		t.Fatalf("the plan of one person: %v %v", one.Lines(), err)
	}
}

// TestPlanListsAMissingPerson: a person with no document, one of another
// generation, or one stored before 0057 with no personal workspace is a
// finding, and nothing of theirs changes.
func TestPlanListsAMissingPerson(t *testing.T) {
	w := newApplyWorld(t)
	here, none, other, old := w.person(t), w.person(t), w.person(t), w.person(t)
	for _, p := range []applyPerson{here, other, old} {
		w.put(t, p, docSpec{})
	}
	w.exec(t, `UPDATE contract_accounts SET generation = gen_random_uuid() WHERE sub = $1`, other.sub)
	w.exec(t, `UPDATE contract_accounts SET doc = jsonb_set(doc, '{workspaces}', '[]') WHERE sub = $1`, old.sub)
	plan := w.plan(t)
	want := []string{fmt.Sprintf("person sub=%s user=%s status=active personal=match teams=0", here.sub, here.user)}
	for _, p := range []applyPerson{none, other, old} {
		want = append(want, fmt.Sprintf("person_missing sub=%s user=%s", p.sub, p.user))
	}
	slices.Sort(want)
	if got := plan.Lines(); !slices.Equal(got, want) {
		t.Fatalf("the dry run: %v\nwant %v", got, want)
	}
	if people, actions, held, findings := plan.Counts(); people != 4 || actions != 0 || held != 0 || findings != 3 {
		t.Fatalf("%d people, %d actions, %d held, %d findings", people, actions, held, findings)
	}
}

// TestPlanDigestCoversEveryLine: the generation and every line are in the
// digest, a hold's and an operator's disable included, and so is each
// field of a line.
func TestPlanDigestCoversEveryLine(t *testing.T) {
	w := newHeldWorld(t)
	seen := map[[32]byte]string{w.plan(t).Digest(): "the first"}
	for _, step := range []struct {
		name string
		do   func()
	}{
		{"a removal", func() { w.lists(t, w.p, "") }},
		{"a session of theirs", func() { w.session(t, w.p.user, w.team, w.at(t, "-1 hour"), uuid.Nil) }},
		{"the removal done, and held", func() { w.apply(t, w.p) }},
		{"an operator's disable", func() { w.disable(t, w.owner) }},
		{"a person", func() { w.person(t) }},
		{"another generation", func() {
			w.gen = uuid.New()
			w.exec(t, `UPDATE contract_state SET generation = $1`, w.gen)
			w.exec(t, `UPDATE contract_accounts SET generation = $1`, w.gen)
		}},
	} {
		step.do()
		d := w.plan(t).Digest()
		if before, same := seen[d]; same {
			t.Errorf("%s: the digest is still that of %s", step.name, before)
		}
		seen[d] = step.name
	}
	// Each line alone, whatever it says.
	for _, c := range planCases() {
		w := newApplyWorld(t)
		c.arrange(t, w)
		whole := w.plan(t)
		for i, a := range whole.Actions {
			less := whole
			less.Actions = slices.Delete(slices.Clone(whole.Actions), i, i+1)
			if (a.Line() == "") != (less.Digest() == whole.Digest()) {
				t.Errorf("%s: the digest is the same without %q", c.name, a.Line())
			}
		}
		less := whole
		less.People = nil
		if less.Digest() == whole.Digest() {
			t.Errorf("%s: the digest is the same without its people", c.name)
		}
	}
}

// TestPlanDigestCoversATeamsName: a team renamed, or created, to another
// name than when the dry run was read is another plan, which no line says by
// the name.
func TestPlanDigestCoversATeamsName(t *testing.T) {
	w := newApplyWorld(t)
	owner := w.person(t)
	member := applyMember{owner.user, "owner", ""}
	for name, team := range map[string]uuid.UUID{"renamed": w.team(t, "Vendas", member), "created": uuid.New()} {
		named := func(wversion int64, name string) [32]byte {
			w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner", wversion: wversion, name: strp(name)}}})
			return w.plan(t).Digest()
		}
		if named(1, "Norte") == named(2, "Sul") {
			t.Errorf("%s: the digest is the same with another name", name)
		}
	}
}

// TestPlanUnderAMove: while a number moves out of a team, the plan says that
// the team's part waits and all that comes after the move.
func TestPlanUnderAMove(t *testing.T) {
	w := newHeldWorld(t)
	ctx := context.Background()
	q := w.person(t)
	w.join(t, w.team, applyMember{q.user, "admin", ""})
	w.lists(t, q, "member")
	w.lists(t, w.p, "")
	free := w.plan(t)
	release, err := store.NewDevices(w.pool).HoldMove(ctx, w.team, w.device)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	want := append(planned(free), fmt.Sprintf("part_held sub=%s reason=workspace_moving workspace=%s", w.p.sub, w.team),
		fmt.Sprintf("part_held sub=%s reason=workspace_moving workspace=%s", q.sub, w.team))
	slices.Sort(want)
	if got := planned(w.plan(t)); !slices.Equal(got, want) || len(want) != 4 {
		t.Fatalf("under the move:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	one, err := w.c.PlanAccount(ctx, w.p.sub)
	if _, actions, held, _ := one.Counts(); err != nil || actions != 1 || held != 2 {
		t.Fatalf("the plan of one person: %v %v", one.Lines(), err)
	}
	release()
	if w.plan(t).Digest() != free.Digest() {
		t.Fatal("after the move the plan is another")
	}
}

// TestPlanDigestIsStable: the same rows, whatever their order in the
// tables, give the same digest, and at enforce as at observe.
func TestPlanDigestIsStable(t *testing.T) {
	for _, c := range planCases() {
		w := newApplyWorld(t)
		c.arrange(t, w)
		first := w.plan(t)
		// Rewritten in another order, with nothing a line says changed.
		w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
		w.exec(t, `UPDATE contract_workspaces SET applied_wversion = NULL`)
		w.exec(t, `UPDATE contract_accounts SET apply_last_at = clock_timestamp()`)
		w.exec(t, `UPDATE platform_identities SET email = email WHERE sub IN (SELECT sub FROM platform_identities ORDER BY sub LIMIT 1)`)
		if second := w.plan(t); second.Digest() != first.Digest() {
			t.Errorf("%s: another digest:\n%s\nafter\n%s", c.name, strings.Join(second.Lines(), "\n"), strings.Join(first.Lines(), "\n"))
		}
	}
}

// TestPlanPrintsNoPersonalData: no line has an address, a name, a label or
// a number.
func TestPlanPrintsNoPersonalData(t *testing.T) {
	for _, c := range planCases() {
		w := newApplyWorld(t)
		c.arrange(t, w)
		var text []string // nil with no team
		if err := w.pool.QueryRow(context.Background(), `SELECT array_agg(name) FROM tenants WHERE kind = 'team'`).Scan(&text); err != nil {
			t.Fatal(err)
		}
		// The names' own words in a kind or a field are no names.
		out := strings.Join(w.plan(t).Lines(), "\n")
		for _, s := range append(text, "@", "55110000", "Vendas Sul", "Nova", "example.com") {
			if strings.Contains(out, s) {
				t.Errorf("%s: the dry run has %q:\n%s", c.name, s, out)
			}
		}
	}
}

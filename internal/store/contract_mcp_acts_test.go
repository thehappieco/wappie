package store_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/mcpview"
	"whatserver2/internal/obs"
	"whatserver2/internal/store"
)

// The console's MCP kinds (R5): one gone rule (the platform's P7), the
// roles of Wappie's own MCP tab with both sides, the same writes as the
// tab, the switches' refusal order (P3) and also_off (P1, O5), an old
// token's guarded standing account (P8), and the sections due after each
// act.

// mcpCommand takes a command of an MCP kind by sub in the team, with no
// result yet.
func (w *actWorld) mcpCommand(ctx context.Context, t *testing.T, kind string, user, sub uuid.UUID) store.ContractRun {
	t.Helper()
	w.cseq++
	id := uuid.New()
	inTenantTx(ctx, t, w.pool, w.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO contract_commands (id, generation, cseq, workspace_id, wseq, kind, section, actor, issued_at,
			body, body_key, signed_at) VALUES ($1, $2, $3, $4, $5, $6, 'mcp', $7, clock_timestamp(), '{}', $8, clock_timestamp())`,
			id, w.gen, w.cseq, w.tenant, w.cseq, kind, sub, make([]byte, 32))
		return err
	})
	return store.ContractRun{ID: id, Workspace: w.tenant, Sub: sub, User: user}
}

// connectSending is connect of a content connection that drafts.
func (w *ownWorld) connectSending(t *testing.T, actor uuid.UUID, devices ...uuid.UUID) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	in := w.prepare(t, actor, store.KindContent, devices...)
	in.ConsentVersion, in.SendMode = store.SendConsentVersion, store.SendModeDraft
	conn, err := w.conns.Create(ctx, w.tenant, actor, in)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.conns.Activate(ctx, "enclave", conn.ID); err != nil {
		t.Fatal(err)
	}
	return uuid.MustParse(conn.ID)
}

// standingAccount is a standing mcp-… service account of the team, as the
// old local MCP setup made one.
func (w *ownWorld) standingAccount(t *testing.T) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	secret, _, err := w.users.NewMemberInvitation(ctx, w.tenant, w.owner, store.RoleService, "")
	if err != nil {
		t.Fatal(err)
	}
	standing, err := w.users.SignupService(ctx, secret, "mcp-"+hex.EncodeToString(randomBytes(t, 4)), randomBytes(t, 32))
	if err != nil {
		t.Fatal(err)
	}
	return standing.ID
}

// legacyToken is an old local MCP token on device, acting as standing,
// made by actor.
func (w *ownWorld) legacyToken(t *testing.T, actor, standing, device uuid.UUID) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	key, err := w.apiKeys.IssueActingAsForDevices(ctx, w.tenant.String(), store.LegacyTokenPrefix+"Claude", store.ScopeRead, &actor, &standing,
		[]uuid.UUID{device}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return w.keyID(ctx, t, key)
}

// member reports whether user is still a member of the team.
func (w *ownWorld) member(t *testing.T, user uuid.UUID) bool {
	t.Helper()
	return w.count(t, `SELECT count(*) FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, w.tenant, user) == 1
}

// keyRevoked reports whether the key id is revoked.
func (w *ownWorld) keyRevoked(t *testing.T, id uuid.UUID) bool {
	t.Helper()
	var revoked bool
	if err := w.pool.QueryRow(context.Background(), `SELECT revoked_at IS NOT NULL FROM api_keys WHERE id = $1`, id).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	return revoked
}

// mcpDue checks the team's mcp section is due now after an act, and so
// is integrations when both.
func (w *actWorld) mcpDue(ctx context.Context, t *testing.T, what string, both bool) {
	t.Helper()
	due := w.sectionsDueSoon(ctx, t, 0)
	if !slices.Contains(due, store.SectionMCP) || both != slices.Contains(due, store.SectionIntegrations) {
		t.Fatalf("%s: the sections due now %v", what, due)
	}
}

// TestMCPRowActs: the four row kinds of a connection, every refusal in
// its order.
func TestMCPRowActs(t *testing.T) {
	ctx := context.Background()
	w := newOwnWorld(t)
	ownerSub := w.ownerSub(t)
	member, memberSub := w.actor(t, "member", "member")
	admin, adminSub := w.actor(t, "admin", "admin")
	// An admin here whose document says member: neither a manager by
	// both sides nor the consenter.
	halfAdmin, halfSub := w.actor(t, "admin", "member")
	// A member the document does not name.
	stranger, strangerSub := w.actor(t, "member", "")
	metaText, _ := w.connect(t, w.owner, store.KindMetadata, w.shared)
	meta := uuid.MustParse(metaText)
	aiText, _ := w.connect(t, w.owner, store.KindAI, w.shared)
	ai := uuid.MustParse(aiText)
	sending := w.connectSending(t, w.owner, w.shared)
	gone := uuid.New()

	type actFunc func(store.ContractRun) (store.ContractAct, error)
	revoke := func(id uuid.UUID) actFunc {
		return func(run store.ContractRun) (store.ContractAct, error) {
			act, _, err := w.c.RunMCPConnectionRevoke(ctx, run, id)
			return act, err
		}
	}
	seen := func(id uuid.UUID) actFunc {
		return func(run store.ContractRun) (store.ContractAct, error) { return w.c.RunMCPConnectionSeen(ctx, run, id) }
	}
	pause := func(id uuid.UUID) actFunc {
		return func(run store.ContractRun) (store.ContractAct, error) { return w.c.RunMCPSendPause(ctx, run, id) }
	}
	resume := func(id uuid.UUID) actFunc {
		return func(run store.ContractRun) (store.ContractAct, error) { return w.c.RunMCPSendResume(ctx, run, id) }
	}
	kinds := map[string]string{}
	for _, k := range []struct {
		name, kind string
	}{{"revoke", kc.OpMCPConnectionRevoke}, {"seen", kc.OpMCPConnectionSeen}, {"pause", kc.OpMCPSendPause}, {"resume", kc.OpMCPSendResume}} {
		kinds[k.name] = k.kind
	}
	do := func(kind string, user, sub uuid.UUID, f actFunc) (store.ContractAct, error) {
		t.Helper()
		w.sectionsLater(ctx, t, false)
		act, err := f(w.mcpCommand(ctx, t, kind, user, sub))
		if err == nil {
			w.mcpDue(ctx, t, kind, false)
		}
		return act, err
	}
	pausedAt := func() *time.Time {
		t.Helper()
		var at *time.Time
		if err := w.pool.QueryRow(ctx, `SELECT send_paused_at FROM mcp_connections WHERE id = $1`, sending).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	seenBy := func(id, user uuid.UUID) int {
		t.Helper()
		return w.count(t, `SELECT count(*) FROM mcp_connection_seen WHERE connection_id = $1 AND user_id = $2`, id, user)
	}

	{
		// gone.
		act, err := do(kinds["revoke"], member, memberSub, revoke(gone))
		ranAct(t, "a revoke of no row, by a member", act, err)
		act, err = do(kinds["pause"], stranger, strangerSub, pause(gone))
		ranAct(t, "a pause of no row", act, err)
		act, err = do(kinds["seen"], w.owner, ownerSub, seen(gone))
		refusedWith(t, "seen of no row", act, err, kc.CodeNotFound)
		act, err = do(kinds["resume"], w.owner, ownerSub, resume(gone))
		refusedWith(t, "a resume of no row", act, err, kc.CodeNotFound)
	}
	{
		// an AI integration is not found.
		for name, f := range map[string]actFunc{"revoke": revoke(ai), "seen": seen(ai), "pause": pause(ai), "resume": resume(ai)} {
			act, err := do(kinds[name], w.owner, ownerSub, f)
			refusedWith(t, name+" of an AI integration", act, err, kc.CodeNotFound)
		}
		if s := w.aiState(ctx, t, ai); s.status != "active" {
			t.Fatalf("the integration: %+v", s)
		}
	}
	{
		// seen.
		act, err := do(kinds["seen"], stranger, strangerSub, seen(meta))
		refusedWith(t, "a member the document does not name", act, err, kc.CodeNotAuthorized)
		act, err = do(kinds["seen"], member, memberSub, seen(meta))
		ranAct(t, "a member's seen", act, err)
		act, err = do(kinds["seen"], member, memberSub, seen(meta))
		ranAct(t, "seen again", act, err)
		if n := seenBy(meta, member); n != 1 {
			t.Fatalf("%d marks", n)
		}
		if n := seenBy(meta, stranger); n != 0 {
			t.Fatalf("a refusal marked it: %d", n)
		}
	}
	{
		// pause and resume.
		act, err := do(kinds["pause"], member, memberSub, pause(sending))
		refusedWith(t, "a member who did not consent", act, err, kc.CodeNotAuthorized)
		act, err = do(kinds["pause"], halfAdmin, halfSub, pause(sending))
		refusedWith(t, "an admin the document calls member", act, err, kc.CodeNotAuthorized)
		act, err = do(kinds["resume"], w.owner, ownerSub, resume(sending))
		refusedWith(t, "a resume of one not paused", act, err, kc.CodeStateChanged)
		act, err = do(kinds["pause"], admin, adminSub, pause(sending))
		ranAct(t, "an admin's pause", act, err)
		first := pausedAt()
		if first == nil {
			t.Fatal("not paused")
		}
		act, err = do(kinds["pause"], w.owner, ownerSub, pause(sending))
		ranAct(t, "a pause again", act, err)
		if again := pausedAt(); again == nil || !again.Equal(*first) {
			t.Fatalf("the pause's time: %v then %v", first, again)
		}
		act, err = do(kinds["pause"], w.owner, ownerSub, pause(meta))
		ranAct(t, "a pause of one with no sending", act, err)
		// Only the consenter resumes, an admin not.
		act, err = do(kinds["resume"], admin, adminSub, resume(sending))
		refusedWith(t, "an admin's resume", act, err, kc.CodeNotAuthorized)
		act, err = do(kinds["resume"], w.owner, ownerSub, resume(sending))
		ranAct(t, "the consenter's resume", act, err)
		if at := pausedAt(); at != nil {
			t.Fatalf("still paused at %v", at)
		}
		act, err = do(kinds["resume"], w.owner, ownerSub, resume(sending))
		refusedWith(t, "a resume again", act, err, kc.CodeStateChanged)
		act, err = do(kinds["resume"], w.owner, ownerSub, resume(meta))
		refusedWith(t, "a resume of one with no sending", act, err, kc.CodeStateChanged)
	}
	{
		// revoke, then ended is done.
		draft := w.draft(t, sending.String(), w.shared)
		act, err := do(kinds["revoke"], member, memberSub, revoke(sending))
		refusedWith(t, "a member's revoke", act, err, kc.CodeNotAuthorized)
		act, err = do(kinds["revoke"], halfAdmin, halfSub, revoke(sending))
		refusedWith(t, "an admin the document calls member", act, err, kc.CodeNotAuthorized)
		w.sectionsLater(ctx, t, false)
		act, ended, err := w.c.RunMCPConnectionRevoke(ctx, w.mcpCommand(ctx, t, kc.OpMCPConnectionRevoke, admin, adminSub), sending)
		ranAct(t, "an admin's revoke", act, err)
		w.mcpDue(ctx, t, "the revoke", false)
		if len(ended) != 1 || ended[0].ID != sending.String() || ended[0].Reader != "enclave" {
			t.Fatalf("ended %v", ended)
		}
		if s := w.aiState(ctx, t, sending); s.status != "revoked" || s.reason != store.ReasonConsole || s.revoked == nil {
			t.Fatalf("after the revoke: %+v", s)
		}
		if status, sealed := w.draftStatus(t, draft); status != "revoked" || sealed {
			t.Fatalf("its draft: %s %v", status, sealed)
		}
		act, ended, err = w.c.RunMCPConnectionRevoke(ctx, w.mcpCommand(ctx, t, kc.OpMCPConnectionRevoke, w.owner, ownerSub), sending)
		ranAct(t, "a revoke again", act, err)
		if len(ended) != 0 {
			t.Fatalf("ended again: %v", ended)
		}
		// The role is judged before "ended counts as done".
		act, err = do(kinds["revoke"], member, memberSub, revoke(sending))
		refusedWith(t, "a member on an ended one", act, err, kc.CodeNotAuthorized)
		act, err = do(kinds["pause"], member, memberSub, pause(sending))
		refusedWith(t, "a member's pause of an ended one", act, err, kc.CodeNotAuthorized)
		act, err = do(kinds["pause"], w.owner, ownerSub, pause(sending))
		ranAct(t, "a pause of an ended one", act, err)
		act, err = do(kinds["resume"], w.owner, ownerSub, resume(sending))
		refusedWith(t, "a resume of an ended one", act, err, kc.CodeStateChanged)
		// An ended one is marked seen too.
		act, err = do(kinds["seen"], w.owner, ownerSub, seen(sending))
		ranAct(t, "seen of an ended one", act, err)
		// A failed pending connection is deleted: gone, so ran.
		w.execOne(t, `DELETE FROM mcp_connections WHERE id = $1`, meta)
		act, err = do(kinds["revoke"], admin, adminSub, revoke(meta))
		ranAct(t, "a revoke of a deleted one", act, err)
	}
	// Every result was written in its act's transaction, at a seq.
	var open, noSeq int
	if err := w.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE outcome IS NULL),
			count(*) FILTER (WHERE outcome IS NOT NULL AND state_seq IS NULL) FROM contract_commands`).Scan(&open, &noSeq); err != nil ||
		open != 0 || noSeq != 0 {
		t.Fatalf("%d rows open, %d results with no seq: %v", open, noSeq, err)
	}
}

// TestMCPSwitchActs: the switches' kinds: only an owner by both sides
// (owner_only, P5); switch_off with no before or operator check, its
// dependents false whatever they were (O5), when and by whom only when a
// column changed, and also_off the fixed list (P1), a rerun's too;
// switch_on judged owner_only, state_changed, operator_off, switch_off
// (P3), then the one switch set; both make the mcp and integrations
// sections due; the values a write returned for the process's cache.
func TestMCPSwitchActs(t *testing.T) {
	ctx := context.Background()
	w := newOwnWorld(t)
	ownerSub := w.ownerSub(t)
	admin, adminSub := w.actor(t, "admin", "admin")
	// An admin here whose document says owner.
	halfOwner, halfSub := w.actor(t, "admin", "owner")
	allOn := store.MCPSwitchGate{Default: true, Own: mcpview.Values{Text: true, Attachments: true, Drafts: true, AI: true}}
	stored := func() store.AssistantSwitches {
		t.Helper()
		a, err := w.conns.WorkspaceSwitchesOf(ctx, w.tenant)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	set := func(a store.AssistantSwitches) []string {
		out := []string{}
		for _, v := range []*bool{a.Text, a.Media, a.Send, a.AI} {
			switch {
			case v == nil:
				out = append(out, "null")
			case *v:
				out = append(out, "true")
			default:
				out = append(out, "false")
			}
		}
		return out
	}
	off := func(user, sub uuid.UUID, name string) (store.ContractAct, *store.AssistantSwitches, store.ContractRun, error) {
		t.Helper()
		w.sectionsLater(ctx, t, false)
		run := w.mcpCommand(ctx, t, kc.OpMCPSwitchOff, user, sub)
		act, a, err := w.c.RunMCPSwitchOff(ctx, run, name)
		if err == nil {
			w.mcpDue(ctx, t, "switch_off "+name, true)
		}
		return act, a, run, err
	}
	on := func(user, sub uuid.UUID, name string, before *bool, gate store.MCPSwitchGate) (store.ContractAct, *store.AssistantSwitches, error) {
		t.Helper()
		w.sectionsLater(ctx, t, false)
		act, a, err := w.c.RunMCPSwitchOn(ctx, w.mcpCommand(ctx, t, kc.OpMCPSwitchOn, user, sub), name, before, gate)
		if err == nil {
			w.mcpDue(ctx, t, "switch_on "+name, true)
		}
		return act, a, err
	}
	alsoOff := func(what string, run store.ContractRun, want []string) {
		t.Helper()
		var d struct {
			AlsoOff *[]string `json:"also_off"`
		}
		if err := json.Unmarshal([]byte(w.ledger(t, run.ID).detail), &d); err != nil || d.AlsoOff == nil || !slices.Equal(*d.AlsoOff, want) {
			t.Fatalf("%s: the detail %q: %v", what, w.ledger(t, run.ID).detail, err)
		}
	}
	falseV := false

	if _, _, err := w.c.RunMCPSwitchOff(ctx, w.mcpCommand(ctx, t, kc.OpMCPSwitchOff, w.owner, ownerSub), "send"); !errors.Is(err, store.ErrInvalidSwitch) {
		t.Fatalf("a switch that is none of the four: %v", err)
	}
	if _, _, err := w.c.RunMCPSwitchOn(ctx, w.mcpCommand(ctx, t, kc.OpMCPSwitchOn, w.owner, ownerSub), "media", nil, allOn); !errors.Is(err, store.ErrInvalidSwitch) {
		t.Fatalf("a switch that is none of the four: %v", err)
	}
	for _, who := range []struct {
		what      string
		user, sub uuid.UUID
	}{{"an admin", admin, adminSub}, {"an admin the document calls owner", halfOwner, halfSub}} {
		act, a, _, err := off(who.user, who.sub, kc.SwitchText)
		refusedWith(t, who.what+"'s switch_off", act, err, kc.CodeOwnerOnly)
		if a != nil {
			t.Fatal("a refusal returned switches")
		}
		act, _, err = on(who.user, who.sub, kc.SwitchText, nil, allOn)
		refusedWith(t, who.what+"'s switch_on", act, err, kc.CodeOwnerOnly)
	}
	if got := set(stored()); !slices.Equal(got, []string{"null", "null", "null", "null"}) {
		t.Fatalf("a refusal wrote: %v", got)
	}

	act, a, run, err := off(w.owner, ownerSub, kc.SwitchText)
	ranAct(t, "text off", act, err)
	alsoOff("text off", run, []string{kc.SwitchAttachments, kc.SwitchDrafts, kc.SwitchAI})
	first := stored()
	if a == nil || !slices.Equal(set(*a), []string{"false", "false", "false", "false"}) || !slices.Equal(set(first), set(*a)) ||
		first.SwitchedAt == nil || first.SwitchedBy == nil || *first.SwitchedBy != w.owner {
		t.Fatalf("after text off: %+v %+v", a, first)
	}
	// Again, nothing changes: its when stays, and the detail is the same.
	act, _, run, err = off(w.owner, ownerSub, kc.SwitchText)
	ranAct(t, "text off again", act, err)
	alsoOff("text off again", run, []string{kc.SwitchAttachments, kc.SwitchDrafts, kc.SwitchAI})
	if again := stored(); again.SwitchedAt == nil || !again.SwitchedAt.Equal(*first.SwitchedAt) {
		t.Fatalf("a switch_off that changed nothing moved the time: %v then %v", first.SwitchedAt, again.SwitchedAt)
	}
	act, _, run, err = off(w.owner, ownerSub, kc.SwitchAI)
	ranAct(t, "ai off", act, err)
	alsoOff("ai off", run, []string{})

	// switch_on's order.
	act, _, err = on(w.owner, ownerSub, kc.SwitchText, nil, allOn)
	refusedWith(t, "text on from null, stored false", act, err, kc.CodeStateChanged)
	denied := allOn
	denied.Own.Text = false
	act, _, err = on(w.owner, ownerSub, kc.SwitchAttachments, &falseV, denied)
	refusedWith(t, "attachments on, text denied and off", act, err, kc.CodeOperatorOff)
	act, _, err = on(w.owner, ownerSub, kc.SwitchAttachments, &falseV, allOn)
	refusedWith(t, "attachments on, text off", act, err, kc.CodeSwitchOff)
	act, _, err = on(w.owner, ownerSub, kc.SwitchText, &falseV, denied)
	refusedWith(t, "text on, denied", act, err, kc.CodeOperatorOff)
	act, a, err = on(w.owner, ownerSub, kc.SwitchText, &falseV, allOn)
	ranAct(t, "text on", act, err)
	if a == nil || !slices.Equal(set(*a), []string{"true", "false", "false", "false"}) || a.SwitchedBy == nil || *a.SwitchedBy != w.owner {
		t.Fatalf("after text on: %+v", a)
	}
	if got := set(stored()); !slices.Equal(got, []string{"true", "false", "false", "false"}) {
		t.Fatalf("stored after text on: %v", got)
	}
	// The default holds a switch never set: with AI's needs unset and the
	// default on, AI turns on.
	w.execOne(t, `UPDATE tenants SET mcp_media = NULL WHERE id = $1`, w.tenant)
	act, _, err = on(w.owner, ownerSub, kc.SwitchAI, &falseV, allOn)
	ranAct(t, "ai on, attachments by the default", act, err)
	offByDefault := allOn
	offByDefault.Default = false
	act, _, err = on(w.owner, ownerSub, kc.SwitchDrafts, &falseV, offByDefault)
	ranAct(t, "drafts on, text set", act, err)
	if got := set(stored()); !slices.Equal(got, []string{"true", "null", "true", "true"}) {
		t.Fatalf("stored: %v", got)
	}
}

// TestMCPLegacyTokenRevoke: an old local MCP token's revoke: no key is
// ran, a key that is no old token not_found, then an owner or admin; the
// key is revoked, and its standing account goes only when a person holds
// the key on every number it holds a grant for at an epoch not retired,
// no other live key acts as it and it is nobody's last key holder (P8);
// otherwise it stays, and a rerun on the revoked key removes it once that
// holds.
func TestMCPLegacyTokenRevoke(t *testing.T) {
	ctx := context.Background()
	w := newOwnWorld(t)
	ownerSub := w.ownerSub(t)
	member, memberSub := w.actor(t, "member", "member")
	admin, adminSub := w.actor(t, "admin", "admin")
	revoke := func(user, sub, id uuid.UUID) (store.ContractAct, bool, error) {
		t.Helper()
		w.sectionsLater(ctx, t, false)
		act, wrote, err := w.c.RunMCPLegacyTokenRevoke(ctx, w.mcpCommand(ctx, t, kc.OpMCPLegacyTokenRevoke, user, sub), id)
		if err == nil {
			w.mcpDue(ctx, t, "a legacy revoke", false)
		}
		return act, wrote, err
	}

	// A person (the owner) holds the key of the number the account reads.
	standing := w.standingAccount(t)
	w.reads(t, standing, w.shared)
	legacy := w.legacyToken(t, w.owner, standing, w.shared)

	act, wrote, err := revoke(member, memberSub, uuid.New())
	ranAct(t, "no key", act, err)
	if wrote {
		t.Fatal("no key wrote")
	}
	// A connection's key, and any other key: no old token.
	metaText, _ := w.connect(t, w.owner, store.KindMetadata, w.shared)
	var connKey uuid.UUID
	if err := w.pool.QueryRow(ctx, `SELECT api_key_id FROM mcp_connections WHERE id = $1`, metaText).Scan(&connKey); err != nil {
		t.Fatal(err)
	}
	rest, err := w.apiKeys.IssueActingAsForDevices(ctx, w.tenant.String(), "rest", store.ScopeRead, &w.owner, nil, []uuid.UUID{w.shared}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for what, id := range map[string]uuid.UUID{"a connection's key": connKey, "another key": w.keyID(ctx, t, rest)} {
		act, _, err := revoke(admin, adminSub, id)
		refusedWith(t, what, act, err, kc.CodeNotFound)
		if w.keyRevoked(t, id) {
			t.Fatalf("%s was revoked", what)
		}
	}
	act, _, err = revoke(member, memberSub, legacy)
	refusedWith(t, "a member", act, err, kc.CodeNotAuthorized)
	if w.keyRevoked(t, legacy) || !w.member(t, standing) {
		t.Fatal("a refusal wrote")
	}

	// Another live key acts as the account: the key goes, the account
	// stays; once that key is revoked, a run on the revoked key removes it
	// (as the janitor's pass would: TestRemoveKeptLegacyAccounts).
	other, err := w.apiKeys.IssueActingAsForDevices(ctx, w.tenant.String(), "other", store.ScopeRead, &w.owner, &standing,
		[]uuid.UUID{w.shared}, nil)
	if err != nil {
		t.Fatal(err)
	}
	act, wrote, err = revoke(admin, adminSub, legacy)
	ranAct(t, "the revoke, another key on the account", act, err)
	if !wrote || !w.keyRevoked(t, legacy) || !w.member(t, standing) {
		t.Fatalf("after the revoke: wrote %v, revoked %v, member %v", wrote, w.keyRevoked(t, legacy), w.member(t, standing))
	}
	w.execOne(t, `UPDATE api_keys SET revoked_at = clock_timestamp() WHERE id = $1`, w.keyID(ctx, t, other))
	act, wrote, err = revoke(w.owner, ownerSub, legacy)
	ranAct(t, "the rerun", act, err)
	if p, g := w.holds(t, standing, w.shared); !wrote || w.member(t, standing) || p != 0 || g != 0 {
		t.Fatalf("after the rerun: wrote %v, member %v, %d permissions, %d grants", wrote, w.member(t, standing), p, g)
	}
	if p, g := w.holds(t, w.owner, w.shared); p != 1 || g != 1 {
		t.Fatalf("the owner's: %d permissions, %d grants", p, g)
	}
	act, wrote, err = revoke(w.owner, ownerSub, legacy)
	ranAct(t, "a third time", act, err)
	if wrote {
		t.Fatal("a third time wrote")
	}

	// Only two standing accounts hold a number's key: neither is a person,
	// so the account stays (sole_key_holders counts the other as its
	// backup).
	lonely := w.number(t, "Lonely")
	first, second := w.standingAccount(t), w.standingAccount(t)
	w.reads(t, first, lonely)
	w.reads(t, second, lonely)
	token := w.legacyToken(t, w.owner, first, lonely)
	w.legacyToken(t, w.owner, second, lonely)
	act, wrote, err = revoke(admin, adminSub, token)
	ranAct(t, "two standing accounts", act, err)
	if !wrote || !w.keyRevoked(t, token) || !w.member(t, first) {
		t.Fatalf("two standing accounts: wrote %v, member %v", wrote, w.member(t, first))
	}
	// A grant at a retired epoch protects nothing: the person's key at
	// the current epoch is enough.
	w.epochKey(t, lonely, 2)
	w.grantAt(t, lonely, first, 2)
	w.grantAt(t, lonely, w.owner, 2)
	w.set(t, lonely, w.owner, true, false, false)
	w.execOne(t, `UPDATE device_archive_keys SET retired_at = clock_timestamp() WHERE device_id = $1 AND epoch = 1`, lonely)
	act, wrote, err = revoke(admin, adminSub, token)
	ranAct(t, "a person at the epoch not retired", act, err)
	if !wrote || w.member(t, first) {
		t.Fatalf("a person at the epoch not retired: wrote %v, member %v", wrote, w.member(t, first))
	}
	if !w.member(t, second) {
		t.Fatal("the other standing account went")
	}
}

// TestRemoveKeptLegacyAccounts (the platform's P8, its second amendment):
// an account the console's revoke kept, because no person held its
// number's key, goes in the janitor's next pass once a person does, with no
// command (the console cannot ask again: the revoked key left
// legacy_tokens); so does one Wappie's own key revoke left behind. A live
// old token's account stays, and a pass with nothing to do removes none.
func TestRemoveKeptLegacyAccounts(t *testing.T) {
	ctx := context.Background()
	w := newOwnWorld(t)
	admin, adminSub := w.actor(t, "admin", "admin")
	sweep := func(what string, want int64) {
		t.Helper()
		if got, err := store.RemoveKeptLegacyAccounts(ctx, w.pool); err != nil || got != want {
			t.Fatalf("%s: %d accounts removed, %v; want %d", what, got, err, want)
		}
	}

	// Only the standing account holds the number's key: the revoke keeps it.
	lonely := w.number(t, "Lonely")
	standing := w.standingAccount(t)
	w.reads(t, standing, lonely)
	token := w.legacyToken(t, w.owner, standing, lonely)
	// A live old token on a number the owner holds the key of.
	live := w.standingAccount(t)
	w.reads(t, live, w.shared)
	w.legacyToken(t, w.owner, live, w.shared)
	// An old token Wappie's own key revoke ended, by its prefix: its
	// account stays behind, on a number the owner holds the key of.
	left := w.standingAccount(t)
	w.reads(t, left, w.shared)
	key, err := w.apiKeys.IssueActingAsForDevices(ctx, w.tenant.String(), store.LegacyTokenPrefix+"Claude", store.ScopeRead, &w.owner,
		&left, []uuid.UUID{w.shared}, nil)
	if err != nil {
		t.Fatal(err)
	}
	prefix, _, _ := strings.Cut(key, ".")
	if err := w.apiKeys.Revoke(ctx, w.tenant.String(), prefix); err != nil {
		t.Fatal(err)
	}
	if !w.member(t, left) {
		t.Fatal("the key revoke removed its account")
	}

	act, wrote, err := w.c.RunMCPLegacyTokenRevoke(ctx, w.mcpCommand(ctx, t, kc.OpMCPLegacyTokenRevoke, admin, adminSub), token)
	ranAct(t, "the revoke", act, err)
	if !wrote || !w.keyRevoked(t, token) || !w.member(t, standing) {
		t.Fatalf("the revoke: wrote %v, revoked %v, member %v", wrote, w.keyRevoked(t, token), w.member(t, standing))
	}
	sweep("no person holds the lonely key yet", 1)
	if !w.member(t, standing) || !w.member(t, live) || w.member(t, left) {
		t.Fatalf("the first pass: kept %v, live %v, left behind %v", w.member(t, standing), w.member(t, live), w.member(t, left))
	}
	sweep("the condition still fails", 0)
	if !w.member(t, standing) {
		t.Fatal("a pass removed the kept account while no person held the key")
	}

	// A person gets the key: the next pass removes the account, with no
	// command, and the person's key stays.
	w.grantAt(t, lonely, w.owner, 1)
	w.set(t, lonely, w.owner, true, false, false)
	sweep("a person holds the key", 1)
	if p, g := w.holds(t, standing, lonely); w.member(t, standing) || p != 0 || g != 0 {
		t.Fatalf("after the pass: member %v, %d permissions, %d grants", w.member(t, standing), p, g)
	}
	if p, g := w.holds(t, w.owner, lonely); p != 1 || g != 1 {
		t.Fatalf("the owner's: %d permissions, %d grants", p, g)
	}
	if !w.member(t, live) {
		t.Fatal("a live old token's account went")
	}
	sweep("nothing left", 0)
}

// TestMCPActsLockOrder (the plan's 3.4 and 9): the MCP acts at the same
// time as their REST twins (a revoke, a pause lifted, a mark seen, the
// switches route, an old key revoked by prefix), the mcp and integrations
// measures, the assistants switch and every section made dirty, many
// rounds: nothing deadlocks (no 40P01, not even one retried), every call
// ends without an error but what a race may answer, and each act wrote
// its result.
func TestMCPActsLockOrder(t *testing.T) {
	ctx := context.Background()
	w := newOwnWorld(t)
	ownerSub := w.ownerSub(t)
	admin, adminSub := w.actor(t, "admin", "admin")
	w.reads(t, admin, w.shared)
	allOn := store.MCPSwitchGate{Default: true, Own: mcpview.Values{Text: true, Attachments: true, Drafts: true, AI: true}}
	logs := &syncBuffer{}
	lctx := obs.WithLogger(ctx, slog.New(slog.NewTextHandler(logs, nil)))
	for round := range 20 {
		sending := w.connectSending(t, w.owner, w.shared)
		metaText, _ := w.connect(t, w.owner, store.KindMetadata, w.shared)
		meta := uuid.MustParse(metaText)
		standing := w.standingAccount(t)
		w.reads(t, standing, w.shared)
		key, err := w.apiKeys.IssueActingAsForDevices(ctx, w.tenant.String(), store.LegacyTokenPrefix+"Claude", store.ScopeRead, &w.owner,
			&standing, []uuid.UUID{w.shared}, nil)
		if err != nil {
			t.Fatal(err)
		}
		prefix, _, _ := strings.Cut(key, ".")
		legacy := w.keyID(ctx, t, key)
		mode := store.AssistantsOn
		if round%2 == 1 {
			mode = store.AssistantsOff
		}
		revoke := w.mcpCommand(ctx, t, kc.OpMCPConnectionRevoke, admin, adminSub)
		seen := w.mcpCommand(ctx, t, kc.OpMCPConnectionSeen, w.owner, ownerSub)
		pause := w.mcpCommand(ctx, t, kc.OpMCPSendPause, w.owner, ownerSub)
		off := w.mcpCommand(ctx, t, kc.OpMCPSwitchOff, w.owner, ownerSub)
		on := w.mcpCommand(ctx, t, kc.OpMCPSwitchOn, w.owner, ownerSub)
		legacyRevoke := w.mcpCommand(ctx, t, kc.OpMCPLegacyTokenRevoke, admin, adminSub)
		calls := map[string]func() error{
			"a revoke act": func() error {
				_, _, err := w.c.RunMCPConnectionRevoke(lctx, revoke, meta)
				return err
			},
			"a seen act": func() error {
				_, err := w.c.RunMCPConnectionSeen(lctx, seen, sending)
				return err
			},
			"a pause act": func() error {
				_, err := w.c.RunMCPSendPause(lctx, pause, sending)
				return err
			},
			"a switch_off act": func() error {
				_, _, err := w.c.RunMCPSwitchOff(lctx, off, kc.SwitchText)
				return err
			},
			"a switch_on act": func() error {
				_, _, err := w.c.RunMCPSwitchOn(lctx, on, kc.SwitchDrafts, nil, allOn)
				return err
			},
			"a legacy revoke act": func() error {
				_, _, err := w.c.RunMCPLegacyTokenRevoke(lctx, legacyRevoke, legacy)
				return err
			},
			"Wappie's own revoke": func() error {
				_, err := w.conns.Revoke(lctx, w.tenant, w.owner, metaText)
				return err
			},
			"Wappie's own resume": func() error {
				return w.conns.SetSendPaused(lctx, w.tenant, w.owner, sending.String(), false)
			},
			"Wappie's own seen": func() error {
				return w.conns.MarkSeen(lctx, w.tenant, admin, sending.String(), true)
			},
			"Wappie's own switches": func() error {
				_, err := w.conns.SetWorkspaceSwitches(lctx, w.tenant, w.owner, true, true, round%2 == 0, true)
				return err
			},
			"Wappie's own key revoke": func() error {
				if err := w.apiKeys.Revoke(lctx, w.tenant.String(), prefix); err != nil && !errors.Is(err, store.ErrNotFound) {
					return err
				}
				return nil
			},
			"an mcp read": func() error {
				_, _, err := w.c.MCPOf(lctx, w.tenant)
				return err
			},
			"an integrations read": func() error {
				_, _, err := w.c.IntegrationsOf(lctx, w.tenant)
				return err
			},
			"the assistants switch": func() error {
				_, err := w.c.SetAssistants(lctx, mode, true)
				return err
			},
			"every section dirty": func() error {
				return w.c.SectionsDirty(lctx, nil, true, 0)
			},
		}
		var wg sync.WaitGroup
		errs := make(chan error, len(calls))
		start := make(chan struct{})
		for name, call := range calls {
			wg.Go(func() {
				<-start
				err := call()
				if (name == "an mcp read" || name == "an integrations read") && sqlState(err) == "40001" {
					err = nil
				}
				if err != nil {
					errs <- fmt.Errorf("round %d, %s: %w", round, name, err)
				}
			})
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Error(err)
		}
		if t.Failed() {
			return
		}
		for name, run := range map[string]store.ContractRun{"revoke": revoke, "seen": seen, "pause": pause, "switch_off": off, "switch_on": on,
			"legacy revoke": legacyRevoke} {
			if l := w.ledger(t, run.ID); l.outcome == "" || l.seq == nil {
				t.Fatalf("round %d: the %s has no result: %+v", round, name, l)
			}
		}
		if !w.keyRevoked(t, legacy) {
			t.Fatalf("round %d: the old token is live", round)
		}
		// The round's sending connection is still live (only meta was
		// revoked): end it, or the workspace's cap of live connections
		// refuses a later round's connect.
		if _, err := w.conns.Revoke(ctx, w.tenant, w.owner, sending.String()); err != nil {
			t.Fatalf("round %d: the sending connection's revoke: %v", round, err)
		}
	}
	if strings.Contains(logs.String(), "deadlocked") {
		t.Fatalf("a deadlock, retried:\n%s", logs.String())
	}
}

// TestMCPSwitchActAndUserDeletion (the plan's 3.4): a switch act holds
// the tenants row and then the foreign key of tenants.mcp_switched_by on
// its actor's users row; the actor's deletion holds that row and then
// sets mcp_switched_by NULL in the tenants row. A deadlock may happen,
// retryDeadlock reruns the act whole, and exactly one result is written,
// at a seq: ran, or owner_only once the actor is gone.
func TestMCPSwitchActAndUserDeletion(t *testing.T) {
	ctx := context.Background()
	w := newOwnWorld(t)
	for round := range 20 {
		owner, ownerSub := w.actor(t, "owner", "owner")
		// The last change was theirs, so the deletion writes the tenants
		// row whatever came first.
		w.execOne(t, `UPDATE tenants SET mcp_text = NULL, mcp_switched_by = $2, mcp_switched_at = now() WHERE id = $1`, w.tenant, owner)
		off := w.mcpCommand(ctx, t, kc.OpMCPSwitchOff, owner, ownerSub)
		var wg sync.WaitGroup
		errs := make(chan error, 2)
		start := make(chan struct{})
		wg.Go(func() {
			<-start
			if _, _, err := w.c.RunMCPSwitchOff(ctx, off, kc.SwitchText); err != nil {
				errs <- fmt.Errorf("round %d, the act: %w", round, err)
			}
		})
		wg.Go(func() {
			<-start
			if err := deleteUser(ctx, w.pool, owner); err != nil && sqlState(err) != "40P01" {
				errs <- fmt.Errorf("round %d, the deletion: %w", round, err)
			}
		})
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Error(err)
		}
		if t.Failed() {
			return
		}
		l := w.ledger(t, off.ID)
		want := l.outcome == store.CommandRan || l.outcome == store.CommandRefused && l.code == kc.CodeOwnerOnly
		if l.seq == nil || !want {
			t.Fatalf("round %d: the result %+v", round, l)
		}
	}
}

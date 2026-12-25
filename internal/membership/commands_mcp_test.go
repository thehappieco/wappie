package membership

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/membership/membershiptest"
	"whatserver2/internal/pg"
	"whatserver2/internal/store"
)

// The executor's path for the MCP kinds (R5): R0 under the assistants
// switch, the gone rule, the switches' refusal order and also_off, and a
// switch's result shown in both sections it changes.

const (
	mcpOff    = `{"before":{"set":true},"after":{"set":false}}`
	mcpPause  = `{"before":{"send_paused":false},"after":{"send_paused":true}}`
	mcpResume = `{"before":{"send_paused":true},"after":{"send_paused":false}}`
)

// mcpOnFrom is an mcp.switch_on's params from before ("true", "false" or
// "null").
func mcpOnFrom(before string) string {
	return fmt.Sprintf(`{"before":{"set":%s},"after":{"set":true}}`, before)
}

// onRow and onSwitch are an MCP kind's targets.
func onRow(id string) string      { return fmt.Sprintf(`{"row":%q}`, id) }
func onSwitch(name string) string { return fmt.Sprintf(`{"switch":%q}`, name) }

// alsoOffOf is the also_off of a ledger row's detail, and whether the
// detail holds one.
func (w *world) alsoOffOf(t *testing.T, id uuid.UUID) ([]string, bool) {
	t.Helper()
	var raw []byte
	if err := w.pool.QueryRow(context.Background(), `SELECT detail FROM contract_commands WHERE id = $1`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 {
		return nil, false
	}
	var d struct {
		AlsoOff *[]string `json:"also_off"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	if d.AlsoOff == nil {
		return nil, false
	}
	return *d.AlsoOff, true
}

// storedSwitches are ws's four stored switches, "null", "true" or
// "false" each, in the kit's order.
func (w *world) storedSwitches(t *testing.T, ws uuid.UUID) []string {
	t.Helper()
	var text, media, send, ai *bool
	if err := w.pool.QueryRow(context.Background(), `SELECT mcp_text, mcp_media, mcp_send, mcp_ai FROM tenants WHERE id = $1`, ws).
		Scan(&text, &media, &send, &ai); err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, 4)
	for _, v := range []*bool{text, media, send, ai} {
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

// TestMCPKindsRun: the assistants switch off is kind_not_accepted; a row
// Wappie has no row of is ran for the tightenings and not_found for
// connection_seen and send_resume (P7); a target that is no UUID is
// not_found; switch_off answers also_off, the fixed dependents, and
// stores them false (O5), on a switch off already too; switch_on is
// judged state_changed, then operator_off, then switch_off (P3), and
// stores the switch alone; a recorded workspace Wappie has no tenants row
// of answers the tightenings ran (switch_off with its also_off) and the
// others not_found; a closed one team_closed; every result at a seq.
func TestMCPKindsRun(t *testing.T) {
	w := newSnapshotWorld(t)
	ctx := context.Background()
	on := w.executorOf(t, store.SettingsOn, &membershiptest.Logs{})
	on.cfg.Assistants = mcpOn()
	judge := func(what string, r row, outcome, code string) uuid.UUID {
		t.Helper()
		id := w.take(t, r)
		w.runNext(t, on)
		got, _ := w.ledgerRow(t, id.String())
		if got.outcome != outcome || got.code != code || got.stateSeq == nil {
			t.Fatalf("%s: %+v, want %s %q at a seq", what, got, outcome, code)
		}
		return id
	}
	mcp := func(kind string, ws uuid.UUID, target, params string) row {
		t.Helper()
		return row{kind: kind, ws: &ws, actor: w.sub, target: target, params: params,
			docs: map[uuid.UUID]int64{w.sub: w.version(t, w.sub)}}
	}
	alsoOff := func(what string, id uuid.UUID, want []string) {
		t.Helper()
		if got, ok := w.alsoOffOf(t, id); !ok || !slices.Equal(got, want) {
			t.Fatalf("%s: also_off %v %v, want %v", what, got, ok, want)
		}
	}
	switches := func(what string, want ...string) {
		t.Helper()
		if got := w.storedSwitches(t, w.team); !slices.Equal(got, want) {
			t.Fatalf("%s: the switches %v, want %v", what, got, want)
		}
	}
	gone := uuid.NewString()

	judge("the switch off", mcp(kc.OpMCPConnectionRevoke, w.team, onRow(gone), `{}`), store.CommandRefused, kc.CodeKindNotAccepted)
	judge("a switch kind, the switch off", mcp(kc.OpMCPSwitchOff, w.team, onSwitch(kc.SwitchText), mcpOff), store.CommandRefused,
		kc.CodeKindNotAccepted)
	switches("after kind_not_accepted", "null", "null", "null", "null")
	on.setAssistants(ctx, store.AssistantsOn)

	judge("a revoke of no row", mcp(kc.OpMCPConnectionRevoke, w.team, onRow(gone), `{}`), store.CommandRan, "")
	judge("a pause of no row", mcp(kc.OpMCPSendPause, w.team, onRow(gone), mcpPause), store.CommandRan, "")
	judge("an old token's revoke of no key", mcp(kc.OpMCPLegacyTokenRevoke, w.team, onRow(gone), `{}`), store.CommandRan, "")
	judge("seen of no row", mcp(kc.OpMCPConnectionSeen, w.team, onRow(gone), `{}`), store.CommandRefused, kc.CodeNotFound)
	judge("a resume of no row", mcp(kc.OpMCPSendResume, w.team, onRow(gone), mcpResume), store.CommandRefused, kc.CodeNotFound)
	judge("a target that is no UUID", mcp(kc.OpMCPConnectionRevoke, w.team, onRow("conn_7"), `{}`), store.CommandRefused, kc.CodeNotFound)
	judge("a key written as Wappie never writes one", mcp(kc.OpMCPLegacyTokenRevoke, w.team, onRow(uuid.New().URN()), `{}`),
		store.CommandRefused, kc.CodeNotFound)

	// switch_off: the fixed dependents, stored false, whatever they were.
	id := judge("text off", mcp(kc.OpMCPSwitchOff, w.team, onSwitch(kc.SwitchText), mcpOff), store.CommandRan, "")
	alsoOff("text off", id, []string{kc.SwitchAttachments, kc.SwitchDrafts, kc.SwitchAI})
	switches("text off", "false", "false", "false", "false")
	id = judge("text off again", mcp(kc.OpMCPSwitchOff, w.team, onSwitch(kc.SwitchText), `{"before":{"set":null},"after":{"set":false}}`),
		store.CommandRan, "")
	alsoOff("text off again", id, []string{kc.SwitchAttachments, kc.SwitchDrafts, kc.SwitchAI})
	id = judge("ai off", mcp(kc.OpMCPSwitchOff, w.team, onSwitch(kc.SwitchAI), mcpOff), store.CommandRan, "")
	alsoOff("ai off", id, []string{})

	// switch_on: state_changed against the stored set, then a switch it
	// rides on off; it stores the one switch (O5: the others stay off).
	judge("text on from null", mcp(kc.OpMCPSwitchOn, w.team, onSwitch(kc.SwitchText), mcpOnFrom("null")), store.CommandRefused,
		kc.CodeStateChanged)
	judge("attachments on with text off", mcp(kc.OpMCPSwitchOn, w.team, onSwitch(kc.SwitchAttachments), mcpOnFrom("false")),
		store.CommandRefused, kc.CodeSwitchOff)
	id = judge("text on", mcp(kc.OpMCPSwitchOn, w.team, onSwitch(kc.SwitchText), mcpOnFrom("false")), store.CommandRan, "")
	if _, ok := w.alsoOffOf(t, id); ok {
		t.Fatal("a switch_on's ran carries also_off")
	}
	switches("text on", "true", "false", "false", "false")
	judge("attachments on", mcp(kc.OpMCPSwitchOn, w.team, onSwitch(kc.SwitchAttachments), mcpOnFrom("false")), store.CommandRan, "")
	switches("attachments on", "true", "true", "false", "false")
	// The operator's media kill switch off: ai, which rides on
	// attachments, is operator_off, before its own state.
	on.cfg.Assistants.MediaEnabled = false
	judge("ai on with attachments denied", mcp(kc.OpMCPSwitchOn, w.team, onSwitch(kc.SwitchAI), mcpOnFrom("false")),
		store.CommandRefused, kc.CodeOperatorOff)
	judge("drafts on with its own allowed", mcp(kc.OpMCPSwitchOn, w.team, onSwitch(kc.SwitchDrafts), mcpOnFrom("false")),
		store.CommandRan, "")
	switches("drafts on", "true", "true", "true", "false")
	on.cfg.Assistants.MediaEnabled = true

	// A recorded team Wappie has no tenants row of.
	far := uuid.New()
	w.exec(ctx, t, `INSERT INTO contract_workspaces (workspace_id, kind, named_at) VALUES ($1, 'team', clock_timestamp() - interval '1 minute')`, far)
	id = judge("text off with no local workspace", mcp(kc.OpMCPSwitchOff, far, onSwitch(kc.SwitchText), mcpOff), store.CommandRan, "")
	alsoOff("text off with no local workspace", id, []string{kc.SwitchAttachments, kc.SwitchDrafts, kc.SwitchAI})
	id = judge("drafts off with no local workspace", mcp(kc.OpMCPSwitchOff, far, onSwitch(kc.SwitchDrafts), mcpOff), store.CommandRan, "")
	alsoOff("drafts off with no local workspace", id, []string{})
	judge("a pause with no local workspace", mcp(kc.OpMCPSendPause, far, onRow(gone), mcpPause), store.CommandRan, "")
	judge("a revoke with no local workspace", mcp(kc.OpMCPConnectionRevoke, far, onRow(gone), `{}`), store.CommandRan, "")
	judge("switch_on with no local workspace", mcp(kc.OpMCPSwitchOn, far, onSwitch(kc.SwitchText), mcpOnFrom("null")),
		store.CommandRefused, kc.CodeNotFound)
	judge("a resume with no local workspace", mcp(kc.OpMCPSendResume, far, onRow(gone), mcpResume), store.CommandRefused, kc.CodeNotFound)

	// The record holds it closed: team_closed before the no-tenants ran.
	shut := uuid.New()
	w.exec(ctx, t, `INSERT INTO contract_workspaces (workspace_id, kind, status, named_at) VALUES ($1, 'team', 'closed',
		clock_timestamp() - interval '1 minute')`, shut)
	judge("text off in a closed team", mcp(kc.OpMCPSwitchOff, shut, onSwitch(kc.SwitchText), mcpOff), store.CommandRefused, kc.CodeTeamClosed)
}

// TestMCPSendResumeFreshness: R4 of send_resume, which widens: with enforce
// on, its actor stale and the platform down it is memberships_unconfirmed,
// a retry, and the connection's sends stay paused; send_pause, a
// tightening, asks nothing and runs then; the platform back, the actor is
// asked for and the resume runs.
func TestMCPSendResumeFreshness(t *testing.T) {
	w := newFlagsWorld(t)
	ctx := context.Background()
	on := w.executorOf(t, store.SettingsOn, &membershiptest.Logs{})
	on.cfg.Assistants = mcpOn()
	on.setAssistants(ctx, store.AssistantsOn)
	w.enforceApplied(t)
	var id uuid.UUID
	w.inTenant(t, w.team, func(tx pgx.Tx) error {
		service := uuid.New()
		var apiKey uuid.UUID
		if _, err := tx.Exec(ctx, `INSERT INTO users (id, tenant_id, email, public_key, role) VALUES ($1, $2, $3, $4, 'service')`,
			service, w.team, service.String()[:8]+"@service.test", random(t, 32)); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO api_keys (tenant_id, prefix, key_hash, created_by) VALUES ($1, $2, 'x', $3) RETURNING id`,
			w.team, uuid.NewString()[:8], w.owner).Scan(&apiKey); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO mcp_connections (tenant_id, request_id, api_key_id, created_by, client_name, redirect_host,
			device_count, reader_kid, status, expires_at, kind, service_user_id, key_mode, consent_version, reader, send_mode)
			VALUES ($1, 'req-resume', $2, $3, 'Claude', 'claude.ai', 1, 'kid', 'active', clock_timestamp() + interval '1 day',
			'content', $4, 'ephemeral', 3, 'enclave', 'draft') RETURNING id`, w.team, apiKey, w.owner, service).Scan(&id)
	})
	paused := func(what string, want bool) {
		t.Helper()
		var got bool
		if err := pg.InTenantTx(ctx, w.pool, w.team.String(), func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT send_paused_at IS NOT NULL FROM mcp_connections WHERE id = $1`, id).Scan(&got)
		}); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("%s: paused %v, want %v", what, got, want)
		}
	}
	act := func(kind, params string) row {
		t.Helper()
		return row{kind: kind, ws: &w.team, actor: w.sub, target: onRow(id.String()), params: params,
			docs: map[uuid.UUID]int64{w.sub: w.version(t, w.sub)}}
	}
	asked := w.asked()
	w.staleBy(ctx, t, w.sub, "2 hours")
	w.fake.SetDown(true)

	w.judge(t, "a pause, the actor stale", on, act(kc.OpMCPSendPause, mcpPause), "")
	paused("after the pause", true)
	if n := asked.of(w.sub); n != 0 {
		t.Fatalf("a pause asked for its actor %d times", n)
	}
	w.judge(t, "a resume, the actor stale", on, act(kc.OpMCPSendResume, mcpResume), kc.CodeMembershipsUnconfirmed)
	paused("after the refused resume", true)

	w.fake.SetDown(false)
	w.later(staleRetry)
	before := asked.of(w.sub)
	w.judge(t, "a resume, the actor confirmed", on, act(kc.OpMCPSendResume, mcpResume), "")
	paused("after the resume", false)
	if asked.of(w.sub) == before {
		t.Fatal("the resume ran without asking for its stale actor")
	}
}

// TestMCPVectorsRun: each valid MCP command of wire-commands.json, its
// params and target as the kit wrote them, signed again on the world's
// ids (its actor, the team's owner, and the team) and run by the executor
// with the assistants switch on and every operator gate on: a row kind
// names a row that is no UUID ("conn_7", "key_9"), so not_found; a switch
// kind is judged as the switches stand, in the file's order (a model of
// the stored switches: switch_off ran with its fixed also_off, switch_on
// state_changed against the stored set, then switch_off for a switch it
// rides on that is off, else ran); each at a seq, and its result posts.
func TestMCPVectorsRun(t *testing.T) {
	var v commandVectors
	readVectors(t, "wire-commands.json", &v)
	w := newSnapshotWorld(t)
	ctx := context.Background()
	sw := w.executorOf(t, store.SettingsOn, &membershiptest.Logs{})
	sw.cfg.Assistants = mcpOn()
	sw.setAssistants(ctx, store.AssistantsOn)
	gen := w.generation(t)
	secret := membershiptest.Secret(t)
	verify := func(raw json.RawMessage) (kc.Command, error) { return kc.VerifyCommand(raw, App, []string{secret}) }
	// The model: each switch's stored set, none at first; the default is
	// on (mcpOn).
	stored := map[string]*bool{}
	value := func(name string) bool { return stored[name] == nil || *stored[name] }
	needs := map[string][]string{kc.SwitchAttachments: {kc.SwitchText}, kc.SwitchDrafts: {kc.SwitchText},
		kc.SwitchAI: {kc.SwitchText, kc.SwitchAttachments}}
	falseV, trueV := false, true
	n, switchKinds := 0, 0
	for i, c := range v.Commands {
		var head struct {
			Kind   string `json:"kind"`
			Target struct {
				Switch string `json:"switch"`
			} `json:"target"`
			// Every kind's before is read here, before the mcp filter: its
			// values are each kind's own (a label, a can list), so raw.
			Params struct {
				Before map[string]json.RawMessage `json:"before"`
			} `json:"params"`
		}
		if err := json.Unmarshal(c.Value, &head); err != nil {
			t.Fatal(err)
		}
		if c.App != App || !c.Valid || !strings.HasPrefix(head.Kind, "mcp.") {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(c.Value, &m); err != nil {
			t.Fatal(err)
		}
		id, err := uuid.NewV7()
		if err != nil {
			t.Fatal(err)
		}
		st, err := w.contract.SettingsState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		m["id"], m["generation"], m["cseq"], m["wseq"] = id.String(), gen.String(), st.FeedCursor+1, 4000+i
		m["actor"], m["workspace_id"] = w.sub.String(), w.team.String()
		m["based_on"] = map[string]any{"state_seq": 1, "docs": map[string]int64{w.sub.String(): w.version(t, w.sub)}}
		m["issued_at"], m["first_issued_at"] = now.Format(time.RFC3339), now.Format(time.RFC3339)
		if m["expires_at"] != nil {
			m["expires_at"] = now.Add(5 * time.Minute).Format(time.RFC3339)
		}
		delete(m, "mac")
		unsigned, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := kc.SignCommand(unsigned, App, secret)
		if err != nil {
			t.Fatal(err)
		}
		take, unreadable, err := decideCommand(App, verify, gen.String(), now, kc.CommandFeedItem{CSeq: st.FeedCursor + 1, Command: signed},
			func(uuid.UUID) (string, error) { return kc.KindTeam, nil })
		if err != nil || unreadable != nil || take.Verdict != "" || take.Decoded == nil {
			t.Fatalf("%s: the take's decision: %+v %v %v", c.Name, take, unreadable, err)
		}
		res, err := w.contract.TakeCommands(ctx, store.ContractCommandPage{SeenGeneration: gen, After: st.FeedCursor, NextAfter: st.FeedCursor + 1,
			SignedAt: now, Items: []store.ContractCommandTake{take}})
		if err != nil || !res.Committed || res.New != 1 {
			t.Fatalf("%s: the take: %+v %v", c.Name, res, err)
		}
		w.runNext(t, sw)
		got, _ := w.ledgerRow(t, id.String())
		outcome, code := store.CommandRefused, kc.CodeNotFound
		name := head.Target.Switch
		switch head.Kind {
		case kc.OpMCPSwitchOff:
			switchKinds++
			outcome, code = store.CommandRan, ""
			stored[name] = &falseV
			for _, dep := range store.MCPSwitchDependents(name) {
				stored[dep] = &falseV
			}
			if off, ok := w.alsoOffOf(t, id); !ok || !slices.Equal(off, store.MCPSwitchDependents(name)) {
				t.Errorf("%s: also_off %v %v", c.Name, off, ok)
			}
		case kc.OpMCPSwitchOn:
			switchKinds++
			raw, has := head.Params.Before["set"]
			if !has {
				t.Fatalf("%s: no before.set", c.Name)
			}
			var before *bool
			if err := json.Unmarshal(raw, &before); err != nil {
				t.Fatalf("%s: before.set: %v", c.Name, err)
			}
			cur := stored[name]
			switch {
			case (cur == nil) != (before == nil) || cur != nil && *cur != *before:
				code = kc.CodeStateChanged
			case slices.ContainsFunc(needs[name], func(s string) bool { return !value(s) }):
				code = kc.CodeSwitchOff
			default:
				outcome, code = store.CommandRan, ""
				stored[name] = &trueV
			}
		}
		if got.outcome != outcome || got.code != code || got.stateSeq == nil {
			t.Fatalf("%s: %+v, want %s %q at a seq", c.Name, got, outcome, code)
		}
		n++
	}
	if n < 10 || switchKinds < 6 {
		t.Fatalf("%d MCP vectors run, %d of a switch kind", n, switchKinds)
	}
	rows, err := w.contract.UndeliveredResults(ctx, 500)
	if err != nil || len(rows) != n {
		t.Fatalf("%d results for %d rows: %v", len(rows), n, err)
	}
	for _, r := range rows {
		if _, why := resultOf(r); why != "" {
			t.Errorf("the result of a %s (%s %s) would not post: %s", r.Kind, r.Outcome, r.Code, why)
		}
	}
}

// TestMCPSwitchShownInBothSections (the platform's note 8): a switch_off
// of text that ran makes the mcp and integrations sections due in its
// act, and the leader then sends both at or above the result's seq: mcp
// with text set false and not effective, integrations with ai_enabled
// false, both measured from the database.
func TestMCPSwitchShownInBothSections(t *testing.T) {
	w := newSnapshotWorld(t)
	ctx := context.Background()
	w.settingsOn(t, store.SettingsOn)
	sw := w.executorOf(t, store.SettingsOn, &membershiptest.Logs{})
	sw.cfg.Assistants = mcpOn()
	sw.setAssistants(ctx, store.AssistantsOn)
	id := w.take(t, row{kind: kc.OpMCPSwitchOff, ws: &w.team, actor: w.sub, target: onSwitch(kc.SwitchText), params: mcpOff,
		docs: map[uuid.UUID]int64{w.sub: w.version(t, w.sub)}})
	w.runNext(t, sw)
	got, _ := w.ledgerRow(t, id.String())
	if got.outcome != store.CommandRan || got.stateSeq == nil {
		t.Fatalf("the switch_off: %+v", got)
	}
	seq := *got.stateSeq
	cfg := settingsTimes()
	cfg.sections = nil
	cfg.Assistants = mcpOn()
	run(t, w.settingsLeader(w.members, &membershiptest.Logs{}, cfg))
	eventually(t, soon, "an mcp section at the result's seq", func() bool {
		for _, s := range w.fake.Sections(w.team.String()) {
			if s.Section != kc.SectionMCP || s.Status != http.StatusOK || s.StateSeq < seq {
				continue
			}
			var doc kc.SettingsDoc
			if json.Unmarshal(s.Body, &doc) != nil || doc.Validate() != nil {
				continue
			}
			text := switchOf(t, mcpDataOf(t, doc), kc.SwitchText)
			return text.Set != nil && !*text.Set && !text.Effective
		}
		return false
	})
	eventually(t, soon, "an integrations section at the result's seq", func() bool {
		for _, s := range w.fake.Sections(w.team.String()) {
			if s.Section != kc.SectionIntegrations || s.Status != http.StatusOK || s.StateSeq < seq {
				continue
			}
			var doc kc.SettingsDoc
			if json.Unmarshal(s.Body, &doc) != nil || doc.Validate() != nil {
				continue
			}
			var data kc.IntegrationsSettings
			if kc.DecodeStrict(doc.Data, &data) != nil {
				continue
			}
			return !data.AIEnabled
		}
		return false
	})
}

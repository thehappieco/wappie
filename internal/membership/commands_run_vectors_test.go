package membership

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/membership/membershiptest"
	"whatserver2/internal/store"
)

// The kit's command vectors through the commands release's executor, and
// every result the executor and the acts write through the poster's own
// check: each is one the platform keeps (the kit's ValidateFor).

// TestVectorsThroughTheExecutor: every command of wire-commands.json that
// Wappie takes (Wappie's, valid for Wappie), and every actions case that
// runs, is taken into the ledger and judged by the executor in the mode
// on: each ends with a result, and every result posts. The flags vectors
// are judged past R0 now (step 12b): their actor is no one Wappie holds
// here, so not_held (TestFlagsVectorsRun runs them on the world's ids).
// So are wire-pairing.json's item.relink commands Wappie takes (kit
// v0.11.0), judged past R0 too, and the AI and MCP kinds with the
// assistants switch on (TestAIVectorsRun and TestMCPVectorsRun run them on
// the world's ids).
func TestVectorsThroughTheExecutor(t *testing.T) {
	var v commandVectors
	readVectors(t, "wire-commands.json", &v)
	w := newSnapshotWorld(t)
	ctx := context.Background()
	sw := w.executorOf(t, store.SettingsOn, &membershiptest.Logs{})
	sw.setAssistants(ctx, store.AssistantsOn)
	gen := w.generation(t)
	verify := func(raw json.RawMessage) (kc.Command, error) {
		return kc.VerifyCommand(raw, App, []string{vectorSecretA})
	}
	var bodies []json.RawMessage
	for _, c := range v.Commands {
		if c.App == App && c.Valid {
			bodies = append(bodies, c.Value)
		}
	}
	for _, a := range v.Actions {
		if a.App == App && a.Action == "run" {
			bodies = append(bodies, a.Value)
		}
	}
	var pairing pairingVectors
	readVectors(t, "wire-pairing.json", &pairing)
	for _, c := range pairing.Commands {
		if c.App == App && c.Valid {
			bodies = append(bodies, c.Value)
		}
	}
	taken := 0
	for i, raw := range bodies {
		var head struct {
			Generation string `json:"generation"`
			CSeq       int64  `json:"cseq"`
			IssuedAt   string `json:"issued_at"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			t.Fatal(err)
		}
		signed, err := time.Parse(time.RFC3339Nano, head.IssuedAt)
		if err != nil {
			t.Fatal(err)
		}
		take, unreadable, err := decideCommand(App, verify, head.Generation, signed, kc.CommandFeedItem{CSeq: head.CSeq, Command: raw},
			func(uuid.UUID) (string, error) { return kc.KindTeam, nil })
		if err != nil || unreadable != nil || take.Verdict != "" || take.Decoded == nil {
			continue
		}
		// One id per row, and a wseq past the memory's, so each runs.
		take.ID = uuid.New()
		if take.Decoded.WSeq != nil {
			wseq := int64(1000 + i)
			take.Decoded.WSeq = &wseq
		}
		st, err := w.contract.SettingsState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		res, err := w.contract.TakeCommands(ctx, store.ContractCommandPage{SeenGeneration: gen, After: st.FeedCursor, NextAfter: st.FeedCursor + 1,
			SignedAt: signed, Items: []store.ContractCommandTake{take}})
		if err != nil || !res.Committed || res.New != 1 {
			t.Fatalf("the take of a vector: %+v %v", res, err)
		}
		taken++
	}
	if taken < 40 {
		t.Fatalf("only %d vectors taken", taken)
	}
	for range taken {
		w.runNext(t, sw)
	}
	if _, ok, err := w.contract.NextCommand(ctx); err != nil || ok {
		t.Fatalf("a row left open: %v %v", ok, err)
	}
	rows, err := w.contract.UndeliveredResults(ctx, 500)
	if err != nil || len(rows) != taken {
		t.Fatalf("%d results for %d rows: %v", len(rows), taken, err)
	}
	flags, ai, mcp := map[string]int{}, map[string]int{}, map[string]int{}
	relinks := 0
	for _, r := range rows {
		if _, why := resultOf(r); why != "" {
			t.Errorf("the result of a %s (%s %s) would not post: %s", r.Kind, r.Outcome, r.Code, why)
		}
		switch r.Kind {
		case kc.OpItemFlagsRaise, kc.OpItemFlagsDrop, kc.OpItemAccessRemove:
			flags[r.Kind]++
			if r.Code == kc.CodeKindNotAccepted {
				t.Errorf("a %s vector was not accepted", r.Kind)
			}
		case kc.OpItemRelink:
			relinks++
			if r.Code == kc.CodeKindNotAccepted {
				t.Errorf("a %s vector was not accepted", r.Kind)
			}
		case kc.OpAIProviderKeyDelete, kc.OpAIIntegrationNarrow, kc.OpAIIntegrationRevoke:
			ai[r.Kind]++
			if r.Code == kc.CodeKindNotAccepted {
				t.Errorf("a %s vector was not accepted with the assistants switch on", r.Kind)
			}
		case kc.OpMCPConnectionRevoke, kc.OpMCPConnectionSeen, kc.OpMCPSendPause, kc.OpMCPSendResume, kc.OpMCPSwitchOn,
			kc.OpMCPSwitchOff, kc.OpMCPLegacyTokenRevoke:
			mcp[r.Kind]++
			if r.Code == kc.CodeKindNotAccepted {
				t.Errorf("a %s vector was not accepted with the assistants switch on", r.Kind)
			}
		}
	}
	if len(flags) != 3 {
		t.Errorf("the flags vectors judged: %v", flags)
	}
	if len(ai) != 3 {
		t.Errorf("the AI vectors judged: %v", ai)
	}
	if len(mcp) != 7 {
		t.Errorf("the MCP vectors judged: %v", mcp)
	}
	if relinks == 0 {
		t.Error("no item.relink vector judged")
	}
}

// TestAIVectorsRun: each valid AI command of wire-commands.json, its
// params and target as the kit wrote them, signed again on the world's
// ids (its actor, team and documents) and run by the executor with the
// assistants switch on, reaches the act: a first cap of 0 is
// invalid_value before its row is judged; every other one names a row
// that is no UUID ("pk_1", "ai_1"), one Wappie never wrote, so not_found;
// each at a seq, and its result posts.
func TestAIVectorsRun(t *testing.T) {
	var v commandVectors
	readVectors(t, "wire-commands.json", &v)
	w := newSnapshotWorld(t)
	ctx := context.Background()
	sw := w.executorOf(t, store.SettingsOn, &membershiptest.Logs{})
	sw.setAssistants(ctx, store.AssistantsOn)
	gen := w.generation(t)
	secret := membershiptest.Secret(t)
	verify := func(raw json.RawMessage) (kc.Command, error) { return kc.VerifyCommand(raw, App, []string{secret}) }
	n, firstCap := 0, false
	for i, c := range v.Commands {
		var head struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(c.Value, &head); err != nil {
			t.Fatal(err)
		}
		if c.App != App || !c.Valid || !strings.HasPrefix(head.Kind, "ai.") {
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
		m["id"], m["generation"], m["cseq"], m["wseq"] = id.String(), gen.String(), st.FeedCursor+1, 3000+i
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
		want := kc.CodeNotFound
		if c.Name == "a first cap" {
			want, firstCap = kc.CodeInvalidValue, true
		}
		if got.outcome != store.CommandRefused || got.code != want || got.stateSeq == nil {
			t.Fatalf("%s: %+v, want refused %s at a seq", c.Name, got, want)
		}
		n++
	}
	if n < 6 || !firstCap {
		t.Fatalf("%d AI vectors run; a first cap among them: %v", n, firstCap)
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

// TestRunResultsPost: every result the commands release's executor and
// acts write, kind by kind, passes the poster's check, the kit's
// ValidateFor, with its seq where the kind's code needs one.
func TestRunResultsPost(t *testing.T) {
	seq := int64(1794000000000)
	refused := func(code string, retry int, judged bool) store.ContractResult {
		r := store.ContractResult{ID: uuid.New(), Outcome: store.CommandRefused, Code: code, At: time.Now()}
		if retry > 0 {
			r.RetryAfter = &retry
		}
		if judged {
			r.StateSeq = &seq
		}
		return r
	}
	ran := func(detail string) store.ContractResult {
		r := store.ContractResult{ID: uuid.New(), Outcome: store.CommandRan, StateSeq: &seq, At: time.Now()}
		if detail != "" {
			r.Detail = json.RawMessage(detail)
		}
		return r
	}
	every := func(person bool) []store.ContractResult {
		out := []store.ContractResult{
			refused(kc.CodeKindNotAccepted, 0, true), refused(kc.CodeNotHeld, 0, !person),
			refused(kc.CodeMembershipsBehind, int(behindRetry/time.Second), true), refused(kc.CodeInvalidCommand, 0, false),
			refused(kc.CodeRateLimited, store.CommandStuckRetryAfter, true), refused(kc.CodeExpired, 0, false),
		}
		if !person {
			out = append(out, refused(kc.CodeNotFound, 0, true), refused(kc.CodeTeamClosed, 0, true),
				refused(kc.CodeMembershipsUnconfirmed, 0, true), refused(kc.CodeNotAuthorized, 0, true))
		}
		return out
	}
	cleaned := refused(kc.CodeLabelChanged, 0, true)
	cleaned.Detail = json.RawMessage(`{"cleaned": "Café"}`)
	for kind, own := range map[string][]store.ContractResult{
		kc.OpItemRename:              {ran(""), refused(kc.CodeStateChanged, 0, true), cleaned},
		kc.OpItemSyncStop:            {ran("")},
		kc.OpItemSyncResume:          {ran(""), refused(kc.CodeStateChanged, 0, true)},
		kc.OpItemRegistrationDelete:  {ran(""), refused(kc.CodeStateChanged, 0, true)},
		kc.OpPersonSignOutEverywhere: {ran(`{"sessions_ended": 3}`)},
		kc.OpPersonNoticesDismiss:    {ran(""), refused(kc.CodeStateChanged, 0, true)},
		kc.OpItemSyncNow: {ran(""), refused(kc.CodePaused, 0, true), refused(kc.CodeStoragePaused, 0, true), refused(kc.CodeNotLinked, 0, true),
			refused(kc.CodeReadOnly, 0, true), refused(kc.CodeItemBusy, 42, true), refused(kc.CodeConnectFailed, 0, true)},
		kc.OpItemFlagsRaise:      {ran(""), refused(kc.CodeStateChanged, 0, true)},
		kc.OpItemFlagsDrop:       {ran(""), refused(kc.CodeLastReader, 0, true)},
		kc.OpItemAccessRemove:    {ran(""), refused(kc.CodeLastReader, 0, true)},
		kc.OpAIProviderKeyDelete: {ran("")},
		kc.OpAIIntegrationNarrow: {ran(""), refused(kc.CodeInvalidValue, 0, true)},
		kc.OpAIIntegrationRevoke: {ran("")},
		kc.OpMCPConnectionRevoke: {ran("")},
		kc.OpMCPConnectionSeen:   {ran("")},
		kc.OpMCPSendPause:        {ran("")},
		kc.OpMCPSendResume:       {ran(""), refused(kc.CodeStateChanged, 0, true)},
		kc.OpMCPSwitchOn: {ran(""), refused(kc.CodeOwnerOnly, 0, true), refused(kc.CodeStateChanged, 0, true),
			refused(kc.CodeOperatorOff, 0, true), refused(kc.CodeSwitchOff, 0, true)},
		kc.OpMCPSwitchOff: {ran(`{"also_off": ["attachments", "drafts", "ai"]}`), ran(`{"also_off": ["ai"]}`), ran(`{"also_off": []}`),
			refused(kc.CodeOwnerOnly, 0, true)},
		kc.OpMCPLegacyTokenRevoke: {ran("")},
	} {
		person := kind == kc.OpPersonSignOutEverywhere || kind == kc.OpPersonNoticesDismiss
		for _, r := range append(own, every(person)...) {
			r.Kind = kind
			if _, why := resultOf(r); why != "" {
				t.Errorf("%s %s %s: %s", kind, r.Outcome, r.Code, why)
			}
		}
	}
}

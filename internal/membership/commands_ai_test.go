package membership

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/membership/membershiptest"
	"whatserver2/internal/store"
)

// TestAIKindsRun: the executor's path for the AI kinds (R4): the
// assistants switch off is kind_not_accepted; a narrowing's cap of 0 is
// invalid_value before anything else (the platform's P3), even on a row
// Wappie never had; a row Wappie has no row of is ran (P7); a target that
// is no UUID is not_found; and a recorded workspace Wappie has no tenants
// row of answers the tightenings ran (conformance fix 1), every result at
// a seq.
func TestAIKindsRun(t *testing.T) {
	w := newSnapshotWorld(t)
	ctx := context.Background()
	on := w.executorOf(t, store.SettingsOn, &membershiptest.Logs{})
	judge := func(what string, r row, outcome, code string) {
		t.Helper()
		id := w.take(t, r)
		w.runNext(t, on)
		got, _ := w.ledgerRow(t, id.String())
		if got.outcome != outcome || got.code != code || got.stateSeq == nil {
			t.Fatalf("%s: %+v, want %s %q at a seq", what, got, outcome, code)
		}
	}
	ai := func(kind string, ws uuid.UUID, target, params string) row {
		t.Helper()
		return row{kind: kind, ws: &ws, actor: w.sub, target: fmt.Sprintf(`{"row":%q}`, target), params: params,
			docs: map[uuid.UUID]int64{w.sub: w.version(t, w.sub)}}
	}
	gone := uuid.NewString()
	pause := `{"before":{"paused":false},"after":{"paused":true}}`
	capZero := `{"before":{"cap":null},"after":{"cap":0}}`

	judge("the switch off", ai(kc.OpAIIntegrationNarrow, w.team, gone, pause), store.CommandRefused, kc.CodeKindNotAccepted)
	on.setAssistants(ctx, store.AssistantsOn)

	judge("a cap of 0 on a row Wappie never had", ai(kc.OpAIIntegrationNarrow, w.team, gone, capZero), store.CommandRefused, kc.CodeInvalidValue)
	judge("a cap of 0 on a target that is no UUID", ai(kc.OpAIIntegrationNarrow, w.team, "nope", capZero), store.CommandRefused, kc.CodeInvalidValue)
	judge("a pause of no row", ai(kc.OpAIIntegrationNarrow, w.team, gone, pause), store.CommandRan, "")
	judge("a function off of no row", ai(kc.OpAIIntegrationNarrow, w.team, gone, `{"before":{"function:audio":true},"after":{"function:audio":false}}`),
		store.CommandRan, "")
	judge("a cap of no row", ai(kc.OpAIIntegrationNarrow, w.team, gone, `{"before":{"cap":null},"after":{"cap":10}}`), store.CommandRan, "")
	judge("a revoke of no row", ai(kc.OpAIIntegrationRevoke, w.team, gone, `{"delete_results":true}`), store.CommandRan, "")
	judge("a key delete of no key", ai(kc.OpAIProviderKeyDelete, w.team, gone, `{}`), store.CommandRan, "")
	judge("a target that is no UUID", ai(kc.OpAIProviderKeyDelete, w.team, "NOT-a-uuid", `{}`), store.CommandRefused, kc.CodeNotFound)
	judge("a target written as Wappie never writes one", ai(kc.OpAIIntegrationRevoke, w.team, uuid.New().URN(), `{"delete_results":false}`),
		store.CommandRefused, kc.CodeNotFound)

	// A recorded team Wappie has no tenants row of: the tightenings are
	// ran, a cap of 0 still invalid_value.
	far := uuid.New()
	w.exec(ctx, t, `INSERT INTO contract_workspaces (workspace_id, kind, named_at) VALUES ($1, 'team', clock_timestamp() - interval '1 minute')`, far)
	judge("a pause with no local workspace", ai(kc.OpAIIntegrationNarrow, far, gone, pause), store.CommandRan, "")
	judge("a revoke with no local workspace", ai(kc.OpAIIntegrationRevoke, far, gone, `{"delete_results":true}`), store.CommandRan, "")
	judge("a key delete with no local workspace", ai(kc.OpAIProviderKeyDelete, far, gone, `{}`), store.CommandRan, "")
	judge("a cap of 0 with no local workspace", ai(kc.OpAIIntegrationNarrow, far, gone, capZero), store.CommandRefused, kc.CodeInvalidValue)
	// A numbers kind there stays not_found.
	judge("a rename with no local workspace", row{kind: kc.OpItemRename, ws: &far, actor: w.sub, target: item(w.device), params: renameParams,
		docs: map[uuid.UUID]int64{w.sub: w.version(t, w.sub)}}, store.CommandRefused, kc.CodeNotFound)

	// The record holds it closed: team_closed before the no-tenants ran,
	// as in a closed team Wappie has the tenants row of.
	shut := uuid.New()
	w.exec(ctx, t, `INSERT INTO contract_workspaces (workspace_id, kind, status, named_at) VALUES ($1, 'team', 'closed',
		clock_timestamp() - interval '1 minute')`, shut)
	judge("a pause in a closed team with no local workspace", ai(kc.OpAIIntegrationNarrow, shut, gone, pause), store.CommandRefused, kc.CodeTeamClosed)
	judge("a key delete in a closed team with no local workspace", ai(kc.OpAIProviderKeyDelete, shut, gone, `{}`), store.CommandRefused, kc.CodeTeamClosed)
	judge("a rename in a closed team with no local workspace", row{kind: kc.OpItemRename, ws: &shut, actor: w.sub, target: item(w.device),
		params: renameParams, docs: map[uuid.UUID]int64{w.sub: w.version(t, w.sub)}}, store.CommandRefused, kc.CodeNotFound)
}

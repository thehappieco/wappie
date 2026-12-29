package numberacts

import (
	"context"

	"github.com/google/uuid"

	"whatserver2/internal/store"
)

// The console's AI kinds (R4: ai.provider_key_delete, ai.integration_narrow
// and ai.integration_revoke). Each act's checks and writes are one store
// transaction (store/contract_ai_acts.go), the same writes as Wappie's own
// AI tab; around it, what the tab's routes do with the process: the readers
// of the integrations an act ended are told after the commit, as the
// console's revoke tells them.

// AIProviderKeyDelete is ai.provider_key_delete of key: the integrations
// naming it end (ai_key_deleted), and their readers are told.
func (r *Runner) AIProviderKeyDelete(ctx context.Context, run Run, key uuid.UUID) (store.ContractAct, error) {
	act, ended, err := r.Store.RunAIProviderKeyDelete(ctx, run.contract(), key)
	r.tellEndedFor(ctx, ended, store.ReasonAIKeyDeleted)
	return act, err
}

// AIIntegrationNarrow is ai.integration_narrow of the integration id: it
// ends nothing, so its reader learns of it at its next status check.
func (r *Runner) AIIntegrationNarrow(ctx context.Context, run Run, id uuid.UUID, n store.AINarrow) (store.ContractAct, error) {
	return r.Store.RunAIIntegrationNarrow(ctx, run.contract(), id, n)
}

// AIIntegrationRevoke is ai.integration_revoke of the integration id, with
// its results deleted when deleteResults: its reader is told it ended.
func (r *Runner) AIIntegrationRevoke(ctx context.Context, run Run, id uuid.UUID, deleteResults bool) (store.ContractAct, error) {
	act, ended, err := r.Store.RunAIIntegrationRevoke(ctx, run.contract(), id, deleteResults)
	r.tellEndedFor(ctx, ended, store.ReasonConsole)
	return act, err
}

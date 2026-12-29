package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"whatserver2/internal/pg"
)

// The assistants' share of the settings part (R4/R5; migration 0056): the
// integrations and mcp sections and their ai.* and mcp.* kinds, which
// Wappie's own producer sends and runs. Their switch is
// contract_settings_state.assistants, which an operator turns on once the
// platform is told (whatserverd contract assistants on --platform-told):
// while it is off both sections go with accepts [] and the leader answers
// their kinds kind_not_accepted, but a row delivered again, which runs (a
// restore's tightening is never held back).

// The assistants switch's values (contract_settings_state.assistants).
const (
	AssistantsOff = "off"
	AssistantsOn  = "on"
)

// AssistantsSections are the switch's sections, in key order.
var AssistantsSections = []string{SectionIntegrations, SectionMCP}

// AssistantsAgainCheck is how long an ai.* or mcp.* row delivered again
// may stay open before --check tells it: the leader runs it within its
// idle whatever the switch, and 0056's down-step refuses while one is
// open.
const AssistantsAgainCheck = 5 * time.Minute

// assistantKindsSQL is a ledger row of one of the switch's kinds.
const assistantKindsSQL = `(kind LIKE 'ai.%' OR kind LIKE 'mcp.%')`

// ErrAssistantsMode is a value the assistants switch does not have.
var ErrAssistantsMode = errors.New("store: the assistants switch is off or on")

// AssistantsChange is what a switch of the assistants switch did.
type AssistantsChange struct {
	From, To string
	// Changed: the switch was the other way; a switch to the value it has
	// changes nothing.
	Changed bool
}

// SetAssistants turns the assistants switch on or off in one transaction,
// in 12a's order: contract_settings_state, then the integrations and mcp
// sections of every recorded workspace due now, in key order, their parks
// released for one try (their accepts change), and every process's
// contract loop woken (ContractModeChannel, "assistants": Wappie Cloud
// drops it, so it measures nothing again). Either way needs platformTold
// (ErrSettingsTellPlatform, nothing changed): the platform reads both
// sections' accepts as what Wappie runs.
func (c *Contract) SetAssistants(ctx context.Context, mode string, platformTold bool) (AssistantsChange, error) {
	if mode != AssistantsOff && mode != AssistantsOn {
		return AssistantsChange{}, ErrAssistantsMode
	}
	if !platformTold {
		return AssistantsChange{}, ErrSettingsTellPlatform
	}
	var out AssistantsChange
	err := retryDeadlock(ctx, func() error {
		return pg.InTx(ctx, c.pool, func(tx pgx.Tx) error {
			settings, err := lockSettingsTx(ctx, tx)
			if err != nil {
				return err
			}
			out = AssistantsChange{From: settings.Assistants, To: mode}
			if settings.Assistants == mode {
				return nil
			}
			out.Changed = true
			if _, err := tx.Exec(ctx, `UPDATE contract_settings_state SET assistants = $1, updated_at = clock_timestamp()`, mode); err != nil {
				return err
			}
			if err := sectionsDueTx(ctx, tx, AssistantsSections, AssistantsSections); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `SELECT pg_notify($1, 'assistants')`, ContractModeChannel)
			return err
		})
	})
	return out, err
}

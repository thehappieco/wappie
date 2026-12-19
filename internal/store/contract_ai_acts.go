package store

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/mcpview"
)

// The console's acts on a workspace's AI area (R4; the spec's 14.7
// ai.provider_key_delete, ai.integration_narrow and ai.integration_revoke;
// the plan's 4.2 and the platform's P3 and P7). Each is a tightening, run
// as the numbers acts are (workspaceAct, 3.4's lock order: the record, the
// ledger row, the wseq memory, the tenants row, then the target row FOR
// UPDATE and what it ends), and writes the same rows as Wappie's own AI tab
// (deleteKeychainItemTx, writeAIControlsTx, revokeAITx), so the two agree
// by construction. Its integrations section is due at once after it. None
// is held by the AI switches: taking away is never blocked.
//
// One gone rule (P7): a row id with no row in the workspace is ran,
// nothing written, before the role (a workspace Wappie has no tenants row
// of too: conformance fix 1); a row present in any state is judged by the
// role first, then counts as done when it has already ended (a deleted key,
// an ended integration); a row of the other kind is not_found.

// ErrInvalidNarrow is an ai.integration_narrow whose change is none of the
// kit's (the kit refused it first): the executor answers it
// invalid_command. A cap of 0 is the executor's invalid_value, judged
// before the act (P3).
var ErrInvalidNarrow = errors.New("store: an ai.integration_narrow's params are not a change its kind allows")

// AINarrow is one ai.integration_narrow's change, its params' after:
// exactly one of a pause, a function switched off, or a monthly cap of
// Cap tokens (at least 1).
type AINarrow struct {
	Pause    bool
	Function string
	CapSet   bool
	Cap      int64
}

func (n AINarrow) valid() bool {
	set := 0
	if n.Pause {
		set++
	}
	if n.Function != "" {
		if !slices.Contains(AIFeatures, n.Function) {
			return false
		}
		set++
	}
	if n.CapSet {
		if n.Cap < 1 {
			return false
		}
		set++
	}
	return set == 1
}

// creatorOrManager is ai.integration_narrow's and ai.integration_revoke's
// rule, Wappie's own AI tab's: an owner or admin by the local role and the
// document's both, or its creator holding both a local role and one in the
// document.
func creatorOrManager(r ActorRoles, creator bool) bool {
	return managerRole(r.Local) && managerRole(r.Doc) || r.Local != "" && r.Doc != "" && creator
}

// aiActRow is what an AI act reads of its target connection, held FOR
// UPDATE.
type aiActRow struct {
	kind, reader string
	createdBy    uuid.UUID
	// live: pending, active or reseal, and before its deadline.
	live, paused bool
	off          []string
	capTokens    *int64
	config       []byte
}

// limit is the row's monthly limit as the integrations section shows it:
// its cap below the sealed budget, else the budget (the most a budget can
// be when its configuration does not read).
func (r aiActRow) limit() int64 {
	budget := int64(aiMonthlyTokensMax)
	if cfg, err := ParseAIConfig(r.config); err == nil {
		budget = cfg.Budget.MonthlyTokens
	}
	return mcpview.CapLimit(r.capTokens, budget)
}

// aiActRowTx reads and locks the connection id of workspace, whatever its
// kind; false when the workspace has none of that id.
func aiActRowTx(ctx context.Context, tx pgx.Tx, workspace, id uuid.UUID) (aiActRow, bool, error) {
	var r aiActRow
	var config string
	err := tx.QueryRow(ctx, `SELECT kind, reader, created_by,
			status IN ('pending', 'active', 'reseal') AND expires_at > clock_timestamp(),
			ai_paused_at IS NOT NULL, ai_off, ai_cap_tokens, coalesce(ai_config::text, '')
		FROM mcp_connections WHERE id = $1 AND tenant_id = $2 FOR UPDATE`, id, workspace).
		Scan(&r.kind, &r.reader, &r.createdBy, &r.live, &r.paused, &r.off, &r.capTokens, &config)
	if errors.Is(err, pgx.ErrNoRows) {
		return aiActRow{}, false, nil
	}
	if err != nil {
		return aiActRow{}, false, err
	}
	r.config = []byte(config)
	return r, true, nil
}

// aiAct runs an AI kind's act: workspaceAct with the integrations section,
// a tightening.
func (c *Contract) aiAct(ctx context.Context, run ContractRun, body func(tx pgx.Tx) (actWrite, error)) (ContractAct, error) {
	return c.workspaceAct(ctx, run, []string{SectionIntegrations}, true, body)
}

// RunAIProviderKeyDelete is ai.provider_key_delete of key (Wappie's own
// keychain delete): no item of that id in the workspace is ran; another
// person's is not_authorized, a deleted one too (P7: the owner before
// deleted_at), and only its owner with a role in the stored document may
// (no local role needed: a person's key is theirs); one already deleted is
// ran. Its envelope is emptied, it is marked deleted, and every live AI
// integration naming it ends, ai_key_deleted, in the act's transaction:
// ended are those, for their readers to be told after the commit, only
// for a ran.
func (c *Contract) RunAIProviderKeyDelete(ctx context.Context, run ContractRun, key uuid.UUID) (ContractAct, []EndedConnection, error) {
	var ended []EndedConnection
	act, err := c.aiAct(ctx, run, func(tx pgx.Tx) (actWrite, error) {
		ended = nil
		var owner uuid.UUID
		var deleted bool
		err := tx.QueryRow(ctx, `SELECT user_id, deleted_at IS NOT NULL FROM ai_keychain WHERE id = $1 AND tenant_id = $2 FOR UPDATE`,
			key, run.Workspace).Scan(&owner, &deleted)
		if errors.Is(err, pgx.ErrNoRows) {
			return ran(), nil
		}
		if err != nil {
			return actWrite{}, err
		}
		roles, err := actorRolesTx(ctx, tx, run, nil)
		switch {
		case err != nil:
			return actWrite{}, err
		case owner != run.User || roles.Doc == "":
			return refusedWith(kc.CodeNotAuthorized), nil
		case deleted:
			return ran(), nil
		}
		if ended, err = deleteKeychainItemTx(ctx, tx, run.Workspace, run.User, key); err != nil {
			return actWrite{}, err
		}
		return ran(), nil
	})
	if err != nil || act.Result.Outcome != CommandRan {
		return act, nil, err
	}
	return act, ended, nil
}

// RunAIIntegrationNarrow is ai.integration_narrow of the integration id
// (Wappie's own AI tab's pause, function off and cap): no connection of
// that id is ran; one of another kind not_found; then the creator or an
// owner or admin (creatorOrManager); an ended one, or one past its
// deadline, is ran with nothing written. A pause keeps its first time; a
// function goes off with those already off; a cap is written only below
// the limit the section shows (a cap at or above it changes nothing:
// ran). Never held by the AI switches.
func (c *Contract) RunAIIntegrationNarrow(ctx context.Context, run ContractRun, id uuid.UUID, n AINarrow) (ContractAct, error) {
	if !n.valid() {
		return ContractAct{}, ErrInvalidNarrow
	}
	return c.aiAct(ctx, run, func(tx pgx.Tx) (actWrite, error) {
		row, found, err := aiActRowTx(ctx, tx, run.Workspace, id)
		switch {
		case err != nil:
			return actWrite{}, err
		case !found:
			return ran(), nil
		case row.kind != KindAI:
			return refusedWith(kc.CodeNotFound), nil
		}
		roles, err := actorRolesTx(ctx, tx, run, nil)
		switch {
		case err != nil:
			return actWrite{}, err
		case !creatorOrManager(roles, row.createdBy == run.User):
			return refusedWith(kc.CodeNotAuthorized), nil
		case !row.live:
			return ran(), nil
		}
		var in AIControls
		switch {
		case n.Pause:
			if row.paused {
				return ran(), nil
			}
			paused := true
			in.Paused = &paused
		case n.Function != "":
			if slices.Contains(row.off, n.Function) {
				return ran(), nil
			}
			off := append(slices.Clone(row.off), n.Function)
			slices.Sort(off)
			in.Off = &off
		default:
			if n.Cap >= row.limit() {
				return ran(), nil
			}
			limit := n.Cap
			in.CapSet, in.Cap = true, &limit
		}
		if err := writeAIControlsTx(ctx, tx, run.Workspace, id.String(), in); err != nil {
			return actWrite{}, err
		}
		return ran(), nil
	})
}

// RunAIIntegrationRevoke is ai.integration_revoke of the integration id
// (Wappie's own AI tab's revoke): no connection of that id is ran; one of
// another kind not_found; then creatorOrManager; then the write REST makes
// (revokeAITx: ended revoked, reason console, if it was live, and with
// deleteResults its results deleted, an ended one's too). ended is the
// connection ended, for its reader to be told after the commit, only for
// a ran that ended it.
func (c *Contract) RunAIIntegrationRevoke(ctx context.Context, run ContractRun, id uuid.UUID, deleteResults bool) (ContractAct, []EndedConnection, error) {
	var ended []EndedConnection
	act, err := c.aiAct(ctx, run, func(tx pgx.Tx) (actWrite, error) {
		ended = nil
		row, found, err := aiActRowTx(ctx, tx, run.Workspace, id)
		switch {
		case err != nil:
			return actWrite{}, err
		case !found:
			return ran(), nil
		case row.kind != KindAI:
			return refusedWith(kc.CodeNotFound), nil
		}
		roles, err := actorRolesTx(ctx, tx, run, nil)
		switch {
		case err != nil:
			return actWrite{}, err
		case !creatorOrManager(roles, row.createdBy == run.User):
			return refusedWith(kc.CodeNotAuthorized), nil
		}
		live, _, err := revokeAITx(ctx, tx, run.Workspace, id.String(), deleteResults)
		if err != nil {
			return actWrite{}, err
		}
		if live {
			ended = []EndedConnection{{ID: id.String(), Reader: row.reader}}
		}
		return ran(), nil
	})
	if err != nil || act.Result.Outcome != CommandRan {
		return act, nil, err
	}
	return act, ended, nil
}

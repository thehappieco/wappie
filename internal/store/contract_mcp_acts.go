package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/mcpview"
)

// The console's acts on a workspace's assistants (R5; the spec's 14.7
// mcp.connection_revoke, mcp.connection_seen, mcp.send_pause,
// mcp.send_resume, mcp.switch_on, mcp.switch_off and
// mcp.legacy_token_revoke; the plan's 4.2 and the platform's P1, P3, P5,
// P7 and P8). Each runs as the numbers and AI acts do (workspaceAct, 3.4's
// lock order: the record, the ledger row, the wseq memory, the tenants row
// FOR UPDATE, then the target row FOR UPDATE and what it ends), and writes
// the same rows as Wappie's own MCP tab (endMCPConnectionTx, markSeenTx,
// writeSendPausedTx; the switches' one UPDATE of the tenants row), so the
// two agree by construction. Its mcp section is due at once after it, and
// a switch's integrations section too (its ai_enabled follows the
// switches). None is held by the switches or the operator's kill
// switches, but switch_on, which widens.
//
// One gone rule for the tightenings (P7): a row id with no row in the
// workspace is ran, nothing written, before the role (a workspace Wappie
// has no tenants row of too: conformance fix 1); a row present in any
// state is judged by the role first, then counts as done when what the
// kind takes away is gone already; a row of the other kind (an AI
// integration), or a key that is no old local MCP token, is not_found.
// send_resume and connection_seen are no tightenings: no row is
// not_found.

// ErrInvalidSwitch is a switch kind's target that is none of the four
// (the kit refused it first): the executor answers it invalid_command.
var ErrInvalidSwitch = errors.New("store: an mcp switch command names no switch of the four")

// mcpSwitchColumns are the tenants columns of the kit's four switches.
var mcpSwitchColumns = map[string]string{
	kc.SwitchText: "mcp_text", kc.SwitchAttachments: "mcp_media", kc.SwitchDrafts: "mcp_send", kc.SwitchAI: "mcp_ai",
}

// mcpSwitchNeeds are the switches each one rides on (mcpview.Effective):
// attachments and drafts on text, AI on attachments and so on text.
var mcpSwitchNeeds = map[string][]string{
	kc.SwitchText: {}, kc.SwitchAttachments: {kc.SwitchText}, kc.SwitchDrafts: {kc.SwitchText},
	kc.SwitchAI: {kc.SwitchText, kc.SwitchAttachments},
}

// MCPSwitchDependents are the switches an mcp.switch_off of name turns off
// with it, in the kit's order, whatever their set, null included (the
// spec's 14.7; the platform's P1): text's attachments, drafts and AI;
// attachments' AI; none for drafts and AI. The same list on a switch off
// already, and on a rerun. Nil for a name that is none of the four.
func MCPSwitchDependents(name string) []string {
	switch name {
	case kc.SwitchText:
		return []string{kc.SwitchAttachments, kc.SwitchDrafts, kc.SwitchAI}
	case kc.SwitchAttachments:
		return []string{kc.SwitchAI}
	case kc.SwitchDrafts, kc.SwitchAI:
		return []string{}
	}
	return nil
}

// MCPSwitchGate is the operator's half an mcp.switch_on is judged by: the
// deployment's default of a switch never set (WS_MCP_WORKSPACE_DEFAULT),
// and each switch's operator as the mcp section shows it
// (mcpview.Operator.Own: the connector on, the workspace not denied, the
// switch's own kill switch on; the platform's P4).
type MCPSwitchGate struct {
	Default bool
	Own     mcpview.Values
}

// switchValue is v's answer for the switch name.
func switchValue(v mcpview.Values, name string) bool {
	switch name {
	case kc.SwitchText:
		return v.Text
	case kc.SwitchAttachments:
		return v.Attachments
	case kc.SwitchDrafts:
		return v.Drafts
	case kc.SwitchAI:
		return v.AI
	}
	return false
}

// storedSwitch is a's stored value of the switch name, nil while unset.
func storedSwitch(a AssistantSwitches, name string) *bool {
	switch name {
	case kc.SwitchText:
		return a.Text
	case kc.SwitchAttachments:
		return a.Media
	case kc.SwitchDrafts:
		return a.Send
	case kc.SwitchAI:
		return a.AI
	}
	return nil
}

// sameSet reports whether two set values are the same JSON literal: both
// null, or both the same boolean.
func sameSet(a, b *bool) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// ownerRoles is the switches' rule, Wappie's own MCP tab's: the owner by
// the local role and the document's both (DS15).
func ownerRoles(r ActorRoles) bool { return r.Local == "owner" && r.Doc == "owner" }

// memberRoles is connection_seen's rule: any role here and in the
// document.
func memberRoles(r ActorRoles) bool { return r.Local != "" && r.Doc != "" }

// switchesReturning is what a switch act's UPDATE of the tenants row
// returns, AssistantSwitches' columns in its order.
const switchesReturning = `RETURNING mcp_text, mcp_media, mcp_send, mcp_ai, mcp_switched_at, mcp_switched_by`

// scanSwitches scans switchesReturning into a.
func scanSwitches(row pgx.Row, a *AssistantSwitches) error {
	return row.Scan(&a.Text, &a.Media, &a.Send, &a.AI, &a.SwitchedAt, &a.SwitchedBy)
}

// alsoOffDetail is an mcp.switch_off's ran detail, {"also_off": [...]}.
func alsoOffDetail(name string) (json.RawMessage, error) {
	return json.Marshal(map[string][]string{"also_off": MCPSwitchDependents(name)})
}

// mcpActRow is what an MCP act reads of its target connection, held FOR
// UPDATE.
type mcpActRow struct {
	kind, reader string
	createdBy    uuid.UUID
	// live: pending, active or reseal, and before its deadline.
	live     bool
	sendMode string
	paused   bool
}

// mcpActRowTx reads and locks the connection id of workspace, whatever its
// kind; false when the workspace has none of that id.
func mcpActRowTx(ctx context.Context, tx pgx.Tx, workspace, id uuid.UUID) (mcpActRow, bool, error) {
	var r mcpActRow
	err := tx.QueryRow(ctx, `SELECT kind, reader, created_by,
			status IN ('pending', 'active', 'reseal') AND expires_at > clock_timestamp(),
			coalesce(send_mode, ''), send_paused_at IS NOT NULL
		FROM mcp_connections WHERE id = $1 AND tenant_id = $2 FOR UPDATE`, id, workspace).
		Scan(&r.kind, &r.reader, &r.createdBy, &r.live, &r.sendMode, &r.paused)
	if errors.Is(err, pgx.ErrNoRows) {
		return mcpActRow{}, false, nil
	}
	if err != nil {
		return mcpActRow{}, false, err
	}
	return r, true, nil
}

// mcpAct runs an MCP row kind's act: workspaceAct with the mcp section.
func (c *Contract) mcpAct(ctx context.Context, run ContractRun, tightening bool, body func(tx pgx.Tx) (actWrite, error)) (ContractAct, error) {
	return c.workspaceAct(ctx, run, []string{SectionMCP}, tightening, body)
}

// RunMCPConnectionRevoke is mcp.connection_revoke of the connection id
// (Wappie's own MCP tab's revoke): no connection of that id is ran; an AI
// integration not_found; then an owner or admin by both sides
// (RuleAdmin); then the write REST makes (endMCPConnectionTx: ended
// revoked, reason console, if it was live; its drafts waiting revoked,
// its key revoked, a content connection's service account removed), an
// ended one's too. ended is the connection ended, for its reader to be
// told after the commit, only for a ran that ended it.
func (c *Contract) RunMCPConnectionRevoke(ctx context.Context, run ContractRun, id uuid.UUID) (ContractAct, []EndedConnection, error) {
	var ended []EndedConnection
	act, err := c.mcpAct(ctx, run, true, func(tx pgx.Tx) (actWrite, error) {
		ended = nil
		row, found, err := mcpActRowTx(ctx, tx, run.Workspace, id)
		switch {
		case err != nil:
			return actWrite{}, err
		case !found:
			return ran(), nil
		case row.kind == KindAI:
			return refusedWith(kc.CodeNotFound), nil
		}
		roles, err := actorRolesTx(ctx, tx, run, nil)
		switch {
		case err != nil:
			return actWrite{}, err
		case !roles.Allows(RuleAdmin):
			return refusedWith(kc.CodeNotAuthorized), nil
		}
		live, err := endMCPConnectionTx(ctx, tx, run.Workspace, id.String(), statusRevoked, ReasonConsole)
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

// RunMCPConnectionSeen is mcp.connection_seen of the connection id
// (Wappie's own banner's "seen", markSeenTx): no connection of that id, or
// an AI integration, is not_found (it is no tightening); then any role by
// both sides; an ended connection is marked too, and one seen already is
// ran with nothing written. It never answers state_changed.
func (c *Contract) RunMCPConnectionSeen(ctx context.Context, run ContractRun, id uuid.UUID) (ContractAct, error) {
	return c.mcpAct(ctx, run, false, func(tx pgx.Tx) (actWrite, error) {
		row, found, err := mcpActRowTx(ctx, tx, run.Workspace, id)
		switch {
		case err != nil:
			return actWrite{}, err
		case !found, row.kind == KindAI:
			return refusedWith(kc.CodeNotFound), nil
		}
		roles, err := actorRolesTx(ctx, tx, run, nil)
		switch {
		case err != nil:
			return actWrite{}, err
		case !memberRoles(roles):
			return refusedWith(kc.CodeNotAuthorized), nil
		}
		if err := markSeenTx(ctx, tx, run.Workspace, run.User, id.String(), true); err != nil {
			return actWrite{}, err
		}
		return ran(), nil
	})
}

// RunMCPSendPause is mcp.send_pause of the connection id (Wappie's own
// pause, writeSendPausedTx): no connection of that id is ran; an AI
// integration not_found; then the consenter or an owner or admin
// (creatorOrManager); then one ended, past its deadline, with no sending,
// or paused already, is ran with nothing written; else the pause, its
// first time kept.
func (c *Contract) RunMCPSendPause(ctx context.Context, run ContractRun, id uuid.UUID) (ContractAct, error) {
	return c.mcpAct(ctx, run, true, func(tx pgx.Tx) (actWrite, error) {
		row, found, err := mcpActRowTx(ctx, tx, run.Workspace, id)
		switch {
		case err != nil:
			return actWrite{}, err
		case !found:
			return ran(), nil
		case row.kind == KindAI:
			return refusedWith(kc.CodeNotFound), nil
		}
		roles, err := actorRolesTx(ctx, tx, run, nil)
		switch {
		case err != nil:
			return actWrite{}, err
		case !creatorOrManager(roles, row.createdBy == run.User):
			return refusedWith(kc.CodeNotAuthorized), nil
		case !row.live, row.sendMode == "", row.paused:
			return ran(), nil
		}
		if err := writeSendPausedTx(ctx, tx, run.Workspace, id.String(), true); err != nil {
			return actWrite{}, err
		}
		return ran(), nil
	})
}

// RunMCPSendResume is mcp.send_resume of the connection id (Wappie's own
// resume): no connection of that id, or an AI integration, is not_found
// (it is no tightening); then only its consenter, with a role here and in
// the document (the contract asks both sides, where Wappie's own route
// asks the consenter alone); then one ended, past its deadline, with no
// sending, or not paused (params.before says paused) is state_changed;
// else the pause is lifted.
func (c *Contract) RunMCPSendResume(ctx context.Context, run ContractRun, id uuid.UUID) (ContractAct, error) {
	return c.mcpAct(ctx, run, false, func(tx pgx.Tx) (actWrite, error) {
		row, found, err := mcpActRowTx(ctx, tx, run.Workspace, id)
		switch {
		case err != nil:
			return actWrite{}, err
		case !found, row.kind == KindAI:
			return refusedWith(kc.CodeNotFound), nil
		}
		roles, err := actorRolesTx(ctx, tx, run, nil)
		switch {
		case err != nil:
			return actWrite{}, err
		case !memberRoles(roles) || row.createdBy != run.User:
			return refusedWith(kc.CodeNotAuthorized), nil
		case !row.live, row.sendMode == "", !row.paused:
			return refusedWith(kc.CodeStateChanged), nil
		}
		if err := writeSendPausedTx(ctx, tx, run.Workspace, id.String(), false); err != nil {
			return actWrite{}, err
		}
		return ran(), nil
	})
}

// switchesTx reads the workspace's switches; the act holds its tenants
// row.
func switchesTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID) (AssistantSwitches, error) {
	var a AssistantSwitches
	err := scanSwitches(tx.QueryRow(ctx, `SELECT mcp_text, mcp_media, mcp_send, mcp_ai, mcp_switched_at, mcp_switched_by
		FROM tenants WHERE id = $1`, workspace), &a)
	return a, err
}

// RunMCPSwitchOn is mcp.switch_on of the switch name, before its
// params.before.set (nil for null), judged by gate (the platform's P3
// order, after the executor's retry gates): an owner by both sides
// (owner_only, P5); the stored set before, as the section publishes it
// straight from the column (state_changed); the operator allowing the
// switch and every switch it rides on (operator_off); every switch it
// rides on holding, set or by the default (switch_off). Then the switch is
// set true, with when and by whom, in the tenants row. switches are the
// values the write returned, for the process's cache, only for a ran.
// Sections due: mcp and integrations. A workspace Wappie has no tenants
// row of is not_found: it widens.
func (c *Contract) RunMCPSwitchOn(ctx context.Context, run ContractRun, name string, before *bool, gate MCPSwitchGate) (ContractAct,
	*AssistantSwitches, error) {
	col, ok := mcpSwitchColumns[name]
	if !ok {
		return ContractAct{}, nil, ErrInvalidSwitch
	}
	var out AssistantSwitches
	act, err := c.workspaceAct(ctx, run, AssistantsSections, false, func(tx pgx.Tx) (actWrite, error) {
		out = AssistantSwitches{}
		roles, err := actorRolesTx(ctx, tx, run, nil)
		switch {
		case err != nil:
			return actWrite{}, err
		case !ownerRoles(roles):
			return refusedWith(kc.CodeOwnerOnly), nil
		}
		stored, err := switchesTx(ctx, tx, run.Workspace)
		if err != nil {
			return actWrite{}, err
		}
		if !sameSet(storedSwitch(stored, name), before) {
			return refusedWith(kc.CodeStateChanged), nil
		}
		needs := mcpSwitchNeeds[name]
		if !switchValue(gate.Own, name) {
			return refusedWith(kc.CodeOperatorOff), nil
		}
		for _, need := range needs {
			if !switchValue(gate.Own, need) {
				return refusedWith(kc.CodeOperatorOff), nil
			}
		}
		for _, need := range needs {
			if !mcpview.Pick(storedSwitch(stored, need), gate.Default) {
				return refusedWith(kc.CodeSwitchOff), nil
			}
		}
		if err := scanSwitches(tx.QueryRow(ctx, `UPDATE tenants SET `+col+` = true, mcp_switched_at = now(), mcp_switched_by = $2
			WHERE id = $1 `+switchesReturning, run.Workspace, run.User), &out); err != nil {
			return actWrite{}, err
		}
		return ran(), nil
	})
	if err != nil || act.Result.Outcome != CommandRan {
		return act, nil, err
	}
	return act, &out, nil
}

// RunMCPSwitchOff is mcp.switch_off of the switch name: an owner by both
// sides (owner_only, P5), and no before or operator check (taking away is
// never blocked); then one UPDATE of the tenants row sets the switch and
// its dependents (MCPSwitchDependents) false, whatever their set (the
// owner's O5: a later switch_on of text leaves them off), and when and by
// whom only when a column changed. Its ran carries also_off, the fixed
// dependents, on a switch off already and in a workspace Wappie has no
// tenants row of too, where nothing is written. switches are the values
// the write returned, for the process's cache, only for a ran that wrote.
// Sections due: mcp and integrations.
func (c *Contract) RunMCPSwitchOff(ctx context.Context, run ContractRun, name string) (ContractAct, *AssistantSwitches, error) {
	col, ok := mcpSwitchColumns[name]
	if !ok {
		return ContractAct{}, nil, ErrInvalidSwitch
	}
	detail, err := alsoOffDetail(name)
	if err != nil {
		return ContractAct{}, nil, err
	}
	gone := ran()
	gone.result.Detail = detail
	cols := []string{col}
	for _, dep := range MCPSwitchDependents(name) {
		cols = append(cols, mcpSwitchColumns[dep])
	}
	set, changed := make([]string, 0, len(cols)), make([]string, 0, len(cols))
	for _, column := range cols {
		set = append(set, column+" = false")
		changed = append(changed, column+" IS DISTINCT FROM false")
	}
	moved := "(" + strings.Join(changed, " OR ") + ")"
	update := `UPDATE tenants SET ` + strings.Join(set, ", ") + `,
		mcp_switched_at = CASE WHEN ` + moved + ` THEN now() ELSE mcp_switched_at END,
		mcp_switched_by = CASE WHEN ` + moved + ` THEN $2::uuid ELSE mcp_switched_by END
		WHERE id = $1 ` + switchesReturning
	var out AssistantSwitches
	wrote := false
	act, err := c.workspaceActOr(ctx, run, AssistantsSections, &gone, func(tx pgx.Tx) (actWrite, error) {
		out, wrote = AssistantSwitches{}, false
		roles, err := actorRolesTx(ctx, tx, run, nil)
		switch {
		case err != nil:
			return actWrite{}, err
		case !ownerRoles(roles):
			return refusedWith(kc.CodeOwnerOnly), nil
		}
		if err := scanSwitches(tx.QueryRow(ctx, update, run.Workspace, run.User), &out); err != nil {
			return actWrite{}, err
		}
		wrote = true
		w := ran()
		w.result.Detail = detail
		return w, nil
	})
	if err != nil || act.Result.Outcome != CommandRan || !wrote {
		return act, nil, err
	}
	return act, &out, nil
}

// legacyAccountRemovableSQL is whether the standing account $2 that the
// old local MCP token $3 acts as may go with it, in workspace $1 (the
// spec's 14.7, "once a human reader remains on each item it holds"; the
// platform's P8): a service account ($4) still a member here, that no
// other live key acts as and no connection holds, on every number it
// holds a grant for at an epoch not retired, a person (no service
// account) holds the key at that epoch: an active account with an active,
// deadline-free membership and Read. sole_key_holders alone is not
// enough: a second standing account counts there as a backup. One a
// recovery kept for its keys goes by its own command alone (EndKeptService).
const legacyAccountRemovableSQL = `SELECT u.role = $4
	AND EXISTS (SELECT 1 FROM workspace_memberships m WHERE m.tenant_id = $1 AND m.user_id = $2 AND m.role = $4)
	AND NOT EXISTS (SELECT 1 FROM api_keys o WHERE o.tenant_id = $1 AND o.acts_as = $2 AND o.id <> $3 AND o.revoked_at IS NULL
		AND (o.expires_at IS NULL OR o.expires_at > now()))
	AND NOT EXISTS (SELECT 1 FROM mcp_connections c WHERE c.tenant_id = $1 AND c.service_user_id = $2)
	AND NOT EXISTS (SELECT 1 FROM contract_kept_services s WHERE s.tenant_id = $1 AND s.user_id = $2)
	AND NOT EXISTS (
		SELECT 1 FROM device_key_grants g
		JOIN device_archive_keys ak ON ak.device_id = g.device_id AND ak.epoch = g.epoch AND ak.retired_at IS NULL
		WHERE g.tenant_id = $1 AND g.user_id = $2
		  AND NOT EXISTS (
			SELECT 1 FROM device_key_grants p
			JOIN users pu ON pu.id = p.user_id AND pu.role <> $4 AND pu.status = 'active'
			JOIN workspace_memberships pm ON pm.tenant_id = p.tenant_id AND pm.user_id = p.user_id AND pm.status = 'active'
			     AND pm.expires_at IS NULL
			JOIN device_permissions pp ON pp.tenant_id = p.tenant_id AND pp.device_id = p.device_id AND pp.user_id = p.user_id AND pp.can_read
			WHERE p.tenant_id = g.tenant_id AND p.device_id = g.device_id AND p.epoch = g.epoch AND p.user_id <> g.user_id))
	FROM users u WHERE u.id = $2`

// removeLegacyAccountTx removes the standing account that the old local
// MCP token key acted as, when legacyAccountRemovableSQL holds and it is
// the last key holder of no number (strandedDevicesTx): removed reports
// whether it went. Otherwise it stays, and the janitor
// (RemoveKeptLegacyAccounts) removes it once the condition holds (P8): the
// console cannot ask again, since the revoked key left legacy_tokens. The
// caller holds the tenants row, then the key.
func removeLegacyAccountTx(ctx context.Context, tx pgx.Tx, tenant, key, account uuid.UUID) (removed bool, err error) {
	var removable bool
	err = tx.QueryRow(ctx, legacyAccountRemovableSQL, tenant, account, key, RoleService).Scan(&removable)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return false, nil
	case err != nil:
		return false, err
	case !removable:
		return false, nil
	}
	stranded, err := strandedDevicesTx(ctx, tx, tenant, account, nil)
	if err != nil || len(stranded) > 0 {
		return false, err
	}
	if err := removeServiceAccountTx(ctx, tx, tenant, account); err != nil {
		return false, err
	}
	return true, nil
}

// RunMCPLegacyTokenRevoke is mcp.legacy_token_revoke of the key id (an
// old local MCP token, the mcp section's legacy_tokens: its id, never its
// prefix): no key of that id in the workspace is ran; a key that is no
// old local MCP token, revoked_at aside (a connection's key, any other
// key), not_found; then an owner or admin by both sides (RuleAdmin, as
// Wappie's own key revoke asks). The key is revoked, as APIKeys.Revoke
// does, one revoked already is ran; and the standing account it acts as
// goes too, only when removeLegacyAccountTx lets it (a run on a key
// revoked already too), else it stays, the answer is still ran, and the
// janitor's RemoveKeptLegacyAccounts removes it once that holds. wrote
// reports a key revoked or an account removed, for the sockets to check
// their access again after the commit, only for a ran.
func (c *Contract) RunMCPLegacyTokenRevoke(ctx context.Context, run ContractRun, id uuid.UUID) (ContractAct, bool, error) {
	var wrote bool
	act, err := c.mcpAct(ctx, run, true, func(tx pgx.Tx) (actWrite, error) {
		wrote = false
		var legacy, revoked bool
		var actsAs *uuid.UUID
		err := tx.QueryRow(ctx, `SELECT `+legacyTokenSQL+`, k.revoked_at IS NOT NULL, k.acts_as FROM api_keys k
			WHERE k.id = $1 AND k.tenant_id = $3 FOR UPDATE OF k`, id, LegacyTokenPrefix, run.Workspace).Scan(&legacy, &revoked, &actsAs)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ran(), nil
		case err != nil:
			return actWrite{}, err
		case !legacy:
			return refusedWith(kc.CodeNotFound), nil
		}
		roles, err := actorRolesTx(ctx, tx, run, nil)
		switch {
		case err != nil:
			return actWrite{}, err
		case !roles.Allows(RuleAdmin):
			return refusedWith(kc.CodeNotAuthorized), nil
		}
		if !revoked {
			if _, err := tx.Exec(ctx, `UPDATE api_keys SET revoked_at = now() WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL`,
				id, run.Workspace); err != nil {
				return actWrite{}, err
			}
			wrote = true
		}
		if actsAs != nil {
			removed, err := removeLegacyAccountTx(ctx, tx, run.Workspace, id, *actsAs)
			if err != nil {
				return actWrite{}, err
			}
			wrote = wrote || removed
		}
		return ran(), nil
	})
	if err != nil || act.Result.Outcome != CommandRan {
		return act, false, err
	}
	return act, wrote, nil
}

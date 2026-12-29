package numberacts

import (
	"context"

	"github.com/google/uuid"

	"whatserver2/internal/store"
)

// The console's MCP kinds (R5: mcp.connection_revoke, mcp.connection_seen,
// mcp.send_pause, mcp.send_resume, mcp.switch_on, mcp.switch_off and
// mcp.legacy_token_revoke). Each act's checks and writes are one store
// transaction (store/contract_mcp_acts.go), the same writes as Wappie's own
// MCP tab; around it, what the tab's routes do with the process: the
// reader of a connection an act ended is told after the commit, a switch
// act's values go into this process's switches at once, and a revoked old
// token's sessions check their access again.

// Switches records a workspace's switches in the process's cache after a
// switch act changed them (*mcpauth.WorkspaceSwitches' Put, which reads
// the row again, so a later write that reached it first is never undone;
// the values the act's write returned only if that read fails): this
// process's gates answer them at once, as after Wappie's own switches
// route, and other processes within their refresh.
type Switches interface {
	Put(ctx context.Context, tenant uuid.UUID, a store.AssistantSwitches)
}

// putSwitches records a switch act's values, when it wrote any.
func (r *Runner) putSwitches(ctx context.Context, tenant uuid.UUID, a *store.AssistantSwitches) {
	if a != nil && r.Switches != nil {
		r.Switches.Put(ctx, tenant, *a)
	}
}

// MCPConnectionRevoke is mcp.connection_revoke of the connection id: its
// reader is told it ended.
func (r *Runner) MCPConnectionRevoke(ctx context.Context, run Run, id uuid.UUID) (store.ContractAct, error) {
	act, ended, err := r.Store.RunMCPConnectionRevoke(ctx, run.contract(), id)
	r.tellEndedFor(ctx, ended, store.ReasonConsole)
	return act, err
}

// MCPConnectionSeen is mcp.connection_seen of the connection id.
func (r *Runner) MCPConnectionSeen(ctx context.Context, run Run, id uuid.UUID) (store.ContractAct, error) {
	return r.Store.RunMCPConnectionSeen(ctx, run.contract(), id)
}

// MCPSendPause is mcp.send_pause of the connection id: the ledger refuses
// its next draft or send, as after Wappie's own pause.
func (r *Runner) MCPSendPause(ctx context.Context, run Run, id uuid.UUID) (store.ContractAct, error) {
	return r.Store.RunMCPSendPause(ctx, run.contract(), id)
}

// MCPSendResume is mcp.send_resume of the connection id.
func (r *Runner) MCPSendResume(ctx context.Context, run Run, id uuid.UUID) (store.ContractAct, error) {
	return r.Store.RunMCPSendResume(ctx, run.contract(), id)
}

// MCPSwitchOn is mcp.switch_on of the switch name, from before, judged by
// gate: its values go into the process's switches.
func (r *Runner) MCPSwitchOn(ctx context.Context, run Run, name string, before *bool, gate store.MCPSwitchGate) (store.ContractAct, error) {
	act, switches, err := r.Store.RunMCPSwitchOn(ctx, run.contract(), name, before, gate)
	r.putSwitches(ctx, run.Workspace, switches)
	return act, err
}

// MCPSwitchOff is mcp.switch_off of the switch name, its dependents with
// it: its values go into the process's switches, so this process's
// readers lose what it took away at their next status check.
func (r *Runner) MCPSwitchOff(ctx context.Context, run Run, name string) (store.ContractAct, error) {
	act, switches, err := r.Store.RunMCPSwitchOff(ctx, run.contract(), name)
	r.putSwitches(ctx, run.Workspace, switches)
	return act, err
}

// MCPLegacyTokenRevoke is mcp.legacy_token_revoke of the key id: the
// sessions open on this process check their access again, so one on the
// revoked key closes (ConnectionKey asks it not revoked), as Wappie's own
// key revoke closes it; other processes' within their periodic check.
func (r *Runner) MCPLegacyTokenRevoke(ctx context.Context, run Run, id uuid.UUID) (store.ContractAct, error) {
	act, wrote, err := r.Store.RunMCPLegacyTokenRevoke(ctx, run.contract(), id)
	r.accessChanged(wrote)
	return act, err
}

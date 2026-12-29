// Package mcpview holds the pure mappings both the assistants' own routes
// (internal/mcpauth) and the contract's integrations and mcp sections
// (internal/membership) read: what a workspace's assistant switches allow
// with the operator's gates, and what status a connection shows. It is a
// leaf (it imports nothing of Wappie's), so membership, which mcpauth
// imports, reads the same rules as mcpauth without an import cycle, and a
// section can never say something the console's own tab does not.
package mcpview

import "time"

// Set is a workspace's own switches as stored (tenants.mcp_text,
// mcp_media, mcp_send and mcp_ai): nil is a switch never set, which is
// the deployment's default.
type Set struct {
	Text, Attachments, Drafts, AI *bool
}

// Values are the four answers: text, attachments, drafts and AI.
type Values struct {
	Text, Attachments, Drafts, AI bool
}

// Pick is a switch as it holds: its own value, or def when never set.
func Pick(v *bool, def bool) bool {
	if v == nil {
		return def
	}
	return *v
}

// Effective is what holds in a workspace: each switch (def when never
// set) and what the operator allows of it (allowed: Text the operator's
// content gate and the platform's, Attachments, Drafts and AI the
// operator's own gate of each), attachments and drafts riding on text, AI
// on attachments, as mcpauth.WorkspaceSwitches answers every gate.
func Effective(set Set, def bool, allowed Values) Values {
	var v Values
	v.Text = Pick(set.Text, def) && allowed.Text
	v.Attachments = Pick(set.Attachments, def) && v.Text && allowed.Attachments
	v.Drafts = Pick(set.Drafts, def) && v.Text && allowed.Drafts
	v.AI = Pick(set.AI, def) && v.Attachments && allowed.AI
	return v
}

// Operator is the operator's configuration of one workspace: the
// connector (WS_MCP_ENABLED), the kill switches, whether the deny list
// names it, and whether the enclave reader's workspaces list it (every
// one, or it among those listed; false with no enclave reader).
type Operator struct {
	Enabled, ContentEnabled, MediaEnabled, SendEnabled, AIEnabled bool
	Denied, Listed                                                bool
}

// Allowed is what the operator allows the workspace, as config.MCP's
// ContentAllowed, MediaAllowed, SendAllowed and AIAllowed answer it.
func (o Operator) Allowed() Values {
	text := o.Enabled && o.ContentEnabled && !o.Denied && o.Listed
	return Values{Text: text, Attachments: text && o.MediaEnabled, Drafts: text && o.SendEnabled,
		AI: text && o.MediaEnabled && o.AIEnabled}
}

// Own is each kill switch as the operator set it for the workspace: the
// connector on, the workspace not denied, and the switch's own kill switch
// on, whatever the others (the platform's P4: a section's operator
// values).
func (o Operator) Own() Values {
	on := o.Enabled && !o.Denied
	return Values{Text: on && o.ContentEnabled, Attachments: on && o.MediaEnabled, Drafts: on && o.SendEnabled,
		AI: on && o.AIEnabled}
}

// TokenEffective is what a legacy token reads in a workspace (the
// platform's P2): its text and attachments switches, def when never set,
// with only the deny list over them, attachments riding on text.
func TokenEffective(set Set, def, denied bool) (text, attachments bool) {
	text = Pick(set.Text, def) && !denied
	attachments = text && Pick(set.Attachments, def)
	return text, attachments
}

// The connection statuses as stored (mcp_connections.status), and the
// ended one the kit shows.
const (
	StatusPending = "pending"
	StatusActive  = "active"
	StatusReseal  = "reseal"
	StatusRevoked = "revoked"
	StatusExpired = "expired"
	StatusPaused  = "paused"
	StatusEnded   = "ended"
)

// Live reports whether a stored status is a live one: pending, active or
// reseal.
func Live(status string) bool {
	return status == StatusPending || status == StatusActive || status == StatusReseal
}

// ListedStatus is the status Wappie's own AI list shows: an active or
// reseal row past its deadline is expired before the janitor writes it.
func ListedStatus(status string, expiresAt, now time.Time) string {
	if (status == StatusActive || status == StatusReseal) && !expiresAt.After(now) {
		return StatusExpired
	}
	return status
}

// Ended reports whether a connection has ended at now: revoked, expired,
// or live with its deadline at or before now.
func Ended(status string, expiresAt, now time.Time) bool {
	return !Live(status) || !expiresAt.After(now)
}

// IntegrationStatus is an AI integration's status in the integrations
// section (the kit's AIIntegration.Status), by precedence: ended (revoked,
// expired, or past its deadline at now), paused (live, its pause set),
// reseal, pending, active.
func IntegrationStatus(status string, expiresAt, now time.Time, paused bool) string {
	switch {
	case Ended(status, expiresAt, now):
		return StatusEnded
	case paused:
		return StatusPaused
	case status == StatusReseal:
		return StatusReseal
	case status == StatusPending:
		return StatusPending
	}
	return StatusActive
}

// CapLimit is an integration's monthly limit in tokens: its own cap where
// one is set and below the sealed budget, else the budget.
func CapLimit(capTokens *int64, budget int64) int64 {
	if capTokens != nil && *capTokens < budget {
		return *capTokens
	}
	return budget
}

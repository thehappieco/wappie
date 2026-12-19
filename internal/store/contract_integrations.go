package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/pg"
)

// The integrations section's read model (R4; the spec's 14.2 integrations
// section; the plan's 3.1): a platform workspace's AI area, measured in its
// own transaction after it takes its state_seq on the workspace's one
// clock, as the numbers section is (NumbersOf, DS3). It reads every live
// key and every integration, unfiltered: the platform narrows them to
// Wappie's own rule (a key to its owner only, an integration to the
// workspace's owners and admins and to its creator), so the section is
// wider than Wappie's own AI tab. Never an e-mail, a key's suffix or
// envelope, or a client's id.

// IntegrationsEndedFor is how long an ended integration stays in its
// section after it ended: an older one is left out, with no truncated.
const IntegrationsEndedFor = 90 * 24 * time.Hour

// ContractProviderKey is one live provider key of the workspace (a
// person's ai_keychain row): never the key, its suffix or envelope.
type ContractProviderKey struct {
	ID       uuid.UUID
	Provider string
	// Label is the label stored; the renderer cleans it.
	Label string
	// OwnerSub is the sub of the person it is, nil for one with none.
	OwnerSub  *uuid.UUID
	CreatedAt time.Time
}

// ContractIntegration is one AI integration (an mcp_connections row of
// kind ai) live, or ended within IntegrationsEndedFor of the measure.
type ContractIntegration struct {
	ID uuid.UUID
	// CreatedBySub is the sub of its creator, nil for one with none.
	CreatedBySub *uuid.UUID
	// Status is mcp_connections.status as stored; RevokeReason its
	// revoke_reason, "" for none.
	Status, RevokeReason string
	CreatedAt, ExpiresAt time.Time
	RevokedAt            *time.Time
	Paused               bool
	Off                  []string
	CapTokens            *int64
	// Config is ai_config as stored (ParseAIConfig reads it).
	Config []byte
	Alerts []AIAlert
	// AlertsUnreadable: the stored ai_alerts did not read as alerts.
	AlertsUnreadable bool
	// UsedTokens are its charged tokens of the measure's month, UTC.
	UsedTokens int64
}

// ContractIntegrations is what Wappie's own tables say of one platform
// workspace's integrations section, measured in the transaction that gave
// it Seq.
type ContractIntegrations struct {
	Workspace uuid.UUID
	// Seq is the section's state_seq; SnapshotSeq the workspace's last
	// snapshot_seq (at least 1).
	Seq, SnapshotSeq int64
	MeasuredAt       time.Time
	// Local: Wappie has a workspace of this id. Without one the section
	// is empty, its switches never set.
	Local bool
	// Switches are the workspace's own assistant switches as stored.
	Switches AssistantSwitches
	Keys     []ContractProviderKey
	// Integrations are newest first (created_at, then id, descending).
	Integrations []ContractIntegration
	// KeysOver and IntegrationsOver: the list is past the kit's bound
	// (kc.MaxProviderKeys, kc.MaxIntegrations), and goes empty with
	// truncated; the list read is cut at the bound.
	KeysOver, IntegrationsOver bool
}

// integrationsSeqTaken, nil but in a test, runs while IntegrationsOf holds
// the record with its seq taken.
var integrationsSeqTaken func()

// IntegrationsOf reads workspace's integrations section in one REPEATABLE
// READ transaction whose first statement takes its seq under the record's
// lock, as NumbersOf does: an act holding the record makes it wait, and it
// then fails with a serialization error and runs again with a snapshot that
// sees the act at a higher seq. The section's state_seq is set in the same
// transaction. False when the section is parked, or no snapshot of the
// workspace has a seq yet.
func (c *Contract) IntegrationsOf(ctx context.Context, workspace uuid.UUID) (ContractIntegrations, bool, error) {
	var out ContractIntegrations
	var ok bool
	err := retrySerialization(ctx, func() error {
		out, ok = ContractIntegrations{Workspace: workspace, Keys: []ContractProviderKey{}, Integrations: []ContractIntegration{}}, false
		return pgx.BeginTxFunc(ctx, c.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
			err := tx.QueryRow(ctx, `WITH now AS (SELECT clock_timestamp() AS t)
				UPDATE contract_workspaces w SET sections_seq = greatest(`+clockMillisSQL+`, w.sections_seq + 1, w.snapshot_seq + 1)
				FROM now WHERE w.workspace_id = $1 AND w.snapshot_seq > 0
				  AND NOT EXISTS (SELECT 1 FROM contract_sections s WHERE s.workspace_id = $1 AND s.section = 'integrations' AND s.parked_at IS NOT NULL)
				RETURNING w.sections_seq, w.snapshot_seq, now.t`, workspace).Scan(&out.Seq, &out.SnapshotSeq, &out.MeasuredAt)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO contract_sections (workspace_id, section, state_seq) VALUES ($1, 'integrations', $2)
				ON CONFLICT (workspace_id, section) DO UPDATE SET state_seq = excluded.state_seq`, workspace, out.Seq); err != nil {
				return err
			}
			if integrationsSeqTaken != nil {
				integrationsSeqTaken()
			}
			ok = true
			if _, err := tx.Exec(ctx, `SELECT set_config($1, $2, true)`, pg.TenantGUC, workspace.String()); err != nil {
				return err
			}
			a := &out.Switches
			if err := tx.QueryRow(ctx, `SELECT t.id IS NOT NULL, t.mcp_text, t.mcp_media, t.mcp_send, t.mcp_ai
				FROM (SELECT $1::uuid AS id) w LEFT JOIN tenants t ON t.id = w.id`, workspace).
				Scan(&out.Local, &a.Text, &a.Media, &a.Send, &a.AI); err != nil {
				return err
			}
			if !out.Local {
				return nil
			}
			if err := integrationKeysTx(ctx, tx, workspace, &out); err != nil {
				return err
			}
			return integrationRowsTx(ctx, tx, workspace, &out)
		})
	})
	return out, ok, err
}

// integrationKeysTx fills out's provider keys: every live one of the
// workspace, whoever's.
func integrationKeysTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID, out *ContractIntegrations) error {
	rows, err := tx.Query(ctx, `SELECT k.id, k.provider, k.label, pi.sub, k.created_at
		FROM ai_keychain k LEFT JOIN platform_identities pi ON pi.user_id = k.user_id
		WHERE k.tenant_id = $1 AND k.deleted_at IS NULL
		ORDER BY k.created_at DESC, k.id DESC LIMIT $2`, workspace, kc.MaxProviderKeys+1)
	if err != nil {
		return err
	}
	if err := forEachRow(rows, func(row pgx.Rows) error {
		var k ContractProviderKey
		if err := row.Scan(&k.ID, &k.Provider, &k.Label, &k.OwnerSub, &k.CreatedAt); err != nil {
			return err
		}
		out.Keys = append(out.Keys, k)
		return nil
	}); err != nil {
		return err
	}
	if len(out.Keys) > kc.MaxProviderKeys {
		out.Keys, out.KeysOver = out.Keys[:kc.MaxProviderKeys], true
	}
	return nil
}

// integrationRowsTx fills out's integrations: the workspace's AI rows live
// at the measure, or ended within IntegrationsEndedFor of it (a revoked
// one at its revoked_at, any other at its deadline), newest first, with
// their charged tokens of the measure's month.
func integrationRowsTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID, out *ContractIntegrations) error {
	start, end := monthBounds(out.MeasuredAt)
	rows, err := tx.Query(ctx, `SELECT c.id, pi.sub, c.status, coalesce(c.revoke_reason, ''), c.created_at, c.expires_at, c.revoked_at,
			c.ai_paused_at IS NOT NULL, c.ai_off, c.ai_cap_tokens, coalesce(c.ai_config::text, ''), c.ai_alerts::text,
			(SELECT coalesce(sum(u.charged_tokens), 0)::bigint FROM ai_usage_daily u
				WHERE u.tenant_id = c.tenant_id AND u.authorization_id = c.id AND u.day >= $4 AND u.day < $5)
		FROM mcp_connections c LEFT JOIN platform_identities pi ON pi.user_id = c.created_by
		WHERE c.tenant_id = $1 AND c.kind = 'ai'
		  AND ((c.status IN ('pending', 'active', 'reseal') AND c.expires_at > $2)
		    OR CASE WHEN c.status = 'revoked' THEN coalesce(c.revoked_at, c.expires_at) ELSE c.expires_at END >= $3)
		ORDER BY c.created_at DESC, c.id DESC LIMIT $6`,
		workspace, out.MeasuredAt, out.MeasuredAt.Add(-IntegrationsEndedFor), start, end, kc.MaxIntegrations+1)
	if err != nil {
		return err
	}
	if err := forEachRow(rows, func(row pgx.Rows) error {
		var in ContractIntegration
		var config, alerts string
		if err := row.Scan(&in.ID, &in.CreatedBySub, &in.Status, &in.RevokeReason, &in.CreatedAt, &in.ExpiresAt, &in.RevokedAt,
			&in.Paused, &in.Off, &in.CapTokens, &config, &alerts, &in.UsedTokens); err != nil {
			return err
		}
		if in.Off == nil {
			in.Off = []string{}
		}
		in.Config = []byte(config)
		in.Alerts, in.AlertsUnreadable = storedAlerts(alerts)
		out.Integrations = append(out.Integrations, in)
		return nil
	}); err != nil {
		return err
	}
	if len(out.Integrations) > kc.MaxIntegrations {
		out.Integrations, out.IntegrationsOver = out.Integrations[:kc.MaxIntegrations], true
	}
	return nil
}

// storedAlerts reads ai_alerts (keyed code|provider|feature) as the AI
// list reads it, sorted by that key; true when they do not read.
func storedAlerts(raw string) ([]AIAlert, bool) {
	var byKey map[string]AIAlert
	if err := json.Unmarshal([]byte(raw), &byKey); err != nil {
		return []AIAlert{}, true
	}
	out := make([]AIAlert, 0, len(byKey))
	for _, a := range byKey {
		out = append(out, a)
	}
	slices.SortFunc(out, func(x, y AIAlert) int {
		return strings.Compare(x.Code+"|"+x.Provider+"|"+x.Feature, y.Code+"|"+y.Provider+"|"+y.Feature)
	})
	return out, false
}

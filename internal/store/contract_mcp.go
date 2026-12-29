package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/pg"
)

// The mcp section's read model (R5; the spec's 14.2 mcp section; the
// plan's 3.2): a platform workspace's assistants, measured in its own
// transaction after it takes its state_seq on the workspace's one clock,
// as the numbers and integrations sections are (NumbersOf,
// IntegrationsOf; DS3). It reads every assistant's connection, every seer,
// every renewal waiting and every old local token, unfiltered: the
// platform narrows them (owners and admins see the section, every member
// its switches, a consenter their own connections and activity), so the
// section is wider than any one viewer's tab. Never an e-mail, a key or
// its prefix, a client's id, a chat or a number's push name.

// MCPEndedFor is how long an ended connection stays in its section after
// it ended: an older one is left out, with no truncated.
const MCPEndedFor = 90 * 24 * time.Hour

// MCPActivityFor is how far back the section's activity counts the
// outbound ledger, from the measure.
const MCPActivityFor = 30 * 24 * time.Hour

// LegacyTokenPrefix starts the name of every key the local MCP setup made
// (and of a remote connection's key, which a connection carries): an old
// local MCP token is a live key so named, read-only, restricted to its
// numbers, with no deadline and no connection behind it (the console's own
// rule, moved to the server unchanged).
const LegacyTokenPrefix = "MCP · "

// legacyTokenSQL is an api_keys row k that is an old local MCP token, its
// revoked_at aside: $2 is LegacyTokenPrefix.
const legacyTokenSQL = `starts_with(k.name, $2::text) AND k.scope = 'read' AND k.devices_restricted AND k.expires_at IS NULL
	AND NOT EXISTS (SELECT 1 FROM mcp_connections c WHERE c.api_key_id = k.id)`

// ContractMCPConnection is one assistant's connection (an mcp_connections
// row of kind metadata or content) live, or ended within MCPEndedFor of
// the measure.
type ContractMCPConnection struct {
	ID uuid.UUID
	// ConsenterSub is the sub of the person who consented, nil for one
	// with none.
	ConsenterSub *uuid.UUID
	// Kind, Status, RevokeReason ("" for none), ClientKind, Trust ("" for
	// a row from before 0046) and SendMode ("" for none) are as stored.
	Kind, Status, RevokeReason, ClientKind, Trust, SendMode string
	// ClientName, ClaimedName ("" for none) are as stored: the renderer
	// cleans them. ClientID, never sent, is what a name must not be.
	ClientName, ClaimedName, ClientID string
	// ClientHost ("" for none) and RedirectHost are as stored.
	ClientHost, RedirectHost    string
	ClientLocal                 bool
	Media, SendSelf, SendGroups bool
	SendPaused                  bool
	// HistoryDays is 7, 30 or 90, 0 for no limit.
	HistoryDays          int
	CreatedAt, ExpiresAt time.Time
	ActivatedAt          *time.Time
	FirstUsedAt          *time.Time
	LastSeenAt           *time.Time
	RevokedAt            *time.Time
	// Restricted is its key's devices_restricted: a connection's key is
	// always restricted to its numbers, Items.
	Restricted bool
	Items      []uuid.UUID
	// ItemsOver: more than kc.MaxSectionItems numbers; Items is cut.
	ItemsOver  bool
	BudgetHits []BudgetHit
	// SeenBy are the subs of who marked it seen, in the order they did;
	// SeenByOver: more than kc.MaxSeenBy did, and SeenBy is cut to the
	// first; SeenNoSub: someone with no sub did, and is left out.
	SeenBy     []uuid.UUID
	SeenByOver bool
	SeenNoSub  bool

	keyID uuid.UUID
}

// ContractRenewals counts one consenter's live content connections that
// wait in reseal.
type ContractRenewals struct {
	// ConsenterSub is nil for every consenter with no sub, counted once.
	ConsenterSub *uuid.UUID
	Count        int64
}

// ContractLegacyToken is one old local MCP token (LegacyTokenPrefix).
type ContractLegacyToken struct {
	ID uuid.UUID
	// Name is the stored name after LegacyTokenPrefix: the renderer cleans
	// it.
	Name         string
	CreatedAt    time.Time
	CreatedBySub *uuid.UUID
}

// ContractMCPActivity counts one connection's drafts and sends on one UTC
// day of the outbound ledger.
type ContractMCPActivity struct {
	// Day is YYYY-MM-DD.
	Day           string
	Connection    uuid.UUID
	Drafts, Sends int64
}

// ContractMCP is what Wappie's own tables say of one platform workspace's
// mcp section, measured in the transaction that gave it Seq.
type ContractMCP struct {
	Workspace uuid.UUID
	// Seq is the section's state_seq; SnapshotSeq the workspace's last
	// snapshot_seq (at least 1).
	Seq, SnapshotSeq int64
	MeasuredAt       time.Time
	// Local: Wappie has a workspace of this id. Without one the section
	// is empty, its switches never set.
	Local bool
	// Switches are the workspace's own assistant switches as stored;
	// SwitchedBySub is the sub of who last changed them, nil for none.
	Switches      AssistantSwitches
	SwitchedBySub *uuid.UUID
	// Connections are newest first (created_at, then id, descending).
	Connections []ContractMCPConnection
	// Renewals are by consenter sub, the one with none last.
	Renewals     []ContractRenewals
	LegacyTokens []ContractLegacyToken
	// Activity is by day, oldest first, then by connection.
	Activity []ContractMCPActivity
	// ConnectionsOver, RenewalsOver and LegacyTokensOver: the list is past
	// the kit's bound, and goes empty with truncated; the list read is cut
	// at the bound. ActivityOver: more than kc.MaxActivity rows, and
	// Activity keeps the newest days.
	ConnectionsOver, RenewalsOver, LegacyTokensOver, ActivityOver bool
}

// mcpSeqTaken, nil but in a test, runs while MCPOf holds the record with
// its seq taken.
var mcpSeqTaken func()

// MCPOf reads workspace's mcp section in one REPEATABLE READ transaction
// whose first statement takes its seq under the record's lock, as
// NumbersOf does: an act holding the record makes it wait, and it then
// fails with a serialization error and runs again with a snapshot that
// sees the act at a higher seq. The section's state_seq is set in the same
// transaction. The switches are read from the database, never from a
// process's cache, so a section at or above a switch act's seq shows it.
// False when the section is parked, or no snapshot of the workspace has a
// seq yet.
func (c *Contract) MCPOf(ctx context.Context, workspace uuid.UUID) (ContractMCP, bool, error) {
	var out ContractMCP
	var ok bool
	err := retrySerialization(ctx, func() error {
		out, ok = ContractMCP{Workspace: workspace, Connections: []ContractMCPConnection{}, Renewals: []ContractRenewals{},
			LegacyTokens: []ContractLegacyToken{}, Activity: []ContractMCPActivity{}}, false
		return pgx.BeginTxFunc(ctx, c.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
			err := tx.QueryRow(ctx, `WITH now AS (SELECT clock_timestamp() AS t)
				UPDATE contract_workspaces w SET sections_seq = greatest(`+clockMillisSQL+`, w.sections_seq + 1, w.snapshot_seq + 1)
				FROM now WHERE w.workspace_id = $1 AND w.snapshot_seq > 0
				  AND NOT EXISTS (SELECT 1 FROM contract_sections s WHERE s.workspace_id = $1 AND s.section = 'mcp' AND s.parked_at IS NOT NULL)
				RETURNING w.sections_seq, w.snapshot_seq, now.t`, workspace).Scan(&out.Seq, &out.SnapshotSeq, &out.MeasuredAt)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO contract_sections (workspace_id, section, state_seq) VALUES ($1, 'mcp', $2)
				ON CONFLICT (workspace_id, section) DO UPDATE SET state_seq = excluded.state_seq`, workspace, out.Seq); err != nil {
				return err
			}
			if mcpSeqTaken != nil {
				mcpSeqTaken()
			}
			ok = true
			if _, err := tx.Exec(ctx, `SELECT set_config($1, $2, true)`, pg.TenantGUC, workspace.String()); err != nil {
				return err
			}
			a := &out.Switches
			if err := tx.QueryRow(ctx, `SELECT t.id IS NOT NULL, t.mcp_text, t.mcp_media, t.mcp_send, t.mcp_ai, t.mcp_switched_at,
					t.mcp_switched_by, pi.sub
				FROM (SELECT $1::uuid AS id) w LEFT JOIN tenants t ON t.id = w.id
				LEFT JOIN platform_identities pi ON pi.user_id = t.mcp_switched_by`, workspace).
				Scan(&out.Local, &a.Text, &a.Media, &a.Send, &a.AI, &a.SwitchedAt, &a.SwitchedBy, &out.SwitchedBySub); err != nil {
				return err
			}
			if !out.Local {
				return nil
			}
			for _, read := range []func(context.Context, pgx.Tx, uuid.UUID, *ContractMCP) error{
				mcpConnectionsTx, mcpItemsTx, mcpSeenTx, mcpRenewalsTx, mcpLegacyTokensTx, mcpActivityTx,
			} {
				if err := read(ctx, tx, workspace, &out); err != nil {
					return err
				}
			}
			return nil
		})
	})
	return out, ok, err
}

// mcpConnectionsTx fills out's connections: the workspace's assistants'
// rows (every kind but ai) live at the measure, or ended within
// MCPEndedFor of it (a revoked one at its revoked_at, any other at its
// deadline), newest first, each with its latest hit of each limit.
func mcpConnectionsTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID, out *ContractMCP) error {
	rows, err := tx.Query(ctx, `SELECT c.id, pi.sub, c.kind, c.status, coalesce(c.revoke_reason, ''), c.client_kind,
			coalesce(c.trust, ''), coalesce(c.send_mode, ''), coalesce(c.client_name, ''), coalesce(c.claimed_name, ''),
			coalesce(c.client_id, ''), coalesce(c.client_host, ''), coalesce(c.redirect_host, ''), c.client_local, c.media, c.send_self,
			c.send_groups, c.send_paused_at IS NOT NULL, coalesce(c.history_days, 0)::int, c.created_at, c.expires_at, c.activated_at,
			c.first_used_at, c.last_seen_at, c.revoked_at, c.api_key_id, k.devices_restricted,
			(SELECT coalesce(json_agg(json_build_object('code', n.event, 'at', n.last_at) ORDER BY n.event), '[]')
			   FROM mcp_connection_notices n WHERE n.connection_id = c.id AND n.event <> 'activated')
		FROM mcp_connections c JOIN api_keys k ON k.id = c.api_key_id
		LEFT JOIN platform_identities pi ON pi.user_id = c.created_by
		WHERE c.tenant_id = $1 AND c.kind <> 'ai'
		  AND ((c.status IN ('pending', 'active', 'reseal') AND c.expires_at > $2)
		    OR CASE WHEN c.status = 'revoked' THEN coalesce(c.revoked_at, c.expires_at) ELSE c.expires_at END >= $3)
		ORDER BY c.created_at DESC, c.id DESC LIMIT $4`,
		workspace, out.MeasuredAt, out.MeasuredAt.Add(-MCPEndedFor), kc.MaxConnections+1)
	if err != nil {
		return err
	}
	if err := forEachRow(rows, func(row pgx.Rows) error {
		var c ContractMCPConnection
		var hits []byte
		if err := row.Scan(&c.ID, &c.ConsenterSub, &c.Kind, &c.Status, &c.RevokeReason, &c.ClientKind,
			&c.Trust, &c.SendMode, &c.ClientName, &c.ClaimedName,
			&c.ClientID, &c.ClientHost, &c.RedirectHost, &c.ClientLocal, &c.Media, &c.SendSelf,
			&c.SendGroups, &c.SendPaused, &c.HistoryDays, &c.CreatedAt, &c.ExpiresAt, &c.ActivatedAt,
			&c.FirstUsedAt, &c.LastSeenAt, &c.RevokedAt, &c.keyID, &c.Restricted, &hits); err != nil {
			return err
		}
		if err := json.Unmarshal(hits, &c.BudgetHits); err != nil {
			return fmt.Errorf("store: a connection's budget hits: %w", err)
		}
		if c.BudgetHits == nil {
			c.BudgetHits = []BudgetHit{}
		}
		c.Items, c.SeenBy = []uuid.UUID{}, []uuid.UUID{}
		out.Connections = append(out.Connections, c)
		return nil
	}); err != nil {
		return err
	}
	if len(out.Connections) > kc.MaxConnections {
		out.Connections, out.ConnectionsOver = out.Connections[:kc.MaxConnections], true
	}
	return nil
}

// mcpItemsTx fills each connection's numbers: those its key is restricted
// to, at most one past the kit's bound.
func mcpItemsTx(ctx context.Context, tx pgx.Tx, _ uuid.UUID, out *ContractMCP) error {
	if out.ConnectionsOver || len(out.Connections) == 0 {
		return nil
	}
	byKey := map[uuid.UUID]int{}
	keys := make([]uuid.UUID, 0, len(out.Connections))
	for i, c := range out.Connections {
		byKey[c.keyID] = i
		keys = append(keys, c.keyID)
	}
	rows, err := tx.Query(ctx, `SELECT d.api_key_id, d.device_id FROM (
			SELECT x.api_key_id, x.device_id, row_number() OVER (PARTITION BY x.api_key_id ORDER BY x.device_id) AS n
			FROM api_key_devices x WHERE x.api_key_id = ANY ($1)) d
		WHERE d.n <= $2 ORDER BY d.api_key_id, d.n`, keys, kc.MaxSectionItems+1)
	if err != nil {
		return err
	}
	return forEachRow(rows, func(row pgx.Rows) error {
		var key, device uuid.UUID
		if err := row.Scan(&key, &device); err != nil {
			return err
		}
		i, found := byKey[key]
		if !found {
			return nil
		}
		c := &out.Connections[i]
		if len(c.Items) == kc.MaxSectionItems {
			c.ItemsOver = true
			return nil
		}
		c.Items = append(c.Items, device)
		return nil
	})
}

// mcpSeenTx fills each connection's seers: the subs of who marked it seen,
// in the order they did, at most one past the kit's bound, and whether
// someone with no sub did.
func mcpSeenTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID, out *ContractMCP) error {
	if out.ConnectionsOver || len(out.Connections) == 0 {
		return nil
	}
	byID := map[uuid.UUID]int{}
	ids := make([]uuid.UUID, 0, len(out.Connections))
	for i, c := range out.Connections {
		byID[c.ID] = i
		ids = append(ids, c.ID)
	}
	rows, err := tx.Query(ctx, `SELECT s.connection_id, s.sub FROM (
			SELECT v.connection_id, pi.sub,
			       row_number() OVER (PARTITION BY v.connection_id, pi.sub IS NULL ORDER BY v.seen_at, v.user_id) AS n
			FROM mcp_connection_seen v LEFT JOIN platform_identities pi ON pi.user_id = v.user_id
			WHERE v.tenant_id = $1 AND v.connection_id = ANY ($2)) s
		WHERE (s.sub IS NOT NULL AND s.n <= $3) OR (s.sub IS NULL AND s.n = 1)
		ORDER BY s.connection_id, s.sub IS NULL, s.n`, workspace, ids, kc.MaxSeenBy+1)
	if err != nil {
		return err
	}
	return forEachRow(rows, func(row pgx.Rows) error {
		var id uuid.UUID
		var sub *uuid.UUID
		if err := row.Scan(&id, &sub); err != nil {
			return err
		}
		i, found := byID[id]
		if !found {
			return nil
		}
		c := &out.Connections[i]
		switch {
		case sub == nil:
			c.SeenNoSub = true
		case len(c.SeenBy) == kc.MaxSeenBy:
			c.SeenByOver = true
		default:
			c.SeenBy = append(c.SeenBy, *sub)
		}
		return nil
	})
}

// mcpRenewalsTx fills out's renewals waiting: the live content
// connections that wait in reseal, counted by their consenter's sub, every
// consenter with none counted once (the population of the renewal
// notices, without their mail's own conditions).
func mcpRenewalsTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID, out *ContractMCP) error {
	rows, err := tx.Query(ctx, `SELECT pi.sub, count(*) FROM mcp_connections c LEFT JOIN platform_identities pi ON pi.user_id = c.created_by
		WHERE c.tenant_id = $1 AND c.kind = 'content' AND c.status = 'reseal' AND c.expires_at > $2
		GROUP BY pi.sub ORDER BY pi.sub NULLS LAST LIMIT $3`, workspace, out.MeasuredAt, kc.MaxRenewalsWaiting+1)
	if err != nil {
		return err
	}
	if err := forEachRow(rows, func(row pgx.Rows) error {
		var r ContractRenewals
		if err := row.Scan(&r.ConsenterSub, &r.Count); err != nil {
			return err
		}
		out.Renewals = append(out.Renewals, r)
		return nil
	}); err != nil {
		return err
	}
	if len(out.Renewals) > kc.MaxRenewalsWaiting {
		out.Renewals, out.RenewalsOver = out.Renewals[:kc.MaxRenewalsWaiting], true
	}
	return nil
}

// mcpLegacyTokensTx fills out's old local MCP tokens (legacyTokenSQL, not
// revoked), newest first.
func mcpLegacyTokensTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID, out *ContractMCP) error {
	rows, err := tx.Query(ctx, `SELECT k.id, k.name, k.created_at, pi.sub FROM api_keys k
		LEFT JOIN platform_identities pi ON pi.user_id = k.created_by
		WHERE k.tenant_id = $1 AND k.revoked_at IS NULL AND `+legacyTokenSQL+`
		ORDER BY k.created_at DESC, k.id DESC LIMIT $3`, workspace, LegacyTokenPrefix, kc.MaxLegacyTokens+1)
	if err != nil {
		return err
	}
	if err := forEachRow(rows, func(row pgx.Rows) error {
		var l ContractLegacyToken
		if err := row.Scan(&l.ID, &l.Name, &l.CreatedAt, &l.CreatedBySub); err != nil {
			return err
		}
		l.Name = strings.TrimPrefix(l.Name, LegacyTokenPrefix)
		out.LegacyTokens = append(out.LegacyTokens, l)
		return nil
	}); err != nil {
		return err
	}
	if len(out.LegacyTokens) > kc.MaxLegacyTokens {
		out.LegacyTokens, out.LegacyTokensOver = out.LegacyTokens[:kc.MaxLegacyTokens], true
	}
	return nil
}

// mcpActivityTx fills out's activity: the outbound ledger of the last
// MCPActivityFor, by the UTC day of each row and its connection, the days
// with activity only. A draft is a row of kind draft the app did not
// refuse, whatever became of it; a send is a row that left or whose
// outcome is not known (uncertain), never one still sending. Over the
// kit's bound the newest days stay.
func mcpActivityTx(ctx context.Context, tx pgx.Tx, workspace uuid.UUID, out *ContractMCP) error {
	rows, err := tx.Query(ctx, `SELECT a.day, a.connection_id, a.drafts, a.sends FROM (
			SELECT to_char((o.created_at AT TIME ZONE 'UTC')::date, 'YYYY-MM-DD') AS day, o.connection_id,
			       count(*) FILTER (WHERE o.kind = 'draft' AND o.status <> 'refused') AS drafts,
			       count(*) FILTER (WHERE o.status IN ('sent', 'uncertain')) AS sends
			FROM mcp_outbound o WHERE o.tenant_id = $1 AND o.created_at >= $2
			GROUP BY 1, 2) a
		WHERE a.drafts + a.sends > 0
		ORDER BY a.day DESC, a.connection_id LIMIT $3`, workspace, out.MeasuredAt.Add(-MCPActivityFor), kc.MaxActivity+1)
	if err != nil {
		return err
	}
	if err := forEachRow(rows, func(row pgx.Rows) error {
		var a ContractMCPActivity
		if err := row.Scan(&a.Day, &a.Connection, &a.Drafts, &a.Sends); err != nil {
			return err
		}
		out.Activity = append(out.Activity, a)
		return nil
	}); err != nil {
		return err
	}
	if len(out.Activity) > kc.MaxActivity {
		out.Activity, out.ActivityOver = out.Activity[:kc.MaxActivity], true
	}
	slices.SortFunc(out.Activity, func(x, y ContractMCPActivity) int {
		if c := strings.Compare(x.Day, y.Day); c != 0 {
			return c
		}
		return strings.Compare(x.Connection.String(), y.Connection.String())
	})
	return nil
}

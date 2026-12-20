package store

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/pg"
)

// Any MCP client (docs/mcp-enclave.md §19.20): who a connection is for, the
// new-assistant notice's bookkeeping, and the revoke-only link.

// Client kinds, as mcp_connections.client_kind stores them.
const (
	// ClientLegacy is a connection made under 0.5.0's two-host allowlist,
	// before descriptors said who the client is.
	ClientLegacy = "legacy"
	// ClientCIMD identifies itself by a client metadata document.
	ClientCIMD = "cimd"
	// ClientDCR registered dynamically, at a pinned redirect only.
	ClientDCR = "dcr"
	// ClientToken is a console connection token (§19.18).
	ClientToken = "token"
	// ClientAI is an AI authorization (§18), the console's own.
	ClientAI = "ai"
)

// Trust tiers (§19.6).
const (
	TrustTested  = "tested"
	TrustUnknown = "unknown"
)

// Limits tiers (§19.3, §19.19): a tested client on the web, a tested app on
// the person's computer, any client Wappie has not tested, and a console
// token.
const (
	TierWebTested   = "web_tested"
	TierLocalTested = "local_tested"
	TierUnknown     = "unknown"
	TierToken       = "token"
)

// TokenRedirectHost is a console token's redirect_host: it redirects
// nowhere.
const TokenRedirectHost = "token"

// HistoryDayChoices are the history windows an unknown client or a token
// may be given, the image's history_days.choices.
var HistoryDayChoices = []int{7, 30, 90}

// ErrMCPClient means a consent's client fields do not hold together; the
// handler checks them first, so this is the backstop.
var ErrMCPClient = errors.New("store: the connection's client fields do not hold together")

// clientHostPattern is the column's own CHECK.
var clientHostPattern = regexp.MustCompile(`^[a-z0-9.-]{4,253}$`)

// LimitsTier is the limits tier a connection's trust, locality and kind
// give (§19.6): a token's, an unknown client's, a tested app's on the
// person's computer, and otherwise a tested web client's, which a legacy
// row and an AI authorization keep.
func LimitsTier(trust string, local bool, clientKind string) string {
	switch {
	case clientKind == ClientToken:
		return TierToken
	case trust == TrustUnknown:
		return TierUnknown
	case local:
		return TierLocalTested
	}
	return TierWebTested
}

// Lifetime ceilings (§19.19), this server's copy: a tested web client's are
// the ones before 0.6.0, every other tier's are ninety days for metadata and
// thirty for text, each with an hour for the console's clock.
const (
	shortMetadataLifetime = 90*24*time.Hour + time.Hour
	shortContentLifetime  = 30*24*time.Hour + time.Hour
)

// MaxLifetime is the furthest a consent of this kind and limits tier may
// run.
func MaxLifetime(kind, tier string) time.Duration {
	content := kind == KindContent || kind == KindAI
	if tier == TierWebTested {
		if content {
			return maxContentLifetime
		}
		return maxKeyLifetime
	}
	if content {
		return shortContentLifetime
	}
	return shortMetadataLifetime
}

// checkClient holds a consent's client fields together and fills in the
// defaults: an AI authorization is ClientAI with no trust, and a consent
// with no kind is a legacy one of the allowlist, tested. What each kind
// carries:
//   - legacy: no client id, host, claimed name or history window, and a
//     content consent of version 1 to 3;
//   - cimd: an https client id and a host; dcr: a host and no client id;
//   - token: no client id, host or locality, unknown, and redirect_host
//     "token";
//   - cimd, dcr and token: a content consent of version 4;
//   - unknown: a history window from HistoryDayChoices; tested: none;
//   - unknown or local: no sending (I4).
func checkClient(in *CreateMCPConnection) error {
	bad := func(msg string) error { return fmt.Errorf("%w: %s", ErrMCPClient, msg) }
	if in.Kind == KindAI {
		if in.ClientKind == "" {
			in.ClientKind = ClientAI
		}
		if in.ClientKind != ClientAI || in.Trust != "" || in.ClientID != "" || in.ClientHost != "" || in.ClientLocal ||
			in.ClaimedName != "" || in.HistoryDays != 0 {
			return bad("an AI authorization carries no client fields")
		}
		return nil
	}
	if in.ClientKind == "" {
		in.ClientKind = ClientLegacy
	}
	if in.ClientKind == ClientLegacy && in.Trust == "" {
		in.Trust = TrustTested
	}
	content := in.Kind == KindContent
	switch in.ClientKind {
	case ClientLegacy:
		if in.Trust != TrustTested || in.ClientID != "" || in.ClientHost != "" || in.ClaimedName != "" {
			return bad("a legacy connection is tested and carries no client id, host or claimed name")
		}
		if content && in.ConsentVersion == ClientConsentVersion {
			return bad("consent version 4 is for a client a 0.6.0 reader described")
		}
	case ClientCIMD, ClientDCR, ClientToken:
		if content && in.ConsentVersion != ClientConsentVersion {
			return bad("a content consent to a 0.6.0 reader is version 4")
		}
	default:
		return bad("client_kind is not a kind")
	}
	switch in.ClientKind {
	case ClientCIMD:
		if !strings.HasPrefix(in.ClientID, "https://") || len(in.ClientID) > 512 || !clientHostPattern.MatchString(in.ClientHost) {
			return bad("a CIMD client has an https client id and a host")
		}
	case ClientDCR:
		if in.ClientID != "" || !clientHostPattern.MatchString(in.ClientHost) || in.ClientLocal {
			return bad("a DCR client has a host, no stored client id and no loopback redirect")
		}
	case ClientToken:
		if in.Trust != TrustUnknown || in.ClientID != "" || in.ClientHost != "" || in.ClientLocal || in.ClaimedName != "" ||
			in.RedirectHost != TokenRedirectHost {
			return bad("a token is unknown, local to nothing, and redirects nowhere")
		}
	}
	if in.ClientKind != ClientToken && in.RedirectHost == TokenRedirectHost {
		return bad("only a token redirects nowhere")
	}
	switch in.Trust {
	case TrustTested:
		if in.HistoryDays != 0 {
			return bad("a tested client reads the whole history")
		}
	case TrustUnknown:
		if !slices.Contains(HistoryDayChoices, in.HistoryDays) {
			return bad("an untested client or a token reads 7, 30 or 90 days")
		}
	default:
		return bad("trust is tested or unknown")
	}
	if utf8.RuneCountInString(in.ClaimedName) > 100 {
		return bad("claimed_name is 100 characters at most")
	}
	if (in.Trust == TrustUnknown || in.ClientLocal) && (in.SendMode != "" || in.SendSelf || in.SendGroups) {
		return bad("an untested client, a token or an app on the person's computer never sends")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Seen, and the notice
// ---------------------------------------------------------------------------

// MarkSeen records that viewer saw one of the workspace's connections, for
// the new-assistant banner. Idempotent. An id that is not one of the
// workspace's assistant connections is ErrMCPConnectionNotFound, and so,
// unless all is set (an owner or an admin marking), is another person's:
// a member sees only the connections they consented to (spec 14.2), and
// may not tell another's id from an unknown one.
func (m *MCPConnections) MarkSeen(ctx context.Context, tenant, viewer uuid.UUID, id string, all bool) error {
	return pg.InTenantTx(ctx, m.pool, tenant.String(), func(tx pgx.Tx) error {
		// The mark's foreign keys share the connection's row, then the
		// workspace's; the workspace's comes first, as in every end.
		if err := shareWorkspaceTx(ctx, tx, tenant); err != nil {
			return err
		}
		return markSeenTx(ctx, tx, tenant, viewer, id, all)
	})
}

// markSeenTx is MarkSeen's mark in the caller's tenant transaction, which
// holds the workspace's tenants row (FOR KEY SHARE, or FOR UPDATE in a
// console act): idempotent, and ErrMCPConnectionNotFound for an id that
// is not one of the workspace's assistant connections, or, unless all is
// set, that viewer did not consent to.
func markSeenTx(ctx context.Context, tx pgx.Tx, tenant, viewer uuid.UUID, id string, all bool) error {
	tag, err := tx.Exec(ctx, `INSERT INTO mcp_connection_seen (connection_id, tenant_id, user_id)
		SELECT c.id, c.tenant_id, $3 FROM mcp_connections c
		 WHERE c.id = $1 AND c.tenant_id = $2 AND c.kind <> 'ai' AND ($4 OR c.created_by = $3)
		ON CONFLICT (connection_id, user_id) DO NOTHING`, id, tenant, viewer, all)
	if err != nil {
		return fmt.Errorf("store: mark mcp connection seen: %w", err)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mcp_connections
		WHERE id=$1 AND tenant_id=$2 AND kind <> 'ai' AND ($3 OR created_by=$4))`,
		id, tenant, all, viewer).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrMCPConnectionNotFound
	}
	return nil
}

// NoticeActivated is the notice event (mcp_connection_notices.event) of a
// connection's activation; the others are the reading limits its reader says
// it reached (docs/mcp-enclave.md §19.19), by their budget_hit codes.
const NoticeActivated = "activated"

// BudgetHitCodes are the budget_hit codes a reader reports: the daily and
// first-hour budgets of messages and attachments, and a token's call from
// outside its allowed networks.
var BudgetHitCodes = []string{"daily_messages", "daily_attachments", "first_hour_messages", "first_hour_attachments", "network"}

// maxNoticeMailsPerDay bounds the notice e-mails of one workspace in a
// rolling day, whatever raised them (§19.22).
const maxNoticeMailsPerDay = 20

// MCPNotice is what a new-assistant notice says about a connection
// (docs/mcp-enclave.md §19.22), and who it goes to. It never holds the
// client's claimed name.
type MCPNotice struct {
	ConnectionID string
	TenantID     uuid.UUID
	// Event is NoticeActivated or a budget_hit code; First says the
	// connection raised it for the first time, which is when an e-mail may
	// go.
	Event string
	First bool
	// Kind is KindMetadata or KindContent, Media whether attachments too.
	Kind  string
	Media bool
	// ClientKind and Trust are as listed; ClientHost the verified host, or
	// for a row without one the redirect host; ClientName the verified
	// display name (a token's label).
	ClientKind, Trust, ClientHost, ClientName string
	ClientLocal                               bool
	// Workspace is the workspace's name.
	Workspace   string
	DeviceCount int
	ExpiresAt   time.Time
	HistoryDays int
	CreatedBy   uuid.UUID
	// Recipients are the person who consented and the workspace's owners,
	// active, whose address is verified, each once; Locales each one's
	// preferred locale by address, empty for none (0047).
	Recipients []string
	Locales    map[string]string
}

// RaiseNotice records that one of a reader's live connections raised a
// notice, and returns what the notice says and who it goes to. Every mark
// the workspace's managers left on the connection is forgotten, so the
// console's banner shows it again. Another reader's, an ended one and an AI
// authorization are ErrMCPConnectionNotFound.
func (m *MCPConnections) RaiseNotice(ctx context.Context, reader, id, event string) (MCPNotice, error) {
	if event != NoticeActivated && !slices.Contains(BudgetHitCodes, event) {
		return MCPNotice{}, fmt.Errorf("store: %q is not a notice event", event)
	}
	tenant, err := m.tenantOf(ctx, reader, id)
	if err != nil {
		return MCPNotice{}, err
	}
	n := MCPNotice{ConnectionID: id, TenantID: tenant, Event: event}
	err = pg.InTenantTx(ctx, m.pool, tenant.String(), func(tx pgx.Tx) error {
		// The workspace's row, then the connection's, then its notice's: the
		// order of ClaimNoticeMail and of every end.
		if err := shareWorkspaceTx(ctx, tx, tenant); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT c.kind, c.media, c.client_kind, coalesce(c.trust, ''), coalesce(c.client_host, c.redirect_host),
			       c.client_name, c.client_local, c.device_count, c.expires_at, coalesce(c.history_days, 0), c.created_by, t.name
			  FROM mcp_connections c JOIN tenants t ON t.id = c.tenant_id
			 WHERE c.id=$1 AND c.tenant_id=$2 AND c.reader=$3 AND c.kind <> 'ai' AND c.status IN ('pending','active','reseal')
			   FOR UPDATE OF c`, id, tenant, reader).
			Scan(&n.Kind, &n.Media, &n.ClientKind, &n.Trust, &n.ClientHost, &n.ClientName, &n.ClientLocal, &n.DeviceCount,
				&n.ExpiresAt, &n.HistoryDays, &n.CreatedBy, &n.Workspace)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrMCPConnectionNotFound
		}
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO mcp_connection_notices (connection_id, tenant_id, event) VALUES ($1, $2, $3)
			ON CONFLICT (connection_id, event) DO UPDATE SET last_at = now(), count = mcp_connection_notices.count + 1
			RETURNING count = 1`, id, tenant, event).Scan(&n.First); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM mcp_connection_seen WHERE connection_id=$1 AND tenant_id=$2`, id, tenant); err != nil {
			return err
		}
		n.Recipients, n.Locales, err = noticeRecipientsTx(ctx, tx, tenant, n.CreatedBy)
		return err
	})
	if err != nil {
		return MCPNotice{}, fmt.Errorf("store: raise mcp notice: %w", err)
	}
	return n, nil
}

// ClaimNoticeMail decides whether a notice's e-mail may go: its connection
// is still live, no e-mail went for this connection and event before, and
// the workspace sent fewer than twenty in the last day. A claim is recorded
// at once, with the hash of the revoke-only link the e-mail carries, which
// joins the connection's earlier ones: each works until one is used or the
// connection ends. The e-mail goes after, and one that fails is not sent
// again. False with no error is a refusal.
func (m *MCPConnections) ClaimNoticeMail(ctx context.Context, tenant uuid.UUID, id, event, revokeLinkSHA256 string) (bool, error) {
	if !revokeLinkPattern.MatchString(revokeLinkSHA256) {
		return false, errors.New("store: a revoke link is stored as its SHA-256 in lower-case hex")
	}
	claimed := false
	err := pg.InTenantTx(ctx, m.pool, tenant.String(), func(tx pgx.Tx) error {
		// One workspace's claims run one after the other, so two notices at
		// once cannot both take the twentieth e-mail.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "mcp-notices/"+tenant.String()); err != nil {
			return err
		}
		// Then the workspace's row and the connection's, before its notice's,
		// as RaiseNotice takes them. A claim that locked the notice first,
		// and the connection only through its revoke link's foreign key,
		// deadlocked with a second raise of the event; one that ended is no
		// e-mail.
		if err := shareWorkspaceTx(ctx, tx, tenant); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `SELECT 1 FROM mcp_connections
			WHERE id=$1 AND tenant_id=$2 AND kind <> 'ai' AND status IN ('pending','active','reseal') FOR UPDATE`, id, tenant)
		if err != nil || tag.RowsAffected() != 1 {
			return err
		}
		var sent int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM mcp_connection_notices
			WHERE tenant_id=$1 AND mailed_at > now() - interval '1 day'`, tenant).Scan(&sent); err != nil {
			return err
		}
		if sent >= maxNoticeMailsPerDay {
			return nil
		}
		tag, err = tx.Exec(ctx, `UPDATE mcp_connection_notices SET mailed_at = now()
			WHERE connection_id=$1 AND tenant_id=$2 AND event=$3 AND mailed_at IS NULL`, id, tenant, event)
		if err != nil || tag.RowsAffected() != 1 {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mcp_revoke_links (sha256, connection_id, tenant_id, event) VALUES ($3, $1, $2, $4)`,
			id, tenant, revokeLinkSHA256, event); err != nil {
			return err
		}
		claimed = true
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("store: claim mcp notice mail: %w", err)
	}
	return claimed, nil
}

// noticeRecipientsTx are the person who consented and the workspace's
// owners, active members with a verified address, each address once, in
// order, and each one's preferred locale. The caller holds the tenant
// transaction.
func noticeRecipientsTx(ctx context.Context, tx pgx.Tx, tenant, consented uuid.UUID) ([]string, map[string]string, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT u.email, coalesce(u.locale, '')
		  FROM users u JOIN workspace_memberships m ON m.user_id = u.id AND m.tenant_id = $1
		 WHERE u.status = 'active' AND m.status = 'active' AND (m.expires_at IS NULL OR m.expires_at > now())
		   AND (u.id = $2 OR m.role = 'owner') AND m.role <> 'service'
		   AND `+verifiedEmail+`
		 ORDER BY u.email`, tenant, consented)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var emails []string
	locales := map[string]string{}
	for rows.Next() {
		var email, locale string
		if err := rows.Scan(&email, &locale); err != nil {
			return nil, nil, err
		}
		emails = append(emails, email)
		locales[email] = locale
	}
	return emails, locales, rows.Err()
}

// verifiedEmail is the condition that an account's address was confirmed:
// public sign-up consumed a verification sent to it (signup.go), whose
// completed row housekeeping keeps while the address has a login; or the
// address is the one the identity provider confirmed at the account's last
// sign-in there (platform_identities.email: a platform sign-in takes only an
// address userinfo says is verified, docs/platform-sign-in.md
// "Identities"). So an account created through the provider, whose address
// follows the provider's, has a verified one, and so does a linked account
// whose own address is the provider's. An account made by invitation has
// none until it confirms another way.
const verifiedEmail = `(EXISTS(SELECT 1 FROM email_signup_verifications v WHERE v.email = lower(u.email) AND v.completed_at IS NOT NULL)
	OR EXISTS(SELECT 1 FROM platform_identities p WHERE p.user_id = u.id AND lower(p.email) = lower(u.email)))`

// EmailVerified reports whether an account's address is verified, the
// precondition for letting an untested client or a token read text
// (docs/mcp-enclave.md §19.21).
func (u *Users) EmailVerified(ctx context.Context, tenant, user uuid.UUID) (bool, error) {
	var verified bool
	err := pg.InTenantTx(ctx, u.pool, tenant.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT `+verifiedEmail+` FROM users u WHERE u.id = $1`, user).Scan(&verified)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: email verified: %w", err)
	}
	return verified, nil
}

// ---------------------------------------------------------------------------
// The revoke-only link
// ---------------------------------------------------------------------------

// revokeLinkPattern is a link token's SHA-256 in lower-case hex.
var revokeLinkPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// RevokeLinkTarget is what a revoke-only link would revoke, while its
// connection is live: the client's verified host (the redirect host for a
// row without one), or for a console token its label. Any link a notice
// e-mail of the connection carried names it. A spent or unknown link, and
// one whose connection ended, is ErrMCPConnectionNotFound.
func (m *MCPConnections) RevokeLinkTarget(ctx context.Context, sha256Hex string) (RevokeTarget, error) {
	if !revokeLinkPattern.MatchString(sha256Hex) {
		return RevokeTarget{}, ErrMCPConnectionNotFound
	}
	var target RevokeTarget
	err := m.pool.QueryRow(ctx, `SELECT c.client_kind = 'token', coalesce(c.client_host, c.redirect_host), c.client_name
		FROM mcp_revoke_links l JOIN mcp_connections c ON c.id = l.connection_id AND c.tenant_id = l.tenant_id
		WHERE l.sha256=$1 AND c.kind <> 'ai' AND c.status IN ('pending','active','reseal')`, sha256Hex).Scan(&target.Token, &target.Host, &target.Label)
	if errors.Is(err, pgx.ErrNoRows) {
		return RevokeTarget{}, ErrMCPConnectionNotFound
	}
	if err != nil {
		return RevokeTarget{}, fmt.Errorf("store: revoke link: %w", err)
	}
	if target.Token {
		target.Host = ""
	} else {
		target.Label = ""
	}
	return target, nil
}

// RevokeTarget names the connection a revoke-only link revokes: a client's
// verified host, or a console token's label.
type RevokeTarget struct {
	Token       bool
	Host, Label string
}

// RevokeByLink ends the one connection a revoke-only link names, with its
// key and, for content, its service account, as a console revocation does;
// every link of the connection is spent with it. It returns the connection
// and its reader, which is the one to tell. A spent or unknown link, and one
// whose connection already ended, is ErrMCPConnectionNotFound.
func (m *MCPConnections) RevokeByLink(ctx context.Context, sha256Hex string) (id, reader string, err error) {
	if !revokeLinkPattern.MatchString(sha256Hex) {
		return "", "", ErrMCPConnectionNotFound
	}
	var tenant uuid.UUID
	err = m.pool.QueryRow(ctx, `SELECT c.id::text, c.tenant_id, c.reader
		FROM mcp_revoke_links l JOIN mcp_connections c ON c.id = l.connection_id AND c.tenant_id = l.tenant_id
		WHERE l.sha256=$1 AND c.kind <> 'ai'`, sha256Hex).Scan(&id, &tenant, &reader)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrMCPConnectionNotFound
	}
	if err != nil {
		return "", "", fmt.Errorf("store: revoke link: %w", err)
	}
	err = pg.InTenantTx(ctx, m.pool, tenant.String(), func(tx pgx.Tx) error {
		if err := lockWorkspaceAccess(ctx, tx, tenant); err != nil {
			return err
		}
		// The link is spent in the same transaction that ends the
		// connection, and only if it is still one of this connection's;
		// endMCPConnectionTx spends the others.
		tag, err := tx.Exec(ctx, `DELETE FROM mcp_revoke_links WHERE sha256=$3 AND connection_id=$1 AND tenant_id=$2`, id, tenant, sha256Hex)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrMCPConnectionNotFound
		}
		ended, err := endMCPConnectionTx(ctx, tx, tenant, id, statusRevoked, ReasonConsole)
		if err != nil {
			return err
		}
		if !ended {
			return ErrMCPConnectionNotFound
		}
		return nil
	})
	if err != nil {
		return "", "", err
	}
	return id, reader, nil
}

// StatusOf is where one of a workspace's assistant connections stands, as
// the ledger has it. An AI authorization, or another workspace's connection,
// is ErrMCPConnectionNotFound.
func (m *MCPConnections) StatusOf(ctx context.Context, tenant uuid.UUID, id string) (string, error) {
	var status string
	err := m.pool.QueryRow(ctx, `SELECT status FROM mcp_connections WHERE id=$1 AND tenant_id=$2 AND kind <> 'ai'`, id, tenant).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrMCPConnectionNotFound
	}
	if err != nil {
		return "", fmt.Errorf("store: mcp connection status: %w", err)
	}
	return status, nil
}

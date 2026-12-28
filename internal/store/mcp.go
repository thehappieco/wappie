package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/pg"
)

// MCPConnections is the ledger of hosted assistant connections: every consent
// a workspace gave a remote MCP client, riding on one read-only API key.
//
// The table holds no secret. The sealed bundle, the OAuth tokens and the key
// itself live with the reader process; what is recorded here is who consented,
// to which client, for how long, and where the connection stands — enough for
// the console to show it and for a revocation to reach the key.
type MCPConnections struct{ pool *pgxpool.Pool }

// NewMCPConnections returns a connection ledger.
func NewMCPConnections(pool *pgxpool.Pool) *MCPConnections { return &MCPConnections{pool: pool} }

var (
	// ErrMCPConnectionNotFound is an id the ledger does not know, or one that
	// belongs to another workspace, which is the same thing to the asker.
	ErrMCPConnectionNotFound = errors.New("store: no such mcp connection")
	// ErrTooManyMCPConnections means the workspace already has as many live
	// connections as it is allowed.
	ErrTooManyMCPConnections = errors.New("store: too many live mcp connections")
	// ErrMCPConnectionState means the transition asked for does not apply to
	// the connection's current status.
	ErrMCPConnectionState = errors.New("store: mcp connection is not in that state")
	// ErrMCPKeyUnsuitable means the key exists in this workspace but is not
	// the kind a hosted assistant may ride on.
	ErrMCPKeyUnsuitable = errors.New("store: api key is not suitable for an mcp connection")
	// ErrTooManyUnknownMCPConnections means the workspace already has as many
	// live connections of clients Wappie has not tested, tokens included, as
	// it is allowed.
	ErrTooManyUnknownMCPConnections = errors.New("store: too many live mcp connections of untested clients")
)

// maxLiveMCPConnections caps live connections per workspace, tokens
// included and AI authorizations not: room for a few assistants, a token or
// two and a retry, not for a fleet (docs/mcp-enclave.md §19.20, D12).
const maxLiveMCPConnections = 10

// maxUnknownMCPConnections caps, within it, the live connections of clients
// Wappie has not tested and the console tokens together: the enclave's
// UNKNOWN_LIVE_MAX, which it counts over its own records too.
const maxUnknownMCPConnections = 3

// maxProvisionalKeyLifetime is how far out the deadline of a key may be for
// a consent to bind it. The console mints the key twenty minutes before the
// consent; the margin is for clocks, not for keys issued for anything else.
// A key with a longer deadline was made for another purpose, and a consent
// must not quietly stretch it to a year.
const maxProvisionalKeyLifetime = 30 * time.Minute

// MCPConnection is one hosted assistant connection as the console sees it.
type MCPConnection struct {
	ID, TenantID, RequestID             string
	APIKeyID, CreatedBy                 uuid.UUID
	KeyPrefix, ClientName, RedirectHost string
	DeviceCount                         int
	ReaderKID, Status                   string
	CreatedAt                           time.Time
	ActivatedAt, RevokedAt, LastSeenAt  *time.Time
	ExpiresAt                           time.Time
	// Reader is the id of the reader that holds the connection: "hosted"
	// for the process on this host, or an attested reader's id.
	Reader string
	// ReaderMeasurement is what an attested reader declared when the
	// consent was prepared, "nitro:pcr0=<hex>;doc=<hex>"; empty for hosted.
	ReaderMeasurement string
	// Kind is KindMetadata, KindContent or KindAI.
	Kind string
	// ServiceUserID is a content connection's or an AI authorization's own
	// service account; nil for metadata.
	ServiceUserID *uuid.UUID
	// KeyMode is how the reader holds a content connection's key
	// (KeyModeEphemeral); empty for metadata.
	KeyMode string
	// RevokeReason says why an ended connection ended; empty while live and
	// for connections ended before reasons were recorded.
	RevokeReason string
	// ResealedAt and RenewedAt are when the reader last lost a content
	// connection's key and when the person last renewed it.
	ResealedAt, RenewedAt *time.Time
	// ConsentVersion is the consent text a content connection was given
	// under (ContentConsentVersion or MediaConsentVersion); 0 for metadata.
	ConsentVersion int
	// Media says a content connection's consent includes attachments. Only
	// a MediaConsentVersion consent or a later one can; a renewal never
	// changes it.
	Media bool
	// SendMode is what a content connection's consent says about sending:
	// SendModeDraft, SendModeDirect (S3) or empty for none. Only a
	// SendConsentVersion consent carries it, and a renewal never changes it,
	// nor SendSelf and SendGroups.
	SendMode string
	// SendSelf says the consent includes notes to the number's own chat, and
	// SendGroups that groups are eligible for drafts.
	SendSelf, SendGroups bool
	// SendPausedAt is when the pause was switched on; nil while not paused.
	SendPausedAt *time.Time
	// SendChats counts the chats on direct send's list that were not
	// removed (S3).
	SendChats int
	// The client, as the reader described it (docs/mcp-enclave.md §19.20):
	// ClientKind is ClientLegacy, ClientCIMD, ClientDCR, ClientToken or
	// ClientAI; ClientID a CIMD URL or empty; ClientHost the verified host,
	// empty for legacy rows and tokens; Trust TrustTested, TrustUnknown or
	// empty for a row written before 0046 (Legacy, never Tested) and for AI;
	// ClaimedName what the client called itself, empty for none;
	// HistoryDays the window an unknown client or a token may read, 0 for
	// all of it.
	ClientKind, ClientID, ClientHost string
	ClientLocal                      bool
	Trust, ClaimedName               string
	HistoryDays                      int
	// FirstUsedAt is the first status check that answered active.
	FirstUsedAt *time.Time
	// CreatedByEmail is the address of the person who consented; empty when
	// they left the workspace over FormerMemberRetention ago. Seen says the
	// lister marked the connection seen. Both are List's only.
	CreatedByEmail string
	Seen           bool
	// BudgetHits are the reading limits the reader said the connection
	// reached, each with when it last did, by code; List's only.
	BudgetHits []BudgetHit
}

// BudgetHit is a reading limit a connection reached (docs/mcp-enclave.md
// §19.19): its budget_hit code, and when the reader last said so.
type BudgetHit struct {
	Code string    `json:"code"`
	At   time.Time `json:"at"`
}

// Connection kinds. A metadata connection reads through a key with no
// account and sees ciphertext only; a content connection reads as its own
// service account, whose grants are sealed to a key that lives in an
// attested reader.
const (
	KindMetadata = "metadata"
	KindContent  = "content"
	// KeyModeEphemeral keeps a content connection's key in the reader's
	// memory only: a restart loses it and the connection waits in 'reseal'
	// for the person to renew.
	KeyModeEphemeral = "ephemeral"
	// ContentConsentVersion is the consent text a content connection was
	// given under before attachments, MediaConsentVersion the one that
	// followed it, the first that can include them, and
	// SendConsentVersion the one with sending, which it always carries.
	// ClientConsentVersion is reader 0.6.0's (docs/mcp-enclave.md §19.15):
	// the client binding and the "I started this" tick on every consent,
	// sending optional and for a tested web client only. A content
	// connection is given under one of the four, and keeps it for its whole
	// life.
	ContentConsentVersion = 1
	MediaConsentVersion   = 2
	SendConsentVersion    = 3
	ClientConsentVersion  = 4
	// maxContentLifetime bounds a content consent: ninety days, plus an hour
	// for the console's clock and the moment it took to click.
	maxContentLifetime = 90*24*time.Hour + time.Hour
)

// Connection statuses. "Live" is pending, active or reseal: a connection
// that still holds its consent, and a place under the workspace's cap.
const (
	statusPending = "pending"
	statusActive  = "active"
	statusReseal  = "reseal"
	statusRevoked = "revoked"
	statusExpired = "expired"
)

// Why a connection ended, as the migration's CHECK lists them.
const (
	ReasonConsole         = "console"
	ReasonReader          = "reader"
	ReasonReuseDetected   = "reuse_detected"
	ReasonRelayFailed     = "relay_failed"
	ReasonPendingExpired  = "pending_expired"
	ReasonExpired         = "expired"
	ReasonServiceRemoved  = "service_removed"
	ReasonServiceDisabled = "service_disabled"
	ReasonMemberRemoved   = "member_removed"
	ReasonMemberDisabled  = "member_disabled"
	ReasonAccessLost      = "access_lost"
	// ReasonReplaced is a connection a reconnect of the same person and
	// client took the place of, and ReasonIdle one unused past its tier's
	// idle time (0047, docs/mcp-enclave.md §19.35).
	ReasonReplaced = "replaced"
	ReasonIdle     = "idle"
)

// HostedReader is the reader id of the process on this host, and the one
// every connection recorded before attested readers existed belongs to.
const HostedReader = "hosted"

// CreateMCPConnection is what a consent records.
type CreateMCPConnection struct {
	RequestID, KeyPrefix, ClientName, RedirectHost string
	DeviceCount                                    int
	ReaderKID                                      string
	// ExpiresAt is the lifetime the person chose. The key is extended to it.
	ExpiresAt time.Time
	// Reader is the reader the bundle goes to; empty means HostedReader.
	Reader string
	// ReaderMeasurement is recorded as given, and only for an attested
	// reader; empty stores NULL.
	ReaderMeasurement string
	// Kind is KindMetadata (the default when empty) or KindContent. The
	// fields below are for content only and must be zero for metadata.
	Kind string
	// ServiceUserID is the service account the content connection reads
	// as; the key must act as it.
	ServiceUserID uuid.UUID
	// KeyMode must be KeyModeEphemeral, ConsentVersion
	// ContentConsentVersion or MediaConsentVersion.
	KeyMode        string
	ConsentVersion int
	// Media is set when the consent includes attachments, which only a
	// MediaConsentVersion consent or a later one can. Whether the workspace
	// may have them is the handler's to decide.
	Media bool
	// SendMode, SendSelf and SendGroups are the consent's sending, which
	// only a SendConsentVersion consent carries and it always does:
	// SendModeDraft, since direct send (S3) is not taken yet. Whether the
	// workspace may send is the handler's to decide.
	SendMode             string
	SendSelf, SendGroups bool
	// ReaderPublicKey is the per-request key the reader attested when the
	// console prepared the consent; the service account's public key must
	// be exactly this.
	ReaderPublicKey []byte
	// AIConfig is an AI authorization's configuration (KindAI only): its
	// numbers are the key's, and its keychain items the actor's.
	AIConfig *AIConfig
	// The client (docs/mcp-enclave.md §19.20), from the reader's descriptor:
	// ClientKind empty is ClientLegacy, or ClientAI for an AI
	// authorization; Trust empty is TrustTested for a legacy row and
	// nothing for AI. See checkClient for what each kind carries.
	ClientKind, ClientID, ClientHost string
	ClientLocal                      bool
	Trust, ClaimedName               string
	HistoryDays                      int
	// Replaces asks that the actor's earlier live connections of the same
	// client in this workspace end once this one activates
	// (ReplacePrevious); only a CIMD or a registered client's consent may.
	// Those connections do not count against the cap meanwhile.
	Replaces bool
}

// Create records a consent and promotes its key from the provisional deadline
// the console issued it with to the lifetime the person chose.
//
// The key must be this workspace's and the actor's own, read-only,
// restricted to named devices, be live and carry the short provisional
// deadline the console issues before a consent. For a metadata connection it
// carries no service account: anything else could reach more than metadata.
// For a content connection it acts as the connection's own service account,
// which checkContentServiceTx holds to the consent's shape; an AI
// authorization alike. Whatever the kind, the person consenting must read
// every number of the key now (consenterReadsTx, DS47). Anything else is
// a key another person issued for something else, or one that would outlive
// the consent, and is refused. Only an owner or admin may consent, and the
// check reads policy-protected tables, so the whole thing runs in a tenant
// transaction like every other permission change.
//
// Create asks for no session. A person's own request goes through
// CreateInSession.
func (m *MCPConnections) Create(ctx context.Context, tenant, actor uuid.UUID, in CreateMCPConnection) (MCPConnection, error) {
	return m.create(ctx, tenant, actor, uuid.Nil, in)
}

// CreateInSession is Create for the person's own request: the consent is
// recorded only while session, the one that asked, is live (ErrNoSession).
func (m *MCPConnections) CreateInSession(ctx context.Context, tenant, actor, session uuid.UUID, in CreateMCPConnection) (MCPConnection, error) {
	if session == uuid.Nil {
		return MCPConnection{}, ErrNoSession
	}
	return m.create(ctx, tenant, actor, session, in)
}

func (m *MCPConnections) create(ctx context.Context, tenant, actor, session uuid.UUID, in CreateMCPConnection) (MCPConnection, error) {
	in.RequestID = strings.TrimSpace(in.RequestID)
	in.KeyPrefix = strings.TrimSpace(in.KeyPrefix)
	in.ClientName = strings.TrimSpace(in.ClientName)
	in.RedirectHost = strings.TrimSpace(in.RedirectHost)
	in.ReaderKID = strings.TrimSpace(in.ReaderKID)
	if in.Reader == "" {
		in.Reader = HostedReader
	}
	if in.RequestID == "" || in.ClientName == "" || in.RedirectHost == "" || in.ReaderKID == "" || in.DeviceCount < 1 {
		// The handler validates the body before it gets here; this is the
		// backstop, not the message a person sees.
		return MCPConnection{}, errors.New("store: mcp connection needs a request id, client name, redirect host, reader kid and a device count")
	}
	if len(in.KeyPrefix) != prefixLen {
		return MCPConnection{}, ErrNotFound
	}
	if err := checkKeyExpiry(in.ExpiresAt); err != nil {
		return MCPConnection{}, err
	}
	if in.Kind == "" {
		in.Kind = KindMetadata
	}
	ai := in.Kind == KindAI
	// content is every kind that reads as a service account of its own: a
	// content connection, and an AI authorization.
	content := in.Kind == KindContent || ai
	switch {
	case in.Kind != KindMetadata && !content:
		return MCPConnection{}, fmt.Errorf("store: %q is not a connection kind", in.Kind)
	case !content && (in.ServiceUserID != uuid.Nil || in.KeyMode != "" || in.ConsentVersion != 0 || in.ReaderPublicKey != nil || in.Media ||
		in.SendMode != "" || in.SendSelf || in.SendGroups || in.AIConfig != nil):
		return MCPConnection{}, errors.New("store: a metadata connection carries no service account, key mode, consent version, media, sending or AI")
	case content && (in.Reader == HostedReader || in.ServiceUserID == uuid.Nil || in.KeyMode != KeyModeEphemeral || len(in.ReaderPublicKey) != 32):
		// The handler gates content to attested readers and checks the
		// body; this is the backstop, and the migrations' CHECKs the ones
		// behind it for media, sending and AI.
		return MCPConnection{}, ErrMCPKeyUnsuitable
	case in.Kind == KindContent && (in.AIConfig != nil || !validConsentVersion(in.ConsentVersion) || in.Media && in.ConsentVersion < MediaConsentVersion ||
		!validConsentSend(in.ConsentVersion, in.SendMode, in.SendSelf, in.SendGroups)):
		return MCPConnection{}, ErrMCPKeyUnsuitable
	case ai && (in.AIConfig == nil || in.ConsentVersion != AIConsentVersion || in.Media || in.SendMode != "" || in.SendSelf || in.SendGroups ||
		in.ClientName != AIClientName || in.RedirectHost != AIRedirectHost):
		// An AI authorization is the console's, never media and never
		// sending; its consent is the AI card's.
		return MCPConnection{}, ErrMCPKeyUnsuitable
	case content && in.ExpiresAt.After(time.Now().Add(maxContentLifetime)):
		return MCPConnection{}, ErrInvalidExpiry
	}
	if err := checkClient(&in); err != nil {
		return MCPConnection{}, err
	}
	if in.Replaces && in.ClientKind != ClientCIMD && in.ClientKind != ClientDCR {
		return MCPConnection{}, fmt.Errorf("%w: only an assistant's consent replaces an earlier connection", ErrMCPClient)
	}
	if in.ExpiresAt.After(time.Now().Add(MaxLifetime(in.Kind, LimitsTier(in.Trust, in.ClientLocal, in.ClientKind)))) {
		return MCPConnection{}, ErrInvalidExpiry
	}
	if ai {
		if err := checkAIConsent(*in.AIConfig, in); err != nil {
			return MCPConnection{}, err
		}
	}
	out := MCPConnection{
		TenantID: tenant.String(), RequestID: in.RequestID, CreatedBy: actor,
		KeyPrefix: in.KeyPrefix, ClientName: in.ClientName, RedirectHost: in.RedirectHost,
		DeviceCount: in.DeviceCount, ReaderKID: in.ReaderKID, Status: statusPending, ExpiresAt: in.ExpiresAt,
		Reader: in.Reader, ReaderMeasurement: in.ReaderMeasurement, Kind: in.Kind,
		ClientKind: in.ClientKind, ClientID: in.ClientID, ClientHost: in.ClientHost, ClientLocal: in.ClientLocal,
		Trust: in.Trust, ClaimedName: in.ClaimedName, HistoryDays: in.HistoryDays,
	}
	if content {
		service := in.ServiceUserID
		out.ServiceUserID, out.KeyMode = &service, in.KeyMode
		out.ConsentVersion, out.Media = in.ConsentVersion, in.Media
		out.SendMode, out.SendSelf, out.SendGroups = in.SendMode, in.SendSelf, in.SendGroups
	}
	err := pg.InTenantTx(ctx, m.pool, tenant.String(), func(tx pgx.Tx) error {
		if _, err := lockWorkspaceManager(ctx, tx, tenant, actor); err != nil {
			return err
		}
		if err := liveSessionTx(ctx, tx, tenant, actor, session); err != nil {
			return err
		}
		// Lock the key so a concurrent revocation or a second consent on the
		// same key cannot slip in between the checks and the insert. A key
		// someone else issued is not found rather than unsuitable: the
		// person consenting only ever sees the key the console just minted
		// for them.
		var scope string
		var restricted bool
		var actsAs *uuid.UUID
		var revokedAt, expiresAt *time.Time
		err := tx.QueryRow(ctx, `SELECT id, scope, devices_restricted, acts_as, revoked_at, expires_at
			FROM api_keys WHERE prefix=$1 AND tenant_id=$2 AND created_by=$3 FOR UPDATE`, in.KeyPrefix, tenant, actor).
			Scan(&out.APIKeyID, &scope, &restricted, &actsAs, &revokedAt, &expiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		now := time.Now()
		if KeyScope(scope) != ScopeRead || !restricted || revokedAt != nil ||
			expiresAt == nil || !expiresAt.After(now) || expiresAt.After(now.Add(maxProvisionalKeyLifetime)) {
			return ErrMCPKeyUnsuitable
		}
		if content {
			if actsAs == nil || *actsAs != in.ServiceUserID {
				return ErrMCPKeyUnsuitable
			}
			if err := checkContentServiceTx(ctx, tx, tenant, in.ServiceUserID, out.APIKeyID, in.ReaderPublicKey); err != nil {
				return err
			}
		} else if actsAs != nil {
			return ErrMCPKeyUnsuitable
		}
		// Every consent, metadata included, names only numbers its person
		// reads now, as a token needs Read for metadata (0053): otherwise
		// they could consent again at once what losing Read just ended
		// (DS47, the platform's 0061).
		if err := consenterReadsTx(ctx, tx, tenant, actor, out.APIKeyID); err != nil {
			return err
		}
		var aiConfig *string
		if ai {
			if err := checkAIConfigTx(ctx, tx, tenant, actor, out.APIKeyID, *in.AIConfig); err != nil {
				return err
			}
			raw := string(in.AIConfig.Raw)
			aiConfig = &raw
		} else {
			// The count is safe against a concurrent consent because
			// lockWorkspaceManager holds the workspace's tenants row FOR
			// UPDATE for the rest of the transaction: two consents on one
			// workspace run one after the other, whoever the actors are.
			// AI authorizations are not assistants and are not counted.
			// The untested clients and the tokens are counted again on
			// their own, within the same lock.
			// The connections this consent replaces once it activates are
			// left out: a reconnect at the cap must not be refused for the
			// connection it takes the place of.
			var live, unknown int
			if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE trust = 'unknown') FROM mcp_connections c
				WHERE tenant_id=$1 AND kind <> 'ai' AND status IN ('pending','active','reseal') AND expires_at > now()
				  AND NOT coalesce($2 AND c.created_by = $3 AND c.status IN ('active','reseal') AND `+sameClient+`, false)`,
				tenant, in.Replaces, actor, in.ClientKind, in.ClientID, in.ClientHost, in.ClientLocal).Scan(&live, &unknown); err != nil {
				return err
			}
			if live >= maxLiveMCPConnections {
				return ErrTooManyMCPConnections
			}
			if in.Trust == TrustUnknown && unknown >= maxUnknownMCPConnections {
				return ErrTooManyUnknownMCPConnections
			}
		}
		var service *uuid.UUID
		var keyMode *string
		var consentVersion *int
		if content {
			service, keyMode, consentVersion = &in.ServiceUserID, &in.KeyMode, &in.ConsentVersion
		}
		// client_kind and trust are always written, AI rows included:
		// NULL trust is what a binary before 0046 leaves, and reads as
		// Legacy.
		err = tx.QueryRow(ctx, `INSERT INTO mcp_connections
			(tenant_id, request_id, api_key_id, created_by, client_name, redirect_host, device_count, reader_kid, status, expires_at,
			 reader, reader_measurement, kind, service_user_id, key_mode, consent_version, media, send_mode, send_self, send_groups, ai_config,
			 client_kind, client_id, client_host, client_local, trust, claimed_name, history_days, replaces)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending',$9,$10,NULLIF($11,''),$12,$13,$14,$15,$16,NULLIF($17,''),$18,$19,$20::jsonb,
			        $21,NULLIF($22,''),NULLIF($23,''),$24,NULLIF($25,''),NULLIF($26,''),NULLIF($27,0),$28)
			RETURNING id::text, created_at`,
			tenant, in.RequestID, out.APIKeyID, actor, in.ClientName, in.RedirectHost, in.DeviceCount, in.ReaderKID, in.ExpiresAt,
			in.Reader, in.ReaderMeasurement, in.Kind, service, keyMode, consentVersion, in.Media, in.SendMode, in.SendSelf, in.SendGroups, aiConfig,
			in.ClientKind, in.ClientID, in.ClientHost, in.ClientLocal, in.Trust, in.ClaimedName, in.HistoryDays, in.Replaces).
			Scan(&out.ID, &out.CreatedAt)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				// The key already carries a connection, or the request was
				// already answered. Either way this consent cannot be recorded.
				if strings.Contains(pgErr.ConstraintName, "api_key") || strings.Contains(pgErr.ConstraintName, "service_user") {
					return ErrMCPKeyUnsuitable
				}
				return ErrMCPConnectionState
			}
			if errors.As(err, &pgErr) && pgErr.Code == "23514" && strings.Contains(pgErr.ConstraintName, "ai_config") {
				// Its text form over 32 KiB: the column's own bound.
				return aiConfigError("ai_config is larger than its column holds")
			}
			return err
		}
		if err := extendAPIKeyExpiryTx(ctx, tx, out.APIKeyID, tenant, in.ExpiresAt); err != nil {
			return err
		}
		if content {
			// The service account lives exactly as long as the consent.
			return extendServiceMembershipTx(ctx, tx, tenant, in.ServiceUserID, in.ExpiresAt)
		}
		return nil
	})
	if err != nil {
		return MCPConnection{}, err
	}
	return out, nil
}

// List returns a workspace's connections, newest first, in every status.
// A revoked connection is part of the answer to "what has reached this
// archive", exactly like a revoked key. AI authorizations are not
// assistants' connections: AIAuthorizations lists them.
func (m *MCPConnections) List(ctx context.Context, tenant uuid.UUID) ([]MCPConnection, error) {
	return m.ListFor(ctx, tenant, uuid.Nil, true)
}

// ListFor is List as viewer sees it: each row says whether viewer marked it
// seen (docs/mcp-enclave.md §19.22). With all (an owner or an admin asking)
// it is every row; otherwise only those viewer consented to, in the same
// order: a member sees a connection, its renewals and its activity only as
// its consenter (spec 14.2).
func (m *MCPConnections) ListFor(ctx context.Context, tenant, viewer uuid.UUID, all bool) ([]MCPConnection, error) {
	out := []MCPConnection{}
	// Neither mcp_connections nor api_keys carries a row-level policy, so the
	// WHERE is the whole of their isolation, as it is for api_keys. The
	// count of direct send's chats, the seen marks and the consenting
	// person's address are under one, hence the tenant transaction: outside
	// it they would read zero, false and empty, silently.
	err := pg.InTenantTx(ctx, m.pool, tenant.String(), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT c.id::text, c.tenant_id::text, c.request_id, c.api_key_id, c.created_by, k.prefix,
			       c.client_name, c.redirect_host, c.device_count, c.reader_kid, c.status,
			       c.created_at, c.activated_at, c.revoked_at, c.last_seen_at, c.expires_at,
			       c.reader, coalesce(c.reader_measurement, ''), c.kind, c.service_user_id, coalesce(c.key_mode, ''),
			       coalesce(c.revoke_reason, ''), c.resealed_at, c.renewed_at, coalesce(c.consent_version, 0), c.media,
			       coalesce(c.send_mode, ''), c.send_self, c.send_groups, c.send_paused_at,
			       (SELECT count(*) FROM mcp_send_chats s WHERE s.connection_id = c.id AND s.removed_at IS NULL),
			       c.client_kind, coalesce(c.client_id, ''), coalesce(c.client_host, ''), c.client_local,
			       coalesce(c.trust, ''), coalesce(c.claimed_name, ''), coalesce(c.history_days, 0), c.first_used_at,
			       coalesce(u.email, h.email, ''),
			       EXISTS(SELECT 1 FROM mcp_connection_seen v WHERE v.connection_id = c.id AND v.user_id = $2),
			       (SELECT coalesce(json_agg(json_build_object('code', n.event, 'at', n.last_at) ORDER BY n.event), '[]')
			          FROM mcp_connection_notices n WHERE n.connection_id = c.id AND n.event <> 'activated')
			  FROM mcp_connections c JOIN api_keys k ON k.id = c.api_key_id
			  LEFT JOIN users u ON u.id = c.created_by AND `+memberSQL("c.tenant_id", "c.created_by")+`
			  LEFT JOIN workspace_member_history h ON h.tenant_id = c.tenant_id AND h.user_id = c.created_by
			 WHERE c.tenant_id = $1 AND c.kind <> 'ai' AND ($3 OR c.created_by = $2)
			 ORDER BY c.created_at DESC, c.id DESC`, tenant, viewer, all)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c MCPConnection
			var hits []byte
			if err := rows.Scan(&c.ID, &c.TenantID, &c.RequestID, &c.APIKeyID, &c.CreatedBy, &c.KeyPrefix,
				&c.ClientName, &c.RedirectHost, &c.DeviceCount, &c.ReaderKID, &c.Status,
				&c.CreatedAt, &c.ActivatedAt, &c.RevokedAt, &c.LastSeenAt, &c.ExpiresAt,
				&c.Reader, &c.ReaderMeasurement, &c.Kind, &c.ServiceUserID, &c.KeyMode,
				&c.RevokeReason, &c.ResealedAt, &c.RenewedAt, &c.ConsentVersion, &c.Media,
				&c.SendMode, &c.SendSelf, &c.SendGroups, &c.SendPausedAt, &c.SendChats,
				&c.ClientKind, &c.ClientID, &c.ClientHost, &c.ClientLocal,
				&c.Trust, &c.ClaimedName, &c.HistoryDays, &c.FirstUsedAt,
				&c.CreatedByEmail, &c.Seen, &hits); err != nil {
				return err
			}
			if err := json.Unmarshal(hits, &c.BudgetHits); err != nil {
				return fmt.Errorf("store: a connection's budget hits: %w", err)
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list mcp connections: %w", err)
	}
	return out, nil
}

// Revoke ends a connection on a person's behalf: the row, its key and, for
// content, its service account, in one transaction, so there is no moment
// where the assistant's key still opens the archive after the console says it
// does not. Revoking an already ended connection is not an error; the id must
// exist in this workspace. It returns the reader that holds the connection,
// which is the one to tell.
func (m *MCPConnections) Revoke(ctx context.Context, tenant, actor uuid.UUID, id string) (reader string, err error) {
	err = pg.InTenantTx(ctx, m.pool, tenant.String(), func(tx pgx.Tx) error {
		if _, err := lockWorkspaceManager(ctx, tx, tenant, actor); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT reader FROM mcp_connections WHERE id=$1 AND tenant_id=$2`, id, tenant).Scan(&reader)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrMCPConnectionNotFound
		}
		if err != nil {
			return err
		}
		_, err = endMCPConnectionTx(ctx, tx, tenant, id, statusRevoked, ReasonConsole)
		return err
	})
	if err != nil {
		return "", err
	}
	return reader, nil
}

// DeleteFailed removes a pending connection whose bundle never reached the
// reader, with its key and, for content, its service account. Nothing
// consented survives a failed hand-off: the person will be asked again.
//
// Called on the relay path with no tenant in hand. The tenant is read from
// the ledger, which carries no policy, and the cascade then runs in that
// tenant's transaction: grants and permissions force row-level security, and
// outside one a DELETE of them would remove nothing, silently.
func (m *MCPConnections) DeleteFailed(ctx context.Context, id string) error {
	tenant, err := m.tenantOf(ctx, "", id)
	if err != nil {
		return err
	}
	return pg.InTenantTx(ctx, m.pool, tenant.String(), func(tx pgx.Tx) error {
		if err := lockWorkspaceAccess(ctx, tx, tenant); err != nil {
			return err
		}
		var status string
		err := tx.QueryRow(ctx, `SELECT status FROM mcp_connections WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, id, tenant).Scan(&status)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && status != statusPending {
			return ErrMCPConnectionNotFound
		}
		if err != nil {
			return err
		}
		if _, err := endMCPConnectionTx(ctx, tx, tenant, id, statusRevoked, ReasonRelayFailed); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM mcp_connections WHERE id=$1 AND tenant_id=$2`, id, tenant)
		return err
	})
}

// Activate records that the reader completed the handshake. Only a pending
// connection that has not run out can become active; anything else is
// ErrMCPConnectionState, and an unknown id, or another reader's, is
// ErrMCPConnectionNotFound.
func (m *MCPConnections) Activate(ctx context.Context, reader, id string) error {
	tag, err := m.pool.Exec(ctx, `UPDATE mcp_connections SET status='active', activated_at=now()
		WHERE id=$1 AND reader=$2 AND status='pending' AND expires_at > now()`, id, reader)
	if err != nil {
		return fmt.Errorf("store: activate mcp connection: %w", err)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var exists bool
	if err := m.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mcp_connections WHERE id=$1 AND reader=$2)`, id, reader).Scan(&exists); err != nil {
		return fmt.Errorf("store: activate mcp connection: %w", err)
	}
	if !exists {
		return ErrMCPConnectionNotFound
	}
	return ErrMCPConnectionState
}

// RevokeByID ends a connection on the reader's behalf — a bad proof, a burnt
// request, a bundle that failed its checks, a token family that died — and
// revokes its key and, for content, its service account. reason is
// ReasonReader, or ReasonReuseDetected when the family died of a replayed
// token. The reader said so itself, so the row is marked notified at once.
// Idempotent for a known connection; an unknown id, or another reader's, is
// ErrMCPConnectionNotFound.
func (m *MCPConnections) RevokeByID(ctx context.Context, reader, id, reason string) error {
	if reason != ReasonReader && reason != ReasonReuseDetected {
		return fmt.Errorf("store: %q is not a reason a reader revokes for", reason)
	}
	return m.end(ctx, reader, id, statusRevoked, reason, true)
}

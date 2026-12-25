package mcpauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/membership"
	"whatserver2/internal/store"
)

// Content connections: message text, chat and contact names and filenames,
// opened only inside the attested reader.
//
// This server decides who may have one and keeps the ledger honest; it never
// sees a key or a word of text. Content is allowed for a consent only when
// the request's reader is the content reader and attested, this process
// served its prepare, the kill switch is on and the workspace is listed.
// The same test answers the reader's status checks, so switching content off
// reaches live connections within a minute: their status reads 'reseal', the
// reader drops the key, and the consent waits for the switch to come back.

// contentAllowed reports whether a workspace may have content connections
// with this reader right now.
func (h *Handler) contentAllowed(rd reader, tenant uuid.UUID) bool {
	return rd.attested != nil && h.ContentReader != "" && rd.id == h.ContentReader &&
		rd.attested.allows(tenant) && h.ContentAllowed != nil && h.ContentAllowed(tenant)
}

// contentEnabledFor reports whether a workspace may consent to content at
// all, which is what the console asks before it shows the toggle.
func (h *Handler) contentEnabledFor(tenant uuid.UUID) bool {
	rd, ok := h.readerByID(h.ContentReader)
	return ok && h.contentAllowed(rd, tenant)
}

// mediaAllowed reports whether a workspace's content connections with this
// reader may open attachments right now: content is allowed, and so are
// attachments, behind their own switch and list (docs/mcp-enclave.md §16.3).
func (h *Handler) mediaAllowed(rd reader, tenant uuid.UUID) bool {
	return h.contentAllowed(rd, tenant) && h.MediaAllowed != nil && h.MediaAllowed(tenant)
}

// mediaEnabledFor is mediaAllowed for the content reader, which is what the
// console asks before it shows the attachments toggle.
func (h *Handler) mediaEnabledFor(tenant uuid.UUID) bool {
	rd, ok := h.readerByID(h.ContentReader)
	return ok && h.mediaAllowed(rd, tenant)
}

// sendAllowed reports whether a workspace's content connections with this
// reader that consented to sending may draft and send right now: content is
// allowed, and so is sending, behind its own switch and list
// (docs/mcp-enclave.md §17.3). sendSelfAllowed and sendDirectAllowed add the
// own-chat and direct switches.
func (h *Handler) sendAllowed(rd reader, tenant uuid.UUID) bool {
	return h.contentAllowed(rd, tenant) && h.SendAllowed != nil && h.SendAllowed(tenant)
}

func (h *Handler) sendSelfAllowed(rd reader, tenant uuid.UUID) bool {
	return h.sendAllowed(rd, tenant) && h.SendSelfAllowed != nil && h.SendSelfAllowed(tenant)
}

func (h *Handler) sendDirectAllowed(rd reader, tenant uuid.UUID) bool {
	return h.sendAllowed(rd, tenant) && h.SendDirectAllowed != nil && h.SendDirectAllowed(tenant)
}

// sendEnabledFor is what the console asks before it shows the send
// toggles: the three answers for the content reader.
func (h *Handler) sendEnabledFor(tenant uuid.UUID) (send, self, direct bool) {
	rd, ok := h.readerByID(h.ContentReader)
	if !ok {
		return false, false, false
	}
	return h.sendAllowed(rd, tenant), h.sendSelfAllowed(rd, tenant), h.sendDirectAllowed(rd, tenant)
}

// attestedFor reports whether a workspace may consent to the content
// reader at all, with text or without: the test a consent to it passes
// before tenant_not_allowed. The content reader is the enclave, the one
// discovery advertises as endpoints.mcp_server_attested, so the console
// offers that address only when this says so.
func (h *Handler) attestedFor(tenant uuid.UUID) bool {
	rd, ok := h.readerByID(h.ContentReader)
	return ok && rd.attested != nil && rd.attested.allows(tenant)
}

// MediaGate is the deny at source for /v1/media (docs/mcp-enclave.md
// §16.3), handed to the media handler as its gate. A key that belongs to a
// content connection fetches attachment ciphertext only while the connection
// is live, its consent includes attachments and mediaAllowed says its
// workspace may open them now; any other content connection's key is refused
// before the attachment is looked up. The key of an AI authorization
// (§18.4) fetches only while the authorization is active, not paused and
// aiAllowed says its workspace may have AI now. So is every other key that
// acts as a connection service account refused: a renewal's new key, which
// the reader holds while it proves the grants and before the ledger points
// at it, would otherwise pass as nobody's. Keys that are neither are not
// this gate's to judge and pass to the handler's usual checks.
//
// It ships before any reader asks for an attachment, and it can only deny:
// the reader's own checks stand behind it, and it in front of them, so an
// operator's switch reaches a connection's key even if the reader were
// wrong about it.
func MediaGate(conns *store.MCPConnections, mediaAllowed, aiAllowed func(tenant uuid.UUID) bool) func(ctx context.Context, tenant, key uuid.UUID) (bool, error) {
	return func(ctx context.Context, tenant, key uuid.UUID) (bool, error) {
		c, err := conns.ContentConnectionByAPIKey(ctx, tenant, key)
		if errors.Is(err, store.ErrMCPConnectionNotFound) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		if c.Kind == store.KindAI {
			return c.Active && !c.Paused && c.TenantID == tenant && aiAllowed != nil && aiAllowed(tenant), nil
		}
		return c.Live && c.Media && c.TenantID == tenant && mediaAllowed != nil && mediaAllowed(tenant), nil
	}
}

type contentReply struct {
	Enabled    bool       `json:"enabled"`
	Attested   bool       `json:"attested"`
	Media      bool       `json:"media"`
	Send       bool       `json:"send"`
	SendSelf   bool       `json:"send_self"`
	SendDirect bool       `json:"send_direct"`
	AI         bool       `json:"ai"`
	AIOff      aiOffReply `json:"ai_off"`
	// UntestedText says whether this person may let an assistant Wappie has
	// not tested, or a token, read text now: the notice e-mail can go and
	// their address is verified (docs/mcp-enclave.md §19.21).
	// UntestedTextReason says why not, so the card blames the right thing:
	// "notices_off" (this server cannot send the notice e-mail: no SMTP or
	// no WS_MCP_NOTICE_ORIGIN) or "email_unverified" (this person's address
	// is not confirmed); "" when UntestedText is true.
	UntestedText       bool   `json:"untested_text"`
	UntestedTextReason string `json:"untested_text_reason"`
}

// aiOffReply is which AI functions and providers this server switched off
// (WS_AI_OFF_FEATURES, WS_AI_OFF_PROVIDERS), so the console's form can say
// so before the person fills it in; both empty while AI is not allowed.
type aiOffReply struct {
	Features  []string `json:"features"`
	Providers []string `json:"providers"`
}

// content answers the console: may this workspace let an assistant read
// message text, and may it use the attested reader? The console shows the
// toggle only when this says enabled, the discovery document advertises it
// and an attestation for the request verified; none of them alone is enough.
// Attested only picks which connector address the console shows. Media is
// the same answer for attachments: one of the three conditions for the
// attachments toggle, with the discovery capability and a reader release
// that declares it (§16.2). Send, SendSelf and SendDirect are the same
// answers for the send toggles (§17.2 rule 10), and AI whether the workspace
// may have AI integrations now (§18.4), one of the three conditions for the
// console's AI area, with AIOff the functions and providers switched off.
func (h *Handler) content(w http.ResponseWriter, r *http.Request) {
	_, user, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	sending, self, direct := h.sendEnabledFor(user.TenantID)
	ai := h.AIAllowedFor(user.TenantID)
	off := aiOffReply{Features: []string{}, Providers: []string{}}
	if ai {
		off.Features = append(off.Features, h.AIOffFeatures...)
		off.Providers = append(off.Providers, h.AIOffProviders...)
	}
	untested, reason := false, "notices_off"
	if h.noticesReady() {
		verified, err := h.Users.EmailVerified(r.Context(), user.TenantID, user.ID)
		if err != nil {
			h.log().Error("could not read whether an address is verified", "error", err)
		}
		untested, reason = verified, "email_unverified"
		if verified {
			reason = ""
		}
	}
	send(w, http.StatusOK, contentReply{
		Enabled: h.contentEnabledFor(user.TenantID), Attested: h.attestedFor(user.TenantID), Media: h.mediaEnabledFor(user.TenantID),
		Send: sending, SendSelf: self, SendDirect: direct, AI: ai, AIOff: off, UntestedText: untested, UntestedTextReason: reason,
	})
}

// ---------------------------------------------------------------------------
// Renewal
// ---------------------------------------------------------------------------

// renewal asks a content connection's or an AI authorization's reader for a
// new, attested key: the reader restarted and lost the old one, or the
// person wants to. Only the person who consented, still an owner or admin,
// may renew, and only while content (for an AI authorization, AI) is
// allowed. Rate-limited like a prepare, which it is for an existing
// connection. The reader's answer is relayed verbatim after a shape check,
// and what it attested is remembered under the renewal id.
func (h *Handler) renewal(w http.ResponseWriter, r *http.Request) {
	_, user, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	id, ok := connectionID(w, r)
	if !ok {
		return
	}
	if !allow(w, r, h.DescriptorLimits, "renewal:"+id) {
		return
	}
	var req prepareBody
	if !decode(w, r, &req) {
		return
	}
	if !validPrepareNonce(req.Nonce) {
		fail(w, http.StatusBadRequest, "bad_request", "nonce must be 16 to 64 bytes in unpadded base64url")
		return
	}
	ctx := r.Context()
	conn, err := h.Connections.Renewable(ctx, user.TenantID, user.ID, id)
	if err != nil {
		h.connectionError(w, err)
		return
	}
	rd, known := h.readerByID(conn.Reader)
	if !known || rd.attested == nil {
		fail(w, http.StatusNotFound, "not_found", "no such key or connection in this workspace")
		return
	}
	if !h.renewalAllowed(w, rd, conn.Kind, user.TenantID) {
		return
	}
	raw, err := rd.attested.Relay.Renewal(ctx, id, req.Nonce)
	if errors.Is(err, ErrTooManyPrepares) {
		fail(w, http.StatusTooManyRequests, "too_many_prepares", "this connection has been renewed too many times in the last hour; try again later")
		return
	}
	if err != nil {
		h.readerError(w, err)
		return
	}
	renewalID, entry, err := checkRenewal(raw, id, rd, conn.Kind)
	if err != nil {
		h.log().Warn("an attested reader answered a renewal with the wrong shape", "reader", rd.id, "connection", id, "error", err)
		fail(w, http.StatusBadGateway, "reader_unavailable", "the assistant connector answered with something unexpected; try again in a moment")
		return
	}
	h.requests.put(renewalID, entry, time.Now())
	h.log().Info("mcp renewal prepared", "connection", id, "reader", rd.id, "pcr0", entry.pcr0[:12], "document", entry.documentSHA256[:12])
	sendRaw(w, raw)
}

// renewRequest is the console's renewal: the new key and service account,
// and the bundle sealed to the key the renewal attested; for an AI
// authorization, its new configuration too.
type renewRequest struct {
	RenewalID     string          `json:"renewal_id"`
	KeyPrefix     string          `json:"key_prefix"`
	ServiceUserID string          `json:"service_user_id"`
	KID           string          `json:"kid"`
	Sealed        string          `json:"sealed"`
	AIConfig      json.RawMessage `json:"ai_config"`
}

// renewalAllowed answers a renewal the switches refuse: content for a
// content connection, AI for an AI authorization.
func (h *Handler) renewalAllowed(w http.ResponseWriter, rd reader, kind string, tenant uuid.UUID) bool {
	if kind == store.KindAI {
		if !h.aiAllowed(rd, tenant) {
			fail(w, http.StatusForbidden, "ai_not_allowed", "AI integrations are not enabled for this workspace right now")
			return false
		}
		return true
	}
	if !h.contentAllowed(rd, tenant) {
		fail(w, http.StatusForbidden, "content_not_allowed", "this workspace may not let an assistant read message text right now")
		return false
	}
	return true
}

type renewReply struct {
	ID        string    `json:"id"`
	Status    string    `json:"status"`
	ExpiresAt time.Time `json:"expires_at"`
}

// renew records a renewal. The order mirrors create's: the renewal must be
// one this process prepared for this connection with this kid; the new key
// and account, and an AI authorization's new configuration, are checked
// before the reader is bothered; the reader takes the bundle, proves every
// grant opens (for AI, every tag, key and model) and stages the key; and
// only then does the ledger swap the key and account, and the
// configuration, in one transaction. A reader that refuses leaves the old
// connection as it was, and the new account is removed so nothing it was
// given outlives the attempt.
func (h *Handler) renew(w http.ResponseWriter, r *http.Request) {
	session, user, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	id, ok := connectionID(w, r)
	if !ok {
		return
	}
	if !allow(w, r, h.setupLimits(), user.ID.String()) {
		return
	}
	// A renewal hands the archive to the reader again, under the same
	// step-up as the consent (internal/stepup).
	if !h.stepUpFresh(w, r, session) {
		return
	}
	var req renewRequest
	if !decode(w, r, &req) {
		return
	}
	service, err := uuid.Parse(req.ServiceUserID)
	switch {
	case !validRequestID(req.RenewalID):
		fail(w, http.StatusBadRequest, "bad_request", "renewal_id must be 22 base64url characters")
		return
	case len(req.KeyPrefix) != prefixLen || !isHex(req.KeyPrefix):
		fail(w, http.StatusBadRequest, "bad_request", "key_prefix must be the 8 hex characters before the dot")
		return
	case err != nil || len(req.ServiceUserID) != 36 || service == uuid.Nil:
		fail(w, http.StatusBadRequest, "bad_request", "service_user_id must be the new service account's id")
		return
	case len(req.KID) != kidLen || !isHex(req.KID):
		fail(w, http.StatusBadRequest, "bad_request", "kid must be 16 hex characters")
		return
	}
	if sealed, err := base64.RawURLEncoding.DecodeString(req.Sealed); err != nil || len(sealed) < minSealedLen {
		fail(w, http.StatusBadRequest, "bad_request", "sealed must be the unpadded base64url of the sealed bundle")
		return
	}
	ctx := r.Context()
	conn, err := h.Connections.Renewable(ctx, user.TenantID, user.ID, id)
	if err != nil {
		h.connectionError(w, err)
		return
	}
	rd, known := h.readerByID(conn.Reader)
	if !known || rd.attested == nil {
		fail(w, http.StatusNotFound, "not_found", "no such key or connection in this workspace")
		return
	}
	if !h.renewalAllowed(w, rd, conn.Kind, user.TenantID) {
		return
	}
	var aiConfig *store.AIConfig
	switch {
	case conn.Kind != store.KindAI && len(req.AIConfig) > 0:
		fail(w, http.StatusBadRequest, "bad_request", "ai_config is for an AI authorization only")
		return
	case conn.Kind == store.KindAI:
		cfg, err := store.ParseAIConfig(req.AIConfig)
		if err != nil {
			fail(w, http.StatusBadRequest, "bad_request", aiConfigMessage(err))
			return
		}
		if cfg.Request != req.RenewalID || cfg.KID != req.KID {
			fail(w, http.StatusBadRequest, "bad_request", "ai_config must name this renewal and its kid")
			return
		}
		if cfg.FunctionsOff(h.AIOffFeatures, h.AIOffProviders) {
			fail(w, http.StatusBadRequest, "bad_request", "a function or provider this integration uses is switched off here")
			return
		}
		aiConfig = &cfg
	}
	entry, ok := h.requests.get(req.RenewalID, time.Now())
	if !ok || !entry.prepared || entry.reader != rd.id || entry.connection != id || entry.kid != req.KID {
		fail(w, http.StatusConflict, "attestation_required", "this renewal must be verified first; reload the renewal page")
		return
	}
	if entry.client != nil {
		// The switches reach a renewal too: an untested client or a
		// token, or a blocked tested client, is not renewed while they
		// say no (docs/mcp-enclave.md §19.21).
		if code := h.clientRefusal(entry.client.Trust, deref(entry.client.TestedID)); code != "" {
			fail(w, http.StatusForbidden, code, "this assistant may not be renewed on this server right now")
			return
		}
	}
	in := store.RenewMCPConnection{
		KeyPrefix: req.KeyPrefix, ServiceUserID: service, ReaderKID: req.KID,
		ReaderMeasurement: entry.measurement(), ReaderPublicKey: append([]byte(nil), entry.publicKey...), AIConfig: aiConfig,
	}
	if err := h.Connections.CheckRenewal(ctx, user.TenantID, user.ID, id, in); err != nil {
		h.aiConnectionError(w, err)
		return
	}
	// A renewal hands the numbers' keys to the reader again, on the
	// consenting person's behalf: their document is asked for, always,
	// before the bundle goes (README 7.1, sharing a key).
	if !h.fresh(ctx, w, actRenew, user.TenantID, membership.Party{User: user.ID, How: membership.Always}) || !h.stillIn(w, r, user) {
		return
	}
	// The expiry is the connection's, unchanged, in UTC as the consent's
	// relay carried it: the reader requires it to equal what it recorded.
	// Media and sending stay off it: a renewal changes no part of the
	// consent, and the reader compares the renewal's bundle with its record.
	relay := BundleRelay{
		ConnectionID: id, TenantID: user.TenantID.String(), KID: req.KID, Sealed: req.Sealed,
		ExpiresAt: conn.ExpiresAt.UTC(), Kind: store.KindContent,
	}
	if conn.Kind == store.KindAI {
		// An AI renewal's bundle is checked against the providers too: the
		// wait is the AI consent's.
		relay.Kind = store.KindAI
		err = rd.attested.Relay.AIRenewalBundle(ctx, id, req.RenewalID, relay)
	} else {
		err = rd.attested.Relay.RenewalBundle(ctx, id, req.RenewalID, relay)
	}
	if err != nil {
		h.discardService(ctx, user.TenantID, service, id)
		h.log().Warn("the reader did not take a renewal bundle", "connection", id, "reader", rd.id, "error", err)
		if conn.Kind == store.KindAI {
			h.aiReaderError(w, err)
		} else {
			h.readerError(w, err)
		}
		return
	}
	renewed, err := h.Connections.Renew(ctx, user.TenantID, user.ID, id, in)
	if err != nil {
		// Something changed between the check and now. The reader's stage
		// dies with its lifetime; the new account goes now.
		h.discardService(ctx, user.TenantID, service, id)
		h.aiConnectionError(w, err)
		return
	}
	h.log().Info("mcp connection renewed", "connection", id, "reader", rd.id)
	send(w, http.StatusOK, renewReply{ID: id, Status: renewed.Status, ExpiresAt: renewed.ExpiresAt})
}

// discardService removes a renewal's new service account after the renewal
// failed. A failure here is left to the thirty-minute deadline the account
// was born with, which the janitor enforces.
func (h *Handler) discardService(ctx context.Context, tenant, service uuid.UUID, connection string) {
	if err := h.Connections.DiscardService(context.WithoutCancel(ctx), tenant, service); err != nil {
		h.log().Warn("could not remove a renewal's service account", "connection", connection, "error", err)
	}
}

// ---------------------------------------------------------------------------
// The attested reader's routes
// ---------------------------------------------------------------------------

// revokeBody is what an attested reader may say when it ends a connection:
// nothing, or that a token was replayed.
type revokeBody struct {
	Reason string `json:"reason"`
}

// attestedRevoke ends one of an attested reader's connections. The body is
// empty, or {"reason":"reuse_detected"} when a token family died of a
// replayed code or refresh token: someone may hold a copy, and the console
// says so. Anything else is 400.
func (h *Handler) attestedRevoke(w http.ResponseWriter, r *http.Request, caller *AttestedReader, body []byte) {
	reason := store.ReasonReader
	if len(body) > 0 {
		var in revokeBody
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil || in.Reason != store.ReasonReuseDetected || dec.Decode(&struct{}{}) != io.EOF {
			fail(w, http.StatusBadRequest, "bad_request", `the body must be empty or {"reason":"reuse_detected"}`)
			return
		}
		reason = store.ReasonReuseDetected
	}
	h.connectionRevoke(w, r, caller.ID, reason)
}

// reseal records that an attested reader holds no key for one of its
// content connections (it restarted). The connection and its token family
// survive; the person renews in the console.
func (h *Handler) reseal(w http.ResponseWriter, r *http.Request, caller *AttestedReader, _ []byte) {
	id, ok := connectionID(w, r)
	if !ok {
		return
	}
	if err := h.Connections.Reseal(r.Context(), caller.ID, id); err != nil {
		h.connectionError(w, err)
		return
	}
	h.log().Info("mcp connection resealed", "connection", id, "reader", caller.ID)
	// The person who consented hears of the round once it settles.
	h.scheduleRenewalNotices(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// Revocation notices
// ---------------------------------------------------------------------------

const (
	// noticeEvery is how often each attested reader is re-told about the
	// ends it has not confirmed. Its own sweep asks about every content
	// connection once a minute; this closes the gap for the rest.
	noticeEvery = 30 * time.Second
	// noticeBatch bounds one round.
	noticeBatch = 100
)

// tellRevoked tells a connection's reader it ended. For an attested reader a
// confirmed notice is recorded, and one that did not arrive is repeated by
// WatchRevocations until it does; the hosted reader's is best effort, as it
// always was, since it re-reads the ledger on every token.
func (h *Handler) tellRevoked(ctx context.Context, readerID, id string) {
	rd, ok := h.readerByID(readerID)
	if !ok {
		h.log().Warn("the reader of a revoked connection is not configured here", "connection", id, "reader", readerID)
		return
	}
	if err := rd.relay.Revoke(ctx, id); err != nil {
		h.log().Warn("the reader was not told about a revocation", "connection", id, "reader", readerID, "error", err)
		return
	}
	if rd.attested != nil {
		if err := h.Connections.MarkNotified(context.WithoutCancel(ctx), readerID, id); err != nil {
			h.log().Warn("could not record a revocation notice", "connection", id, "reader", readerID, "error", err)
		}
	}
}

// WatchRevocations re-tells every attested reader, every thirty seconds,
// about the connections that ended in the last day without its confirming:
// the janitor's expiries, a member's removal, a notice that did not arrive.
func (h *Handler) WatchRevocations(ctx context.Context) {
	for _, a := range h.Attested {
		go h.watchRevocations(ctx, a, noticeEvery)
	}
}

func (h *Handler) watchRevocations(ctx context.Context, a *AttestedReader, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		h.resendRevocations(ctx, a)
	}
}

// resendRevocations sends one round of notices and reports how many the
// reader confirmed.
func (h *Handler) resendRevocations(ctx context.Context, a *AttestedReader) int {
	ids, err := h.Connections.Unnotified(ctx, a.ID, noticeBatch)
	if err != nil {
		if ctx.Err() == nil {
			h.log().Warn("could not list unconfirmed revocations", "reader", a.ID, "error", err)
		}
		return 0
	}
	confirmed := 0
	for _, id := range ids {
		call, cancel := context.WithTimeout(ctx, signedRelayTimeout)
		err := a.Relay.Revoke(call, id)
		cancel()
		if err != nil {
			if ctx.Err() == nil {
				h.log().Info("a revocation notice is still unconfirmed", "reader", a.ID, "connection", id, "error", err)
			}
			// The reader is not answering; the next round tries again.
			break
		}
		if err := h.Connections.MarkNotified(ctx, a.ID, id); err != nil {
			h.log().Warn("could not record a revocation notice", "connection", id, "reader", a.ID, "error", err)
			continue
		}
		confirmed++
	}
	if confirmed > 0 {
		h.log().Info("revocation notices confirmed", "reader", a.ID, "connections", confirmed)
	}
	return confirmed
}

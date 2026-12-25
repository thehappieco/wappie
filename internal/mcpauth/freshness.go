package mcpauth

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/membership"
	"whatserver2/internal/store"
)

// The contract's freshness hook at the connector's gated acts (README 7.1;
// design 2.6, "creating an API key, a standing service account, or an MCP
// or AI connection", "renewing an MCP connection", "MCP sends, by the
// consenting person's freshness"; the plan's 4.12), before the act's store
// transaction and before any bundle reaches a reader. The rare acts widen
// access, an assistants' switch turned on included, so they ask in a
// personal workspace too; sending resumed and a send are a team number's
// acts. Below enforce a send is checked in the background on the stored
// freshness only, as the socket's sends are (wsapi's freshAtAct): once a
// minute per connection and number, and never past sendChecksInFlight at
// once. At enforce it waits for its verdict (freshToSend). Below enforce the
// verdicts are only logged; at enforce a refusal is
// memberships_unconfirmed, 503 or a send's 409, and nothing changes. An act
// let through whose store transaction does not ask for the session itself
// reads it again (stillIn).

// The acts' names in the hook's logs.
const (
	actConnect    = "mcp.connect"
	actToken      = "mcp.token"
	actAIConnect  = "ai.connect"
	actRenew      = "mcp.renew"
	actSend       = "mcp.send"
	actSendResume = "mcp.send_resume"
	actSwitchOn   = "mcp.switch_on"
)

const (
	// sendCheckBound bounds a send's background check.
	sendCheckBound = 5 * time.Second
	// sendChecksInFlight bounds the background checks running at once,
	// across the process; one past it is skipped, never waited for.
	sendChecksInFlight = 16
	// sendCheckEvery is how often one connection's sends from one number
	// are checked: a stale verdict lasts at least that long, and a stream
	// of sends must not become a stream of queries.
	sendCheckEvery = time.Minute
)

// fresh asks the hook for an act that widens access in tenant; false when
// it is refused, which is answered.
func (h *Handler) fresh(ctx context.Context, w http.ResponseWriter, act string, tenant uuid.UUID, parties ...membership.Party) bool {
	if h.Membership == nil {
		return true
	}
	_, err := h.Membership.RequireWidening(ctx, act, tenant, parties...)
	return freshAnswer(w, err)
}

// freshTeam is fresh for an act on a team's numbers, never gated in a
// personal workspace.
func (h *Handler) freshTeam(ctx context.Context, w http.ResponseWriter, act string, tenant uuid.UUID, parties ...membership.Party) bool {
	if h.Membership == nil {
		return true
	}
	_, err := h.Membership.RequireFresh(ctx, act, tenant, parties...)
	return freshAnswer(w, err)
}

// freshAnswer answers a hook's refusal, which only enforce makes.
func freshAnswer(w http.ResponseWriter, err error) bool {
	if err == nil {
		return true
	}
	w.Header().Set("Retry-After", "60")
	fail(w, http.StatusServiceUnavailable, "memberships_unconfirmed",
		"could not confirm the memberships with The Happie Co; nothing changed, try again in a minute")
	return false
}

// stillIn reads the session and its person again once a hook let their act
// go on, as authapi's does: at enforce the hook applies the document its GET
// brings, which may have ended that session or changed its role. False when
// it did, which is answered.
func (h *Handler) stillIn(w http.ResponseWriter, r *http.Request, was store.User) bool {
	if h.Membership == nil || !h.Membership.Binding(r.Context()) {
		return true
	}
	_, now, ok := h.authenticate(w, r)
	if ok && now.Role != was.Role {
		fail(w, http.StatusForbidden, "not_authorized", "your role in this workspace has changed; this was not done")
		return false
	}
	return ok
}

// sendChecks are the sends' background checks: the slots in flight and,
// by connection and number, when each was last checked. Set up by Mount.
type sendChecks struct {
	slots chan struct{}
	mu    sync.Mutex
	seen  map[string]time.Time
}

func newSendChecks() *sendChecks {
	return &sendChecks{slots: make(chan struct{}, sendChecksInFlight), seen: map[string]time.Time{}}
}

// start takes a slot for key's check, unless key was checked within
// sendCheckEvery or every slot is taken; the caller gives the slot back.
func (c *sendChecks) start(key string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if last, ok := c.seen[key]; ok && now.Sub(last) < sendCheckEvery {
		return false
	}
	select {
	case c.slots <- struct{}{}:
	default:
		return false
	}
	for k, at := range c.seen {
		if now.Sub(at) >= sendCheckEvery {
			delete(c.seen, k)
		}
	}
	c.seen[key] = now
	return true
}

// freshToSend is a connection's send's hook at enforce, by its consenting
// person's freshness, before the ledger takes the send; false when the
// request is answered. A reference already recorded answers what was
// recorded, however stale the person: "unconfirmed" for a message that left
// would invite a second one. A refusal writes nothing and spends no limit.
// It is a 409, not a 503: the reader takes only a coded 4xx for a send that
// never left (docs/mcp-enclave.md §17.19).
func (h *Handler) freshToSend(ctx context.Context, w http.ResponseWriter, conn store.SendConnection, refusal store.Refusal, ref string) bool {
	prior, err := h.Connections.RecordedSend(ctx, conn, ref)
	if err != nil {
		h.refuseSend(w, ctx, conn, refusal, err)
		return false
	}
	if prior != nil {
		h.recordedSend(w, *prior)
		return false
	}
	if _, err := h.Membership.RequireFresh(ctx, actSend, conn.TenantID, membership.Party{User: conn.CreatedBy, How: membership.IfStale}); err != nil {
		fail(w, http.StatusConflict, "memberships_unconfirmed",
			"could not confirm the memberships with The Happie Co; nothing was sent, try again in a minute")
		return false
	}
	return true
}

// freshAtSend checks a connection's send from device in the background, on
// its consenting person's stored freshness (membership.Stored): no call,
// and the send goes on whatever the verdict, which the hook logs. One
// connection's sends from one number are checked once every
// sendCheckEvery, and a check past sendChecksInFlight is skipped. At
// enforce freshToSend decides instead.
func (h *Handler) freshAtSend(ctx context.Context, conn string, tenant, device, consenting uuid.UUID) {
	m := h.Membership
	if m == nil || h.sendChecks == nil {
		return
	}
	if !h.sendChecks.start(conn+"/"+device.String(), time.Now()) {
		return
	}
	// Past the request's own end: the check finishes, bounded, after the
	// send is answered.
	check, cancel := context.WithTimeout(context.WithoutCancel(ctx), sendCheckBound)
	go func() {
		defer func() { <-h.sendChecks.slots }()
		defer cancel()
		_, _ = m.RequireFresh(check, actSend, tenant, membership.Party{User: consenting, How: membership.Stored}) //nolint:errcheck // logged by the hook; a send never waits on it
	}()
}

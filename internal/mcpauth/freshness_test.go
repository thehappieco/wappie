package mcpauth_test

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/membership"
	"whatserver2/internal/pg"
	"whatserver2/internal/store"
)

// Test 45, the connector's part (the plan's 4.12): a connection's, an AI
// authorization's and a token's creation ask the freshness hook for the
// person IfStale, a renewal always with a fresh GET, each before the store
// and before any bundle reaches the reader (a NOWAIT probe from inside the
// hook finds the workspace unlocked); a connection's send is, below
// enforce, checked in the background on the consenting person's stored
// freshness and never waits or is refused; a refusal, which only enforce
// makes, is 503 memberships_unconfirmed and changes nothing, and a send's
// is 409.

type hookCall struct {
	kind    string
	act     string
	tenant  uuid.UUID
	parties []membership.Party
	probe   error
}

type hookRecorder struct {
	pool   *pgxpool.Pool
	mu     sync.Mutex
	calls  []hookCall
	refuse error
	// hold, while set, keeps a Stored call waiting.
	hold chan struct{}
	// inside, when set, runs in the next call, once.
	inside func()
	// binding is enforce: a send waits for its verdict.
	binding atomic.Bool
}

func (r *hookRecorder) RequireFresh(ctx context.Context, act string, tenant uuid.UUID, parties ...membership.Party) (membership.Verdict, error) {
	return r.record(ctx, "fresh", act, tenant, parties)
}

func (r *hookRecorder) RequireWidening(ctx context.Context, act string, tenant uuid.UUID, parties ...membership.Party) (membership.Verdict, error) {
	return r.record(ctx, "widening", act, tenant, parties)
}

func (r *hookRecorder) record(ctx context.Context, kind, act string, tenant uuid.UUID, parties []membership.Party) (membership.Verdict, error) {
	probe := pg.InTenantTx(ctx, r.pool, tenant.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE NOWAIT`, tenant)
		return err
	})
	r.mu.Lock()
	r.calls = append(r.calls, hookCall{kind: kind, act: act, tenant: tenant, parties: parties, probe: probe})
	refuse, hold, inside := r.refuse, r.hold, r.inside
	r.inside = nil
	r.mu.Unlock()
	if inside != nil {
		inside()
	}
	if hold != nil && len(parties) > 0 && parties[0].How == membership.Stored {
		select {
		case <-hold:
		case <-ctx.Done():
		}
	}
	return membership.Verdict{}, refuse
}

func (r *hookRecorder) RequireBackups(context.Context, string, uuid.UUID, uuid.UUID, uuid.UUID) (membership.Verdict, error) {
	panic("the connector narrows nobody's key")
}

func (r *hookRecorder) RequireMover(context.Context, uuid.UUID, uuid.UUID) (membership.Verdict, error) {
	panic("the connector moves no number")
}

func (r *hookRecorder) Binding(context.Context) bool { return r.binding.Load() }

// signedOut runs act at enforce, whose question ends token's session, as a
// document it applies may.
func (r *hookRecorder) signedOut(t *testing.T, h *harness, token string, act func()) {
	t.Helper()
	r.binding.Store(true)
	defer r.binding.Store(false)
	r.mu.Lock()
	r.inside = func() {
		if err := h.users.EndSessionFamily(context.Background(), token); err != nil {
			t.Error(err)
		}
	}
	r.mu.Unlock()
	act()
}

func (r *hookRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func (r *hookRecorder) setRefuse(err error) {
	r.mu.Lock()
	r.refuse = err
	r.mu.Unlock()
}

// one waits up to a few seconds for the calls since n to be exactly one,
// and checks it.
func (r *hookRecorder) one(t *testing.T, n int, act string, tenant uuid.UUID, parties ...membership.Party) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for r.count() <= n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	r.mu.Lock()
	calls := slices.Clone(r.calls[n:])
	r.mu.Unlock()
	if len(calls) != 1 || calls[0].act != act || calls[0].tenant != tenant || !slices.Equal(calls[0].parties, parties) || calls[0].probe != nil {
		t.Fatalf("%s: %+v, want one with %+v", act, calls, parties)
	}
	// A send and sending resumed are a team number's acts; every other
	// widens access.
	if want := map[bool]string{true: "fresh", false: "widening"}[act == "mcp.send" || act == "mcp.send_resume"]; calls[0].kind != want {
		t.Fatalf("%s asked %s, want %s", act, calls[0].kind, want)
	}
}

func (h *attestedHarness) connections(t *testing.T) int {
	t.Helper()
	var n int
	if err := pg.InTenantTx(context.Background(), h.pool, h.tenant.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT count(*) FROM mcp_connections`).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestFreshnessHook(t *testing.T) {
	ifStale := func(u uuid.UUID) membership.Party { return membership.Party{User: u, How: membership.IfStale} }

	t.Run("a sending connection and its send", func(t *testing.T) {
		h := newSendHarness(t)
		rec := &hookRecorder{pool: h.pool}
		h.handler.Membership = rec
		n := rec.count()
		c := h.consentSending(t, h.ownerToken, nil)
		rec.one(t, n, "mcp.connect", h.tenant, ifStale(h.owner.ID))
		// The send is answered while its check waits.
		hold := make(chan struct{})
		rec.mu.Lock()
		rec.hold = hold
		rec.mu.Unlock()
		n = rec.count()
		start := time.Now()
		expect(t, h.selfSend(t, c, clientRef(), "a note"), http.StatusOK, "")
		// The check waits for hold, up to its 5 s bound; the send did not.
		if took := time.Since(start); took > 2*time.Second {
			t.Fatalf("the send waited %s for its check", took)
		}
		rec.one(t, n, "mcp.send", h.tenant, membership.Party{User: h.owner.ID, How: membership.Stored})
		close(hold)
		rec.mu.Lock()
		rec.hold = nil
		rec.mu.Unlock()
		// The same connection's next send from the number, within the
		// minute: not checked again.
		n = rec.count()
		expect(t, h.selfSend(t, c, clientRef(), "a second note"), http.StatusOK, "")
		time.Sleep(200 * time.Millisecond)
		if got := rec.count(); got != n {
			t.Fatalf("a second send within the minute was checked: %d calls", got-n)
		}
		// Refused: a new connection is not made, and a send goes on whatever
		// its background check says.
		rec.setRefuse(membership.ErrMembershipsUnconfirmed)
		before := h.connections(t)
		requestID, service, _, prefix := h.prepareContent(t, h.owner.ID)
		expect(t, h.call(t, http.MethodPost, "/v1/mcp/connections", sendBody(t, requestID, prefix, service, true), bearer(h.ownerToken)),
			http.StatusServiceUnavailable, "memberships_unconfirmed")
		if after := h.connections(t); after != before {
			t.Fatalf("a refused consent made a connection: %d, %d", before, after)
		}
		expect(t, h.selfSend(t, c, clientRef(), "another note"), http.StatusOK, "")
	})

	// At enforce a send waits for its verdict, before the ledger: refused,
	// it leaves no row and spends no limit, so the same reference is sent
	// once the person is confirmed; and what was recorded is answered,
	// however stale the person, with no question asked.
	t.Run("a send at enforce", func(t *testing.T) {
		h := newSendHarness(t)
		rec := &hookRecorder{pool: h.pool}
		c := h.consentSending(t, h.ownerToken, nil)
		h.handler.Membership = rec
		h.handler.SendLimits = store.SendLimits{MinInterval: time.Hour}
		rec.binding.Store(true)
		rec.setRefuse(membership.ErrMembershipsUnconfirmed)
		ref := clientRef()
		for range 2 {
			n := rec.count()
			expect(t, h.selfSend(t, c, ref, "a note"), http.StatusConflict, "memberships_unconfirmed")
			rec.one(t, n, "mcp.send", h.tenant, ifStale(h.owner.ID))
		}
		if got := h.ledger(t, c.id); len(got) != 0 || len(h.sender.sent()) != 0 {
			t.Fatalf("a refused send: ledger %v, %d sent", got, len(h.sender.sent()))
		}
		rec.setRefuse(nil)
		// Within the interval, had the refusals counted.
		expect(t, h.selfSend(t, c, ref, "a note"), http.StatusOK, "")
		rec.setRefuse(membership.ErrMembershipsUnconfirmed)
		n := rec.count()
		r := h.selfSend(t, c, ref, "a note")
		expect(t, r, http.StatusOK, "")
		if !strings.Contains(string(r.body), `"duplicate":true`) || len(h.sender.sent()) != 1 || rec.count() != n {
			t.Fatalf("a repeated reference: %s, %d sent, %d questions", r.body, len(h.sender.sent()), rec.count()-n)
		}
		expect(t, h.selfSend(t, c, clientRef(), "another note"), http.StatusConflict, "memberships_unconfirmed")
		if got := h.ledger(t, c.id); !equalRows(got, [][2]string{{"sent", ""}}) {
			t.Fatalf("ledger = %v", got)
		}
		// The record cannot be read: whether that message left is unknown,
		// so the send is not called unconfirmed, and nobody is asked for.
		rename := func(from, to string) {
			t.Helper()
			if _, err := h.pool.Exec(context.Background(), `ALTER TABLE `+from+` RENAME TO `+to); err != nil {
				t.Fatal(err)
			}
		}
		rename("mcp_outbound", "mcp_outbound_away")
		n = rec.count()
		expect(t, h.selfSend(t, c, ref, "a note"), http.StatusInternalServerError, "internal")
		if len(h.sender.sent()) != 1 || rec.count() != n {
			t.Fatalf("an unread record: %d sent, %d questions", len(h.sender.sent()), rec.count()-n)
		}
		rename("mcp_outbound_away", "mcp_outbound")
	})

	// Sending resumed asks for the person who resumes it; a pause never.
	t.Run("sending paused and resumed", func(t *testing.T) {
		h := newSendHarness(t)
		c := h.consentSending(t, h.ownerToken, nil)
		rec := &hookRecorder{pool: h.pool}
		h.handler.Membership = rec
		rec.setRefuse(membership.ErrMembershipsUnconfirmed)
		pause := func(paused any) reply {
			return h.call(t, http.MethodPatch, "/v1/mcp/connections/"+c.id+"/send", map[string]any{"paused": paused}, bearer(h.ownerToken))
		}
		expect(t, pause(true), http.StatusOK, "")
		expect(t, pause("no"), http.StatusBadRequest, "bad_request")
		if n := rec.count(); n != 0 {
			t.Fatalf("a pause asked: %d calls", n)
		}
		expect(t, pause(false), http.StatusServiceUnavailable, "memberships_unconfirmed")
		rec.one(t, 0, "mcp.send_resume", h.tenant, ifStale(h.owner.ID))
		expect(t, h.selfSend(t, c, clientRef(), "still paused"), http.StatusForbidden, "send_not_allowed")
		rec.setRefuse(nil)
		rec.signedOut(t, h.harness, h.ownerToken, func() { expect(t, pause(false), http.StatusUnauthorized, "unauthorized") })
		expect(t, h.selfSend(t, c, clientRef(), "still paused"), http.StatusForbidden, "send_not_allowed")
		h.ownerToken = h.session(t, h.owner)
		expect(t, pause(false), http.StatusOK, "")
	})

	// A switch turned on asks for the owner, one never set counting as off;
	// a change that turns none on, and one by nobody who may, asks nothing.
	t.Run("the assistants' switches", func(t *testing.T) {
		h, _ := switchesHarness(t, true)
		owner, admin := h.session(t, h.owner), h.session(t, h.person(t, "admin"))
		rec := &hookRecorder{pool: h.pool}
		h.handler.Membership = rec
		put := func(token string, text, media, send, ai bool) reply {
			return h.call(t, http.MethodPut, "/v1/mcp/workspace", map[string]any{"text": text, "media": media, "send": send, "ai": ai}, bearer(token))
		}
		asks := func(what string, want bool, r reply, status int, code string) {
			t.Helper()
			expect(t, r, status, code)
			if want {
				rec.one(t, 0, "mcp.switch_on", h.tenant, ifStale(h.owner.ID))
			} else if n := rec.count(); n != 0 {
				t.Fatalf("%s asked: %d calls", what, n)
			}
			rec.mu.Lock()
			rec.calls = nil
			rec.mu.Unlock()
		}
		rec.setRefuse(membership.ErrMembershipsUnconfirmed)
		asks("an admin's change", false, put(admin, true, true, true, true), http.StatusForbidden, "not_authorized")
		asks("the first change, on", true, put(owner, true, false, false, false), http.StatusServiceUnavailable, "memberships_unconfirmed")
		if got := readSwitches(t, h, owner); got.Switches.Text != nil {
			t.Fatalf("a refused change was stored: %+v", got)
		}
		asks("the first change, all off", false, put(owner, false, false, false, false), http.StatusOK, "")
		rec.setRefuse(nil)
		asks("one turned on", true, put(owner, true, true, false, false), http.StatusOK, "")
		rec.setRefuse(membership.ErrMembershipsUnconfirmed)
		asks("nothing changed", false, put(owner, true, true, false, false), http.StatusOK, "")
		asks("one off, one on", true, put(owner, true, false, true, false), http.StatusServiceUnavailable, "memberships_unconfirmed")
		asks("one off", false, put(owner, true, false, false, false), http.StatusOK, "")
		if got := readSwitches(t, h, owner); !*got.Switches.Text || *got.Switches.Media || *got.Switches.Send {
			t.Fatalf("the switches at the end: %+v", got)
		}
		rec.setRefuse(nil)
		rec.signedOut(t, h.harness, owner, func() {
			asks("one on, signed out by its own question", true, put(owner, true, true, false, false), http.StatusUnauthorized, "unauthorized")
		})
		rec.setRefuse(membership.ErrMembershipsUnconfirmed)
		owner = h.session(t, h.owner)
		if got := readSwitches(t, h, owner); *got.Switches.Media {
			t.Fatalf("a change by an ended session was stored: %+v", got)
		}
		// The switches cannot be read: what is asked for counts as turned
		// on, one that was on already included.
		if _, err := h.pool.Exec(context.Background(), `ALTER TABLE tenants RENAME COLUMN mcp_text TO mcp_text_away`); err != nil {
			t.Fatal(err)
		}
		asks("the switches unread", true, put(owner, true, false, false, false), http.StatusServiceUnavailable, "memberships_unconfirmed")
	})

	t.Run("an AI authorization", func(t *testing.T) {
		h := newAIHarness(t)
		rec := &hookRecorder{pool: h.pool}
		h.handler.Membership = rec
		n := rec.count()
		h.consentAI(t, h.owner, nil)
		rec.one(t, n, "ai.connect", h.tenant, ifStale(h.owner.ID))
		rec.setRefuse(membership.ErrMembershipsUnconfirmed)
		before := h.connections(t)
		c := h.prepareAI(t, h.owner, nil)
		expect(t, h.call(t, http.MethodPost, "/v1/mcp/connections", c.body, bearer(h.ownerToken)), http.StatusServiceUnavailable, "memberships_unconfirmed")
		if after := h.connections(t); after != before {
			t.Fatalf("a refused AI consent made a connection: %d, %d", before, after)
		}
	})

	t.Run("a token", func(t *testing.T) {
		h := newClientsHarness(t)
		h.verify(t, h.owner)
		h.activateTokens(t)
		rec := &hookRecorder{pool: h.pool}
		h.handler.Membership = rec
		requestID := h.tokenRequest(t, h.ownerToken)
		_, prefix := h.provisionalKey(t, "token")
		rec.setRefuse(membership.ErrMembershipsUnconfirmed)
		n := rec.count()
		expect(t, h.call(t, http.MethodPost, "/v1/mcp/token-requests/"+requestID+"/bundle", tokenBody(t, prefix), bearer(h.ownerToken)),
			http.StatusServiceUnavailable, "memberships_unconfirmed")
		rec.one(t, n, "mcp.token", h.tenant, ifStale(h.owner.ID))
		if got := h.connections(t); got != 0 {
			t.Fatalf("a refused token made %d connections", got)
		}
		rec.setRefuse(nil)
		n = rec.count()
		expect(t, h.call(t, http.MethodPost, "/v1/mcp/token-requests/"+requestID+"/bundle", tokenBody(t, prefix), bearer(h.ownerToken)), http.StatusCreated, "")
		rec.one(t, n, "mcp.token", h.tenant, ifStale(h.owner.ID))
	})

	t.Run("a renewal", func(t *testing.T) {
		h := newAttestedHarness(t)
		h.contentOn.Store(true)
		rec := &hookRecorder{pool: h.pool}
		h.handler.Membership = rec
		owner := h.session(t, h.owner)
		id, oldService, _ := h.consentContent(t, h.owner)
		rs, _ := h.signedCall(t, http.MethodPost, "/v1/mcp/enclave/connections/"+id+"/reseal", asEnclave(t))
		expect(t, rs, http.StatusNoContent, "")
		newPub := randomKey(t)
		h.enclave.mu.Lock()
		h.enclave.renewalKey = newPub
		h.enclave.mu.Unlock()
		prepare := func() string {
			r := h.call(t, http.MethodPost, "/v1/mcp/connections/"+id+"/renewal", prepareNonce(t, 32), bearer(owner))
			expect(t, r, http.StatusOK, "")
			var renewal struct {
				RenewalID string `json:"renewal_id"`
			}
			r.into(t, &renewal)
			return renewal.RenewalID
		}
		renew := func(renewalID string) reply {
			service, _, prefix := h.serviceFor(t, h.owner.ID, newPub)
			return h.call(t, http.MethodPost, "/v1/mcp/connections/"+id+"/renew", map[string]any{
				"renewal_id": renewalID, "key_prefix": prefix, "service_user_id": service.String(), "kid": enclaveRenewalKID, "sealed": sealed(t),
			}, bearer(owner))
		}
		// Refused before the bundle reaches the reader.
		rec.setRefuse(membership.ErrMembershipsUnconfirmed)
		renewalID := prepare()
		n := rec.count()
		expect(t, renew(renewalID), http.StatusServiceUnavailable, "memberships_unconfirmed")
		rec.one(t, n, "mcp.renew", h.tenant, membership.Party{User: h.owner.ID, How: membership.Always})
		h.enclave.mu.Lock()
		staged := h.enclave.renewalBundles[renewalID]
		h.enclave.mu.Unlock()
		if staged != nil {
			t.Fatalf("a refused renewal reached the reader: %v", staged)
		}
		if s := h.standing(t, id); s.ServiceUserID == nil || *s.ServiceUserID != oldService.String() {
			t.Fatalf("a refused renewal changed the connection: %+v", s)
		}
		rec.setRefuse(nil)
		renewalID = prepare()
		rec.signedOut(t, h.harness, owner, func() { expect(t, renew(renewalID), http.StatusUnauthorized, "unauthorized") })
		h.enclave.mu.Lock()
		staged = h.enclave.renewalBundles[renewalID]
		h.enclave.mu.Unlock()
		if staged != nil {
			t.Fatalf("an ended session's renewal reached the reader: %v", staged)
		}
		owner = h.session(t, h.owner)
		n = rec.count()
		expect(t, renew(prepare()), http.StatusOK, "")
		rec.one(t, n, "mcp.renew", h.tenant, membership.Party{User: h.owner.ID, How: membership.Always})
	})
}

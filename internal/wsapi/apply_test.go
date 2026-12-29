package wsapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/membership"
	"whatserver2/internal/pg"
	"whatserver2/internal/store"
	"whatserver2/internal/wsapi"
)

// The cut at enforce (DS61; EDGES 10's 27 and 30): a document applied in one
// process closes the person's sockets in every process, and what they had
// opens nothing any more.

// tellers records the readers an apply told, beside itself.
type tellers struct{ ids chan string }

func (r *tellers) TellRevoked(_ context.Context, _, id string) { r.ids <- id }

// told is the next reader told; it waits for one.
func (r *tellers) told(t *testing.T) string {
	t.Helper()
	select {
	case id := <-r.ids:
		return id
	case <-time.After(10 * time.Second):
		t.Fatal("no reader was told")
		return ""
	}
}

func TestApplyCutsEveryProcess(t *testing.T) {
	const (
		kept = "kept"
		gone = "gone"
	)
	for _, c := range []struct {
		name string
		// role is the document's in the team, "" for none.
		role, status    string
		signOut         bool
		session, others string
	}{
		{"removal", "", "active", false, gone, gone},
		{"demotion", "member", "active", false, gone, kept},
		{"disable", "admin", "disabled", false, gone, gone},
		{"sign out everywhere", "admin", "active", true, gone, kept},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newConsole(t)
			ctx := context.Background()
			w.account(t, "owner@example.com", "owner")
			token := w.account(t, "ana@example.com", "admin")
			_, ana, err := w.users.ActiveSession(ctx, token)
			if err != nil {
				t.Fatal(err)
			}
			exec := func(sql string, args ...any) {
				t.Helper()
				if err := pg.InTenantTx(ctx, w.pool, w.tenant.String(), func(tx pgx.Tx) error {
					_, err := tx.Exec(ctx, sql, args...)
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
			sub, gen := uuid.New(), uuid.New()
			exec(`INSERT INTO platform_identities (sub, user_id, email, linked_from) VALUES ($1, $2, 'ana@id.test', 'new')`, sub, ana.ID)
			exec(`UPDATE contract_state SET mode = 'enforce', events_from = clock_timestamp(), generation = $1, generation_confirmed = true,
				apply_read_generation = $1, apply_read_at = clock_timestamp(), apply_read_by = 'test', apply_read_digest = sha256('test')`, gen)

			// What she has: an API key, an assistant with a key of its own,
			// and an AI connection.
			own, err := w.keys.Issue(ctx, w.tenant.String(), "own")
			if err != nil {
				t.Fatal(err)
			}
			assistant, err := w.keys.Issue(ctx, w.tenant.String(), "assistant")
			if err != nil {
				t.Fatal(err)
			}
			exec(`UPDATE api_keys SET created_by = $1 WHERE name IN ('own', 'assistant')`, ana.ID)
			var connection uuid.UUID
			if err := pg.InTenantTx(ctx, w.pool, w.tenant.String(), func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `INSERT INTO mcp_connections (tenant_id, request_id, api_key_id, created_by, client_name, redirect_host,
					device_count, reader_kid, status, expires_at)
					SELECT $1, 'req', id, $2, 'Claude', 'claude.ai', 1, '0123456789abcdef', 'active', clock_timestamp() + interval '1 day'
					FROM api_keys WHERE name = 'assistant' RETURNING id`, w.tenant, ana.ID).Scan(&connection)
			}); err != nil {
				t.Fatal(err)
			}
			exec(`INSERT INTO ai_keychain (id, tenant_id, user_id, provider, label, suffix, envelope)
				VALUES (gen_random_uuid(), $1, $2, 'anthropic', 'Chave', 'abcd', '\x01')`, w.tenant, ana.ID)

			// Two processes: this one applies, the other only serves.
			serve := func() (*wsapi.Server, *console) {
				srv := wsapi.NewServer(wsapi.Config{Keys: w.keys, Sessions: w.users, Accounts: w.users, Devices: w.devices,
					Messages: store.NewMessages(w.pool), Keys2: store.NewKeys(w.pool), Log: slog.New(slog.DiscardHandler)})
				h := httptest.NewServer(srv)
				t.Cleanup(h.Close)
				return srv, &console{srv: h}
			}
			here, a := serve()
			_, b := serve()
			hellos := map[string]wsapi.Hello{"session": {Session: token}, "key": {APIKey: own}, "assistant": {APIKey: assistant}}
			welcome := func(p *console, hello wsapi.Hello) bool {
				t.Helper()
				conn := dial(t, p.srv)
				hello.Version = wsapi.Version
				send(t, conn, wsapi.TypeHello, hello)
				return read(t, conn).Type == wsapi.TypeWelcome
			}
			for name, hello := range hellos {
				if !welcome(a, hello) || !welcome(b, hello) {
					t.Fatalf("before the document the %s opens nothing", name)
				}
			}
			connA, connB := dial(t, a.srv), dial(t, b.srv)
			for _, conn := range []*websocket.Conn{connA, connB} {
				send(t, conn, wsapi.TypeHello, wsapi.Hello{Session: token, Version: wsapi.Version})
				if f := read(t, conn); f.Type != wsapi.TypeWelcome {
					t.Fatalf("hello: %s", f.Type)
				}
			}

			contract := store.NewContract(w.pool)
			personal := uuid.New()
			doc := store.ContractDoc{Sub: sub, Generation: gen, Version: 1, Status: c.status,
				Workspaces: []store.ContractDocWorkspace{{ID: personal, Kind: "personal", Role: "owner", Status: "open", WVersion: 1}}}
			raw := fmt.Sprintf(`{"id":%q,"kind":"personal","role":"owner","status":"open","wversion":1,"name":null}`, personal)
			if c.role != "" {
				doc.Workspaces = append(doc.Workspaces, store.ContractDocWorkspace{ID: w.tenant, Kind: "team", Role: c.role, Status: "open", WVersion: 1})
				raw += fmt.Sprintf(`,{"id":%q,"kind":"team","role":%q,"status":"open","wversion":1,"name":"acme"}`, w.tenant, c.role)
			} else {
				exec(`INSERT INTO contract_workspaces (workspace_id, kind) VALUES ($1, 'team')`, w.tenant)
			}
			var now time.Time
			if err := w.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			if c.status == "disabled" {
				doc.DisabledAt = &now
			}
			if c.signOut {
				doc.SessionsRevokedAt = &now
			}
			at := func(v *time.Time) string {
				b, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			doc.Raw = fmt.Appendf(nil, `{"v":1,"sub":%q,"generation":%q,"version":1,"status":%q,"disabled_at":%s,"sessions_revoked_at":%s,"credentials_revoked_at":null,"workspaces":[%s]}`,
				sub, gen, c.status, at(doc.DisabledAt), at(doc.SessionsRevokedAt), raw)
			if out, err := contract.StoreDocuments(ctx, store.ContractAnswer, doc); err != nil || out[0] != store.ContractDocStored {
				t.Fatalf("the document: %v %v", out, err)
			}
			told := &tellers{ids: make(chan string, 8)}
			m := &membership.Members{Contract: contract, Log: slog.New(slog.DiscardHandler), ModeCache: -1, Sockets: here, Readers: told}
			if err := m.ApplyPending(ctx); err != nil {
				t.Fatal(err)
			}

			expectAccessClosed(t, connA)
			expectAccessClosed(t, connB)
			for name, hello := range hellos {
				want := c.others
				if name == "session" {
					want = c.session
				}
				for _, p := range []*console{a, b} {
					if got := welcome(p, hello); got != (want == kept) {
						t.Errorf("after it the %s opens a socket: %v, want it %s", name, got, want)
					}
				}
			}
			var live, chain int
			if err := pg.InTenantTx(ctx, w.pool, w.tenant.String(), func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM mcp_connections WHERE status = 'active'),
					(SELECT count(*) FROM ai_keychain WHERE deleted_at IS NULL)`).Scan(&live, &chain)
			}); err != nil {
				t.Fatal(err)
			}
			// A disabled account keeps its saved AI key, which only its own
			// session could use.
			if ended := c.others == gone; (live == 0) != ended || (chain == 0) != (c.name == "removal") {
				t.Errorf("assistants live %d, AI connections %d; want them %s", live, chain, c.others)
			}
			if c.others == gone {
				if id := told.told(t); id != connection.String() {
					t.Errorf("told the reader of %s, want %s", id, connection)
				}
			}
			if err := m.ApplyPending(ctx); err != nil || len(told.ids) != 0 {
				t.Errorf("a second pass told %d readers, %v", len(told.ids), err)
			}
		})
	}
}

// linked is someone of the team at the platform and here, with role in both.
func (h *realHook) linked(t *testing.T, team, name, role string) (user, sub uuid.UUID) {
	t.Helper()
	user, _ = h.person(t, name, role)
	sub = uuid.New()
	if _, err := h.fake.AddAccount(sub.String()); err != nil {
		t.Fatal(err)
	}
	h.exec(t, `INSERT INTO platform_identities (sub, user_id, email, linked_from) VALUES ($1, $2, $3, 'legacy')`, sub, user, name+"@id.test")
	if err := h.fake.SetRole(team, sub.String(), role); err != nil {
		t.Fatal(err)
	}
	if err := h.members.SignIn(context.Background(), sub); err != nil {
		t.Fatal(err)
	}
	return user, sub
}

// An act's own GET may bring what ends the session that asks, or lowers its
// role: applied before the verdict, it stops that very act, which is
// answered by the connection closing. No socket is woken here, so only the
// act itself can see it.
func TestActEndsWithItsOwnGET(t *testing.T) {
	for _, c := range []struct {
		name string
		// change is what the platform holds of ana when she acts; nil, and
		// the act goes on.
		change func(h *realHook, team, ana string) error
	}{
		{"nothing", nil},
		{"recovery", func(h *realHook, _, ana string) error { return h.fake.RevokeSessions(ana, time.Now(), true) }},
		{"sign out everywhere", func(h *realHook, _, ana string) error { return h.fake.RevokeSessions(ana, time.Now(), false) }},
		{"demotion", func(h *realHook, team, ana string) error { return h.fake.SetRole(team, ana, "member") }},
	} {
		for _, act := range []string{wsapi.TypeDeviceStop, wsapi.TypeGrantAdd} {
			t.Run(c.name+"/"+act, func(t *testing.T) {
				h := newRealHook(t)
				ctx := context.Background()
				h.exec(t, `UPDATE contract_state SET mode = 'enforce', apply_read_generation = coalesce(generation, gen_random_uuid()),
					apply_read_at = clock_timestamp(), apply_read_by = 'test', apply_read_digest = sha256('test')`)
				team, err := h.fake.AddTeam("Vendas", h.sub.String())
				if err != nil {
					t.Fatal(err)
				}
				if err := h.members.SignIn(ctx, h.sub); err != nil {
					t.Fatal(err)
				}
				h.exec(t, `UPDATE contract_state SET generation_confirmed = true, apply_read_generation = generation`)
				h.tenant = uuid.MustParse(team)
				ana, anaSub := h.linked(t, team, "ana", "admin")
				bia, _ := h.linked(t, team, "bia", "member")
				device := h.linkedDevice(t, "Vendas")
				h.reads(t, h.owner, device)
				h.reads(t, ana, device)
				conn := connect(t, h.console, wsapi.Hello{Session: h.sessionOf(t, h.tenant, ana)})
				// Stale, so her act asks the platform.
				h.exec(t, `UPDATE contract_accounts SET fresh_at = clock_timestamp() - interval '2 hours' WHERE sub = $1`, anaSub)
				h.exec(t, `UPDATE contract_state SET published_through = clock_timestamp() - interval '2 hours'`)
				if c.change != nil {
					if err := c.change(h, team, anaSub.String()); err != nil {
						t.Fatal(err)
					}
				}
				var body any = wsapi.DeviceRef{DeviceID: device.String()}
				if act == wsapi.TypeGrantAdd {
					body = wsapi.GrantRequest{DeviceID: device.String(), UserID: bia.String(), Epoch: 1, SealedDSK: []byte("grant"),
						Fingerprint: grantFingerprint(t, store.NewKeys(h.pool), h.tenant, device, 1)}
				}
				request(t, conn, "x1", act, body)
				if c.change != nil {
					expectAccessClosed(t, conn)
				} else if f, _ := replyTo(t, conn, "x1"); f.Type == wsapi.TypeError {
					t.Fatalf("with nothing changed: %s\n%s", f.Payload, h.logs)
				}
				var grants int
				h.scoped(ctx, t, func(tx pgx.Tx) error {
					return tx.QueryRow(ctx, `SELECT count(*) FROM device_key_grants WHERE device_id = $1 AND user_id = $2`, device, bia).Scan(&grants)
				})
				if done := h.paused(t, h.tenant, device) || grants > 0; done != (c.change == nil) {
					t.Fatalf("the act was done: %v\n%s", done, h.logs)
				}
			})
		}
	}
}

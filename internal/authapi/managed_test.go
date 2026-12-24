package authapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/config"
	"whatserver2/internal/pg"
	"whatserver2/internal/stepup"
	"whatserver2/internal/store"
	"whatserver2/internal/wa"
)

// Who may change members, names and workspaces, in the contract's three
// modes: at enforce the platform's console, below it Wappie as before.

// contractAt puts the contract in a mode by SQL: enforce with the dry run
// read, what only an operator's switch will write.
func contractAt(t *testing.T, pool *pgxpool.Pool, mode string) {
	t.Helper()
	set := `mode = 'off'`
	switch mode {
	case "observe":
		set = `mode = 'observe', events_from = clock_timestamp()`
	case "enforce":
		set = `mode = 'enforce', events_from = clock_timestamp(), apply_read_generation = gen_random_uuid(),
			apply_read_at = clock_timestamp(), apply_read_by = 'test', apply_read_digest = sha256('test')`
	}
	if _, err := pool.Exec(context.Background(), `UPDATE contract_state SET `+set); err != nil {
		t.Fatal(err)
	}
}

// raw sends one request and answers its status and body as sent.
func (h *harness) raw(t *testing.T, method, path string, body any, token string) (int, string) {
	t.Helper()
	var in io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		in = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, h.srv.URL+path, in)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck // Response body cleanup in tests.
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(out)
}

// managedPlace is one workspace, its owner's session and what the acts of
// one account there need, all made before the mode is set.
type managedPlace struct {
	id    uuid.UUID
	owner store.User
	token string
	// A team's people, and its pending person invitations.
	changed, disabled, removed store.User
	admin                      string // an admin's session
	accept, signup, reveal     string
	revealID, regenID, dropID  uuid.UUID
	service, serviceCode       string
	device                     uuid.UUID
}

// Each row of who may change what, in three modes, by a local and by a
// platform account, in a team a document names, a team none names and a
// personal workspace a document names. A refusal writes nothing, spends
// nothing and asks no step-up; service accounts and what is Wappie's work
// in every mode.
func TestManagedElsewhere(t *testing.T) {
	for _, mode := range []string{"off", "observe", "enforce"} {
		t.Run(mode, func(t *testing.T) { managedElsewhereIn(t, mode) })
	}
}

func managedElsewhereIn(t *testing.T, mode string) {
	h := newPlatformHarness(t, config.LocalLoginOn)
	ctx := context.Background()
	if err := h.users.SetInviteEncryptionKey(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	_, localToken := memberAccount(t, h.harness, "local@managed.test", "owner")
	_, local, err := h.users.ActiveSession(ctx, localToken)
	if err != nil {
		t.Fatal(err)
	}
	_, first := h.signIn(t, newPerson(t, "platform@managed.test"), 1)
	code, created, _, _ := h.createAccount(t, first.Ticket)
	if code != http.StatusOK {
		t.Fatalf("a platform account: %d", code)
	}
	_, platform, err := h.users.ActiveSession(ctx, created.Token)
	if err != nil || platform.AuthSource != store.PlatformAuthSource {
		t.Fatalf("a platform account: %+v %v", platform, err)
	}
	var elsewhere uuid.UUID
	if err := h.pool.QueryRow(ctx, `INSERT INTO tenants (name) VALUES ('elsewhere') RETURNING id`).Scan(&elsewhere); err != nil {
		t.Fatal(err)
	}

	type actor struct {
		name     string
		user     store.User
		platform bool
	}
	actors := []actor{{"local", local, false}, {"platform", platform, true}}
	places := map[string]*managedPlace{}
	for i, a := range actors {
		for _, place := range []string{"named team", "unnamed team", "personal"} {
			p := &managedPlace{owner: a.user}
			if place == "personal" {
				p.id = personalOf(t, h.harness, a.user.ID)
			} else {
				p.team(t, h.harness, fmt.Sprintf("%d-%s", i, strings.Fields(place)[0]))
			}
			p.token = sessionIn(t, h.harness, a.user, p.id)
			p.serviceCode = h.managedInvite(t, p.id, store.RoleService, nil)
			svc, err := h.users.CreateService(ctx, p.id, "kept", make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			p.service = svc.ID.String()
			d, err := store.NewDevices(h.pool).Create(ctx, p.id.String(), "Vendas", wa.ModePassive)
			if err != nil {
				t.Fatal(err)
			}
			p.device = uuid.MustParse(d.ID)
			if place != "unnamed team" {
				kind := "team"
				if place == "personal" {
					kind = place
				}
				if _, err := h.pool.Exec(ctx, `INSERT INTO contract_workspaces (workspace_id, kind) VALUES ($1, $2)`, p.id, kind); err != nil {
					t.Fatal(err)
				}
			}
			places[a.name+" "+place] = p
		}
	}
	contractAt(t, h.pool, mode)
	enforce := mode == "enforce"

	for i, a := range actors {
		for _, place := range []string{"named team", "unnamed team", "personal"} {
			p := places[a.name+" "+place]
			name := a.name + " account, " + place
			named, team := place != "unnamed team", place != "personal"
			// want runs one act: status and, for a refusal, its code. A
			// refusal changes no row.
			want := func(what string, status int, code, method, path string, body any, token string) string {
				t.Helper()
				before := h.managedRows(t)
				got, out := h.raw(t, method, path, body, token)
				var refused struct{ Code, Message string }
				if status >= 400 {
					if err := json.Unmarshal([]byte(out), &refused); err != nil {
						t.Fatalf("%s: %s: %d %s", name, what, got, out)
					}
				}
				if got != status || refused.Code != code {
					t.Fatalf("%s: %s: %d %s, want %d %s", name, what, got, out, status, code)
				}
				if code == "managed_elsewhere" && refused.Message !=
					"The Happie Co's console manages this workspace's name, people and invitations; make this change there" {
					t.Fatalf("%s: %s: message %q", name, what, refused.Message)
				}
				if status >= 400 {
					if after := h.managedRows(t); !slices.Equal(after, before) {
						t.Fatalf("%s: %s: refused, and written:\nbefore %v\nafter  %v", name, what, before, after)
					}
				}
				return out
			}
			// member is an act on a person's membership or the name, and
			// person one on a person's invitation.
			member := func(what string, status int, code, method, path string, body any) {
				t.Helper()
				if enforce && named {
					status, code = http.StatusConflict, "managed_elsewhere"
				}
				want(what, status, code, method, path, body, p.token)
			}
			person := func(what string, status int, issues bool, method, path string, body any, token string) string {
				t.Helper()
				switch {
				case enforce || issues && a.platform:
					return want(what, http.StatusConflict, "managed_elsewhere", method, path, body, token)
				case !team:
					return want(what, http.StatusConflict, "personal_workspace", method, path, body, token)
				case named && !strings.HasSuffix(path, "/reveal"):
					return want(what, http.StatusConflict, "invitations_paused", method, path, body, token)
				}
				return want(what, status, "", method, path, body, token)
			}
			const members, invites = "/v1/auth/workspaces/members", "/v1/auth/workspaces/invites"
			at := func(u store.User) string { return members + "/" + u.ID.String() }
			role := func(role, status string) map[string]any { return map[string]any{"role": role, "status": status} }

			// The directory says who manages the workspace, only at enforce.
			var listed struct{ Workspaces []map[string]any }
			_, out := h.raw(t, http.MethodGet, "/v1/auth/workspaces", nil, p.token)
			if err := json.Unmarshal([]byte(out), &listed); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, w := range listed.Workspaces {
				if w["id"] != p.id.String() {
					continue
				}
				found = true
				if managed, has := w["managed"]; has != (enforce && named) || has && managed != true {
					t.Fatalf("%s: listed %v", name, w)
				}
			}
			if !found || !enforce && strings.Contains(out, "managed") {
				t.Fatalf("%s: the directory: %s", name, out)
			}
			// The members list works, and offers the strand override only
			// where it goes on.
			out = want("the members", http.StatusOK, "", http.MethodGet, members, nil, p.token)
			if strings.Contains(out, `"strand_override":true`) != (mode == "observe" && place == "named team") {
				t.Fatalf("%s: the members' strand override: %s", name, out)
			}

			if team {
				// No step-up is asked where the platform manages: the
				// session's is over.
				h.age(t, p.token)
				strand := role("member", "disabled")
				strand["strand_deleted"] = true
				member("a strand disable", http.StatusForbidden, stepup.Code, http.MethodPut, at(p.disabled), strand)
				member("a strand removal", http.StatusForbidden, stepup.Code, http.MethodDelete, at(p.removed)+"?strand_deleted=true", nil)
				member("a strand removal of a service", http.StatusForbidden, stepup.Code, http.MethodDelete, members+"/"+p.service+"?strand_deleted=true", nil)
				// Nor is the owner's role: an admin is sent to the console too.
				status, code := http.StatusForbidden, "owner_only"
				if enforce && named {
					status, code = http.StatusConflict, "managed_elsewhere"
				}
				want("an admin's strand disable", status, code, http.MethodPut, at(p.disabled), strand, p.admin)
				want("an admin's strand removal", status, code, http.MethodDelete, at(p.removed)+"?strand_deleted=true", nil, p.admin)
				member("no change", http.StatusNoContent, "", http.MethodPut, at(p.changed), role("member", "active"))
				member("a role", http.StatusNoContent, "", http.MethodPut, at(p.changed), role("admin", "active"))
				member("a disable", http.StatusNoContent, "", http.MethodPut, at(p.disabled), role("member", "disabled"))
				member("an enable", http.StatusNoContent, "", http.MethodPut, at(p.disabled), role("member", "active"))
				member("a removal", http.StatusNoContent, "", http.MethodDelete, at(p.removed), nil)
				// The last owner is not asked where the document decides.
				if !named || !enforce {
					want("the last owner", http.StatusConflict, "last_owner", http.MethodPut, at(p.owner), role("member", "active"), p.token)
				}
			} else {
				member("no change", http.StatusNoContent, "", http.MethodPut, at(p.owner), role("owner", "active"))
				member("the personal owner's role", http.StatusConflict, "last_owner", http.MethodPut, at(p.owner), role("member", "active"))
				member("the personal owner's removal", http.StatusConflict, "last_owner", http.MethodDelete, at(p.owner), nil)
			}
			member("a name", http.StatusOK, "", http.MethodPut, "/v1/auth/workspaces/current", map[string]string{"name": "Renamed"})

			for _, r := range []string{"owner", "admin", "member"} {
				person("an invitation, "+r, http.StatusCreated, true, http.MethodPost, invites, map[string]string{"role": r}, p.token)
			}
			if team {
				person("a reveal", http.StatusOK, false, http.MethodPost, invites+"/"+p.revealID.String()+"/reveal", nil, p.token)
				person("a regeneration", http.StatusCreated, true, http.MethodPost, invites+"/"+p.regenID.String()+"/regenerate", nil, p.token)
				_, joiner := memberAccountIn(t, h.harness, elsewhere, fmt.Sprintf("joiner-%d-%v@managed.test", i, named))
				person("an acceptance", http.StatusOK, false, http.MethodPost, "/v1/auth/workspaces/accept-invite", map[string]string{"invite": p.accept}, joiner)
				body, _ := newAccount(t, p.signup, fmt.Sprintf("invited-%d-%v@managed.test", i, named), "proof")
				person("an invited sign-up", http.StatusOK, false, http.MethodPost, "/v1/auth/signup", body, "")
				want("a revocation", http.StatusNoContent, "", http.MethodDelete, invites+"/"+p.dropID.String(), nil, p.token)
				// Whatever the invitation's status.
				revoked := "invite_invalid"
				if enforce {
					revoked = "managed_elsewhere"
				}
				want("a revoked one's reveal", http.StatusConflict, revoked, http.MethodPost, invites+"/"+p.dropID.String()+"/reveal", nil, p.token)
			}
			if a.platform || enforce {
				want("a new workspace", http.StatusConflict, "managed_elsewhere", http.MethodPost, "/v1/auth/workspaces", map[string]string{"name": "New"}, p.token)
			} else {
				want("a new workspace", http.StatusCreated, "", http.MethodPost, "/v1/auth/workspaces", map[string]string{"name": "New"}, p.token)
			}

			// Wappie's own, in every mode.
			want("the profile", http.StatusOK, "", http.MethodPut, "/v1/auth/profile", map[string]string{"name": "Ana", "avatar": ""}, p.token)
			want("a session there", http.StatusOK, "", http.MethodPost, "/v1/auth/workspaces/session", map[string]string{"tenant_id": p.id.String()}, p.token)
			reader := p.owner
			if team {
				reader = p.changed
			}
			want("a number's permissions", http.StatusNoContent, "", http.MethodPut, "/v1/auth/workspaces/devices/"+p.device.String()+"/permissions",
				store.DevicePermission{UserID: reader.ID, Read: true, Send: true}, p.token)
			svc := members + "/" + p.service
			want("a service's disable", http.StatusNoContent, "", http.MethodPut, svc, role(store.RoleService, "disabled"), p.token)
			want("a service's enable", http.StatusNoContent, "", http.MethodPut, svc, role(store.RoleService, "active"), p.token)
			want("a service's removal", http.StatusNoContent, "", http.MethodDelete, svc, nil, p.token)
			want("a service's sign-up", http.StatusOK, "", http.MethodPost, "/v1/auth/signup",
				map[string]string{"invite": p.serviceCode, "name": "erp", "public_key": publicKey(t)}, "")
			var service struct{ Invitation store.Invitation }
			if err := json.Unmarshal([]byte(want("a service invitation", http.StatusCreated, "", http.MethodPost, invites,
				map[string]string{"role": store.RoleService}, p.token)), &service); err != nil {
				t.Fatal(err)
			}
			one := invites + "/" + service.Invitation.ID.String()
			want("a service's reveal", http.StatusOK, "", http.MethodPost, one+"/reveal", nil, p.token)
			want("a service's regeneration", http.StatusCreated, "", http.MethodPost, one+"/regenerate", nil, p.token)
			h.renew(t, p.token)
			want("a provisional invitation", http.StatusCreated, "", http.MethodPost, invites,
				map[string]any{"role": store.RoleService, "provisional": true}, p.token)
		}
	}
}

// team makes p's workspace: its owner, an admin, three members and the
// pending person invitations.
func (p *managedPlace) team(t *testing.T, h *harness, tag string) {
	t.Helper()
	ctx := context.Background()
	if err := h.pool.QueryRow(ctx, `INSERT INTO tenants (name) VALUES ($1) RETURNING id`, tag).Scan(&p.id); err != nil {
		t.Fatal(err)
	}
	if err := pg.InTenantTx(ctx, h.pool, p.id.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO workspace_memberships (tenant_id, user_id, role) VALUES ($1, $2, 'owner')`, p.id, p.owner.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for who, u := range map[string]*store.User{"changed": &p.changed, "disabled": &p.disabled, "removed": &p.removed} {
		*u, _ = memberAccountIn(t, h, p.id, who+"-"+tag+"@managed.test")
	}
	admin, err := h.users.Create(ctx, store.NewUser{TenantID: p.id, Email: "admin-" + tag + "@managed.test", Role: "admin", AuthKey: "proof",
		KDFSalt: make([]byte, 16), KDFParams: store.DefaultKDFParams(), PublicKey: make([]byte, 32), WrappedUSK: []byte("wrapped")})
	if err != nil {
		t.Fatal(err)
	}
	if p.admin, _, err = h.users.StartSession(ctx, admin, "test"); err != nil {
		t.Fatal(err)
	}
	p.accept, p.signup = h.managedInvite(t, p.id, "member", nil), h.managedInvite(t, p.id, "member", nil)
	p.reveal = h.managedInvite(t, p.id, "member", &p.revealID)
	h.managedInvite(t, p.id, "member", &p.regenID)
	h.managedInvite(t, p.id, "member", &p.dropID)
}

// managedInvite is the operator's invitation into tenant, and its id.
func (h *harness) managedInvite(t *testing.T, tenant uuid.UUID, role string, id *uuid.UUID) string {
	t.Helper()
	code, err := h.users.CreateInvite(context.Background(), tenant, role, "", nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if id != nil {
		if err := h.pool.QueryRow(context.Background(), `SELECT id FROM invites WHERE invite_id = $1`, shaInvite(t, code)).Scan(id); err != nil {
			t.Fatal(err)
		}
	}
	return code
}

// renew makes a session's sign-in recent again.
func (h *harness) renew(t *testing.T, token string) {
	t.Helper()
	s, err := h.users.Session(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.pool.Exec(context.Background(), `UPDATE sessions SET authenticated_at = now() WHERE id = $1`, s.ID); err != nil {
		t.Fatal(err)
	}
}

// managedRows is every row a member change, an invitation or a workspace
// writes, as text.
func (h *harness) managedRows(t *testing.T) []string {
	t.Helper()
	rows, err := h.pool.Query(context.Background(), `SELECT 'tenant ' || to_jsonb(x)::text FROM tenants x
		UNION ALL SELECT 'member ' || to_jsonb(x)::text FROM workspace_memberships x
		UNION ALL SELECT 'history ' || to_jsonb(x)::text FROM workspace_member_history x
		UNION ALL SELECT 'invite ' || to_jsonb(x)::text FROM invites x
		UNION ALL SELECT 'user ' || x.id::text || x.status FROM users x
		UNION ALL SELECT 'session ' || x.id::text || coalesce(x.revoked_at::text, '') FROM sessions x
		UNION ALL SELECT 'event ' || to_jsonb(x)::text FROM item_events x
		ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A self-hosted build's answers, byte for byte what they were before the
// directory could say who manages a workspace.
func TestDirectoryAnswersWithTheContractOff(t *testing.T) {
	h := newHarness(t)
	owner, token := memberAccount(t, h, "owner@example.com", "owner")
	personal := personalOf(t, h, owner.ID)
	joined := map[uuid.UUID]string{}
	spaces, err := h.users.Workspaces(context.Background(), owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	order := []uuid.UUID{}
	for _, s := range spaces {
		at, err := json.Marshal(s.CreatedAt)
		if err != nil {
			t.Fatal(err)
		}
		joined[s.ID] = string(at)
		order = append(order, s.ID)
	}
	if len(order) != 2 || !slices.Contains(order, personal) || !slices.Contains(order, h.tenant) {
		t.Fatalf("workspaces %v", order)
	}
	var name string
	if err := h.pool.QueryRow(context.Background(), `SELECT name FROM tenants WHERE id = $1`, personal).Scan(&name); err != nil {
		t.Fatal(err)
	}
	items := []string{}
	for _, id := range order {
		kind, title := "team", "acme"
		if id == personal {
			kind, title = "personal", name
		}
		items = append(items, fmt.Sprintf(`{"id":"%s","name":"%s","avatar":"","kind":"%s","role":"owner","status":"active","created_at":%s,"device_count":0}`,
			id, title, kind, joined[id]))
	}
	want := `{"workspaces":[` + strings.Join(items, ",") + `]}`
	if code, got := h.raw(t, http.MethodGet, "/v1/auth/workspaces", nil, token); code != http.StatusOK || strings.TrimSpace(got) != want {
		t.Fatalf("the directory: %d\ngot  %s\nwant %s", code, got, want)
	}
	members, err := h.users.Members(context.Background(), h.tenant, owner.ID)
	if err != nil || len(members) != 1 {
		t.Fatalf("members %v %v", members, err)
	}
	at, err := json.Marshal(members[0].CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	want = fmt.Sprintf(`{"members":[{"id":"%s","email":"owner@example.com","name":"","avatar":"","device_access":[],"role":"owner","status":"active","last_owner":true,"created_at":%s}]}`,
		owner.ID, at)
	if code, got := h.raw(t, http.MethodGet, "/v1/auth/workspaces/members", nil, token); code != http.StatusOK || strings.TrimSpace(got) != want {
		t.Fatalf("the members: %d\ngot  %s\nwant %s", code, got, want)
	}
}

package authapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/thehappieco/kit/contract/contracttest"

	"whatserver2/internal/pg"
)

// A sign-in at enforce (DS61; the build order's PR 8): what each answer of
// the contract's hook gives a session and a link, and that no session ever
// begins with what the person's document has taken away.

// newEnforceHarness is newContractHarness at enforce, the feed vouching for
// everyone followed.
func newEnforceHarness(t *testing.T) *contractHarness {
	t.Helper()
	h := newContractHarness(t, modeObserve)
	contractAt(t, h.pool, "enforce")
	h.exec(t, `UPDATE contract_state SET published_through = clock_timestamp()`)
	return h
}

func (h *contractHarness) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := h.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// teamOf makes a team of the platform's, owned by someone else, with p a
// member of it.
func (h *contractHarness) teamOf(t *testing.T, p person) uuid.UUID {
	t.Helper()
	owner, _ := h.platformPerson(t, "owner-"+p.sub[24:]+"@example.com")
	team, err := h.fake.AddTeam("Vendas", owner.sub)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.fake.SetRole(team, p.sub, "member"); err != nil {
		t.Fatal(err)
	}
	return uuid.MustParse(team)
}

// listing is the ids of the workspaces the token's person is shown.
func (h *contractHarness) listing(t *testing.T, token string) []string {
	t.Helper()
	var out struct {
		Workspaces []struct {
			ID string `json:"id"`
		} `json:"workspaces"`
	}
	if code := h.get(t, "/v1/auth/workspaces", &out, token); code != http.StatusOK {
		t.Fatalf("the workspaces: %d", code)
	}
	var ids []string
	for _, w := range out.Workspaces {
		ids = append(ids, w.ID)
	}
	return ids
}

// sessions counts every session of sub's account, ended ones too.
func (h *contractHarness) sessions(t *testing.T, sub string) int {
	t.Helper()
	return h.count(t, `SELECT count(*) FROM sessions s JOIN platform_identities pi ON pi.user_id = s.user_id WHERE pi.sub = $1`, sub)
}

// enforceCases are what makes the hook refuse at enforce (or not), and the
// answer. lift takes it away, after which a sign-in works.
var enforceCases = []struct {
	name      string
	set, lift func(t *testing.T, h *contractHarness, p person)
	status    int
	code      string
}{
	{"active", func(*testing.T, *contractHarness, person) {}, nil, http.StatusOK, ""},
	{"disabled", func(t *testing.T, h *contractHarness, p person) {
		if err := h.fake.Disable(p.sub, h.now(t)); err != nil {
			t.Fatal(err)
		}
	}, func(t *testing.T, h *contractHarness, p person) {
		if err := h.fake.Enable(p.sub); err != nil {
			t.Fatal(err)
		}
	}, http.StatusForbidden, "account_disabled"},
	{"not applied", func(t *testing.T, h *contractHarness, _ person) {
		h.exec(t, `CREATE FUNCTION apply_boom() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'boom'; END $$`)
		h.exec(t, `CREATE TRIGGER apply_boom BEFORE UPDATE OF applied_version ON contract_accounts FOR EACH ROW EXECUTE FUNCTION apply_boom()`)
	}, func(t *testing.T, h *contractHarness, _ person) {
		h.exec(t, `DROP TRIGGER apply_boom ON contract_accounts`)
	}, http.StatusServiceUnavailable, "memberships_unconfirmed"},
	{"no document, not vouched", func(t *testing.T, h *contractHarness, _ person) {
		h.exec(t, `UPDATE contract_state SET published_through = clock_timestamp() - interval '2 hours'`)
		h.fake.SetDown(true)
	}, func(_ *testing.T, h *contractHarness, _ person) { h.fake.SetDown(false) }, http.StatusServiceUnavailable, "memberships_unconfirmed"},
}

// EDGES 10's 24, a session: a refusal begins no session, changes nothing of
// Wappie's own, and once what refused is gone the next sign-in works.
func TestPlatformSignInAtEnforce(t *testing.T) {
	for _, c := range enforceCases {
		t.Run(c.name, func(t *testing.T) {
			h := newEnforceHarness(t)
			p, _ := h.platformPerson(t, "ana@example.com")
			if code, out := h.signUp(t, p); code != http.StatusOK {
				t.Fatalf("account: %d %+v", code, out)
			}
			// Something new to apply, as "not applied" needs.
			h.teamOf(t, p)
			c.set(t, h, p)
			before := h.sessions(t, p.sub)
			code, out := h.signIn(t, p, 1)
			if code != c.status || out.Code != c.code {
				t.Fatalf("%d %+v, want %d %q\n%s", code, out, c.status, c.code, h.logs)
			}
			if n := h.sessions(t, p.sub) - before; (n == 1) != (c.status == http.StatusOK) || n > 1 {
				t.Fatalf("%d sessions began", n)
			}
			if c.lift == nil {
				return
			}
			c.lift(t, h, p)
			if code, out := h.signIn(t, p, 1); code != http.StatusOK || out.Kind != "session" {
				t.Fatalf("the next sign-in: %d %+v\n%s", code, out, h.logs)
			}
		})
	}
	// With no answer from the platform, the person's last document counts
	// while the feed vouched for it within the hour.
	h := newEnforceHarness(t)
	p, _ := h.platformPerson(t, "ana@example.com")
	h.signUp(t, p)
	h.fake.SetDown(true)
	if code, out := h.signIn(t, p, 1); code != http.StatusOK {
		t.Fatalf("vouched: %d %+v", code, out)
	}
}

// EDGES 10's 24, a link: the same answers, with no session; the link
// stands, so the next sign-in finds the account linked.
func TestPlatformLinkAtEnforce(t *testing.T) {
	for _, c := range enforceCases {
		t.Run(c.name, func(t *testing.T) {
			h := newEnforceHarness(t)
			p, _ := h.platformPerson(t, "passkey@example.com")
			team := h.teamOf(t, p)
			code, first := h.signIn(t, p, 1)
			if code != http.StatusOK || first.Kind != "link_required" {
				t.Fatalf("legacy sign-in: %d %+v", code, first)
			}
			c.set(t, h, p)
			before := h.count(t, `SELECT count(*) FROM sessions`)
			var out platformAnswer
			code = h.pagePost(t, "/v1/auth/platform/link", map[string]string{"ticket": first.Ticket, "email": "passkey@example.com",
				"auth_key": h.account.AuthKey, "platform_wrap": randomWrap(t)}, &out, "", nil)
			if code != c.status || out.Code != c.code {
				t.Fatalf("%d %+v, want %d %q\n%s", code, out, c.status, c.code, h.logs)
			}
			if n := h.count(t, `SELECT count(*) FROM sessions`) - before; (n == 1) != (c.status == http.StatusOK) || n > 1 {
				t.Fatalf("%d sessions began", n)
			}
			if n := h.count(t, `SELECT count(*) FROM platform_identities WHERE sub = $1`, p.sub); n != 1 {
				t.Fatal("the link does not stand")
			}
			if c.lift != nil {
				c.lift(t, h, p)
				if code, out = h.signIn(t, p, 1); code != http.StatusOK || out.Kind != "session" {
					t.Fatalf("the next sign-in: %d %+v\n%s", code, out, h.logs)
				}
			}
			if got := h.listing(t, out.Token); !slices.Contains(got, team.String()) {
				t.Fatalf("the document's team is not in the listing: %v", got)
			}
		})
	}
}

// A refusal for a moment says when to try again.
func TestUnconfirmedSignInSaysWhen(t *testing.T) {
	h := newEnforceHarness(t)
	p, _ := h.platformPerson(t, "ana@example.com")
	h.signUp(t, p)
	h.exec(t, `UPDATE contract_state SET published_through = clock_timestamp() - interval '2 hours'`)
	h.fake.SetDown(true)
	body, err := json.Marshal(map[string]string{"access_token": h.id.issue(t, p.userinfo(t, 1))})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, h.srv.URL+"/v1/auth/platform/session", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", passkeyApp)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck // Response body cleanup in tests.
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "60" {
		t.Fatalf("%d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
}

// EDGES 10's 25 and 26. A new account's first session lists the team its
// first document has. Removed from it while signed out, the person signs in
// and is not shown it, and no session of theirs was ever in it after.
func TestFirstAndNextSessionsListTheDocumentsTeams(t *testing.T) {
	h := newEnforceHarness(t)
	p, personal := h.platformPerson(t, "ana@example.com")
	team := h.teamOf(t, p)
	code, out := h.signUp(t, p)
	if code != http.StatusOK || out.Kind != "session" {
		t.Fatalf("account: %d %+v", code, out)
	}
	if got := h.listing(t, out.Token); !slices.Contains(got, team.String()) || !slices.Contains(got, personal.String()) {
		t.Fatalf("the first session lists %v, want %s and %s\n%s", got, personal, team, h.logs)
	}
	if err := h.fake.RemoveMember(team.String(), p.sub); err != nil {
		t.Fatal(err)
	}
	last := h.now(t)
	code, out = h.signIn(t, p, 1)
	if code != http.StatusOK {
		t.Fatalf("sign-in: %d %+v", code, out)
	}
	if got := h.listing(t, out.Token); !slices.Equal(got, []string{personal.String()}) {
		t.Fatalf("the next session lists %v", got)
	}
	if n := h.count(t, `SELECT count(*) FROM sessions WHERE tenant_id = $1 AND created_at >= $2`, team, last); n != 0 {
		t.Fatalf("%d sessions in the team they left", n)
	}
}

// EDGES 10's 23b, the second half: a sign-in that "sign out everywhere"
// overtakes begins no session, and is asked to try again; the next one
// works. A password change that kept the browser signed in at the provider,
// whose auth_time is older than it, keeps nobody out.
func TestSignInBehindSignOutEverywhere(t *testing.T) {
	h := newEnforceHarness(t)
	p, _ := h.platformPerson(t, "ana@example.com")
	if code, out := h.signUp(t, p); code != http.StatusOK {
		t.Fatalf("account: %d %+v", code, out)
	}
	h.fake.Before(contracttest.CallSubscribe, func(sub string) {
		h.fake.Before(contracttest.CallSubscribe, nil)
		if err := h.fake.RevokeSessions(sub, time.Now(), false); err != nil {
			t.Error(err)
		}
	})
	before := h.sessions(t, p.sub)
	if code, out := h.signIn(t, p, 1); code != http.StatusServiceUnavailable || out.Code != "memberships_unconfirmed" {
		t.Fatalf("overtaken: %d %+v\n%s", code, out, h.logs)
	}
	if n := h.sessions(t, p.sub); n != before {
		t.Fatalf("%d sessions began behind the sign-out", n-before)
	}
	// This one's auth_time, five seconds ago, is before the sign-out. Its
	// session keeps when this process began to verify it.
	asked := time.Now().Truncate(time.Microsecond)
	code, out := h.signIn(t, p, 1)
	if code != http.StatusOK || out.Kind != "session" {
		t.Fatalf("the next one, with an older auth_time: %d %+v\n%s", code, out, h.logs)
	}
	var verified *time.Time
	if err := h.pool.QueryRow(context.Background(), `SELECT verified_at FROM sessions WHERE id = $1`, h.sessionID(t, out.Token)).Scan(&verified); err != nil {
		t.Fatal(err)
	}
	if verified == nil || verified.Before(asked) || verified.After(time.Now()) {
		t.Fatalf("its sign-in was verified at %v, asked at %v", verified, asked)
	}
}

// A person whose removal from a workspace is held redeems no invitation
// into it, in any mode: answered as a paused one, and it stays unspent.
func TestInvitationOfAHeldPerson(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	var elsewhere uuid.UUID
	if err := h.pool.QueryRow(ctx, `INSERT INTO tenants (name) VALUES ('elsewhere') RETURNING id`).Scan(&elsewhere); err != nil {
		t.Fatal(err)
	}
	user, token := memberAccountIn(t, h, elsewhere, "held@example.com")
	if err := pg.InTenantTx(ctx, h.pool, h.tenant.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO contract_holds (id, workspace_id, user_id, sub, role, opened_by, operator, last_owner)
			VALUES (gen_random_uuid(), $1, $2, gen_random_uuid(), 'member', 'operator', 'ana', true)`, h.tenant, user.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	invite, err := h.users.CreateInvite(ctx, h.tenant, "member", "", nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var refused map[string]string
	if code := h.post(t, "/v1/auth/workspaces/accept-invite", map[string]string{"invite": invite}, &refused, token); code != http.StatusConflict || refused["code"] != "invitations_paused" {
		t.Fatalf("%d %v", code, refused)
	}
	var spent int
	if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM invites WHERE completed_at IS NOT NULL`).Scan(&spent); err != nil || spent != 0 {
		t.Fatal(fmt.Errorf("%d invitations spent: %w", spent, err))
	}
}

// An account disabled between a sign-in's first look at it and its session:
// no session, and the answer a disabled account gets, by password and
// through the provider, in any mode.
func TestAccountDisabledUnderASignIn(t *testing.T) {
	h := newContractHarness(t, modeNever)
	p, _ := h.platformPerson(t, "ana@example.com")
	code, made := h.signUp(t, p)
	if code != http.StatusOK {
		t.Fatalf("account: %d %+v", code, made)
	}
	for _, c := range []struct {
		name, email, home string
		signIn            func() (int, string)
		status            int
		code              string
	}{
		{"by password", "passkey@example.com", h.tenant.String(), func() (int, string) {
			var out map[string]any
			code := h.post(t, "/v1/auth/login", map[string]string{"email": "passkey@example.com", "auth_key": h.account.AuthKey}, &out, "")
			said, _ := out["code"].(string)
			return code, said
		}, http.StatusUnauthorized, "bad_credentials"},
		{"through the provider", "ana@example.com", made.User.TenantID, func() (int, string) {
			code, out := h.signIn(t, p, 1)
			return code, out.Code
		}, http.StatusForbidden, "account_disabled"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			if code, said := c.signIn(); code != http.StatusOK {
				t.Fatalf("an active account: %d %q", code, said)
			}
			before := h.count(t, `SELECT count(*) FROM sessions`)
			hold, err := h.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer hold.Rollback(ctx) //nolint:errcheck // Ends what a failure left open.
			if _, err := hold.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, c.home); err != nil {
				t.Fatal(err)
			}
			if _, err := hold.Exec(ctx, `SELECT 1 FROM users WHERE email = $1 FOR UPDATE`, c.email); err != nil {
				t.Fatal(err)
			}
			type answer struct {
				status int
				code   string
			}
			done := make(chan answer, 1)
			go func() {
				code, said := c.signIn()
				done <- answer{code, said}
			}()
			waitBrowserBlocked(t, ctx, h.pool, int(hold.Conn().PgConn().PID()), 1)
			if tag, err := hold.Exec(ctx, `UPDATE users SET status = 'disabled' WHERE email = $1`, c.email); err != nil || tag.RowsAffected() != 1 {
				t.Fatalf("the disable: %v %v", tag, err)
			}
			if err := hold.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if got := <-done; got != (answer{c.status, c.code}) {
				t.Fatalf("%+v, want %d %q", got, c.status, c.code)
			}
			if n := h.count(t, `SELECT count(*) FROM sessions`); n != before {
				t.Fatalf("%d sessions began", n-before)
			}
		})
	}
}

// A workspace lost between a sign-in's choice of it and its session: the
// session is in another workspace of the person's, by password and through
// the provider. Lost twice in a row, the sign-in is asked to try again.
func TestWorkspaceLostUnderASignIn(t *testing.T) {
	type answer struct {
		status          int
		code, workspace string
	}
	type began struct {
		Code string `json:"code"`
		User struct {
			TenantID string `json:"tenant_id"`
		} `json:"user"`
	}
	const email = "passkey@example.com"
	password := func(t *testing.T, h *contractHarness) func() answer {
		return func() answer {
			var out began
			code := h.post(t, "/v1/auth/login", map[string]string{"email": email, "auth_key": h.account.AuthKey}, &out, "")
			return answer{code, out.Code, out.User.TenantID}
		}
	}
	provider := func(t *testing.T, h *contractHarness) func() answer {
		p, _ := h.platformPerson(t, email)
		code, first := h.signIn(t, p, 1)
		if code != http.StatusOK || first.Kind != "link_required" {
			t.Fatalf("first sign-in: %d %+v", code, first)
		}
		var out platformAnswer
		if code = h.pagePost(t, "/v1/auth/platform/link", map[string]string{"ticket": first.Ticket, "email": email,
			"auth_key": h.account.AuthKey, "platform_wrap": randomWrap(t)}, &out, "", nil); code != http.StatusOK {
			t.Fatalf("the link: %d %+v", code, out)
		}
		return func() answer {
			code, out := h.signIn(t, p, 1)
			return answer{code, out.Code, out.User.TenantID}
		}
	}
	for _, c := range []struct {
		name   string
		signIn func(*testing.T, *contractHarness) func() answer
		lost   int
	}{
		{"by password", password, 1},
		{"through the provider", provider, 1},
		{"through the provider, twice", provider, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newContractHarness(t, modeNever)
			signIn := c.signIn(t, h)
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			// The other workspace, the second choice, is their personal one.
			var user, other uuid.UUID
			if err := h.pool.QueryRow(ctx, `SELECT user_id, t.id FROM user_logins JOIN tenants t ON t.personal_owner_id = user_id WHERE email = $1`,
				email).Scan(&user, &other); err != nil {
				t.Fatal(err)
			}
			if got := signIn(); got != (answer{http.StatusOK, "", h.tenant.String()}) {
				t.Fatalf("with both: %+v", got)
			}
			// lose holds a workspace's row until take, which ends the
			// person's membership there.
			lose := func(tenant uuid.UUID) (blocker int, take func()) {
				hold, err := h.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = hold.Rollback(ctx) }) //nolint:errcheck // Ends what a failure left open.
				if _, err := hold.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenant.String()); err != nil {
					t.Fatal(err)
				}
				if _, err := hold.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, tenant); err != nil {
					t.Fatal(err)
				}
				return int(hold.Conn().PgConn().PID()), func() {
					if tag, err := hold.Exec(ctx, `DELETE FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, tenant, user); err != nil || tag.RowsAffected() != 1 {
						t.Fatalf("the removal: %v %v", tag, err)
					}
					if err := hold.Commit(ctx); err != nil {
						t.Fatal(err)
					}
				}
			}
			type step struct {
				blocker int
				take    func()
			}
			var steps []step
			for _, tenant := range []uuid.UUID{h.tenant, other}[:c.lost] {
				blocker, take := lose(tenant)
				steps = append(steps, step{blocker, take})
			}
			done := make(chan answer, 1)
			go func() { done <- signIn() }()
			for _, s := range steps {
				waitBrowserBlocked(t, ctx, h.pool, s.blocker, 1)
				s.take()
			}
			want := answer{http.StatusOK, "", other.String()}
			if c.lost == 2 {
				want = answer{http.StatusServiceUnavailable, "memberships_unconfirmed", ""}
			}
			if got := <-done; got != want {
				t.Fatalf("%+v, want %+v", got, want)
			}
		})
	}
}

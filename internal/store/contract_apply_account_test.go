package store_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/store"
)

// What an account's own document does to the person at enforce: status,
// sessions, recovery, closing (contract_apply_account.go), the service
// accounts a recovery keeps (contract_kept.go), its notice
// (contract_person_notices.go) and the orphan services.

// account is a person's status and who disabled it.
func (w *applyWorld) account(t *testing.T, p applyPerson) (status, by string) {
	t.Helper()
	w.in(t, p.personal, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT status, coalesce(disabled_by, '') FROM users WHERE id = $1`, p.user).Scan(&status, &by)
	})
	return status, by
}

// disable is an operator's own disable of p.
func (w *applyWorld) disable(t *testing.T, p applyPerson) {
	t.Helper()
	w.in(t, p.personal, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE users SET status = 'disabled' WHERE id = $1`, p.user)
		return err
	})
}

// invite is a pending invitation of user's into tenant made at at.
func (w *applyWorld) invite(t *testing.T, tenant, user uuid.UUID, at time.Time) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := w.pool.QueryRow(context.Background(), `INSERT INTO invites (invite_id, tenant_id, role, created_by, expires_at, created_at)
		VALUES ($1, $2, 'member', $3, clock_timestamp() + interval '7 days', $4) RETURNING id`, randBytes(t, 32), tenant, user, at).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// aiConnection is a live AI connection of user's in tenant made at at,
// with its key and its own service account, that uses the saved AI key item.
func (w *applyWorld) aiConnection(t *testing.T, tenant, user, item uuid.UUID, at time.Time) uuid.UUID {
	t.Helper()
	svc, id := uuid.New(), uuid.UUID{}
	w.in(t, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO users (id, tenant_id, email, public_key, role) VALUES ($1, $2, $3, $4, 'service')`,
			svc, tenant, svc.String()[:8]+"@service.test", randBytes(t, 32))
		return err
	})
	k := w.key(t, tenant, user, svc, at)
	w.in(t, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `INSERT INTO mcp_connections (tenant_id, request_id, api_key_id, created_by, client_name, redirect_host,
			device_count, reader_kid, status, expires_at, created_at, kind, service_user_id, key_mode, consent_version, reader, ai_config)
			VALUES ($1, $2, $3, $4, 'IA', 'console', 1, '0123456789abcdef', 'active', clock_timestamp() + interval '1 day', $5, 'ai', $6,
				'ephemeral', 1, 'dev', jsonb_build_object('keys', jsonb_build_object('google', jsonb_build_object('keychain_id', $7::text)))) RETURNING id`,
			tenant, uuid.NewString(), k, user, at, svc, item.String()).Scan(&id)
	})
	return id
}

// connectionKey is a connection's API key.
func (w *applyWorld) connectionKey(t *testing.T, id uuid.UUID) (key uuid.UUID) {
	t.Helper()
	if err := w.pool.QueryRow(context.Background(), `SELECT api_key_id FROM mcp_connections WHERE id = $1`, id).Scan(&key); err != nil {
		t.Fatal(err)
	}
	return key
}

// reason is why a row was revoked.
func (w *applyWorld) reason(t *testing.T, table string, id uuid.UUID) (reason string) {
	t.Helper()
	if err := w.pool.QueryRow(context.Background(), `SELECT coalesce(revoke_reason, '') FROM `+table+` WHERE id = $1`, id).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	return reason
}

// ended checks which rows of table are revoked: name to whether it must be.
func (w *applyWorld) ended(t *testing.T, step, table string, want map[uuid.UUID]bool) {
	t.Helper()
	i := 0
	for id, ends := range want {
		i++
		if got := w.revoked(t, table, id); got != ends {
			t.Errorf("%s: a row of %s: ended %v, want %v", step, table, got, ends)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
}

// action is the result's one action of kind.
func action(t *testing.T, r store.ApplyResult, kind string) store.ApplyAction {
	t.Helper()
	i := slices.IndexFunc(r.Actions, func(a store.ApplyAction) bool { return a.Kind == kind })
	if i < 0 {
		t.Fatalf("no %s in %v", kind, kinds(r))
	}
	return r.Actions[i]
}

// personNotice is one row of contract_person_notices.
type personNotice struct {
	ID      int64
	At      time.Time
	Counts  store.RecoveryCounts
	Version int64
	Seen    bool
}

func (w *applyWorld) notices(t *testing.T, p applyPerson) []personNotice {
	t.Helper()
	rows, err := w.pool.Query(context.Background(), `SELECT id, at, counts, version, seen_at IS NOT NULL FROM contract_person_notices
		WHERE user_id = $1 AND kind = 'credentials_revoked' ORDER BY id`, p.user)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[personNotice])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// wouldStop is what observe says a recovery of p would end, nil for nothing.
func (w *applyWorld) wouldStop(t *testing.T, p applyPerson) *store.ContractDifference {
	t.Helper()
	diffs, _, err := w.c.DifferencesOf(context.Background(), p.sub)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range diffs {
		if d.Kind == store.DiffCredentialsWouldStop {
			return &d
		}
	}
	return nil
}

// A disabled account ends whole at once: every session, API key, assistant
// and pending invitation, in every workspace, one the document does not
// name too. Its memberships, flags and keys stay, and it still protects the
// number it alone reads.
func TestApplySuspendsDisabledAccount(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
	local := w.team(t, "Piloto", applyMember{p.user, "admin", ""})
	device := w.number(t, team)
	w.reads(t, team, device, p.user)
	past := w.at(t, "-1 hour")
	var sessions, keys, conns, invites []uuid.UUID
	for _, ws := range []uuid.UUID{p.personal, team, local} {
		sessions = append(sessions, w.session(t, p.user, ws, past, uuid.Nil), w.session(t, p.user, ws, w.at(t, "0 seconds"), uuid.Nil))
		keys = append(keys, w.key(t, ws, p.user, uuid.Nil, past))
		conns = append(conns, w.connection(t, ws, p.user, past))
		invites = append(invites, w.invite(t, ws, p.user, past))
	}
	// A session signed in and in no workspace yet.
	nowhere := w.session(t, p.user, p.personal, past, uuid.Nil)
	w.exec(t, `UPDATE sessions SET tenant_id = NULL WHERE id = $1`, nowhere)
	sessions = append(sessions, nowhere)
	w.put(t, p, docSpec{status: "disabled", disabled: &past, teams: []docTeam{{id: team, role: "owner"}}})
	r := w.apply(t, p)
	if a := action(t, r, store.ApplyAccountSuspended); a.Lost != (store.LossCounts{Sessions: 7, Keys: 3, Connections: 3, Invites: 3}) || len(r.Actions) != 1 {
		t.Fatalf("the apply: %v, %+v", kinds(r), a.Lost)
	}
	if c := r.Counts; c.Sessions != 7 || c.Keys != 3 || c.Connections != 3 || c.Invites != 3 || len(r.Ended) != 3 {
		t.Fatalf("the counts: %+v, %d connections to tell", c, len(r.Ended))
	}
	if status, by := w.account(t, p); status != "disabled" || by != "contract" {
		t.Fatalf("the account: %s by %q", status, by)
	}
	for table, ids := range map[string][]uuid.UUID{"sessions": sessions, "api_keys": keys, "mcp_connections": conns, "invites": invites} {
		for _, id := range ids {
			if !w.revoked(t, table, id) {
				t.Errorf("a row of %s lives on", table)
			}
		}
	}
	for i := range conns {
		if !w.revoked(t, "api_keys", w.connectionKey(t, conns[i])) || w.reason(t, "mcp_connections", conns[i]) != store.ReasonMemberDisabled ||
			w.reason(t, "api_keys", keys[i]) != store.RevokeReasonContract {
			t.Error("a connection's key lives, or a reason is another")
		}
	}
	if role, status := w.membership(t, team, p.user); role != "owner" || status != "active" {
		t.Fatalf("the membership: %q %q", role, status)
	}
	if n := len(w.sealed(t, team, "live", p.user)); n != 2 {
		t.Fatalf("%d key envelopes and flags, want 2", n)
	}
	snap, err := w.c.Snapshot(context.Background(), team)
	if err != nil || len(snap.Items) != 1 || !slices.Equal(snap.Items[0].Protected, []uuid.UUID{p.sub}) ||
		len(snap.Items[0].People) != 1 || snap.Items[0].People[0].Reads || !snap.Items[0].People[0].HoldsKey {
		t.Fatalf("the suspended person in the snapshot: %+v %v", snap.Items, err)
	}
	if n := w.notices(t, p); len(n) != 0 {
		t.Fatalf("a suspension told of a recovery: %+v", n)
	}
}

// An account an operator disabled already stays the operator's, and what of
// it still lives ends when the document disables it too.
func TestApplyEndsWhatADisabledAccountKept(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	at := w.at(t, "-1 hour")
	s, k := w.session(t, p.user, p.personal, at, uuid.Nil), w.key(t, p.personal, p.user, uuid.Nil, at)
	w.disable(t, p)
	w.put(t, p, docSpec{status: "disabled", disabled: &at})
	r := w.apply(t, p)
	if has(r, store.ApplyAccountSuspended) || action(t, r, store.ApplySessionsEnded).Count != 1 ||
		action(t, r, store.ApplyCredentialsStopped).Lost != (store.LossCounts{Keys: 1}) {
		t.Fatalf("the apply: %+v", r.Actions)
	}
	if status, by := w.account(t, p); status != "disabled" || by != "operator" {
		t.Fatalf("the account: %s by %q", status, by)
	}
	if !w.revoked(t, "sessions", s) || !w.revoked(t, "api_keys", k) {
		t.Fatal("a session or a key lives on")
	}
	w.put(t, p, docSpec{status: "disabled", disabled: &at})
	if r := w.apply(t, p); len(r.Actions) != 0 {
		t.Fatalf("with nothing left: %v", kinds(r))
	}
}

// An active document lifts only the contract's own disable; an operator's
// stands, and is said each time.
func TestApplyReenablesOnlyItsOwnDisable(t *testing.T) {
	w := newApplyWorld(t)
	p, q := w.person(t), w.person(t)
	at := w.at(t, "-1 minute")
	w.put(t, p, docSpec{status: "disabled", disabled: &at})
	w.apply(t, p)
	w.put(t, p, docSpec{status: "active", disabled: &at})
	if r := w.apply(t, p); !slices.Equal(kinds(r), []string{store.ApplyAccountEnabled}) {
		t.Fatalf("the enable: %v", kinds(r))
	}
	if status, by := w.account(t, p); status != "active" || by != "" {
		t.Fatalf("after the enable: %s by %q", status, by)
	}
	w.disable(t, q)
	for range 2 {
		w.put(t, q, docSpec{status: "active"})
		r := w.apply(t, q)
		if !r.OperatorDisable || r.Changed() || !slices.Equal(kinds(r), []string{store.ApplyOperatorDisable}) {
			t.Fatalf("an operator's disable: %v %v", r.OperatorDisable, kinds(r))
		}
	}
	if status, by := w.account(t, q); status != "disabled" || by != "operator" {
		t.Fatalf("an operator's disable: %s by %q", status, by)
	}
}

// A document that says active without the disable Wappie saw, as one of a
// platform restored to before it says, enables nobody and is held; one that
// carries it enables.
func TestApplyEnableNeedsItsOwnTime(t *testing.T) {
	for name, older := range map[string]string{"no time": "", "an older time": "-1 day"} {
		t.Run(name, func(t *testing.T) {
			w := newApplyWorld(t)
			p := w.person(t)
			at := w.at(t, "-1 minute")
			w.put(t, p, docSpec{status: "disabled", disabled: &at})
			w.apply(t, p)
			var carries *time.Time
			if older != "" {
				old := w.at(t, older)
				carries = &old
			}
			d := w.put(t, p, docSpec{status: "active", disabled: carries})
			for range 2 {
				if r := w.apply(t, p); r.Held != store.HeldEnableUnproven || r.Changed() {
					t.Fatalf("the restored document: %v held %q", kinds(r), r.Held)
				}
			}
			if status, by := w.account(t, p); status != "disabled" || by != "contract" {
				t.Fatalf("the account: %s by %q", status, by)
			}
			if v, held := w.markers(t, p.sub); v == nil || *v != d.Version || held == nil || *held != store.HeldEnableUnproven {
				t.Fatalf("the markers: %v %v", v, held)
			}
			w.put(t, p, docSpec{status: "active", disabled: &at})
			if r := w.apply(t, p); r.Held != "" || !has(r, store.ApplyAccountEnabled) {
				t.Fatalf("the document with the time: %v held %q", kinds(r), r.Held)
			}
		})
	}
}

// A true enable carries the time of the disable it ends, the stored one or a
// later one, and gives back nothing that ended.
func TestApplyEnablesAfterATrueEnable(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	first, second := w.at(t, "-1 hour"), w.at(t, "-1 minute")
	k := w.key(t, p.personal, p.user, uuid.Nil, first)
	code := w.invite(t, p.personal, p.user, first)
	w.put(t, p, docSpec{status: "disabled", disabled: &first})
	w.apply(t, p)
	for _, at := range []*time.Time{&first, &second} {
		w.put(t, p, docSpec{status: "active", disabled: at})
		w.apply(t, p)
		if status, _ := w.account(t, p); status != "active" {
			t.Fatalf("still %s", status)
		}
		w.put(t, p, docSpec{status: "disabled", disabled: at})
		w.apply(t, p)
	}
	w.put(t, p, docSpec{status: "active", disabled: &second})
	w.apply(t, p)
	if !w.revoked(t, "api_keys", k) || !w.revoked(t, "invites", code) {
		t.Fatal("an enable brought a key or an invitation back")
	}
}

// A disable and an enable between two passes: what the person began or made
// before the disable ends, by a session from before it too, and the account
// stays active.
func TestApplyDisableAndEnableBetweenPasses(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
	before, at, after := w.at(t, "-2 hours"), w.at(t, "-1 hour"), w.at(t, "-1 minute")
	old, fresh := w.session(t, p.user, team, before, uuid.Nil), w.session(t, p.user, p.personal, after, uuid.Nil)
	keyBefore, keyByOld := w.key(t, team, p.user, uuid.Nil, before), w.key(t, team, p.user, uuid.Nil, after)
	keyByNew := w.key(t, p.personal, p.user, uuid.Nil, w.at(t, "0 seconds"))
	conn := w.connection(t, team, p.user, before)
	codeBefore, codeAfter := w.invite(t, team, p.user, before), w.invite(t, p.personal, p.user, w.at(t, "0 seconds"))
	item := w.keychain(t, team, p.user, before)
	w.put(t, p, docSpec{disabled: &at, teams: []docTeam{{id: team, role: "owner"}}})
	r := w.apply(t, p)
	if a := action(t, r, store.ApplyCredentialsStopped); a.Lost != (store.LossCounts{Keys: 2, Connections: 1, Invites: 1}) || a.Window != 1 ||
		action(t, r, store.ApplySessionsEnded).Count != 1 || has(r, store.ApplyAccountSuspended) {
		t.Fatalf("the apply: %+v", r.Actions)
	}
	if status, _ := w.account(t, p); status != "active" {
		t.Fatalf("the account: %s", status)
	}
	w.ended(t, "sessions", "sessions", map[uuid.UUID]bool{old: true, fresh: false})
	w.ended(t, "keys", "api_keys", map[uuid.UUID]bool{keyBefore: true, keyByOld: true, keyByNew: false})
	w.ended(t, "assistants", "mcp_connections", map[uuid.UUID]bool{conn: true})
	w.ended(t, "invitations", "invites", map[uuid.UUID]bool{codeBefore: true, codeAfter: false})
	// It is no recovery.
	if n := w.count(t, team, `SELECT count(*) FROM ai_keychain WHERE id = $1 AND deleted_at IS NULL`, item); n != 1 || len(w.notices(t, p)) != 0 {
		t.Fatal("a disable emptied a saved AI key, or told of a recovery")
	}
	if r := w.apply(t, p); len(r.Actions) != 0 {
		t.Fatalf("a second pass: %v", kinds(r))
	}
}

// A code from before a suspension does not work after the enable, whoever
// has it: nobody can redeem it.
func TestApplySuspensionRevokesInvitations(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	users := store.NewUsers(w.pool)
	owner, p := w.person(t), w.person(t)
	// A team the platform does not have: another's invitations are paused.
	team := w.team(t, "Piloto", applyMember{owner.user, "owner", ""}, applyMember{p.user, "admin", ""})
	secret, code, err := users.NewMemberInvitation(ctx, team, p.user, store.RoleService, "")
	if err != nil {
		t.Fatal(err)
	}
	_, theirs, err := users.NewMemberInvitation(ctx, team, owner.user, store.RoleService, "")
	if err != nil {
		t.Fatal(err)
	}
	at := w.at(t, "0 seconds")
	w.put(t, p, docSpec{status: "disabled", disabled: &at})
	if r := w.apply(t, p); r.Counts.Invites != 1 {
		t.Fatalf("the apply: %+v", r.Counts)
	}
	w.put(t, p, docSpec{disabled: &at})
	w.apply(t, p)
	id, err := uuid.Parse(code.ID.String())
	if err != nil {
		t.Fatal(err)
	}
	w.ended(t, "invitations", "invites", map[uuid.UUID]bool{id: true, theirs.ID: false})
	if _, err := users.SignupService(ctx, secret, "robot", randBytes(t, 32)); err == nil {
		t.Fatal("the code still works")
	}
}

// sessions_revoked_at ends every session whose family began before it, one
// renewed since too, and nothing else.
func TestApplyEndsSessionsByFamilyStart(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	family := uuid.New()
	first := w.session(t, p.user, p.personal, w.at(t, "-2 hours"), family)
	renewed := w.session(t, p.user, p.personal, w.at(t, "-1 second"), family)
	at := w.at(t, "-1 hour")
	later := w.session(t, p.user, p.personal, w.at(t, "-30 minutes"), uuid.Nil)
	k, conn := w.key(t, p.personal, p.user, uuid.Nil, w.at(t, "-2 hours")), w.connection(t, p.personal, p.user, w.at(t, "-2 hours"))
	w.put(t, p, docSpec{sessions: &at})
	r := w.apply(t, p)
	if len(r.Actions) != 1 || action(t, r, store.ApplySessionsEnded).Count != 2 || r.Counts.Sessions != 2 {
		t.Fatalf("the apply: %+v", r.Actions)
	}
	w.ended(t, "sessions", "sessions", map[uuid.UUID]bool{first: true, renewed: true, later: false})
	if w.revoked(t, "api_keys", k) || w.revoked(t, "mcp_connections", conn) || len(w.notices(t, p)) != 0 {
		t.Fatal("a revocation of sessions ended a key or a connection, or told of a recovery")
	}
}

// signIn starts a session of p in tenant now, whose sign-in through the
// provider was verified at verified.
func (w *applyWorld) signIn(t *testing.T, p applyPerson, tenant uuid.UUID, verified time.Time) store.Session {
	t.Helper()
	_, s, err := store.NewUsers(w.pool).StartPlatformSession(context.Background(), store.User{ID: p.user, TenantID: tenant}, "test", time.Time{}, verified)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A sign-in that "sign out everywhere" overtook: verified before it, its
// session begun after it and before its document came. The session ends, a
// workspace session switched from it and a link's too. One verified after it
// stays, and so does one that says no moment and began after it.
func TestApplyEndsAnOvertakenSignIn(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	users := store.NewUsers(w.pool)
	p := w.person(t)
	team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
	verified, at, after := w.at(t, "-2 minutes"), w.at(t, "-1 minute"), w.at(t, "-30 seconds")
	switched := func(source store.Session) uuid.UUID {
		t.Helper()
		_, s, err := users.StartWorkspaceSession(ctx, store.User{ID: p.user, TenantID: team}, "test", source)
		if err != nil {
			t.Fatal(err)
		}
		return s.ID
	}
	overtaken, later := w.signIn(t, p, p.personal, verified), w.signIn(t, p, p.personal, after)
	overtakenTeam, laterTeam := switched(overtaken), switched(later)
	_, link, err := users.StartLinkedSession(ctx, store.User{ID: p.user, TenantID: p.personal}, "test", verified)
	if err != nil {
		t.Fatal(err)
	}
	_, password, err := users.StartSession(ctx, store.User{ID: p.user, TenantID: p.personal}, "test")
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[uuid.UUID]*time.Time{overtaken.ID: &verified, overtakenTeam: &verified, link.ID: &verified,
		later.ID: &after, laterTeam: &after, password.ID: nil} {
		var got *time.Time
		if err := w.pool.QueryRow(ctx, `SELECT verified_at FROM sessions WHERE id = $1`, id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if (got == nil) != (want == nil) || got != nil && !got.Equal(*want) {
			t.Fatalf("a session says its sign-in was verified at %v, want %v", got, want)
		}
	}
	// It ends no key, one the overtaken session made neither.
	k := w.key(t, team, p.user, uuid.Nil, w.at(t, "0 seconds"))
	w.put(t, p, docSpec{sessions: &at, teams: []docTeam{{id: team, role: "owner"}}})
	diffs, _, err := w.c.DifferencesOf(ctx, p.sub)
	if err != nil || !slices.ContainsFunc(diffs, func(d store.ContractDifference) bool { return d.Kind == store.DiffSessionsWouldEnd && d.Count == 3 }) {
		t.Fatalf("what observe says: %+v %v", diffs, err)
	}
	r := w.apply(t, p)
	if len(r.Actions) != 1 || action(t, r, store.ApplySessionsEnded).Count != 3 {
		t.Fatalf("the apply: %+v", r.Actions)
	}
	w.ended(t, "sessions", "sessions", map[uuid.UUID]bool{overtaken.ID: true, overtakenTeam: true, link.ID: true,
		later.ID: false, laterTeam: false, password.ID: false})
	w.ended(t, "keys", "api_keys", map[uuid.UUID]bool{k: false})
}

// A recovery that overtook a sign-in ends its session and what that session
// made, one signed out since too; what a session verified after the recovery
// made, or one that says no moment and began after it, stays.
func TestApplyRecoveryEndsWhatAnOvertakenSignInMade(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
	out := w.team(t, "Suporte", applyMember{p.user, "owner", ""})
	noMoment := w.team(t, "Piloto", applyMember{p.user, "owner", ""})
	verified, at, after := w.at(t, "-2 minutes"), w.at(t, "-1 minute"), w.at(t, "-30 seconds")
	overtaken, signedOut, later := w.signIn(t, p, team, verified), w.signIn(t, p, out, verified), w.signIn(t, p, p.personal, after)
	_, password, err := store.NewUsers(w.pool).StartSession(context.Background(), store.User{ID: p.user, TenantID: noMoment}, "test")
	if err != nil {
		t.Fatal(err)
	}
	now := w.at(t, "0 seconds")
	byOvertaken, bySignedOut := w.key(t, team, p.user, uuid.Nil, now), w.key(t, out, p.user, uuid.Nil, now)
	byLater, byPassword := w.key(t, p.personal, p.user, uuid.Nil, now), w.key(t, noMoment, p.user, uuid.Nil, now)
	conn, item, code := w.connection(t, team, p.user, now), w.keychain(t, team, p.user, now), w.invite(t, team, p.user, now)
	svc := w.service(t, team, p.user, now)
	w.exec(t, `UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, signedOut.ID)
	w.put(t, p, docSpec{creds: &at, sessions: &at, teams: []docTeam{{id: team, role: "owner"}, {id: out, role: "owner"}, {id: noMoment, role: "owner"}}})
	if d := w.wouldStop(t, p); d == nil || d.Keys != 2 || d.Connections != 2 || d.Services != 1 || d.Invites != 1 {
		t.Fatalf("credentials_would_stop: %+v", d)
	}
	r := w.apply(t, p)
	if a := action(t, r, store.ApplyCredentialsStopped); a.Lost != (store.LossCounts{Keys: 2, Connections: 1, Keychain: 1, Invites: 1}) || a.Services != 1 {
		t.Fatalf("the apply: %+v", a)
	}
	w.ended(t, "sessions", "sessions", map[uuid.UUID]bool{overtaken.ID: true, later.ID: false, password.ID: false})
	w.ended(t, "keys", "api_keys", map[uuid.UUID]bool{byOvertaken: true, bySignedOut: true, byLater: false, byPassword: false})
	w.ended(t, "connections", "mcp_connections", map[uuid.UUID]bool{conn: true})
	w.ended(t, "invitations", "invites", map[uuid.UUID]bool{code: true})
	if n := w.count(t, team, `SELECT count(*) FROM ai_keychain WHERE id = $1 AND deleted_at IS NULL`, item); n != 0 {
		t.Fatal("a saved AI key of the overtaken session lives on")
	}
	if role, _ := w.membership(t, team, svc); role != "" {
		t.Fatalf("a service account it let in: %q", role)
	}
}

// A document with a time over 5 minutes ahead is refused whole: it ends no
// session, and the last good one still stands and applies.
func TestApplyFutureTimeIsRefused(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	s, k := w.session(t, p.user, p.personal, w.at(t, "-1 hour"), uuid.Nil), w.key(t, p.personal, p.user, uuid.Nil, w.at(t, "-1 hour"))
	good := w.put(t, p, docSpec{})
	ahead := w.at(t, "6 minutes")
	for name, set := range map[string]func(*store.ContractDoc){
		"sessions_revoked_at":    func(d *store.ContractDoc) { d.SessionsRevokedAt = &ahead },
		"credentials_revoked_at": func(d *store.ContractDoc) { d.CredentialsRevokedAt = &ahead },
		"disabled_at":            func(d *store.ContractDoc) { d.DisabledAt = &ahead },
	} {
		d := w.nextDoc(p, nil)
		set(&d)
		if out := storeDocs(t, w.c, store.ContractAnswer, d); out[0] == store.ContractDocStored {
			t.Fatalf("%s 6 minutes ahead was stored", name)
		}
	}
	if r := w.apply(t, p); len(r.Actions) != 0 {
		t.Fatalf("the apply: %v", kinds(r))
	}
	if w.revoked(t, "sessions", s) || w.revoked(t, "api_keys", k) {
		t.Fatal("a refused time ended something")
	}
	var version int64
	if err := w.pool.QueryRow(context.Background(), `SELECT version FROM contract_accounts WHERE sub = $1`, p.sub).Scan(&version); err != nil ||
		version != good.Version {
		t.Fatalf("the stored document: version %d %v, want %d", version, err, good.Version)
	}
}

// A recovery ends what the person made before it, and what a session from
// before it made after it, whether that session is still open or was signed
// out since; what a session begun after it made stays. Observe counts the
// same. The notice says each count.
func TestApplyStopsCredentialsBeforeRecovery(t *testing.T) {
	w := newApplyWorld(t)
	p, other := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{p.user, "owner", ""}, applyMember{other.user, "admin", ""})
	// The old session is signed out of closed, and open still in team.
	closed := w.team(t, "Suporte", applyMember{p.user, "owner", ""})
	device := w.number(t, team)
	w.reads(t, team, device, p.user)
	teams := []docTeam{{id: team, role: "owner"}, {id: closed, role: "owner"}}
	w.put(t, other, docSpec{teams: []docTeam{{id: team, role: "admin"}}})
	before, at, after, now := w.at(t, "-2 hours"), w.at(t, "-1 hour"), w.at(t, "-30 minutes"), w.at(t, "0 seconds")
	open, out := w.session(t, p.user, team, before, uuid.Nil), w.session(t, p.user, closed, before, uuid.Nil)
	w.exec(t, `UPDATE sessions SET revoked_at = $2 WHERE id = $1`, out, w.at(t, "-20 minutes"))
	fresh := w.session(t, p.user, p.personal, after, uuid.Nil)
	w.session(t, p.user, closed, w.at(t, "-10 minutes"), uuid.Nil)

	keyBefore, keyByOpen, keyByOut := w.key(t, team, p.user, uuid.Nil, before), w.key(t, team, p.user, uuid.Nil, now), w.key(t, closed, p.user, uuid.Nil, after)
	keyByNew, keyAfterOut := w.key(t, p.personal, p.user, uuid.Nil, now), w.key(t, closed, p.user, uuid.Nil, w.at(t, "-5 minutes"))
	theirs := w.key(t, team, other.user, uuid.Nil, before)
	connBefore, connByOpen, connByNew := w.connection(t, team, p.user, before), w.connection(t, team, p.user, now), w.connection(t, p.personal, p.user, now)
	itemBefore, itemByNew := w.keychain(t, team, p.user, before), w.keychain(t, p.personal, p.user, now)
	ai := w.aiConnection(t, team, p.user, itemBefore, before)
	svc := w.service(t, team, p.user, before)
	// Its key was made after the recovery, by another person.
	svcKey := w.key(t, team, other.user, svc, now)
	w.put(t, p, docSpec{creds: &at, sessions: &at, teams: teams})
	if d := w.wouldStop(t, p); d == nil || d.Keys != 3 || d.Connections != 4 || d.Services != 1 || d.Invites != 0 {
		t.Fatalf("credentials_would_stop: %+v", d)
	}
	r := w.apply(t, p)
	if a := action(t, r, store.ApplyCredentialsStopped); a.Lost != (store.LossCounts{Keys: 4, Connections: 3, Keychain: 1}) || a.Services != 1 || a.Window != 3 {
		t.Fatalf("the apply: %+v", a)
	}
	if a := action(t, r, store.ApplyServiceRemoved); a.User != svc || a.Workspace != team {
		t.Fatalf("the service: %+v", a)
	}
	w.ended(t, "sessions", "sessions", map[uuid.UUID]bool{open: true, fresh: false})
	w.ended(t, "keys", "api_keys", map[uuid.UUID]bool{keyBefore: true, keyByOpen: true, keyByOut: true, keyByNew: false, keyAfterOut: false,
		theirs: false, svcKey: true})
	w.ended(t, "connections", "mcp_connections", map[uuid.UUID]bool{connBefore: true, connByOpen: true, connByNew: false, ai: true})
	for _, id := range []uuid.UUID{connBefore, connByOpen, ai} {
		if got := w.reason(t, "mcp_connections", id); got != store.ReasonCredentialsRevoked {
			t.Fatalf("a connection's reason: %q", got)
		}
	}
	for id, want := range map[uuid.UUID]uuid.UUID{itemBefore: team, itemByNew: p.personal} {
		gone := w.count(t, want, `SELECT count(*) FROM ai_keychain WHERE id = $1 AND deleted_at IS NOT NULL AND length(envelope) = 0`, id) == 1
		if gone != (id == itemBefore) {
			t.Fatalf("a saved AI key: gone %v", gone)
		}
	}
	if role, _ := w.membership(t, team, svc); role != "" || w.count(t, team, `SELECT count(*) FROM workspace_member_history WHERE user_id = $1`, svc) != 1 {
		t.Fatalf("the service, which holds no number: %q", role)
	}
	want := store.RecoveryCounts{Sessions: 1, APIKeys: 4, Assistants: 2, AIConnections: 1, AIProviderKeys: 1, ServiceAccounts: 1}
	if n := w.notices(t, p); len(n) != 1 || n[0].Counts != want || n[0].Version != 1 || !n[0].At.Equal(at) {
		t.Fatalf("the notice: %+v", n)
	}
	if d := w.wouldStop(t, p); d != nil {
		t.Fatalf("after the apply: %+v", d)
	}
	sum := stable(w.checksum(t))
	w.exec(t, `UPDATE contract_accounts SET applied_version = NULL, applied_credentials_revoked_at = NULL, applied_sessions_revoked_at = NULL WHERE sub = $1`, p.sub)
	if again := w.apply(t, p); len(again.Actions) != 0 || stable(w.checksum(t)) != sum {
		t.Fatalf("a second run: %v", kinds(again))
	}
}

// A key made within an apply's length of an old session's end is ended with
// it: the act that made it may have found the session alive.
func TestApplyRecoveryCountsTheEndOfASession(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	at, ended := w.at(t, "-1 hour"), w.at(t, "-10 minutes")
	old := w.session(t, p.user, p.personal, w.at(t, "-2 hours"), uuid.Nil)
	w.exec(t, `UPDATE sessions SET revoked_at = $2 WHERE id = $1`, old, ended)
	just, later := w.key(t, p.personal, p.user, uuid.Nil, ended.Add(9*time.Second)), w.key(t, p.personal, p.user, uuid.Nil, ended.Add(11*time.Second))
	w.put(t, p, docSpec{creds: &at})
	w.apply(t, p)
	w.ended(t, "keys", "api_keys", map[uuid.UUID]bool{just: true, later: false})
}

// An AI connection made after the recovery ends when it uses a saved AI key
// that the recovery empties.
func TestApplyRecoveryEndsWhatUsesAnEmptiedKey(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	at, now := w.at(t, "-1 hour"), w.at(t, "0 seconds")
	old, fresh := w.keychain(t, p.personal, p.user, w.at(t, "-2 hours")), w.keychain(t, p.personal, p.user, now)
	uses, not := w.aiConnection(t, p.personal, p.user, old, now), w.aiConnection(t, p.personal, p.user, fresh, now)
	w.put(t, p, docSpec{creds: &at})
	r := w.apply(t, p)
	if a := action(t, r, store.ApplyCredentialsStopped); a.Lost != (store.LossCounts{Connections: 1, Keychain: 1}) || a.Window != 0 {
		t.Fatalf("the apply: %+v", a)
	}
	w.ended(t, "connections", "mcp_connections", map[uuid.UUID]bool{uses: true, not: false})
	if n := w.notices(t, p); len(n) != 1 || n[0].Counts != (store.RecoveryCounts{AIConnections: 1, AIProviderKeys: 1}) {
		t.Fatalf("the notice: %+v", n)
	}
}

// A code from before the recovery does not work after it, and a service
// account it let in goes; one made after it with a new session does.
func TestApplyCredentialsRevokePendingInvites(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
	before, after := w.invite(t, team, p.user, w.at(t, "-2 hours")), w.invite(t, team, p.user, w.at(t, "-1 minute"))
	// Redeemed after the recovery, by a code from before it.
	old, fresh := w.service(t, team, p.user, w.at(t, "-2 hours")), w.service(t, team, p.user, w.at(t, "-1 minute"))
	at := w.at(t, "-1 hour")
	w.put(t, p, docSpec{creds: &at, teams: []docTeam{{id: team, role: "owner"}}})
	if d := w.wouldStop(t, p); d == nil || d.Invites != 1 || d.Services != 1 {
		t.Fatalf("credentials_would_stop: %+v", d)
	}
	r := w.apply(t, p)
	if r.Counts.Invites != 1 || r.Counts.ServicesRemoved != 1 {
		t.Fatalf("the stop: %+v", r.Counts)
	}
	w.ended(t, "invitations", "invites", map[uuid.UUID]bool{before: true, after: false})
	for svc, want := range map[uuid.UUID]string{old: "", fresh: "service"} {
		if role, _ := w.membership(t, team, svc); role != want {
			t.Fatalf("a service: %q, want %q", role, want)
		}
	}
	if n := w.notices(t, p); len(n) != 1 || n[0].Counts != (store.RecoveryCounts{ServiceAccounts: 1, Invitations: 1}) {
		t.Fatalf("the notice: %+v", n)
	}
}

// Who invited a service account is known after its invitation is deleted: a
// recovery of theirs still stops it.
func TestApplyFindsAnOldServicesInviter(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	users, keys := store.NewUsers(w.pool), store.NewAPIKeys(w.pool)
	p := w.person(t)
	team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
	w.exec(t, `UPDATE contract_state SET mode = 'off', events_paused_at = clock_timestamp()`)
	secret, _, err := users.NewMemberInvitation(ctx, team, p.user, store.RoleService, "")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := users.SignupService(ctx, secret, "robot", randBytes(t, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.IssueActingAsForDevices(ctx, team.String(), "robot", store.ScopeRead, nil, &svc.ID, nil, nil); err != nil {
		t.Fatal(err)
	}
	w.exec(t, `UPDATE invites SET completed_at = clock_timestamp() - interval '40 days'`)
	if _, n, err := store.Housekeeping(ctx, w.pool, 30*24*time.Hour); err != nil || n != 1 {
		t.Fatalf("housekeeping: %d invitations %v", n, err)
	}
	w.exec(t, `UPDATE contract_state SET mode = 'enforce', events_paused_at = NULL`)
	at := w.at(t, "0 seconds")
	w.put(t, p, docSpec{creds: &at, teams: []docTeam{{id: team, role: "owner"}}})
	r := w.apply(t, p)
	if live := w.count(t, team, `SELECT count(*) FROM api_keys WHERE acts_as = $1 AND revoked_at IS NULL`, svc.ID); live != 0 || r.Counts.ServicesRemoved != 1 {
		t.Fatalf("%d of its keys work, %v", live, kinds(r))
	}
}

// keptWorld is a team whose number a service account alone holds the key
// of, kept after the recovery of the owner who invited it.
type keptWorld struct {
	*applyWorld
	p, other     applyPerson
	team, device uuid.UUID
	// deleted is a second number it holds, awaiting its purge.
	deleted, svc uuid.UUID
}

func newKeptWorld(t *testing.T) *keptWorld {
	t.Helper()
	w := &keptWorld{applyWorld: newApplyWorld(t)}
	w.p, w.other = w.person(t), w.person(t)
	w.team = w.applyWorld.team(t, "Vendas", applyMember{w.p.user, "owner", ""}, applyMember{w.other.user, "admin", ""})
	w.device, w.deleted = w.number(t, w.team), w.number(t, w.team)
	w.svc = w.service(t, w.team, w.p.user, w.at(t, "-2 hours"))
	for _, d := range []uuid.UUID{w.device, w.deleted} {
		w.grant(t, w.team, d, w.svc, 1)
		w.flags(t, w.team, d, w.svc, true, true, true)
	}
	w.deleteNumber(t, w.team, w.deleted)
	return w
}

// recover stores a recovery of the owner at at and applies it.
func (w *keptWorld) recover(t *testing.T, at time.Time) store.ApplyResult {
	t.Helper()
	w.put(t, w.p, docSpec{creds: &at, teams: []docTeam{{id: w.team, role: "owner"}}})
	return w.apply(t, w.p)
}

// kept says the account is a member with all its key envelopes.
func (w *keptWorld) kept(t *testing.T, step string) {
	t.Helper()
	role, status := w.membership(t, w.team, w.svc)
	if n := w.count(t, w.team, `SELECT count(*) FROM device_key_grants WHERE user_id = $1`, w.svc); role != "service" || status != "active" || n != 2 {
		t.Fatalf("%s: the kept account: %q %q with %d keys", step, role, status, n)
	}
}

// A service account that alone holds a number's key keeps it and nothing
// else: no working key, no Send or Manage, on a deleted number too, and the
// snapshot counts it.
func TestApplyKeepsSoleReaderService(t *testing.T) {
	w := newKeptWorld(t)
	ctx := context.Background()
	k, expired := w.key(t, w.team, w.other.user, w.svc, w.at(t, "-2 hours")), w.key(t, w.team, w.other.user, w.svc, w.at(t, "-2 hours"))
	w.exec(t, `UPDATE api_keys SET expires_at = clock_timestamp() - interval '1 minute' WHERE id = $1`, expired)
	r := w.recover(t, w.at(t, "-1 hour"))
	if a := action(t, r, store.ApplyServiceKept); a.User != w.svc || a.Workspace != w.team || r.Counts.ServicesKept != 1 || r.Counts.ServicesRemoved != 0 {
		t.Fatalf("the apply: %+v", r.Actions)
	}
	if a := action(t, r, store.ApplyCredentialsStopped); a.Lost != (store.LossCounts{Keys: 1}) || a.Services != 1 {
		t.Fatalf("the apply: %+v", a)
	}
	w.kept(t, "after the recovery")
	w.ended(t, "its keys", "api_keys", map[uuid.UUID]bool{k: true, expired: true})
	if n := w.count(t, w.team, `SELECT count(*) FROM device_permissions WHERE user_id = $1 AND can_read AND NOT can_send AND NOT can_manage`, w.svc); n != 2 {
		t.Fatalf("Read alone on %d numbers, want 2", n)
	}
	snap, err := w.c.Snapshot(ctx, w.team)
	if err != nil || len(snap.Items) != 2 || snap.Items[0].OtherBackups != 1 || snap.Items[1].OtherBackups != 1 {
		t.Fatalf("the snapshot: %+v %v", snap.Items, err)
	}
	if n := w.notices(t, w.p); len(n) != 1 || n[0].Counts != (store.RecoveryCounts{APIKeys: 1, ServiceAccountsKept: 1}) {
		t.Fatalf("the notice: %+v", n)
	}
	list, err := w.c.KeptServices(ctx)
	if err != nil || len(list) != 1 || list[0].User != w.svc || list[0].Workspace != w.team || list[0].Sub != w.p.sub || list[0].CanEnd ||
		!sameSubs(list[0].Numbers, w.device, w.deleted) {
		t.Fatalf("the list: %+v %v", list, err)
	}
	// Another recovery finds it kept already.
	if r := w.recover(t, w.at(t, "0 seconds")); len(r.Actions) != 0 || len(w.notices(t, w.p)) != 1 || w.notices(t, w.p)[0].Version != 1 {
		t.Fatalf("a second recovery: %v, %+v", kinds(r), w.notices(t, w.p))
	}
}

// Nothing gives a kept account a way in: no new key acting as it, none of
// its old ones back, and no new number.
func TestKeptServiceHasNoWayIn(t *testing.T) {
	w := newKeptWorld(t)
	ctx := context.Background()
	k := w.key(t, w.team, w.other.user, w.svc, w.at(t, "-2 hours"))
	w.recover(t, w.at(t, "-1 hour"))
	if _, err := store.NewAPIKeys(w.pool).IssueActingAsForDevices(ctx, w.team.String(), "robot", store.ScopeRead, nil, &w.svc, nil, nil); !errors.Is(err, store.ErrServiceKept) {
		t.Fatalf("a new key: %v", err)
	}
	if _, err := w.pool.Exec(ctx, `UPDATE api_keys SET revoked_at = NULL, revoke_reason = NULL WHERE id = $1`, k); sqlState(err) != "WS004" {
		t.Fatalf("an old key back: %v", err)
	}
	another := w.number(t, w.team)
	if err := store.NewKeys(w.pool).PutGrant(ctx, store.Grant{TenantID: w.team, DeviceID: another, UserID: w.svc, Epoch: 1, SealedDSK: randBytes(t, 48),
		Fingerprint: store.ArchiveKeyFingerprint([]byte(strings.Repeat("\xab", 32)))}, &w.p.user); !errors.Is(err, store.ErrServiceKept) {
		t.Fatalf("a new number: %v", err)
	}
	w.kept(t, "after the attempts")
}

// Another person's row for each key proves nothing: no pass, sweep or
// janitor ends a kept account, one an old local token acted as neither.
func TestApplyNeverEndsAKeptService(t *testing.T) {
	w := newKeptWorld(t)
	ctx := context.Background()
	token := w.key(t, w.team, w.other.user, w.svc, w.at(t, "-2 hours"))
	w.exec(t, `UPDATE api_keys SET name = $2, scope = 'read', devices_restricted = true WHERE id = $1`, token, store.LegacyTokenPrefix+"Claude")
	w.recover(t, w.at(t, "-1 hour"))
	for _, d := range []uuid.UUID{w.device, w.deleted} {
		w.reads(t, w.team, d, w.other.user)
	}
	if n, err := store.RemoveKeptLegacyAccounts(ctx, w.pool); err != nil || n != 0 {
		t.Fatalf("the janitor removed %d %v", n, err)
	}
	if _, err := w.c.SweepOrphanServices(ctx); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		w.recover(t, w.at(t, "0 seconds"))
	}
	w.kept(t, "after the passes")
	if list, err := w.c.KeptServices(ctx); err != nil || len(list) != 1 || !list[0].CanEnd {
		t.Fatalf("the list: %+v %v", list, err)
	}
}

// A kept account goes by the operator's command alone, in any mode, and not
// while a key it keeps has no active person.
func TestEndKeptService(t *testing.T) {
	w := newKeptWorld(t)
	ctx := context.Background()
	w.recover(t, w.at(t, "-1 hour"))
	w.reads(t, w.team, w.device, w.other.user)
	if err := w.c.EndKeptService(ctx, w.team, w.svc, "ana"); !errors.Is(err, store.ErrServiceStillNeeded) {
		t.Fatalf("with the deleted number's key alone: %v", err)
	}
	w.reads(t, w.team, w.deleted, w.other.user)
	if err := w.c.EndKeptService(ctx, w.team, w.svc, ""); err == nil {
		t.Fatal("ended by nobody")
	}
	w.kept(t, "after the refusals")
	if got := w.acts(t); len(got) != 0 {
		t.Fatalf("a refusal is recorded: %v", got)
	}
	if err := w.c.EndKeptService(ctx, w.team, w.other.user, "ana"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a person: %v", err)
	}
	w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
	if err := w.c.EndKeptService(ctx, w.team, w.svc, "ana"); err != nil {
		t.Fatal(err)
	}
	if role, _ := w.membership(t, w.team, w.svc); role != "" || len(w.sealed(t, w.team, "live", w.svc)) != 0 ||
		w.count(t, w.team, `SELECT count(*) FROM workspace_member_history WHERE user_id = $1`, w.svc) != 1 {
		t.Fatalf("the ended account: %q", role)
	}
	if list, err := w.c.KeptServices(ctx); err != nil || len(list) != 0 {
		t.Fatalf("the list: %+v %v", list, err)
	}
	if got := w.acts(t); !slices.Equal(got, []string{"service_end observe ana"}) {
		t.Fatalf("the acts: %v", got)
	}
	if err := w.c.EndKeptService(ctx, w.team, w.svc, "ana"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a second time: %v", err)
	}
}

// No act of the console takes a kept account's keys or changes it, though
// another person has a row for each: their row proves nothing.
func TestKeptServiceStaysThroughTheConsole(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		mode string
		act  func(w *keptWorld, u *store.Users) error
	}{
		"a removal": {"enforce", func(w *keptWorld, u *store.Users) error { return u.RemoveMember(ctx, w.team, w.p.user, w.svc) }},
		"a disable": {"enforce", func(w *keptWorld, u *store.Users) error {
			return u.UpdateMember(ctx, w.team, w.p.user, w.svc, store.RoleService, "disabled")
		}},
		"a removal that may strand": {"observe", func(w *keptWorld, u *store.Users) error {
			return u.RemoveMemberStrandDeleted(ctx, w.team, w.p.user, w.svc)
		}},
		"a disable that may strand": {"observe", func(w *keptWorld, u *store.Users) error {
			return u.UpdateMemberStrandDeleted(ctx, w.team, w.p.user, w.svc, store.RoleService, "disabled")
		}},
		"a revoked grant": {"enforce", func(w *keptWorld, _ *store.Users) error {
			_, err := store.NewKeys(w.pool).RevokeGrantEnded(ctx, w.team, w.p.user, w.device, w.svc)
			return err
		}},
		"Read taken": {"enforce", func(w *keptWorld, u *store.Users) error {
			return u.SetDevicePermission(ctx, w.team, w.p.user, store.DevicePermission{UserID: w.svc, DeviceID: w.device})
		}},
		"Send given": {"enforce", func(w *keptWorld, u *store.Users) error {
			return u.SetDevicePermission(ctx, w.team, w.p.user, store.DevicePermission{UserID: w.svc, DeviceID: w.device, Read: true, Send: true})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newKeptWorld(t)
			w.recover(t, w.at(t, "-1 hour"))
			for _, d := range []uuid.UUID{w.device, w.deleted} {
				w.reads(t, w.team, d, w.other.user)
			}
			w.exec(t, `UPDATE contract_state SET mode = $1`, c.mode)
			if err := c.act(w, store.NewUsers(w.pool)); !errors.Is(err, store.ErrServiceKept) {
				t.Errorf("the act: %v", err)
			}
			w.kept(t, "after it")
			if n := w.count(t, w.team, `SELECT count(*) FROM device_permissions WHERE user_id = $1 AND can_read AND NOT can_send`, w.svc); n != 2 {
				t.Fatalf("Read alone on %d numbers, want 2", n)
			}
		})
	}
}

// A kept account opens nothing for anybody, so it is no backup for the last
// person with a number's key: the console refuses to take that key as if
// the account were not there, and takes it once another person has one.
func TestKeptServiceIsNoBackupInTheConsole(t *testing.T) {
	ctx := context.Background()
	w := newKeptWorld(t)
	w.recover(t, w.at(t, "-1 hour"))
	users, keys := store.NewUsers(w.pool), store.NewKeys(w.pool)
	w.reads(t, w.team, w.device, w.other.user)
	// Where the console still changes people.
	w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
	revoke := func() error {
		_, err := keys.RevokeGrantEnded(ctx, w.team, w.p.user, w.device, w.other.user)
		return err
	}
	acts := map[string]func() error{
		"a revoked grant": revoke,
		"Read taken": func() error {
			return users.SetDevicePermission(ctx, w.team, w.p.user, store.DevicePermission{UserID: w.other.user, DeviceID: w.device, Send: true})
		},
		"a removal": func() error { return users.RemoveMember(ctx, w.team, w.p.user, w.other.user) },
		"a disable": func() error { return users.UpdateMember(ctx, w.team, w.p.user, w.other.user, "admin", "disabled") },
	}
	holds := func(want int) {
		t.Helper()
		if n := w.count(t, w.team, `SELECT count(*) FROM device_key_grants WHERE user_id = $1`, w.other.user); n != want {
			t.Fatalf("the person has %d keys, want %d", n, want)
		}
	}
	for name, act := range acts {
		if err := act(); !errors.Is(err, store.ErrLastDeviceReader) {
			t.Errorf("%s: %v", name, err)
		}
	}
	holds(1)
	// The deleted number's last person: the refusal and the member list say so.
	w.in(t, w.team, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM device_key_grants WHERE user_id = $1`, w.other.user)
		return err
	})
	w.reads(t, w.team, w.deleted, w.other.user)
	for _, name := range []string{"a removal", "a disable"} {
		var refused *store.ErrLastReaderOfDeleted
		if err := acts[name](); !errors.As(err, &refused) || len(refused.Numbers) != 1 || refused.Numbers[0].DeviceID != w.deleted {
			t.Errorf("%s of the deleted number's last person: %v", name, err)
		}
	}
	members, err := users.Members(ctx, w.team, w.p.user)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range members {
		if m.ID == w.other.user && (len(m.LastKeyHolderOfDeleted) != 1 || m.LastKeyHolderOfDeleted[0].DeviceID != w.deleted) {
			t.Errorf("the member list: %+v", m.LastKeyHolderOfDeleted)
		}
	}
	holds(1)
	// With another person, nothing is refused. The snapshot counts the
	// account all the while.
	w.reads(t, w.team, w.device, w.other.user)
	w.reads(t, w.team, w.device, w.p.user)
	if err := revoke(); err != nil {
		t.Fatalf("with another person: %v", err)
	}
	holds(1)
	snap, err := w.c.Snapshot(ctx, w.team)
	if err != nil || len(snap.Items) != 2 || snap.Items[0].OtherBackups != 1 || snap.Items[1].OtherBackups != 1 {
		t.Fatalf("the snapshot: %+v %v", snap.Items, err)
	}
	w.kept(t, "at the end")
}

// A removal by the console leaves the person's saved AI keys. A recovery
// while they are out ends those it names when they come back, in the
// document of the recovery or in a later one.
func TestApplyRecoveryReachesATeamTheyLeft(t *testing.T) {
	for _, together := range []bool{true, false} {
		t.Run(fmt.Sprintf("together %v", together), func(t *testing.T) {
			ctx := context.Background()
			w := newApplyWorld(t)
			owner, p := w.person(t), w.person(t)
			team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "admin", ""})
			w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
			w.keychain(t, team, p.user, w.at(t, "-3 hours"))
			fresh := w.keychain(t, team, p.user, w.at(t, "-30 minutes"))
			w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
			if err := store.NewUsers(w.pool).RemoveMember(ctx, team, owner.user, p.user); err != nil {
				t.Fatal(err)
			}
			w.exec(t, `UPDATE contract_state SET mode = 'enforce'`)
			at := w.at(t, "-1 hour")
			if !together {
				w.put(t, p, docSpec{creds: &at})
				w.apply(t, p)
			}
			w.put(t, p, docSpec{creds: &at, teams: []docTeam{{id: team, role: "member"}}})
			plan, err := w.c.PlanForTest(ctx, p.sub)
			if err != nil {
				t.Fatal(err)
			}
			r := w.apply(t, p)
			if !slices.Equal(plan.Actions, r.Actions) || !has(r, store.ApplyMemberAdded) {
				t.Fatalf("the plan\n%+v\nthe run\n%+v", plan.Actions, r.Actions)
			}
			items, err := store.NewAI(w.pool).Keychain(ctx, team, p.user)
			if err != nil || len(items) != 1 || items[0].ID != fresh {
				t.Fatalf("the saved AI keys: %+v %v", items, err)
			}
			if a := action(t, r, store.ApplyCredentialsStopped); a.Lost != (store.LossCounts{Keychain: 1}) {
				t.Fatalf("the apply: %+v", a)
			}
			if n := w.notices(t, p); len(n) != 1 || n[0].Counts != (store.RecoveryCounts{AIProviderKeys: 1}) {
				t.Fatalf("the notice: %+v", n)
			}
			if r := w.apply(t, p); len(r.Actions) != 0 {
				t.Fatalf("a second pass: %v", kinds(r))
			}
		})
	}
}

// One unseen notice per person: a second recovery adds its counts and raises
// the version, one with nothing to end says nothing, and after it is seen
// the next is a new one. Its id is none of the numbers' notices'.
func TestRecoveryNoticeFolds(t *testing.T) {
	w := newApplyWorld(t)
	p := w.person(t)
	team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
	recover := func(offset string) time.Time {
		t.Helper()
		at := w.at(t, offset)
		w.put(t, p, docSpec{creds: &at, teams: []docTeam{{id: team, role: "owner"}}})
		w.apply(t, p)
		return at
	}
	recover("-3 hours")
	if n := w.notices(t, p); len(n) != 0 {
		t.Fatalf("a recovery that ended nothing: %+v", n)
	}
	w.key(t, team, p.user, uuid.Nil, w.at(t, "-150 minutes"))
	recover("-2 hours")
	w.key(t, team, p.user, uuid.Nil, w.at(t, "-90 minutes"))
	w.connection(t, team, p.user, w.at(t, "-90 minutes"))
	second := recover("-1 hour")
	n := w.notices(t, p)
	if len(n) != 1 || n[0].Counts != (store.RecoveryCounts{APIKeys: 2, Assistants: 1}) || n[0].Version != 2 || !n[0].At.Equal(second) {
		t.Fatalf("two recoveries: %+v", n)
	}
	recover("-50 minutes")
	if again := w.notices(t, p); !slices.Equal(again, n) {
		t.Fatalf("a recovery that ended nothing: %+v", again)
	}
	w.exec(t, `UPDATE contract_person_notices SET seen_at = clock_timestamp()`)
	w.key(t, team, p.user, uuid.Nil, w.at(t, "-45 minutes"))
	recover("-40 minutes")
	if n = w.notices(t, p); len(n) != 2 || n[1].Counts != (store.RecoveryCounts{APIKeys: 1}) || n[1].Version != 1 {
		t.Fatalf("after it was seen: %+v", n)
	}
	device := w.number(t, team)
	var id int64
	w.in(t, team, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `INSERT INTO device_notices (tenant_id, device_id, user_id, kind, label, hint, raised_by_kind, until)
			VALUES ($1, $2, $3, 'number_stranded', 'Loja', '…1234', 'app', clock_timestamp() + interval '1 day') RETURNING id`, team, device, p.user).Scan(&id)
	})
	if id <= n[1].ID {
		t.Fatalf("a number's notice took id %d after %d", id, n[1].ID)
	}
	// The wire's names, for the code the platform reads.
	var names []string
	var raw []byte
	if err := w.pool.QueryRow(context.Background(), `SELECT counts FROM contract_person_notices WHERE id = $1`, n[1].ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int64{}
	if err := json.Unmarshal(raw, &counts); err != nil {
		t.Fatal(err)
	}
	for name := range counts {
		names = append(names, name)
	}
	slices.Sort(names)
	if want := []string{"ai_connections", "ai_provider_keys", "api_keys", "assistants", "invitations", "service_accounts", "service_accounts_kept", "sessions"}; !slices.Equal(names, want) {
		t.Fatalf("the counts: %v", names)
	}
}

// A recovery applied with a suspension, or with a disable lifted since,
// says what the two ended of it together, once, and the notice waits for
// the account.
func TestRecoveryNoticeOfADisabledAccount(t *testing.T) {
	for _, status := range []string{"disabled", "active"} {
		w := newApplyWorld(t)
		p := w.person(t)
		before, at := w.at(t, "-2 hours"), w.at(t, "-1 hour")
		w.session(t, p.user, p.personal, before, uuid.Nil)
		w.key(t, p.personal, p.user, uuid.Nil, before)
		w.connection(t, p.personal, p.user, before)
		w.aiConnection(t, p.personal, p.user, w.keychain(t, p.personal, p.user, before), before)
		w.invite(t, p.personal, p.user, before)
		// Not the recovery's: only a suspension ends it.
		w.key(t, w.team(t, "Piloto", applyMember{p.user, "owner", ""}), p.user, uuid.Nil, w.at(t, "0 seconds"))
		w.put(t, p, docSpec{status: status, disabled: &at, creds: &at, sessions: &at})
		w.apply(t, p)
		want := store.RecoveryCounts{Sessions: 1, APIKeys: 1, Assistants: 1, AIConnections: 1, AIProviderKeys: 1, Invitations: 1}
		if n := w.notices(t, p); len(n) != 1 || n[0].Counts != want {
			t.Fatalf("%s: the notice: %+v", status, n)
		}
		w.put(t, p, docSpec{disabled: &at, creds: &at, sessions: &at})
		w.apply(t, p)
		if n := w.notices(t, p); len(n) != 1 || n[0].Version != 1 || n[0].Seen {
			t.Fatalf("%s, then active: the notice: %+v", status, n)
		}
	}
}

// With the switch off, as it starts, the notice is stored and not sent: the
// person's document is the same with it and without it. On, it carries what
// the recoveries stored, two not seen yet as one.
func TestRecoveryNoticeIsNotSent(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	document := func() store.ContractPerson {
		t.Helper()
		d, ok, err := w.c.PersonOf(ctx, p.sub)
		if err != nil || !ok {
			t.Fatal(err)
		}
		return d
	}
	w.put(t, p, docSpec{})
	w.apply(t, p)
	before := document()
	w.key(t, p.personal, p.user, uuid.Nil, w.at(t, "-2 hours"))
	at := w.at(t, "-1 hour")
	w.put(t, p, docSpec{creds: &at})
	w.apply(t, p)
	if n := w.notices(t, p); len(n) != 1 {
		t.Fatalf("the notice: %+v", n)
	}
	if after := document(); len(after.Notices) != len(before.Notices) || len(after.Notices) != 0 {
		t.Fatalf("the person's document: %+v", after)
	}
	if change, err := w.c.SetRecoveryNotice(ctx, store.RecoveryNoticeOn); err != nil || change.Due != 1 {
		t.Fatalf("on: %+v %v", change, err)
	}
	var first store.RecoveryCounts
	for version := int64(1); version <= 2; version++ {
		if version == 2 {
			w.key(t, p.personal, p.user, uuid.Nil, w.at(t, "-40 minutes"))
			at = w.at(t, "-30 minutes")
			w.put(t, p, docSpec{creds: &at})
			w.apply(t, p)
		}
		after := document()
		if len(after.Notices) != 1 || after.Notices[0].Recovery == nil {
			t.Fatalf("on, recovery %d: %+v", version, after.Notices)
		}
		stored, n := w.notices(t, p)[0], after.Notices[0]
		if r := n.Recovery; n.ID != stored.ID || r.Counts != stored.Counts || !r.RecoveredAt.Equal(at) || r.Version != version {
			t.Fatalf("on, recovery %d: %+v %+v, stored %+v", version, n, r, stored)
		}
		if version == 1 {
			first = n.Recovery.Counts
		} else if n.Recovery.Counts.APIKeys != first.APIKeys+1 {
			t.Fatalf("folded: %+v, first %+v", n.Recovery.Counts, first)
		}
	}
}

// A notice goes 30 days after it was seen; one not seen stays.
func TestRetainPersonNotices(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	left := map[string]bool{"-31 days": false, "-29 days": true, "": true}
	people := map[string]applyPerson{}
	for seen := range left {
		people[seen] = w.person(t)
		w.exec(t, `INSERT INTO contract_person_notices (user_id, kind, at, counts, raised_at, seen_at)
			VALUES ($1, 'credentials_revoked', clock_timestamp(), '{}', clock_timestamp() - interval '1 year', clock_timestamp() + nullif($2, '')::interval)`,
			people[seen].user, seen)
	}
	if _, _, err := store.Housekeeping(ctx, w.pool, time.Hour); err != nil {
		t.Fatal(err)
	}
	for seen, stays := range left {
		if got := len(w.notices(t, people[seen])) == 1; got != stays {
			t.Errorf("seen %q: kept %v", seen, got)
		}
	}
}

// A closed account is suspended, leaves every team, a local one no document
// names too, and its closing is recorded once, for no confirmation yet. The
// personal workspace, its number, the person's keys there and the person
// stay.
func TestApplyClosedAccountCutsTeamsAndStops(t *testing.T) {
	w := newApplyWorld(t)
	owner, p := w.person(t), w.person(t)
	team := w.team(t, "Vendas", applyMember{owner.user, "owner", ""}, applyMember{p.user, "member", ""})
	local := w.team(t, "Piloto", applyMember{owner.user, "owner", ""}, applyMember{p.user, "admin", ""})
	w.put(t, owner, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	device := w.number(t, p.personal)
	w.reads(t, p.personal, device, p.user)
	s := w.session(t, p.user, p.personal, w.at(t, "-1 hour"), uuid.Nil)
	at := w.at(t, "0 seconds")
	w.put(t, p, docSpec{status: "closed", disabled: &at})
	r := w.apply(t, p)
	if r.Counts.Lost != 2 || !has(r, store.ApplyAccountSuspended) || !has(r, store.ApplyClosingSeen) || r.Held != "" {
		t.Fatalf("the apply: %v held %q", kinds(r), r.Held)
	}
	for _, id := range []uuid.UUID{team, local} {
		if role, _ := w.membership(t, id, p.user); role != "" {
			t.Fatalf("still in %s as %s", id, role)
		}
	}
	if status, by := w.account(t, p); status != "disabled" || by != "contract" || !w.revoked(t, "sessions", s) {
		t.Fatalf("the account: %s by %q", status, by)
	}
	if role, _ := w.membership(t, p.personal, p.user); role != "owner" || len(w.sealed(t, p.personal, "live", p.user)) != 2 {
		t.Fatalf("the personal workspace: %q", role)
	}
	if paused, _, _ := w.pauseOf(t, p.personal, device); paused {
		t.Fatal("the personal number stopped")
	}
	var bare bool
	if err := w.pool.QueryRow(context.Background(), `SELECT user_id = $2 AND personal_workspace = $3 AND confirmed_at IS NULL AND purge_due_at IS NULL
		FROM contract_closings WHERE sub = $1`, p.sub, p.user, p.personal).Scan(&bare); err != nil || !bare {
		t.Fatalf("the closing: %v %v", bare, err)
	}
	sum := stable(w.checksum(t))
	w.exec(t, `UPDATE contract_accounts SET applied_version = NULL`)
	if r := w.apply(t, p); len(r.Actions) != 0 || stable(w.checksum(t)) != sum {
		t.Fatalf("a second pass: %v", kinds(r))
	}
	if subs, _, err := w.c.PendingApply(context.Background(), 10); err != nil || slices.Contains(subs, p.sub) {
		t.Fatalf("the closed account waits for ever: %v %v", subs, err)
	}
}

// An active or a disabled document ends any closing, a confirmed one too.
func TestApplyActiveEndsAnyClosing(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	at := w.at(t, "0 seconds")
	for _, confirmed := range []bool{false, true} {
		for _, status := range []string{"active", "disabled"} {
			p := w.person(t)
			w.put(t, p, docSpec{status: "closed", disabled: &at})
			w.apply(t, p)
			if confirmed {
				w.confirms(t, p)
			}
			w.put(t, p, docSpec{status: status, disabled: &at})
			w.apply(t, p)
			var n int
			if err := w.pool.QueryRow(ctx, `SELECT count(*) FROM contract_closings WHERE sub = $1`, p.sub).Scan(&n); err != nil || n != 0 {
				t.Fatalf("confirmed %v, then %s: %d closings %v", confirmed, status, n, err)
			}
			want := map[string]string{"active": "active", "disabled": "disabled"}[status]
			if got, _ := w.account(t, p); got != want {
				t.Fatalf("then %s: the account is %s", status, got)
			}
		}
	}
}

// A plan of a recovery, a suspension or a closing, with a team lost and a
// demotion beside it, says what the run then does, count by count, and
// writes nothing.
func TestApplyAccountPlanIsTheRun(t *testing.T) {
	for _, c := range []struct {
		name string
		spec func(at *time.Time) docSpec
	}{
		{"a recovery", func(at *time.Time) docSpec { return docSpec{creds: at, sessions: at} }},
		{"a disable lifted and a recovery", func(at *time.Time) docSpec { return docSpec{disabled: at, creds: at, sessions: at} }},
		{"a suspension and a recovery", func(at *time.Time) docSpec { return docSpec{status: "disabled", disabled: at, creds: at, sessions: at} }},
		{"a closing", func(at *time.Time) docSpec { return docSpec{status: "closed", disabled: at, sessions: at} }},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newApplyWorld(t)
			ctx := context.Background()
			owner, p := w.person(t), w.person(t)
			lost := w.team(t, "Piloto", applyMember{owner.user, "owner", ""}, applyMember{p.user, "admin", ""})
			demoted := w.team(t, "Suporte", applyMember{owner.user, "owner", ""}, applyMember{p.user, "admin", ""})
			w.put(t, owner, docSpec{teams: []docTeam{{id: lost, role: "owner"}, {id: demoted, role: "owner"}}})
			before, at, now := w.at(t, "-2 hours"), w.at(t, "-1 hour"), w.at(t, "0 seconds")
			for _, ws := range []uuid.UUID{p.personal, lost, demoted} {
				w.session(t, p.user, ws, before, uuid.Nil)
				w.session(t, p.user, ws, w.at(t, "-1 minute"), uuid.Nil)
				w.key(t, ws, p.user, uuid.Nil, before)
				w.key(t, ws, p.user, uuid.Nil, now)
				w.connection(t, ws, p.user, before)
				w.invite(t, ws, p.user, before)
				w.keychain(t, ws, p.user, before)
				// The service's number is the person's too: with them out it
				// has nobody else, and is kept.
				svc, device := w.service(t, ws, p.user, before), w.number(t, ws)
				w.key(t, ws, p.user, svc, before)
				w.key(t, ws, owner.user, svc, before)
				w.reads(t, ws, device, svc)
				w.reads(t, ws, device, p.user)
			}
			spec := c.spec(&at)
			if spec.status != "closed" {
				spec.teams = []docTeam{{id: demoted, role: "member"}}
			}
			w.put(t, p, spec)
			sum := w.checksum(t)
			plan, err := w.c.PlanForTest(ctx, p.sub)
			if err != nil {
				t.Fatal(err)
			}
			if w.checksum(t) != sum {
				t.Fatal("a plan wrote")
			}
			run, err := w.c.ApplyAccount(ctx, p.sub)
			if err != nil || run.Held != "" {
				t.Fatalf("the run: held %q %v", run.Held, err)
			}
			var did []store.ApplyAction
			for _, a := range run.Actions {
				a.Hold = uuid.Nil
				if a.Kind != store.ApplyHoldOpened {
					did = append(did, a)
				}
			}
			if !slices.Equal(plan.Actions, did) || len(did) < 3 {
				t.Fatalf("the plan\n%+v\nthe run\n%+v", plan.Actions, did)
			}
			if plan.Counts != run.Counts {
				t.Fatalf("the plan's counts\n%+v\nthe run's\n%+v", plan.Counts, run.Counts)
			}
			if run.Counts.Connections != 3 || run.Counts.Sessions == 0 || run.Counts.Keys == 0 {
				t.Fatalf("the counts: %+v", run.Counts)
			}
		})
	}
}

// An operator lifts a suspension, whoever made it, and at enforce not one
// the document still asks for. What ended stays ended, and the next pass
// leaves a lifted account alone.
func TestLiftSuspension(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p, q := w.person(t), w.person(t)
	at := w.at(t, "-1 minute")
	k := w.key(t, p.personal, p.user, uuid.Nil, at)
	if err := w.c.LiftSuspension(ctx, p.sub, "ana"); !errors.Is(err, store.ErrNotSuspended) {
		t.Fatalf("an active account: %v", err)
	}
	if err := w.c.LiftSuspension(ctx, uuid.New(), "ana"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("nobody: %v", err)
	}
	for status, want := range map[string]error{"disabled": store.ErrStillSuspended, "closed": store.ErrClosingOpen} {
		w.put(t, p, docSpec{status: status, disabled: &at})
		w.apply(t, p)
		if err := w.c.LiftSuspension(ctx, p.sub, "ana"); !errors.Is(err, want) {
			t.Fatalf("a %s document: %v", status, err)
		}
	}
	if got := w.acts(t); len(got) != 0 {
		t.Fatalf("a refusal is recorded: %v", got)
	}
	// The platform restored to before the disable: the operator may.
	w.put(t, p, docSpec{})
	if r := w.apply(t, p); r.Held != store.HeldEnableUnproven {
		t.Fatalf("held %q", r.Held)
	}
	if err := w.c.LiftSuspension(ctx, p.sub, "ana"); err != nil {
		t.Fatal(err)
	}
	if r := w.apply(t, p); len(r.Actions) != 0 || r.Held != "" {
		t.Fatalf("the pass after the lift: %v held %q", kinds(r), r.Held)
	}
	if status, _ := w.account(t, p); status != "active" || !w.revoked(t, "api_keys", k) {
		t.Fatalf("after the lift: %s, the key ended %v", status, w.revoked(t, "api_keys", k))
	}
	// An operator's own, and below enforce the document's.
	w.disable(t, q)
	if err := w.c.LiftSuspension(ctx, q.sub, "ana"); err != nil {
		t.Fatal(err)
	}
	w.put(t, q, docSpec{status: "disabled", disabled: &at})
	w.apply(t, q)
	w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
	if err := w.c.LiftSuspension(ctx, q.sub, "ana"); err != nil {
		t.Fatal(err)
	}
	if status, _ := w.account(t, q); status != "active" {
		t.Fatalf("lifted at observe: %s", status)
	}
	if got := w.acts(t); !slices.Equal(got, []string{"account_lift enforce ana", "account_lift enforce ana", "account_lift observe ana"}) {
		t.Fatalf("the acts: %v", got)
	}
}

// An adopted suspension is the operator's: no document lifts it.
func TestAdoptSuspension(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p, q := w.person(t), w.person(t)
	at := w.at(t, "-1 minute")
	w.put(t, p, docSpec{status: "disabled", disabled: &at})
	w.apply(t, p)
	w.disable(t, q)
	if err := w.c.AdoptSuspension(ctx, q.sub, "ana"); !errors.Is(err, store.ErrNotByDocument) {
		t.Fatalf("an operator's: %v", err)
	}
	if err := w.c.AdoptSuspension(ctx, p.sub, "ana"); err != nil {
		t.Fatal(err)
	}
	if status, by := w.account(t, p); status != "disabled" || by != "operator" {
		t.Fatalf("adopted: %s by %q", status, by)
	}
	w.put(t, p, docSpec{disabled: &at})
	if r := w.apply(t, p); !r.OperatorDisable || r.Changed() {
		t.Fatalf("the document's enable: %v", kinds(r))
	}
	if got := w.acts(t); !slices.Equal(got, []string{"account_adopt enforce ana"}) {
		t.Fatalf("the acts: %v", got)
	}
}

// The same of a team the platform closed.
func TestLiftAndAdoptTeamSuspension(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	lifted, adopted := w.team(t, "Vendas", applyMember{p.user, "owner", ""}), w.team(t, "Suporte", applyMember{p.user, "owner", ""})
	say := func(status string, wversion int64) {
		t.Helper()
		w.put(t, p, docSpec{teams: []docTeam{{id: lifted, role: "owner", status: status, wversion: wversion},
			{id: adopted, role: "owner", status: status, wversion: wversion}}})
		w.apply(t, p)
	}
	status := func(id uuid.UUID) string { _, s := w.tenant(t, id); return s }
	for name, err := range map[string]error{
		"lift of an active team":  w.c.LiftTeamSuspension(ctx, lifted, "ana"),
		"adopt of an active team": w.c.AdoptTeamSuspension(ctx, lifted, "ana"),
	} {
		if !errors.Is(err, store.ErrNotSuspended) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := w.c.LiftTeamSuspension(ctx, p.personal, "ana"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a personal workspace: %v", err)
	}
	say("closed", 2)
	if err := w.c.LiftTeamSuspension(ctx, lifted, "ana"); !errors.Is(err, store.ErrStillSuspended) {
		t.Fatalf("a closed team at enforce: %v", err)
	}
	if err := w.c.AdoptTeamSuspension(ctx, adopted, "ana"); err != nil {
		t.Fatal(err)
	}
	if err := w.c.AdoptTeamSuspension(ctx, adopted, "ana"); !errors.Is(err, store.ErrNotByDocument) {
		t.Fatalf("a second adoption: %v", err)
	}
	w.exec(t, `UPDATE contract_state SET mode = 'observe'`)
	if err := w.c.LiftTeamSuspension(ctx, lifted, "ana"); err != nil || status(lifted) != "active" {
		t.Fatalf("a lift at observe: %v, %s", err, status(lifted))
	}
	w.exec(t, `UPDATE contract_state SET mode = 'enforce'`)
	say("open", 3)
	if status(adopted) != "suspended" || status(lifted) != "active" {
		t.Fatalf("after the reopening: adopted %s, lifted %s", status(adopted), status(lifted))
	}
	if err := w.c.LiftTeamSuspension(ctx, adopted, "ana"); err != nil || status(adopted) != "active" {
		t.Fatalf("a lift of the operator's: %v, %s", err, status(adopted))
	}
	if got := w.acts(t); !slices.Equal(got, []string{"team_adopt enforce ana", "team_lift observe ana", "team_lift enforce ana"}) {
		t.Fatalf("the acts: %v", got)
	}
}

// The sweep stops what still works for a service account with no
// membership, in each workspace by itself, and never touches a person or an
// account nothing shows to be a service.
func TestSweepOrphanServices(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p, gone := w.person(t), w.person(t)
	at := w.at(t, "-1 hour")
	type orphan struct{ team, device, svc, key uuid.UUID }
	var orphans []orphan
	for _, name := range []string{"Vendas", "Suporte"} {
		o := orphan{team: w.team(t, name, applyMember{p.user, "owner", ""})}
		o.device = w.number(t, o.team)
		o.svc = w.service(t, o.team, p.user, at)
		o.key = w.key(t, o.team, p.user, o.svc, at)
		w.reads(t, o.team, o.device, o.svc)
		w.reads(t, o.team, o.device, p.user)
		w.keychain(t, o.team, o.svc, at)
		orphans = append(orphans, o)
	}
	first := orphans[0]
	stranger := w.service(t, first.team, p.user, at)
	w.exec(t, `DELETE FROM invites WHERE claimed_by = $1`, stranger)
	standing := w.service(t, first.team, p.user, at)
	standingKey := w.key(t, first.team, p.user, standing, at)
	w.join(t, first.team, applyMember{gone.user, "member", ""})
	theirs := w.key(t, first.team, gone.user, gone.user, at)
	// A platform token's identity is no member anywhere, and its key is its
	// token's: an old key made to act as it is not enough to call it one.
	identity := uuid.New()
	w.in(t, first.team, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO users (id, tenant_id, email, public_key, role, token_identity)
			VALUES ($1, $2, $3, sha256('identity'), 'service', true)`, identity, first.team, identity.String()+"@token.test")
		return err
	})
	w.key(t, first.team, p.user, identity, at)
	w.grant(t, first.team, first.device, identity, 1)
	for _, u := range []uuid.UUID{stranger, standing, gone.user} {
		w.reads(t, first.team, first.device, u)
	}
	for _, o := range orphans {
		w.in(t, o.team, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DELETE FROM workspace_memberships WHERE tenant_id = $1 AND user_id = ANY ($2)`, o.team,
				[]uuid.UUID{o.svc, stranger, gone.user})
			return err
		})
	}
	// The other workspace's row is held: this one does not wait for it.
	_, release := w.lockRow(t, "tenants", "id", orphans[1].team)
	r, err := w.c.SweepOrphanServices(ctx)
	if err != nil || r.Held != store.HeldWorkspaceBusy || r.Counts.OrphanKeys != 1 || heldParts(r)[store.HeldWorkspaceBusy] != orphans[1].team {
		t.Fatalf("with a busy workspace: %+v %v", r, err)
	}
	if a := action(t, r, store.ApplyOrphanKeysRevoked); a.Workspace != first.team || a.Lost != (store.LossCounts{Keys: 1, Grants: 1, Keychain: 1}) {
		t.Fatalf("the action: %+v", a)
	}
	w.ended(t, "one swept", "api_keys", map[uuid.UUID]bool{first.key: true, orphans[1].key: false, standingKey: false, theirs: false})
	if got := w.reason(t, "api_keys", first.key); got != store.RevokeReasonOrphanService {
		t.Fatalf("the reason: %q", got)
	}
	release()
	if r, err = w.c.SweepOrphanServices(ctx); err != nil || r.Held != "" || len(r.Actions) != 1 {
		t.Fatalf("the next sweep: %+v %v", r, err)
	}
	for _, o := range orphans {
		if n := w.count(t, o.team, `SELECT (SELECT count(*) FROM device_key_grants WHERE user_id = $1)
			+ (SELECT count(*) FROM ai_keychain WHERE user_id = $1 AND deleted_at IS NULL)`, o.svc); n != 0 || !w.revoked(t, "api_keys", o.key) {
			t.Fatalf("an orphan keeps %d keys", n)
		}
	}
	for name, u := range map[string]uuid.UUID{"an unknown account": stranger, "a standing service": standing, "a person who left": gone.user, "a person": p.user,
		"a platform token's identity": identity} {
		if n := w.count(t, first.team, `SELECT count(*) FROM device_key_grants WHERE user_id = $1`, u); n != 1 {
			t.Errorf("%s lost its key", name)
		}
	}
	if r, err = w.c.SweepOrphanServices(ctx); err != nil || len(r.Actions) != 0 {
		t.Fatalf("a third sweep: %+v %v", r, err)
	}
}

// An orphan's API key goes at once, but not its envelope of a number no
// person reads, a deleted one too: destroying a number's last key is never
// the sweep's. It says so each time, until a person has the key.
func TestSweepKeepsAnOrphansLastKeys(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	at := w.at(t, "-1 hour")
	team := w.team(t, "Vendas", applyMember{p.user, "owner", ""})
	shared, alone, deleted := w.number(t, team), w.number(t, team), w.number(t, team)
	svc := w.service(t, team, p.user, at)
	k := w.key(t, team, p.user, svc, at)
	for _, d := range []uuid.UUID{shared, alone, deleted} {
		w.reads(t, team, d, svc)
	}
	w.reads(t, team, shared, p.user)
	w.deleteNumber(t, team, deleted)
	w.in(t, team, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, team, svc)
		return err
	})
	left := func() int { return w.count(t, team, `SELECT count(*) FROM device_key_grants WHERE user_id = $1`, svc) }
	r, err := w.c.SweepOrphanServices(ctx)
	if err != nil || !w.revoked(t, "api_keys", k) || left() != 2 {
		t.Fatalf("the sweep: %+v %v, %d envelopes left", r.Actions, err, left())
	}
	if a := action(t, r, store.ApplyOrphanKeysRevoked); a.Lost != (store.LossCounts{Keys: 1, Grants: 1}) {
		t.Fatalf("the sweep: %+v", a)
	}
	kept := store.ApplyAction{Kind: store.ApplyHeld, Workspace: team, User: svc, Reason: store.HeldOrphanLastKey, Count: 2}
	if a := action(t, r, store.ApplyHeld); a != kept {
		t.Fatalf("what stays: %+v", a)
	}
	// Nothing to write: the workspace's row is not even asked for.
	_, release := w.lockRow(t, "tenants", "id", team)
	if r, err = w.c.SweepOrphanServices(ctx); err != nil || !slices.Equal(r.Actions, []store.ApplyAction{kept}) || r.Held != "" || r.Changed() {
		t.Fatalf("the next sweep: %+v %v", r, err)
	}
	release()
	w.reads(t, team, alone, p.user)
	w.reads(t, team, deleted, p.user)
	if r, err = w.c.SweepOrphanServices(ctx); err != nil || len(r.Actions) != 1 || action(t, r, store.ApplyOrphanKeysRevoked).Lost.Grants != 2 || left() != 0 {
		t.Fatalf("with a person: %+v %v, %d envelopes left", r, err, left())
	}
}

// One workspace the sweep fails in does not keep it from the others: what
// they did is returned with the failure, and the next sweep ends the rest.
func TestSweepGoesOnAfterAFailure(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	p := w.person(t)
	at := w.at(t, "-1 hour")
	keys := map[uuid.UUID]uuid.UUID{}
	var teams []uuid.UUID
	for _, name := range []string{"Vendas", "Suporte"} {
		team := w.team(t, name, applyMember{p.user, "owner", ""})
		svc := w.service(t, team, p.user, at)
		keys[team] = w.key(t, team, p.user, svc, at)
		w.in(t, team, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DELETE FROM workspace_memberships WHERE tenant_id = $1 AND user_id = $2`, team, svc)
			return err
		})
		teams = append(teams, team)
	}
	// The sweep goes by id: the first fails.
	slices.SortFunc(teams, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	w.exec(t, `CREATE FUNCTION sweep_boom() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'boom'; END $$`)
	w.exec(t, `CREATE TRIGGER sweep_boom BEFORE UPDATE ON api_keys FOR EACH ROW WHEN (NEW.tenant_id = '`+teams[0].String()+`') EXECUTE FUNCTION sweep_boom()`)
	r, err := w.c.SweepOrphanServices(ctx)
	if err == nil || len(r.Actions) != 1 || action(t, r, store.ApplyOrphanKeysRevoked).Workspace != teams[1] {
		t.Fatalf("with a failure: %+v %v", r.Actions, err)
	}
	w.ended(t, "beside the failure", "api_keys", map[uuid.UUID]bool{keys[teams[0]]: false, keys[teams[1]]: true})
	w.exec(t, `DROP TRIGGER sweep_boom ON api_keys`)
	if r, err = w.c.SweepOrphanServices(ctx); err != nil || len(r.Actions) != 1 {
		t.Fatalf("the next sweep: %+v %v", r.Actions, err)
	}
	w.ended(t, "after it", "api_keys", map[uuid.UUID]bool{keys[teams[0]]: true, keys[teams[1]]: true})
}

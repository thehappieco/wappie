package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/membership"
	"whatserver2/internal/membership/membershiptest"
	"whatserver2/internal/store"
)

// contract mode enforce and its way back (DS62), run whole, as an operator
// runs them.

// contractVars are the settings that say how to reach the platform.
var contractVars = []string{"WS_CONTRACT_SOCKET", "WS_CONTRACT_ADDR", "WS_CONTRACT_SECRET_FILE", "WS_CONTRACT_SECRET_OTHER_FILE",
	"WS_CONTRACT_KMS_KEY_ARN", "WS_CONTRACT_KMS_REGION", "WS_CONTRACT_EXPECTED_MODE", "WS_CONTRACT_LOADED_FILE"}

// configured points the commands at w's database, with these of the
// contract's settings and no other.
func (w *opWorld) configured(t *testing.T, vars map[string]string) {
	t.Helper()
	commandEnv(t, w.pool, filepath.Join(t.TempDir(), "ledger"))
	for _, name := range contractVars {
		t.Setenv(name, vars[name])
	}
	if vars["WS_CONTRACT_LOADED_FILE"] == "" {
		// Never this machine's own, the default.
		t.Setenv("WS_CONTRACT_LOADED_FILE", filepath.Join(t.TempDir(), "none"))
	}
}

// commands runs whatserverd contract line by its own configuration, which
// must exit with want, and returns all it says.
func commands(t *testing.T, want int, line string, parts ...string) string {
	t.Helper()
	var out bytes.Buffer
	err := contractCommand(strings.Fields(line), &out)
	if err != nil {
		out.WriteString(err.Error() + "\n")
	}
	if got := exitStatus(err); got != want {
		t.Fatalf("contract %s: exit %d, want %d:\n%s", line, got, want, out.String())
	}
	for _, p := range parts {
		if !strings.Contains(out.String(), p) {
			t.Fatalf("contract %s does not say %q:\n%s", line, p, out.String())
		}
	}
	return out.String()
}

// published writes the loaded file of a server at pid that holds a secret.
func published(t *testing.T, pid int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "contract-secrets.loaded")
	l := membership.Loaded{PID: pid, LoadedAt: time.Now(), Current: "0123456789ab", Other: "none", Error: "none"}
	if err := os.WriteFile(path, []byte(l.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// platformWorld is an opWorld with a platform and a server that follows it.
type platformWorld struct {
	*opWorld
	fake    *membershiptest.Fake
	members *membership.Members
	logs    *membershiptest.Logs
	key     string
}

// newPlatformWorld is a contract never observed.
func newPlatformWorld(t *testing.T) *platformWorld {
	t.Helper()
	w := &platformWorld{opWorld: newOpWorld(t), logs: &membershiptest.Logs{}, key: "test-" + uuid.NewString()}
	execSQL(t, w.pool, `UPDATE contract_state SET mode = 'off', events_from = NULL, generation = NULL, generation_confirmed = false`)
	secret := membershiptest.Secret(t)
	w.fake = membershiptest.StartFake(t, secret)
	client := membership.NewClient(&http.Client{}, w.fake.URL, nil)
	if err := client.Use(secret, ""); err != nil {
		t.Fatal(err)
	}
	w.members = &membership.Members{Client: client, Contract: w.c, Log: w.logs.Logger(), ModeCache: -1, Pace: time.Millisecond}
	return w
}

// serve starts the contract's part of a server, and returns once it leads
// and has read the feed. stop ends it.
func (w *platformWorld) serve(t *testing.T) (stop func()) {
	t.Helper()
	led := len(w.logs.Lines("contract: leading"))
	l := &membership.Leader{Members: w.members, Pool: w.pool, Log: w.logs.Logger(), Key: w.key, Wait: 1,
		Retry: 300 * time.Millisecond, ModeCheck: 100 * time.Millisecond,
		BackoffMin: 20 * time.Millisecond, BackoffMax: 200 * time.Millisecond, RoundEvery: 200 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); l.Run(ctx) }()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	eventually(t, "the server to lead and finish its round", func() bool {
		s, err := w.c.State(context.Background())
		return err == nil && len(w.logs.Lines("contract: leading")) > led && s.FeedReadAt != nil && s.PublishedThrough != nil &&
			s.Generation != nil && s.RoundGeneration != nil && *s.RoundGeneration == *s.Generation
	})
	return stop
}

// known is a person the platform and Wappie both have.
func (w *platformWorld) known(t *testing.T) opPerson {
	t.Helper()
	p := opPerson{sub: uuid.New()}
	home, err := w.fake.AddAccount(p.sub.String())
	if err != nil {
		t.Fatal(err)
	}
	p.user = uuid.MustParse(home)
	p.key = w.account(t, p.user)
	execSQL(t, w.pool, `INSERT INTO platform_identities (sub, user_id, email, linked_from) VALUES ($1, $2, $3, 'legacy')`,
		p.sub, p.user, p.sub.String()[:8]+"@id.test")
	return p
}

// shared is a team of owner's that both have, with these others in it.
func (w *platformWorld) shared(t *testing.T, name string, owner opPerson, others map[opPerson]string) uuid.UUID {
	t.Helper()
	ws, err := w.fake.AddTeam(name, owner.sub.String())
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.MustParse(ws)
	execSQL(t, w.pool, `INSERT INTO tenants (id, name) VALUES ($1, $2)`, id, name)
	w.exec(t, id, `INSERT INTO workspace_memberships (tenant_id, user_id, role) VALUES ($1, $2, 'owner')`, id, owner.user)
	for p, role := range others {
		if err := w.fake.SetRole(ws, p.sub.String(), role); err != nil {
			t.Fatal(err)
		}
		w.exec(t, id, `INSERT INTO workspace_memberships (tenant_id, user_id, role) VALUES ($1, $2, $3)`, id, p.user, role)
	}
	return id
}

func (w *platformWorld) platform(t *testing.T, errs ...error) {
	t.Helper()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
}

// dryRun asks the platform about everyone, then runs a dry run that must
// have these lines and totals, and returns its digest.
func (w *platformWorld) dryRun(t *testing.T, totals string, lines ...string) string {
	t.Helper()
	people := w.count(t, uuid.Nil, `SELECT count(*) FROM platform_identities`)
	commands(t, 0, "ask -wait 20s", fmt.Sprintf("asked %d, answered %d\n", people, people))
	out := strings.Split(strings.TrimSpace(commands(t, 0, "apply -dry-run")), "\n")
	slices.Sort(lines)
	at := len(out) - 3
	if at < 0 || !slices.Equal(out[:at], lines) || out[at+1] != totals {
		t.Fatalf("the dry run says:\n%s\nwant:\n%s\n%s", strings.Join(out, "\n"), strings.Join(lines, "\n"), totals)
	}
	digest, ok := strings.CutPrefix(out[at+2], "digest ")
	if !ok {
		t.Fatalf("no digest in %q", out[at+2])
	}
	return digest
}

// fields are the k=v words of a line.
func fields(line string) map[string]string {
	out := map[string]string{}
	for _, word := range strings.Fields(line) {
		if k, v, ok := strings.Cut(word, "="); ok {
			out[k] = v
		}
	}
	return out
}

// passCounts are the counts a pass logs of what it changed.
var passCounts = []string{"added", "roles", "enabled", "lost", "held", "returned", "teams_created", "renamed", "closed", "reopened",
	"sessions", "keys", "connections", "keychain", "services_removed", "services_kept", "invites", "strands"}

// planned are the counts a pass must log to do a dry run's lines, and no
// more.
func planned(t *testing.T, lines []string) map[string]int {
	t.Helper()
	one := map[string]string{"team_created": "teams_created", "team_renamed": "renamed", "team_closed": "closed", "team_reopened": "reopened",
		"member_added": "added", "member_enabled": "enabled", "role_changed": "roles", "member_lost": "lost"}
	out := map[string]int{}
	for _, line := range lines {
		kind, _, _ := strings.Cut(line, " ")
		if kind == "person" {
			continue
		}
		if name := one[kind]; name != "" {
			out[name]++
		}
		f := fields(line)
		if held := f["held"]; held != "" && held != "none" {
			out["held"]++
		}
		for from, to := range map[string]string{"sessions": "sessions", "count": "sessions", "keys": "keys", "connections": "connections",
			"keychain": "keychain", "invites": "invites", "stranded": "strands"} {
			if f[from] == "" {
				continue
			}
			n, err := strconv.Atoi(f[from])
			if err != nil {
				t.Fatalf("%q: %v", line, err)
			}
			out[to] += n
		}
	}
	maps.DeleteFunc(out, func(_ string, n int) bool { return n == 0 })
	return out
}

// passed are the counts of everything the server logged that it applied,
// after the first skip such lines.
func (w *platformWorld) passed(t *testing.T, skip int) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, line := range w.logs.Lines("contract apply: applied")[skip:] {
		f := fields(line)
		for _, name := range passCounts {
			n, err := strconv.Atoi(f[name])
			if err != nil {
				t.Fatalf("no %s in %q", name, line)
			}
			out[name] += n
		}
	}
	maps.DeleteFunc(out, func(_ string, n int) bool { return n == 0 })
	return out
}

// passes waits for the server's pass after a switch, which must leave
// nothing for a next one and do the dry run's lines, no more and no less.
// It passes over the first skip lines logged.
func (w *platformWorld) passes(t *testing.T, skip int, lines []string) {
	t.Helper()
	eventually(t, "a pass that leaves nothing to do", func() bool {
		plan, err := w.c.PlanAll(context.Background())
		pending, perr := w.c.CountPendingApply(context.Background())
		_, actions, _, _ := plan.Counts()
		return err == nil && perr == nil && pending == 0 && actions == 0
	})
	// It logs what it did just after it is done.
	want := planned(t, lines)
	deadline := time.Now().Add(10 * time.Second)
	for got := w.passed(t, skip); !maps.Equal(got, want); got = w.passed(t, skip) {
		if time.Now().After(deadline) {
			t.Fatalf("the pass did %v, the dry run said %v:\n%s", got, want, w.logs)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestEnforceEndToEnd is enforce from the first observe to a second switch,
// by the commands alone, with a server that follows a platform: what the
// platform did wrongly is read in a dry run, done by the first pass and by
// nothing else, stopped by the way back with the server, its secret and the
// platform gone, and undone by hand; the second switch then ends nothing
// twice, and puts right what was changed here meanwhile.
func TestEnforceEndToEnd(t *testing.T) {
	w := newPlatformWorld(t)
	owner, reader, admin, off := w.known(t), w.known(t), w.known(t), w.known(t)
	team := w.shared(t, "Vendas", owner, map[opPerson]string{reader: "member", admin: "admin", off: "member"})
	other := w.shared(t, "Suporte", owner, nil)
	alone, both, others := w.number(t, team, reader), w.number(t, team, owner, off), w.number(t, other, owner)
	for _, p := range []opPerson{reader, admin, off} {
		w.session(t, team, p)
		w.apiKey(t, team, p.user, uuid.Nil)
	}
	w.session(t, admin.user, admin)
	// reads opens two sessions of each, at home and in the team.
	reads := func(when string) {
		t.Helper()
		for _, r := range []struct {
			who          string
			team, device uuid.UUID
			p            opPerson
		}{{"the only reader", team, alone, reader}, {"the one disabled", team, both, off}, {"the closed team's owner", other, others, owner}} {
			if err := w.opens(r.team, r.device, r.p); err != nil {
				t.Fatalf("%s, %s: %v", when, r.who, err)
			}
		}
	}

	w.configured(t, map[string]string{"WS_CONTRACT_ADDR": strings.TrimPrefix(w.fake.URL, "http://"),
		"WS_CONTRACT_SECRET_FILE": filepath.Join(t.TempDir(), "secret"), "WS_CONTRACT_LOADED_FILE": published(t, os.Getpid())})
	commands(t, exitRefused, "mode enforce -digest "+strings.Repeat("0a", 32)+" -by ana",
		"contract mode: not ready: mode, generation_unconfirmed, round_not_done, feed_stale, person_missing, person_stale; nothing changed\n")
	if out := commands(t, 0, "mode observe", "contract mode: off -> observe\n", "events to send now: 0", "events held back for good: 0"); strings.Contains(out, "refusals") {
		t.Fatalf("the first observe speaks of enforce:\n%s", out)
	}
	stop := w.serve(t)
	person := func(p opPerson, status string, teams int) string {
		return fmt.Sprintf("person sub=%s user=%s status=%s personal=match teams=%d", p.sub, p.user, status, teams)
	}
	w.dryRun(t, "4 people, 0 actions, 0 held, 0 findings",
		person(owner, "active", 2), person(reader, "active", 1), person(admin, "active", 1), person(off, "active", 1))
	reads("before enforce")

	// The platform changes; at observe nobody here does.
	at := w.now(t)
	made, err := w.fake.AddTeam("Nova", owner.sub.String())
	w.platform(t, err, w.fake.RemoveMember(team.String(), reader.sub.String()), w.fake.SetRole(team.String(), admin.sub.String(), kc.RoleMember),
		w.fake.RevokeSessions(admin.sub.String(), at, true), w.fake.Disable(off.sub.String(), at), w.fake.CloseTeam(other.String()))
	lines := []string{person(owner, "active", 3), person(reader, "active", 0), person(admin, "active", 1), person(off, "disabled", 1),
		fmt.Sprintf("team_created workspace=%s wversion=1", made),
		fmt.Sprintf("member_added sub=%s user=%s workspace=%s role=owner", owner.sub, owner.user, made),
		"team_closed workspace=" + other.String(),
		fmt.Sprintf("member_lost sub=%s user=%s workspace=%s role=member held=strands stranded=1 sessions=2 keys=1 connections=0 grants=1 "+
			"permissions=1 keychain=0 invites=0", reader.sub, reader.user, team),
		fmt.Sprintf("role_changed sub=%s user=%s workspace=%s from=admin to=member", admin.sub, admin.user, team),
		// The one at home: the demotion ends the team's.
		fmt.Sprintf("sessions_ended sub=%s user=%s count=1", admin.sub, admin.user),
		fmt.Sprintf("credentials_stopped sub=%s user=%s keys=1 connections=0 keychain=0 invites=0 services=0 window=0", admin.sub, admin.user),
		fmt.Sprintf("account_suspended sub=%s user=%s sessions=3 keys=1 connections=0 invites=0", off.sub, off.user),
	}
	digest := w.dryRun(t, "4 people, 8 actions, 1 held, 0 findings", lines...)
	if n := len(w.logs.Lines("contract apply")); n != 0 || w.role(t, team, reader) != "member" {
		t.Fatalf("at observe something was applied:\n%s", w.logs)
	}

	// The switch, and the first pass: the plan, and no more.
	commands(t, exitRefused, "mode enforce -digest "+strings.Repeat("0a", 32)+" -by ana",
		strings.Join(slices.Sorted(slices.Values(lines)), "\n")+"\ngeneration ", "digest "+digest+"\n",
		"contract mode: this is no longer the dry run of that digest, but the one above; nothing changed\n")
	if out := commands(t, 0, "mode enforce -digest "+digest+" -by ana"); out != "contract mode: observe -> enforce\ndigest "+digest+"\n" {
		t.Fatalf("the switch says:\n%s", out)
	}
	w.passes(t, 0, lines)
	if got := w.acts(t); !slices.Equal(got, []string{"mode_enforce ana"}) {
		t.Fatalf("the acts: %v", got)
	}
	if r, a, o := w.role(t, team, reader), w.role(t, team, admin), w.role(t, uuid.MustParse(made), owner); r != "" || a != "member" || o != "owner" {
		t.Fatalf("after the pass, the roles are %q, %q and %q", r, a, o)
	}
	for _, r := range []struct {
		team, device uuid.UUID
		p            opPerson
	}{{team, alone, reader}, {team, both, off}, {other, others, owner}} {
		if err := w.opens(r.team, r.device, r.p); err == nil {
			t.Fatalf("%s still reads in %s", r.p.sub, r.team)
		}
	}
	commands(t, 0, "status", "mode: enforce (since ", "applies pending: 0\n", "holds: 1 open", "suspended by a document: 1 accounts, 1 teams\n")

	// At enforce already.
	if out := commands(t, 0, "mode enforce -digest "+digest+" -by ana"); out != "contract mode: already enforce; nothing changed\n" {
		t.Fatalf("the switch again says:\n%s", out)
	}
	if got := w.acts(t); !slices.Equal(got, []string{"mode_enforce ana"}) {
		t.Fatalf("the acts of the switch again: %v", got)
	}

	// The way back, with the server stopped, its secret and its transport
	// gone, the platform silent, and the mode expected still enforce.
	stop()
	w.fake.SetDown(true)
	w.configured(t, map[string]string{"WS_CONTRACT_EXPECTED_MODE": "enforce"})
	if out := commands(t, 0, "mode observe"); out != "contract mode: enforce -> observe\n"+
		"refusals lift within 5 seconds; nothing more is applied\n"+
		"what enforce already did stays: 1 accounts disabled, 1 workspaces suspended, 1 removals held (whatserverd contract holds)\n"+
		"tell the platform: it stops invitations and names each removal, made here by command\n" {
		t.Fatalf("the way back says:\n%s", out)
	}

	// The lifts.
	h, err := w.c.Holds(context.Background(), true)
	if err != nil || len(h) != 1 || h[0].Sub != reader.sub {
		t.Fatalf("the holds: %+v %v", h, err)
	}
	for _, line := range []string{fmt.Sprintf("holds told %s -by ana", h[0].ID), fmt.Sprintf("holds lift %s -by ana", h[0].ID),
		fmt.Sprintf("account lift -sub %s -by ana", off.sub), fmt.Sprintf("team lift -workspace %s -by ana", other)} {
		commands(t, 0, line)
	}
	reads("after the lifts")

	// What changes here at observe: a role by hand, and a key the person
	// makes after the recovery.
	w.exec(t, team, `UPDATE workspace_memberships SET role = 'admin' WHERE user_id = $1`, admin.user)
	w.apiKey(t, team, admin.user, uuid.Nil)
	notices := func() (s string) {
		t.Helper()
		if err := w.pool.QueryRow(context.Background(), `SELECT coalesce(string_agg(n::text, ';' ORDER BY id), '') FROM contract_person_notices n`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	noticed := notices()
	if strings.Count(noticed, admin.user.String()) != 1 {
		t.Fatalf("the recovery's notice: %q", noticed)
	}

	// The server runs again, and until the platform puts its own right, a
	// second switch would do again what was lifted.
	w.fake.SetDown(false)
	w.serve(t)
	w.dryRun(t, "4 people, 4 actions, 1 held, 0 findings",
		person(owner, "active", 3), person(reader, "active", 0), person(admin, "active", 1), person(off, "disabled", 1),
		"team_closed workspace="+other.String(),
		fmt.Sprintf("member_lost sub=%s user=%s workspace=%s role=member held=strands stranded=1 sessions=1 keys=0 connections=0 grants=1 "+
			"permissions=1 keychain=0 invites=0", reader.sub, reader.user, team),
		fmt.Sprintf("role_changed sub=%s user=%s workspace=%s from=admin to=member", admin.sub, admin.user, team),
		fmt.Sprintf("account_suspended sub=%s user=%s sessions=2 keys=0 connections=0 invites=0", off.sub, off.user))
	w.platform(t, w.fake.SetRole(team.String(), reader.sub.String(), kc.RoleMember), w.fake.Enable(off.sub.String()), w.fake.ReopenTeam(other.String()))
	lines = []string{person(owner, "active", 3), person(reader, "active", 1), person(admin, "active", 1), person(off, "active", 1),
		fmt.Sprintf("role_changed sub=%s user=%s workspace=%s from=admin to=member", admin.sub, admin.user, team)}
	first := digest
	digest = w.dryRun(t, "4 people, 1 actions, 0 held, 0 findings", lines...)
	commands(t, exitRefused, "mode enforce -digest "+first+" -by ana", "digest "+digest+"\n", "no longer the dry run of that digest")
	applied := len(w.logs.Lines("contract apply: applied"))
	commands(t, 0, "mode enforce -digest "+digest+" -by ana", "contract mode: observe -> enforce\n")
	w.passes(t, applied, lines)
	if role := w.role(t, team, admin); role != "member" {
		t.Fatalf("the role changed by hand is still %q", role)
	}
	if n := w.count(t, team, `SELECT count(*) FROM api_keys WHERE created_by = $1 AND revoked_at IS NULL`, admin.user); n != 1 {
		t.Fatalf("%d live keys made after the recovery, want 1", n)
	}
	if got := notices(); got != noticed {
		t.Fatalf("the recovery's notice was %q and is %q", noticed, got)
	}
	reads("after the second switch")
	if h, err := w.c.Holds(context.Background(), true); err != nil || len(h) != 0 {
		t.Fatalf("held after the second switch: %+v %v", h, err)
	}
}

// role is p's active role in team, "" for none.
func (w *platformWorld) role(t *testing.T, team uuid.UUID, p opPerson) (role string) {
	t.Helper()
	if n := w.count(t, team, `SELECT count(*) FROM workspace_memberships WHERE user_id = $1 AND status = 'active'`, p.user); n == 0 {
		return ""
	}
	for _, role = range []string{"owner", "admin", "member"} {
		if w.count(t, team, `SELECT count(*) FROM workspace_memberships WHERE user_id = $1 AND role = $2`, p.user, role) == 1 {
			return role
		}
	}
	return "another"
}

// TestWayBackNeedsOnlyTheDatabase: whatever is missing of the server, from
// enforce the switch to observe is done; from off the same refuses it, exit
// 3, and nothing changes (EDGES 10's 4). From enforce to off is never one
// step, exit 1 (its 5), and enforce again is no change.
func TestWayBackNeedsOnlyTheDatabase(t *testing.T) {
	gone := exec.Command("true")
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	w := newReader(t)
	socket := map[string]string{"WS_CONTRACT_SOCKET": filepath.Join(t.TempDir(), "no.sock"), "WS_CONTRACT_SECRET_FILE": filepath.Join(t.TempDir(), "no-secret")}
	dead := maps.Clone(socket)
	dead["WS_CONTRACT_LOADED_FILE"] = published(t, gone.Process.Pid)
	for _, c := range []struct {
		name, refused string
		vars          map[string]string
	}{
		{"no transport", "no transport is configured", nil},
		{"nothing published", "the server published no secrets", socket},
		{"a server that stopped", "is not running", dead},
	} {
		w.configured(t, c.vars)
		// As the server has it until the way back is done.
		t.Setenv("WS_CONTRACT_EXPECTED_MODE", "enforce")
		w.enforce(t)
		before := w.state(t)
		commands(t, 1, "mode off", "contract mode: at enforce, go back to observe first: whatserverd contract mode observe; nothing changed\n")
		commands(t, 0, "mode enforce -digest "+strings.Repeat("0a", 32)+" -by ana", "contract mode: already enforce; nothing changed\n")
		if w.state(t) != before {
			t.Fatalf("%s: a mode refused, or already set, changed a row", c.name)
		}
		if out := commands(t, 0, "mode observe", "contract mode: enforce -> observe\n", "0 accounts disabled, 0 workspaces suspended, 0 removals held"); strings.Contains(out, "events") {
			t.Fatalf("%s: the way back speaks of events:\n%s", c.name, out)
		}
		commands(t, 0, "mode observe", "contract mode: already observe; nothing changed\n")
		execSQL(t, w.pool, `UPDATE contract_state SET mode = 'off', events_paused_at = clock_timestamp()`)
		before = w.state(t)
		commands(t, exitNotReady, "mode observe", "contract mode observe: not ready: ", c.refused)
		if w.state(t) != before {
			t.Fatalf("%s: a refused switch changed a row", c.name)
		}
		execSQL(t, w.pool, `UPDATE contract_state SET mode = 'observe', events_paused_at = NULL`)
	}
}

// TestWayBackSaysWhatStays: each count is its own, and the way back is done
// though they cannot be read.
func TestWayBackSaysWhatStays(t *testing.T) {
	w, _ := removedReader(t)
	w.configured(t, nil)
	for range 2 {
		p := w.person(t)
		w.exec(t, p.user, `UPDATE users SET status = 'disabled' WHERE id = $1`, p.user)
		w.exec(t, p.user, `UPDATE users SET disabled_by = 'contract' WHERE id = $1`, p.user)
	}
	for range 3 {
		execSQL(t, w.pool, `INSERT INTO contract_workspaces (workspace_id, kind, status, applied_status) VALUES (gen_random_uuid(), 'team', 'closed', 'closed')`)
	}
	w.enforce(t)
	commands(t, 0, "mode observe", "\nwhat enforce already did stays: 2 accounts disabled, 3 workspaces suspended, 1 removals held (whatserverd contract holds)\n")
	w.enforce(t)
	execSQL(t, w.pool, `ALTER TABLE contract_closings RENAME TO contract_closings_away`)
	if out := commands(t, 0, "mode observe"); out != "contract mode: enforce -> observe\n"+
		"refusals lift within 5 seconds; nothing more is applied\n"+
		"tell the platform: it stops invitations and names each removal, made here by command\n" {
		t.Fatalf("the way back says:\n%s", out)
	}
	if s, err := w.c.State(context.Background()); err != nil || s.Mode != store.ContractObserve {
		t.Fatalf("after the way back: %q %v", s.Mode, err)
	}
}

// TestWayBackBusy: a way back that waits too long for another command says
// so and changes nothing, and is done once that ends.
func TestWayBackBusy(t *testing.T) {
	ctx := context.Background()
	w := newReader(t)
	w.configured(t, nil)
	t.Setenv("WS_PG_STATEMENT_TIMEOUT", "2s")
	w.enforce(t)
	before := w.state(t)
	// As an apply -read that is still planning.
	other, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Rollback(ctx) }()
	if _, err := other.Exec(ctx, `LOCK TABLE contract_state IN EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if out := commands(t, 1, "mode observe"); out != "contract mode: busy; run it again; nothing changed\n" {
		t.Fatalf("the way back says:\n%s", out)
	}
	short, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := contractMode(short, w.c, store.ContractObserve, nil, &bytes.Buffer{}); err == nil || exitStatus(err) != 1 ||
		err.Error() != "contract mode: the database did not answer in time; see whatserverd contract status, and run it again" {
		t.Fatalf("out of its own time, the way back says: %v", err)
	}
	if err := other.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if w.state(t) != before {
		t.Fatal("a way back that did not get its turn changed a row")
	}
	commands(t, 0, "mode observe", "contract mode: enforce -> observe\n")
}

// TestModeEnforceArgs: the switch takes a dry run's digest and an
// operator's name, or exits 2 with no database opened (EDGES 10's 5).
func TestModeEnforceArgs(t *testing.T) {
	t.Setenv("WS_POSTGRES_DSN", "postgres://wappie@127.0.0.1:1/none?sslmode=disable")
	digest := strings.Repeat("0a", 32)
	const needs = "contract mode enforce needs the dry run's digest: run whatserverd contract apply -dry-run first\n"
	for _, c := range []struct{ line, says string }{
		{"", needs}, {"-by ana", needs}, {"-digest  -by ana", ""}, {digest + " -by ana", "unknown argument"},
		{"-digest " + digest, "-by NAME is needed"}, {"-digest " + digest + " -by ana@example.com", "-by NAME is needed"},
		{"-digest 0a -by ana", "the digest is the 64 hexadecimal characters"}, {"-digest " + digest + " -by ana now", "unknown argument"},
		{"-force -digest " + digest + " -by ana", "flag provided but not defined"},
	} {
		commands(t, exitUsage, "mode enforce "+c.line, c.says)
	}
}

// Each refusal of the switch exits 3 and says that nothing changed; any
// other error is a failure.
func TestModeEnforceRefusals(t *testing.T) {
	for _, c := range []struct {
		err  error
		want int
		says string
	}{
		{&store.EnforceRefusal{Reasons: []string{store.EnforceFeedStale, store.EnforcePersonBehind}}, exitRefused,
			"contract mode: not ready: feed_stale, person_behind; nothing changed"},
		{&store.EnforceRefusal{Reasons: []string{store.EnforceAnotherPlan}, Plan: &store.ApplyPlan{}}, exitRefused,
			"contract mode: this is no longer the dry run of that digest, but the one above; nothing changed"},
		{store.ErrApplyBusy, exitRefused, "contract mode: busy; try again in a minute; nothing changed"},
		{errors.New("no database"), 1, "no database"},
	} {
		if err := planRefusal("mode", c.err, &bytes.Buffer{}); exitStatus(err) != c.want || err.Error() != c.says {
			t.Errorf("%v: %v, exit %d", c.err, err, exitStatus(err))
		}
	}
}

package membership

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	kc "github.com/thehappieco/kit/contract"
	"github.com/thehappieco/kit/contract/contracttest"

	"github.com/google/uuid"
)

// The acts of the enforce plan's table, by the hook that gates them.
var (
	teamActs = []string{"device.delete", "device.recover", "device.stop", "device.start", "pair", "message.send", "group.create",
		"call.start", "mcp.send", "mcp.send_resume"}
	wideningActs = []string{"grants.create", "apikeys.create", "permissions.set", "mcp.connect", "mcp.token", "ai.connect", "mcp.renew", "mcp.switch_on"}
)

// unanswered is how many GETs got no document so far, by the log: a GET to
// a platform that hangs up may be two requests on the wire, for the
// transport asks again on a connection it had open.
func (w *world) unanswered() int { return len(w.logs.Lines("contract: a GET got no document")) }

// hook is one of the exported hooks, for an act of the team by its owner.
type hook func(ctx context.Context, how How) (Verdict, error)

// Each act in the three modes, in the team and at home, by a person who is
// fresh, stale with the platform answering, and stale with it silent. Off
// reads nothing of the contract but the mode; observe asks and lets
// everything through; enforce refuses the last case alone, and only where
// the act is gated: a team number's acts never at home, and the acts that
// widen access there by the stored status, with no call.
func TestHooksByMode(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	// Every case asks: no answer is kept from the one before, and the
	// budget is no part of this.
	w.members.calls = &callBudget{perSecond: 1e6, burst: 1e6, tenantPerSecond: 1e6, tenantBurst: 1e6, tenants: map[uuid.UUID]*bucket{}, now: time.Now}
	type person struct {
		name  string
		stale bool
		down  bool
	}
	people := []person{{"fresh", false, false}, {"stale, the platform answering", true, false}, {"stale, the platform silent", true, true}}
	run := func(mode string, p person, act string, tenant uuid.UUID, widening bool) {
		t.Helper()
		w.later(staleRetry)
		w.fake.SetDown(false)
		if p.stale {
			w.staleBy(ctx, t, w.sub, "2 hours")
		} else {
			w.members.SignIn(ctx, w.sub)
		}
		w.fake.SetDown(p.down)
		gets := func() int {
			if p.down {
				return w.unanswered()
			}
			return w.fake.Count(contracttest.CallAccount)
		}
		before := gets()
		ask := w.members.RequireFresh
		if widening {
			ask = w.members.RequireWidening
		}
		v, err := ask(ctx, act, tenant, Party{User: w.owner, How: IfStale})
		calls := gets() - before
		team := tenant == w.team
		checked, asked := mode != "off" && (team || widening), 0
		if mode != "off" && team && p.stale {
			asked = 1
		}
		refuse := asked == 1 && p.down
		refused := refuse && mode == "enforce"
		if v.Checked != checked || v.Refuse != refuse || errors.Is(err, ErrMembershipsUnconfirmed) != refused || (err != nil) != refused || calls != asked {
			t.Fatalf("%s, %s, team %v, %s: %+v %v, %d calls", mode, act, team, p.name, v, err, calls)
		}
	}
	for _, mode := range []string{"observe", "enforce", "off"} {
		switch mode {
		case "enforce":
			w.enforce(t)
		case "off":
			w.exec(ctx, t, `UPDATE contract_state SET mode = 'off', events_paused_at = clock_timestamp()`)
		}
		for _, p := range people {
			for _, tenant := range []uuid.UUID{w.team, w.home} {
				for _, act := range teamActs {
					run(mode, p, act, tenant, false)
				}
				for _, act := range wideningActs {
					run(mode, p, act, tenant, true)
				}
			}
		}
	}
	// Off, with the contract's tables out of reach: a hook that read one
	// would say it could not.
	w.exec(ctx, t, `ALTER TABLE contract_workspaces RENAME TO contract_workspaces_away`)
	w.exec(ctx, t, `ALTER TABLE contract_accounts RENAME TO contract_accounts_away`)
	for name, h := range w.hooks() {
		if v, err := h(ctx, Always); err != nil || v.Checked {
			t.Fatalf("off, %s: %+v %v", name, v, err)
		}
	}
	if lines := w.logs.Lines("freshness: could not check"); len(lines) != 0 {
		t.Fatalf("off read the contract's tables: %v", lines)
	}
}

// hooks are the four exported hooks, for the team's owner. RequireBackups
// and RequireMover choose their own How.
func (w *eventWorld) hooks() map[string]hook {
	return map[string]hook{
		"RequireFresh": func(ctx context.Context, how How) (Verdict, error) {
			return w.members.RequireFresh(ctx, "device.delete", w.team, Party{User: w.owner, How: how})
		},
		"RequireWidening": func(ctx context.Context, how How) (Verdict, error) {
			return w.members.RequireWidening(ctx, "apikeys.create", w.team, Party{User: w.owner, How: how})
		},
		"RequireBackups": func(ctx context.Context, _ How) (Verdict, error) {
			return w.members.RequireBackups(ctx, "permissions.set", w.team, w.device, w.second)
		},
		"RequireMover": func(ctx context.Context, _ How) (Verdict, error) {
			return w.members.RequireMover(ctx, w.team, w.owner)
		},
	}
}

// The mode's read fails: every hook goes by the mode last read, and with
// none ever read it refuses, for a state never read is not "not gated".
func TestHooksWithTheModeUnread(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	unread, cancel := context.WithCancel(ctx)
	cancel()
	for _, c := range []struct {
		mode    string
		set     func()
		refused bool
	}{
		{"observe", func() { w.observe(t) }, false},
		{"off", func() {
			w.exec(ctx, t, `UPDATE contract_state SET mode = 'off', events_paused_at = clock_timestamp()`)
		}, false},
		{"enforce", func() { w.enforce(t) }, true},
		{"never read", func() {}, true},
	} {
		c.set()
		if c.mode == "never read" {
			w.members.mu.Lock()
			w.members.read = time.Time{}
			w.members.mu.Unlock()
		} else if got, err := w.members.mode(ctx); err != nil || got != c.mode {
			t.Fatalf("the mode: %q %v", got, err)
		}
		if got := w.members.Binding(unread); got != c.refused {
			t.Fatalf("%s: binding %v", c.mode, got)
		}
		for name, h := range w.hooks() {
			v, err := h(unread, IfStale)
			if v.Refuse != c.refused || errors.Is(err, ErrMembershipsUnconfirmed) != c.refused {
				t.Fatalf("%s, %s: %+v %v", c.mode, name, v, err)
			}
		}
	}
}

// A document that no longer lists the team refuses the act: a GET's, for a
// person asked for (IfStale) and one always asked for, and the one it
// stored, for every act after it, though the person is fresh by it and
// nobody is asked again. At observe it is only logged. At enforce the GET
// also applies it before the verdict: the person is out of the team, and a
// later act is no member's, which its own store refuses.
func TestFreshnessNoLongerAMember(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	if err := w.fake.RemoveMember(w.team.String(), w.secondSub.String()); err != nil {
		t.Fatal(err)
	}
	again := func(mode string, refused bool) {
		t.Helper()
		before := w.fake.Count(contracttest.CallAccount)
		for name, h := range map[string]func(context.Context, string, uuid.UUID, ...Party) (Verdict, error){
			"message.send": w.members.RequireFresh, "apikeys.create": w.members.RequireWidening} {
			for _, how := range []How{IfStale, Stored} {
				v, err := h(ctx, name, w.team, Party{User: w.second, How: how})
				if !v.Refuse || v.Reasons[w.second] != "not_a_member" || errors.Is(err, ErrMembershipsUnconfirmed) != refused || (err != nil) != refused {
					t.Fatalf("%s, %s again, how %d: %+v %v", mode, name, how, v, err)
				}
			}
		}
		if n := w.fake.Count(contracttest.CallAccount) - before; n != 0 {
			t.Fatalf("%s: %d calls for a person fresh as stored", mode, n)
		}
	}
	for _, how := range []How{IfStale, Always} {
		w.staleBy(ctx, t, w.secondSub, "2 hours")
		if v, err := w.members.RequireFresh(ctx, "message.send", w.team, Party{User: w.second, How: how}); err != nil || !v.Refuse || v.Reasons[w.second] != "not_a_member" {
			t.Fatalf("observe: %+v %v", v, err)
		}
	}
	if n := len(w.logs.Lines("freshness: would refuse", "act=message.send", "reason=not_a_member")); n != 2 {
		t.Fatalf("%d would-refuse lines:\n%s", n, w.logs.String())
	}
	again("observe", false)
	w.enforce(t)
	// Stored and not applied yet, as before the leader's first pass: the
	// person is still in the team, and refused by the document alone.
	again("enforce", true)
	w.staleBy(ctx, t, w.secondSub, "2 hours")
	if v, err := w.members.RequireFresh(ctx, "message.send", w.team, Party{User: w.second, How: IfStale}); !errors.Is(err, ErrMembershipsUnconfirmed) || v.Reasons[w.second] != "not_a_member" {
		t.Fatalf("enforce: %+v %v", v, err)
	}
	if persons, err := w.contract.Persons(ctx, w.team, w.second); err != nil || persons[w.second] {
		t.Fatalf("the person is still in the team after the refusal: %v", err)
	}
}

// sends runs n sends of the team's owner at once and returns how many were
// let through and how many refused.
func (w *eventWorld) sends(t *testing.T, n int) (sent, refused int) {
	t.Helper()
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() {
			_, errs[i] = w.members.RequireFresh(context.Background(), "message.send", w.team, Party{User: w.owner, How: IfStale})
		})
	}
	wg.Wait()
	for _, err := range errs {
		switch {
		case err == nil:
			sent++
		case errors.Is(err, ErrMembershipsUnconfirmed):
			refused++
		default:
			t.Fatal(err)
		}
	}
	return sent, refused
}

// Twenty sends at once from a stale person at enforce: one GET, and all are
// sent. The platform silent: one GET, all refused, and those of the next
// ten seconds with the same reason and no call; then it is asked again. A
// person always asked for shares neither the GET nor the silence, and at
// observe each act asks for itself.
func TestStaleSendsShareTheirGET(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	calls := func() int { return w.fake.Count(contracttest.CallAccount) }
	w.enforce(t)
	w.staleBy(ctx, t, w.sub, "2 hours")
	before := calls()
	if sent, refused := w.sends(t, 20); sent != 20 || calls() != before+1 {
		t.Fatalf("the platform answering: %d sent, %d refused, %d calls", sent, refused, calls()-before)
	}

	w.staleBy(ctx, t, w.sub, "2 hours")
	w.fake.SetDown(true)
	failed := w.unanswered()
	if sent, refused := w.sends(t, 20); refused != 20 || w.unanswered() != failed+1 {
		t.Fatalf("the platform silent: %d sent, %d refused, %d calls", sent, refused, w.unanswered()-failed)
	}
	// Within the ten seconds nobody is asked for, the platform back or not.
	// The GET's end is put an hour ahead, so a slow machine is within them.
	w.later(-time.Hour)
	w.fake.SetDown(false)
	before = calls()
	v, err := w.members.RequireFresh(ctx, "device.stop", w.team, Party{User: w.owner, How: IfStale})
	if !errors.Is(err, ErrMembershipsUnconfirmed) || v.Reasons[w.owner] != "unavailable" || calls() != before {
		t.Fatalf("within the ten seconds: %+v %v, %d calls", v, err, calls()-before)
	}
	// Another person's silence is their own.
	w.staleBy(ctx, t, w.secondSub, "2 hours")
	if _, err := w.members.RequireFresh(ctx, "message.send", w.team, Party{User: w.second, How: IfStale}); err != nil || calls() != before+1 {
		t.Fatalf("another person: %v, %d calls", err, calls()-before)
	}
	// One always asked for is asked for.
	if _, err := w.members.RequireFresh(ctx, "device.transfer", w.team, Party{User: w.owner, How: Always}); err != nil || calls() != before+2 {
		t.Fatalf("always: %v, %d calls", err, calls()-before)
	}
	// Past the ten seconds the platform is asked again.
	w.staleBy(ctx, t, w.sub, "2 hours")
	w.later(time.Hour + staleRetry)
	if sent, _ := w.sends(t, 20); sent != 20 || calls() != before+3 {
		t.Fatalf("past the ten seconds: %d sent, %d calls", sent, calls()-before)
	}

	w.observe(t)
	w.fake.SetDown(true)
	w.staleBy(ctx, t, w.sub, "2 hours")
	failed = w.unanswered()
	for range 3 {
		if v, err := w.members.RequireFresh(ctx, "device.stop", w.team, Party{User: w.owner, How: IfStale}); err != nil || !v.Refuse {
			t.Fatalf("observe: %+v %v", v, err)
		}
	}
	if n := w.unanswered() - failed; n != 3 {
		t.Fatalf("observe shared its GETs: %d calls", n)
	}
}

// The shared GET is nobody's own: the act that began it may end, and those
// that wait still get its document. A GET the budget throttled asked
// nobody, so it is not remembered as the platform's silence.
func TestSharedGETOutlivesItsAct(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	w.enforce(t)
	w.staleBy(ctx, t, w.sub, "2 hours")
	asked, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	w.fake.Before(contracttest.CallAccount, func(string) {
		once.Do(func() { close(asked) })
		<-release
	})
	send := func(ctx context.Context) chan error {
		done := make(chan error, 1)
		go func() {
			_, err := w.members.RequireFresh(ctx, "message.send", w.team, Party{User: w.owner, How: IfStale})
			done <- err
		}()
		return done
	}
	within := func(what string, done chan error) error {
		t.Helper()
		select {
		case err := <-done:
			return err
		case <-time.After(soon):
			t.Fatalf("%s never ended", what)
			return nil
		}
	}
	before := w.fake.Count(contracttest.CallAccount)
	first, leave := context.WithCancel(ctx)
	gone := send(first)
	select {
	case <-asked:
	case <-time.After(soon):
		t.Fatal("the platform was never asked")
	}
	stays := send(ctx)
	leave()
	if err := within("the act that left", gone); !errors.Is(err, ErrMembershipsUnconfirmed) {
		t.Fatalf("the act that left: %v", err)
	}
	close(release)
	if err := within("the act that stayed", stays); err != nil {
		t.Fatalf("the act that stayed: %v", err)
	}
	if n := w.fake.Count(contracttest.CallAccount) - before; n != 1 {
		t.Fatalf("%d calls", n)
	}

	// The document counts as fresh as soon as it is stored, so the act that
	// stayed may end before the GET does, and one still in flight serves the
	// next act too.
	w.members.mu.Lock()
	shared := w.members.flights[w.sub]
	w.members.mu.Unlock()
	select {
	case <-shared.done:
	case <-time.After(soon):
		t.Fatal("the shared GET never ended")
	}
	w.staleBy(ctx, t, w.sub, "2 hours")
	w.members.mu.Lock()
	w.members.calls = &callBudget{perSecond: 100, burst: 100, tenantPerSecond: 0.001, tenantBurst: 0, tenants: map[uuid.UUID]*bucket{}, now: time.Now}
	w.members.mu.Unlock()
	if v, err := w.members.RequireFresh(ctx, "message.send", w.team, Party{User: w.owner, How: IfStale}); err == nil || v.Reasons[w.owner] != "throttled" {
		t.Fatalf("over the budget: %+v %v", v, err)
	}
	w.members.mu.Lock()
	w.members.calls = nil
	w.members.mu.Unlock()
	if v, err := w.members.RequireFresh(ctx, "message.send", w.team, Party{User: w.owner, How: IfStale}); err != nil {
		t.Fatalf("after the budget came back: %+v %v", v, err)
	}
}

// An act that read the freshness just before another act's GET stored the
// document takes that document; one that began after it asks for itself.
func TestSharedGETServesWhoBeganBefore(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	w.enforce(t)
	w.staleBy(ctx, t, w.sub, "2 hours")
	began := time.Now()
	if v, err := w.members.RequireFresh(ctx, "message.send", w.team, Party{User: w.owner, How: IfStale}); err != nil {
		t.Fatalf("the act that asked: %+v %v", v, err)
	}
	before := w.fake.Count(contracttest.CallAccount)
	ask := func(began time.Time) answer {
		return w.members.shared(ctx, time.Now().Add(soon), w.team, w.sub, began)
	}
	if a := ask(began); a.err != nil || a.doc.Sub != w.sub || w.fake.Count(contracttest.CallAccount) != before {
		t.Fatalf("begun before: %+v, %d calls", a, w.fake.Count(contracttest.CallAccount)-before)
	}
	if a := ask(time.Now()); a.err != nil || a.doc.Sub != w.sub || w.fake.Count(contracttest.CallAccount) != before+1 {
		t.Fatalf("begun after: %+v, %d calls", a, w.fake.Count(contracttest.CallAccount)-before)
	}
}

// A GET that ran out of time counts as the platform's silence for the acts
// after it when it had its whole bound, and not when it first waited for
// its place in the budget: the platform may answer in the time it needs.
func TestTimeSpentInTheBudgetIsNoSilence(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	w.enforce(t)
	budget := func(tenantBurst float64) {
		w.members.mu.Lock()
		defer w.members.mu.Unlock()
		w.members.calls = &callBudget{perSecond: 1e6, burst: 1e6, tenantPerSecond: 50, tenantBurst: tenantBurst, tenants: map[uuid.UUID]*bucket{}, now: time.Now}
	}
	send := func() (Verdict, error) {
		return w.members.RequireFresh(ctx, "message.send", w.team, Party{User: w.owner, How: IfStale})
	}
	for _, c := range []struct {
		name       string
		burst      float64
		remembered bool
	}{{"waited for its place", 0, false}, {"had its whole bound", 100, true}} {
		w.later(2 * staleRetry)
		w.staleBy(ctx, t, w.sub, "2 hours")
		release := make(chan struct{})
		w.fake.Before(contracttest.CallAccount, func(string) { <-release })
		// The token comes after 20 ms at burst 0.
		budget(c.burst)
		w.members.Bound = time.Second
		v, err := send()
		close(release)
		w.fake.Before(contracttest.CallAccount, nil)
		if err == nil || v.Reasons[w.owner] != "unavailable" {
			t.Fatalf("%s: the act that asked: %+v %v", c.name, v, err)
		}
		budget(100)
		w.members.Bound = soon
		w.later(-time.Hour)
		if v, err := send(); (err != nil) != c.remembered {
			t.Fatalf("%s: the act after it: %+v %v", c.name, v, err)
		}
		w.later(time.Hour)
	}
}

// A switch while an act waits for the platform: the act keeps the mode it
// began with, so it is let through or refused whole, whichever hook gates
// it, and the next one sees the new mode.
func TestSwitchWhileAnActWaits(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	w.members.Bound = soon
	w.fake.RefuseAlways(contracttest.CallAccount, "unavailable")
	defer w.fake.RefuseAlways(contracttest.CallAccount, "")
	for name, h := range w.hooks() {
		for _, c := range []struct {
			from, to func(*testing.T)
			refused  bool
		}{{w.observe, w.enforce, false}, {w.enforce, w.observe, true}} {
			c.from(t)
			w.later(staleRetry)
			w.staleBy(ctx, t, w.sub, "2 hours")
			asked, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			w.fake.Before(contracttest.CallAccount, func(string) {
				once.Do(func() { close(asked) })
				<-release
			})
			done := make(chan error, 1)
			go func() {
				_, err := h(ctx, IfStale)
				done <- err
			}()
			select {
			case <-asked:
			case <-time.After(soon):
				close(release)
				t.Fatalf("%s never asked the platform", name)
			}
			c.to(t)
			close(release)
			select {
			case err := <-done:
				if errors.Is(err, ErrMembershipsUnconfirmed) != c.refused || (err != nil) != c.refused {
					t.Fatalf("%s, begun with refusals %v: %v", name, c.refused, err)
				}
			case <-time.After(2 * soon):
				t.Fatalf("%s never ended", name)
			}
			w.fake.Before(contracttest.CallAccount, nil)
			w.later(staleRetry)
			if _, err := h(ctx, IfStale); (err != nil) == c.refused {
				t.Fatalf("%s after the switch: %v", name, err)
			}
		}
	}
}

// What the platform says of who moves a number out of the team, at
// enforce: the only owner may; an admin and a member are told they are no
// owner; one of two owners, and someone the document does not list, that
// they are not the only one; and with no document nothing is confirmed.
func TestMoverAnswers(t *testing.T) {
	w := newEventWorld(t)
	ctx := context.Background()
	w.enforce(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	says := func(what, mover string, want error) {
		t.Helper()
		v, err := w.members.RequireMover(ctx, w.team, w.owner)
		if v.Mover != mover || !errors.Is(err, want) || v.Refuse != (want != nil) {
			t.Fatalf("%s: %+v %v, want %q %v", what, v, err, mover, want)
		}
	}
	team, sub, second := w.team.String(), w.sub.String(), w.secondSub.String()
	says("the only owner", "", nil)
	must(w.fake.SetRole(team, second, kc.RoleOwner))
	says("one of two owners", "owners_2", ErrNotTheOnlyOwner)
	must(w.fake.SetRole(team, sub, kc.RoleAdmin))
	says("an admin", "role_admin", ErrMoverNotOwner)
	must(w.fake.SetRole(team, sub, kc.RoleMember))
	says("a member", "role_member", ErrMoverNotOwner)
	w.fake.SetDown(true)
	says("no document", "no_document:unavailable", ErrMembershipsUnconfirmed)
	w.fake.SetDown(false)
	// Last: the document's GET applies it, and the person is out.
	must(w.fake.RemoveMember(team, sub))
	says("not a member", "not_a_member", ErrNotTheOnlyOwner)
}

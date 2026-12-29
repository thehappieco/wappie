package wsapi_test

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/thehappieco/kit/contract/contracttest"

	"whatserver2/internal/crypto/seal"
	"whatserver2/internal/membership"
	"whatserver2/internal/membership/membershiptest"
	"whatserver2/internal/pg"
	"whatserver2/internal/store"
	"whatserver2/internal/wsapi"
)

// Test 45, the socket's part (the plan's 4.12): the freshness hook at
// every gated act, with the act's mode for each party, never for an API
// key's act; before the act's store transaction (NOWAIT probes from inside
// the hook find the workspace and its numbers unlocked); a send never waits
// for it below enforce, where it waits; and a refusal, which only enforce
// makes, is answered memberships_unconfirmed and the act changes nothing. What the hook does
// with those calls is membership's TestFreshness*.

// freshCall is one call the hook got.
type freshCall struct {
	kind, act      string
	tenant         uuid.UUID
	parties        []membership.Party
	device, losing uuid.UUID
	probe          error
}

// freshRecorder is a hook that records its calls, probes the workspace's
// locks from inside each, holds Stored calls while hold is set, and
// answers refuse.
type freshRecorder struct {
	pool   *pgxpool.Pool
	mu     sync.Mutex
	calls  []freshCall
	refuse error
	hold   chan struct{}
	// hard holds past the call's own bound, until hold closes.
	hard bool
	// inside runs within the next call.
	inside func()
	// binding is enforce: a send waits for its verdict.
	binding atomic.Bool
}

// probe locks the workspace's row and every number's, NOWAIT: an act whose
// transaction were open would hold one of them.
func (r *freshRecorder) probe(ctx context.Context, tenant uuid.UUID) error {
	return pg.InTenantTx(ctx, r.pool, tenant.String(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.device_quarantine', 'on', true)`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE NOWAIT`, tenant); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `SELECT 1 FROM devices WHERE tenant_id = $1 FOR UPDATE NOWAIT`, tenant)
		return err
	})
}

func (r *freshRecorder) record(ctx context.Context, c freshCall) error {
	c.probe = r.probe(ctx, c.tenant)
	r.mu.Lock()
	r.calls = append(r.calls, c)
	refuse, hold, hard := r.refuse, r.hold, r.hard
	inside := r.inside
	r.inside = nil
	r.mu.Unlock()
	if inside != nil {
		inside()
	}
	if hold != nil && len(c.parties) > 0 && c.parties[0].How == membership.Stored && c.act != wsapi.TypeDeviceTransferPreview {
		done := ctx.Done()
		if hard {
			done = nil
		}
		select {
		case <-hold:
		case <-done:
		}
	}
	return refuse
}

func (r *freshRecorder) RequireFresh(ctx context.Context, act string, tenant uuid.UUID, parties ...membership.Party) (membership.Verdict, error) {
	return membership.Verdict{}, r.record(ctx, freshCall{kind: "fresh", act: act, tenant: tenant, parties: parties})
}

func (r *freshRecorder) RequireWidening(ctx context.Context, act string, tenant uuid.UUID, parties ...membership.Party) (membership.Verdict, error) {
	return membership.Verdict{}, r.record(ctx, freshCall{kind: "widening", act: act, tenant: tenant, parties: parties})
}

func (r *freshRecorder) RequireBackups(ctx context.Context, act string, tenant, device, losing uuid.UUID) (membership.Verdict, error) {
	return membership.Verdict{}, r.record(ctx, freshCall{kind: "backups", act: act, tenant: tenant, device: device, losing: losing})
}

func (r *freshRecorder) RequireMover(ctx context.Context, tenant, actor uuid.UUID) (membership.Verdict, error) {
	return membership.Verdict{}, r.record(ctx, freshCall{kind: "mover", act: membership.ActTransfer, tenant: tenant,
		parties: []membership.Party{{User: actor, How: membership.Always}}})
}

func (r *freshRecorder) Binding(context.Context) bool { return r.binding.Load() }

// during runs fn inside the next call, once.
func (r *freshRecorder) during(fn func()) {
	r.mu.Lock()
	r.inside = fn
	r.mu.Unlock()
}

func (r *freshRecorder) set(refuse error, hold chan struct{}) {
	r.mu.Lock()
	r.refuse, r.hold = refuse, hold
	r.mu.Unlock()
}

// since is the calls after the first n.
func (r *freshRecorder) since(n int) []freshCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls[n:])
}

func (r *freshRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

// one checks that the calls since n are exactly one, of kind and act,
// with these parties in order, its probes unlocked.
func (r *freshRecorder) one(t *testing.T, n int, kind, act string, parties ...membership.Party) freshCall {
	t.Helper()
	calls := r.since(n)
	if len(calls) != 1 {
		t.Fatalf("%s: %d calls, want 1: %+v", act, len(calls), calls)
	}
	c := calls[0]
	if c.kind != kind || c.act != act || !slices.Equal(c.parties, parties) {
		t.Fatalf("%s: %+v, want %s with %+v", act, c, kind, parties)
	}
	if c.probe != nil {
		t.Fatalf("%s: the hook ran inside the act's transaction: %v", act, c.probe)
	}
	return c
}

// eventuallyOne is one for a call made in the background.
func (r *freshRecorder) eventuallyOne(t *testing.T, n int, kind, act string, parties ...membership.Party) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for r.count() <= n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	r.one(t, n, kind, act, parties...)
}

func TestFreshnessHook(t *testing.T) {
	rec := &freshRecorder{}
	c := newDeletionConsoleWith(t, deletionOptions{fresh: rec, registry: true})
	rec.pool = c.pool
	ctx := context.Background()
	owner, key := wsapi.Hello{Session: c.token}, wsapi.Hello{APIKey: c.apiKey}
	device := c.linkedDevice(t, "Vendas")
	reader, _ := c.person(t, "reader", "member")
	second, _ := c.person(t, "second", "member")
	c.reads(t, c.owner, device)
	c.reads(t, reader, device)
	ifStale := func(u uuid.UUID) membership.Party { return membership.Party{User: u, How: membership.IfStale} }
	always := func(u uuid.UUID) membership.Party { return membership.Party{User: u, How: membership.Always} }
	stored := func(u uuid.UUID) membership.Party { return membership.Party{User: u, How: membership.Stored} }
	ref := wsapi.DeviceRef{DeviceID: device.String()}

	// A person's stop is gated; an API key's never.
	n := rec.count()
	if f := ask(t, c.console, owner, wsapi.TypeDeviceStop, ref); f.Type == wsapi.TypeError {
		t.Fatalf("a person's stop: %s", f.Payload)
	}
	rec.one(t, n, "fresh", wsapi.TypeDeviceStop, ifStale(c.owner))
	n = rec.count()
	if f := ask(t, c.console, key, wsapi.TypeDeviceStop, ref); f.Type == wsapi.TypeError {
		t.Fatalf("a key's stop: %s", f.Payload)
	}
	if calls := rec.since(n); len(calls) != 0 {
		t.Fatalf("a key's stop was gated: %+v", calls)
	}

	// A person's sends and group administration: in the background, on the
	// stored freshness; the frame is answered while the check waits, and
	// one session checks an act on a number once a minute.
	hold := make(chan struct{})
	rec.set(nil, hold)
	conn := connect(t, c.console, owner)
	n = rec.count()
	send := wsapi.SendRequest{DeviceID: device.String(), Chat: "5511999990000@s.whatsapp.net", Body: "oi"}
	start := time.Now()
	request(t, conn, "s1", wsapi.TypeSend, send)
	if f, _ := replyTo(t, conn, "s1"); f.Type != wsapi.TypeError || payload[wsapi.Error](t, f).Code != wsapi.ErrCodeConflict {
		t.Fatalf("a send: %s %s", f.Type, f.Payload)
	}
	// The check waits for hold, up to its 5 s bound; the send did not.
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the send waited %s for its check", took)
	}
	rec.eventuallyOne(t, n, "fresh", wsapi.TypeSend, stored(c.owner))
	request(t, conn, "s2", wsapi.TypeSend, send)
	if f, _ := replyTo(t, conn, "s2"); f.Type != wsapi.TypeError {
		t.Fatalf("a second send: %s", f.Type)
	}
	time.Sleep(200 * time.Millisecond)
	if calls := rec.since(n); len(calls) != 1 {
		t.Fatalf("a second send within the minute was checked again: %+v", calls)
	}
	n = rec.count()
	request(t, conn, "g1", wsapi.TypeGroupCreate, wsapi.GroupCreateRequest{DeviceID: device.String(), Name: "Equipe", Participants: []string{"5511999990001"}})
	if f, _ := replyTo(t, conn, "g1"); f.Type != wsapi.TypeError {
		t.Fatalf("a group: %s", f.Type)
	}
	rec.eventuallyOne(t, n, "fresh", wsapi.TypeGroupCreate, stored(c.owner))
	// Every group frame: each its own act, so each is checked once.
	group := "120363000000000001@g.us"
	for i, frame := range []struct {
		kind string
		body any
	}{
		{wsapi.TypeGroupParticipants, wsapi.GroupParticipantsRequest{DeviceID: device.String(), Chat: group, Action: "add", Participants: []string{"5511999990001"}}},
		{wsapi.TypeGroupLeave, wsapi.GroupLeaveRequest{DeviceID: device.String(), Chat: group}},
		{wsapi.TypeGroupJoin, wsapi.GroupJoinRequest{DeviceID: device.String(), GroupJID: group, Inviter: "5511999990002@s.whatsapp.net"}},
	} {
		n = rec.count()
		id := "g" + strconv.Itoa(i+2)
		request(t, conn, id, frame.kind, frame.body)
		if f, _ := replyTo(t, conn, id); f.Type != wsapi.TypeError {
			t.Fatalf("%s: %s", frame.kind, f.Type)
		}
		rec.eventuallyOne(t, n, "fresh", frame.kind, stored(c.owner))
	}
	// The call list needs Send but only reads: never checked.
	n = rec.count()
	request(t, conn, "c1", wsapi.TypeCallsList, wsapi.CallsListRequest{DeviceID: device.String()})
	replyTo(t, conn, "c1")
	time.Sleep(200 * time.Millisecond)
	if calls := rec.since(n); len(calls) != 0 {
		t.Fatalf("the call list was checked: %+v", calls)
	}
	close(hold)
	rec.set(nil, nil)
	n = rec.count()
	if f := ask(t, c.console, key, wsapi.TypeSend, send); f.Type != wsapi.TypeError {
		t.Fatalf("a key's send: %s", f.Type)
	}
	time.Sleep(100 * time.Millisecond)
	if calls := rec.since(n); len(calls) != 0 {
		t.Fatalf("a key's send was checked: %+v", calls)
	}

	// Sharing a key: the person IfStale, the recipient Always; a grant to
	// oneself shares nothing. Revoking one: the minute rule.
	grant := func(to uuid.UUID) wsapi.GrantRequest {
		return wsapi.GrantRequest{DeviceID: device.String(), UserID: to.String(), Epoch: 1, SealedDSK: []byte("grant"),
			Fingerprint: grantFingerprint(t, store.NewKeys(c.pool), c.tenant, device, 1)}
	}
	n = rec.count()
	if f := ask(t, c.console, owner, wsapi.TypeGrantAdd, grant(second)); f.Type == wsapi.TypeError {
		t.Fatalf("a grant: %s", f.Payload)
	}
	rec.one(t, n, "widening", wsapi.TypeGrantAdd, ifStale(c.owner), always(second))
	n = rec.count()
	if f := ask(t, c.console, owner, wsapi.TypeGrantAdd, grant(c.owner)); f.Type == wsapi.TypeError {
		t.Fatalf("a grant to oneself: %s", f.Payload)
	}
	rec.one(t, n, "widening", wsapi.TypeGrantAdd, ifStale(c.owner))
	n = rec.count()
	if f := ask(t, c.console, owner, wsapi.TypeGrantRevoke, wsapi.GrantRevoke{DeviceID: device.String(), UserID: second.String()}); f.Type == wsapi.TypeError {
		t.Fatalf("a revocation: %s", f.Payload)
	}
	if call := rec.one(t, n, "backups", wsapi.TypeGrantRevoke); call.device != device || call.losing != second || call.tenant != c.tenant {
		t.Fatalf("a revocation: %+v", call)
	}

	// An API key's creation.
	n = rec.count()
	if f := ask(t, c.console, owner, wsapi.TypeKeyCreate, wsapi.APIKeyRequest{Name: "erp", Scope: "read"}); f.Type == wsapi.TypeError {
		t.Fatalf("a key: %s", f.Payload)
	}
	rec.one(t, n, "widening", wsapi.TypeKeyCreate, ifStale(c.owner))

	// A move out of the team: the preview on the stored freshness, the
	// move with the mover's document.
	var personal uuid.UUID
	if err := c.pool.QueryRow(ctx, `SELECT id FROM tenants WHERE kind = 'personal' AND personal_owner_id = $1`, c.owner).Scan(&personal); err != nil {
		t.Fatal(err)
	}
	n = rec.count()
	ask(t, c.console, owner, wsapi.TypeDeviceTransferPreview, ref)
	rec.one(t, n, "fresh", wsapi.TypeDeviceTransferPreview, stored(c.owner))
	// Only a move the preview finds possible asks: not one for a number
	// others read, nor one for a number that does not exist.
	moveOf := func(d uuid.UUID) wsapi.DeviceTransferRequest {
		return wsapi.DeviceTransferRequest{DeviceID: d.String(), Confirm: d.String(), TargetWorkspaceID: personal.String()}
	}
	for what, d := range map[string]uuid.UUID{"a number others read": device, "no number": uuid.New()} {
		n = rec.count()
		if f := ask(t, c.console, owner, wsapi.TypeDeviceTransfer, moveOf(d)); f.Type != wsapi.TypeError {
			t.Fatalf("a move of %s: %s", what, f.Type)
		}
		if calls := rec.since(n); len(calls) != 0 {
			t.Fatalf("a move of %s asked the platform: %+v", what, calls)
		}
	}
	mine := c.linkedDevice(t, "Pessoal")
	c.reads(t, c.owner, mine)
	n = rec.count()
	if f := ask(t, c.console, owner, wsapi.TypeDeviceTransfer, moveOf(mine)); f.Type != wsapi.TypeDeviceTransferred {
		t.Fatalf("a move: %s %s", f.Type, f.Payload)
	}
	rec.one(t, n, "mover", membership.ActTransfer, always(c.owner))

	// A deletion and a recovery.
	n = rec.count()
	if f := ask(t, c.console, owner, wsapi.TypeDeviceDelete, deleteFrame(device, reader)); f.Type == wsapi.TypeError {
		t.Fatalf("a deletion: %s", f.Payload)
	}
	rec.one(t, n, "fresh", wsapi.TypeDeviceDelete, ifStale(c.owner))
	n = rec.count()
	if f := ask(t, c.console, owner, wsapi.TypeDeviceRecover, wsapi.RecoverRequest{DeviceID: device.String(), Confirm: device.String()}); f.Type == wsapi.TypeError {
		t.Fatalf("a recovery: %s", f.Payload)
	}
	rec.one(t, n, "fresh", wsapi.TypeDeviceRecover, ifStale(c.owner))

	// Refused, as at enforce, every gated act changes nothing.
	other := c.linkedDevice(t, "Suporte")
	c.reads(t, c.owner, other)
	c.reads(t, reader, other)
	otherRef := wsapi.DeviceRef{DeviceID: other.String()}
	stopped := c.linkedDevice(t, "Parado")
	c.reads(t, c.owner, stopped)
	if err := c.devices.SetPaused(ctx, c.tenant.String(), stopped.String(), true); err != nil {
		t.Fatal(err)
	}
	stoppedRef := wsapi.DeviceRef{DeviceID: stopped.String()}
	rec.set(membership.ErrMembershipsUnconfirmed, nil)
	refused := func(what, frame string, body any) {
		t.Helper()
		wantError(t, ask(t, c.console, owner, frame, body), wsapi.ErrCodeMembershipsUnconfirmed)
	}
	refused("a stop", wsapi.TypeDeviceStop, otherRef)
	n = rec.count()
	refused("a resume", wsapi.TypeDeviceStart, stoppedRef)
	rec.one(t, n, "fresh", wsapi.TypeDeviceStart, ifStale(c.owner))
	if !c.paused(t, c.tenant, stopped) {
		t.Fatal("a refused resume lifted the pause")
	}
	if d, err := c.devices.Get(ctx, c.tenant.String(), other.String()); err != nil || d.Paused {
		t.Fatalf("a refused stop paused the number: %+v %v", d, err)
	}
	refused("a grant", wsapi.TypeGrantAdd, wsapi.GrantRequest{DeviceID: other.String(), UserID: second.String(), Epoch: 1, SealedDSK: []byte("grant"),
		Fingerprint: grantFingerprint(t, store.NewKeys(c.pool), c.tenant, other, 1)})
	refused("a revocation", wsapi.TypeGrantRevoke, wsapi.GrantRevoke{DeviceID: other.String(), UserID: reader.String()})
	var grants int
	if err := pg.InTenantTx(ctx, c.pool, c.tenant.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM device_key_grants WHERE device_id = $1`, other).Scan(&grants)
	}); err != nil || grants != 2 {
		t.Fatalf("%d grants after a refused grant and revocation, want 2: %v", grants, err)
	}
	keys, err := c.keys.List(ctx, c.tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	refused("a key", wsapi.TypeKeyCreate, wsapi.APIKeyRequest{Name: "erp2", Scope: "read"})
	if after, err := c.keys.List(ctx, c.tenant.String()); err != nil || len(after) != len(keys) {
		t.Fatalf("a refused key was issued: %d, %d %v", len(keys), len(after), err)
	}
	pub, _, err := seal.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	devices, err := c.devices.List(ctx, c.tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	n = rec.count()
	refused("a pairing", wsapi.TypePair, wsapi.PairRequest{Method: "qr", ArchivePublicKey: pub.Bytes(),
		Grants: []wsapi.KeyGrant{{UserID: c.owner.String(), SealedDSK: []byte("g")}, {UserID: reader.String(), SealedDSK: []byte("g")}}})
	rec.one(t, n, "fresh", wsapi.TypePair, ifStale(c.owner), always(reader))
	if after, err := c.devices.List(ctx, c.tenant.String()); err != nil || len(after) != len(devices) {
		t.Fatalf("a refused pairing made a number: %d, %d %v", len(devices), len(after), err)
	}
	// A retried pairing: the person IfStale, its grants as they were.
	pending := uuid.MustParse(c.deviceWithKey(t, "Pendente"))
	retry := wsapi.PairRequest{DeviceID: pending.String(), Resume: true, Method: "qr"}
	n = rec.count()
	refused("a retried pairing", wsapi.TypePair, retry)
	rec.one(t, n, "fresh", wsapi.TypePair, ifStale(c.owner))
	// A key's pairing is the workspace's own act: never gated.
	n = rec.count()
	if f := ask(t, c.console, key, wsapi.TypePair, retry); f.Type == wsapi.TypeError && payload[wsapi.Error](t, f).Code == wsapi.ErrCodeMembershipsUnconfirmed {
		t.Fatalf("a key's pairing was refused: %s", f.Payload)
	}
	if calls := rec.since(n); len(calls) != 0 {
		t.Fatalf("a key's pairing was gated: %+v", calls)
	}
	refused("a deletion", wsapi.TypeDeviceDelete, deleteFrame(other, reader))
	if deleted, _, _, _ := c.row(t, other); deleted {
		t.Fatal("a refused deletion deleted the number")
	}
	if f := ask(t, c.console, owner, wsapi.TypeDeviceDelete, deleteFrame(device, reader)); f.Type != wsapi.TypeError {
		t.Fatalf("enforce let a deletion through: %s", f.Type)
	}
	rec.set(nil, nil)
	if f := ask(t, c.console, owner, wsapi.TypeDeviceDelete, deleteFrame(device, reader)); f.Type == wsapi.TypeError {
		t.Fatalf("a deletion: %s", f.Payload)
	}
	rec.set(membership.ErrMembershipsUnconfirmed, nil)
	refused("a recovery", wsapi.TypeDeviceRecover, wsapi.RecoverRequest{DeviceID: device.String(), Confirm: device.String()})
	if deleted, _, _, _ := c.row(t, device); !deleted {
		t.Fatal("a refused recovery recovered the number")
	}
	movable := c.linkedDevice(t, "Pessoal 2")
	c.reads(t, c.owner, movable)
	refused("a move", wsapi.TypeDeviceTransfer, moveOf(movable))
	rec.set(membership.ErrNotTheOnlyOwner, nil)
	wantError(t, ask(t, c.console, owner, wsapi.TypeDeviceTransfer, moveOf(movable)), wsapi.ErrCodeConflict)
	rec.set(membership.ErrMoverNotOwner, nil)
	wantError(t, ask(t, c.console, owner, wsapi.TypeDeviceTransfer, moveOf(movable)), wsapi.ErrCodeOwnerOnly)
	if d, err := c.devices.Get(ctx, c.tenant.String(), movable.String()); err != nil || d.Paused {
		t.Fatalf("a refused move touched the number: %+v %v", d, err)
	}
	rec.set(membership.ErrMembershipsUnconfirmed, nil)
	// A send goes on whatever its background check says; at enforce it
	// waits, and is refused.
	sendOther := wsapi.SendRequest{DeviceID: other.String(), Chat: send.Chat, Body: "oi"}
	wantError(t, ask(t, c.console, owner, wsapi.TypeSend, sendOther), wsapi.ErrCodeConflict)
	rec.binding.Store(true)
	refused("a send", wsapi.TypeSend, sendOther)
	for _, call := range rec.since(0) {
		if call.probe != nil {
			t.Fatalf("%s ran inside a transaction: %v", call.act, call.probe)
		}
		if call.tenant != c.tenant {
			t.Fatalf("%s asked for %s", call.act, call.tenant)
		}
	}
}

// A send never waits for its check: with every slot of the process's
// background checks taken, a further send is answered at once and its
// check is skipped, never run later.
func TestFreshnessHookSkipsPastInFlight(t *testing.T) {
	rec := &freshRecorder{hard: true}
	c := newDeletionConsoleWith(t, deletionOptions{fresh: rec})
	rec.pool = c.pool
	owner := wsapi.Hello{Session: c.token}
	device := c.linkedDevice(t, "Vendas")
	c.reads(t, c.owner, device)
	hold := make(chan struct{})
	var released sync.Once
	release := func() { released.Do(func() { close(hold) }) }
	t.Cleanup(release)
	rec.set(nil, hold)
	send := wsapi.SendRequest{DeviceID: device.String(), Chat: "5511999990000@s.whatsapp.net", Body: "oi"}
	// Each socket is a session of its own, so no minute stands between
	// their checks.
	for i := range wsapi.AtActsInFlight {
		ask(t, c.console, owner, wsapi.TypeSend, send)
		deadline := time.Now().Add(5 * time.Second)
		for rec.count() <= i && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if rec.count() != i+1 {
			t.Fatalf("check %d did not start: %d", i, rec.count())
		}
	}
	start := time.Now()
	if f := ask(t, c.console, owner, wsapi.TypeSend, send); f.Type != wsapi.TypeError || payload[wsapi.Error](t, f).Code != wsapi.ErrCodeConflict {
		t.Fatalf("a send past the slots: %s %s", f.Type, f.Payload)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("a send past the slots waited %s", took)
	}
	release()
	time.Sleep(300 * time.Millisecond)
	if n := rec.count(); n != wsapi.AtActsInFlight {
		t.Fatalf("%d checks, want %d: the skipped one ran", n, wsapi.AtActsInFlight)
	}
}

// Without the hook every act is as before it.
func TestFreshnessHookAbsent(t *testing.T) {
	c := newDeletionConsole(t)
	device := c.linkedDevice(t, "Vendas")
	c.reads(t, c.owner, device)
	if f := ask(t, c.console, wsapi.Hello{Session: c.token}, wsapi.TypeDeviceStop, wsapi.DeviceRef{DeviceID: device.String()}); f.Type == wsapi.TypeError {
		t.Fatalf("a stop without the hook: %s", f.Payload)
	}
	if d, err := c.devices.Get(context.Background(), c.tenant.String(), device.String()); err != nil || !d.Paused {
		t.Fatalf("not paused: %+v %v", d, err)
	}
}

// lateFresh is a hook whose Members comes once the console's pool exists.
type lateFresh struct {
	m atomic.Pointer[membership.Members]
}

func (l *lateFresh) RequireFresh(ctx context.Context, act string, tenant uuid.UUID, parties ...membership.Party) (membership.Verdict, error) {
	return l.m.Load().RequireFresh(ctx, act, tenant, parties...)
}

func (l *lateFresh) RequireWidening(ctx context.Context, act string, tenant uuid.UUID, parties ...membership.Party) (membership.Verdict, error) {
	return l.m.Load().RequireWidening(ctx, act, tenant, parties...)
}

func (l *lateFresh) RequireBackups(ctx context.Context, act string, tenant, device, losing uuid.UUID) (membership.Verdict, error) {
	return l.m.Load().RequireBackups(ctx, act, tenant, device, losing)
}

func (l *lateFresh) RequireMover(ctx context.Context, tenant, actor uuid.UUID) (membership.Verdict, error) {
	return l.m.Load().RequireMover(ctx, tenant, actor)
}

func (l *lateFresh) Binding(ctx context.Context) bool { return l.m.Load().Binding(ctx) }

// realHook is a console whose hook is a real Members over a fake platform,
// the contract observing, the console's team recorded and its owner linked
// to a sub with no document yet: stale.
type realHook struct {
	*deletionConsole
	fake    *membershiptest.Fake
	logs    *membershiptest.Logs
	members *membership.Members
	sub     uuid.UUID
}

func newRealHook(t *testing.T) *realHook {
	t.Helper()
	late := &lateFresh{}
	h := &realHook{deletionConsole: newDeletionConsoleWith(t, deletionOptions{fresh: late, registry: true}), logs: &membershiptest.Logs{}, sub: uuid.New()}
	secret := membershiptest.Secret(t)
	h.fake = membershiptest.StartFake(t, secret)
	client := membership.NewClient(&http.Client{}, h.fake.URL, nil)
	if err := client.Use(secret, ""); err != nil {
		t.Fatal(err)
	}
	h.members = &membership.Members{Client: client, Contract: store.NewContract(h.pool), Log: h.logs.Logger(), ModeCache: -1}
	late.m.Store(h.members)
	if _, err := h.fake.AddAccount(h.sub.String()); err != nil {
		t.Fatal(err)
	}
	h.exec(t, `UPDATE contract_state SET mode = 'observe', events_from = clock_timestamp()`)
	h.exec(t, `INSERT INTO contract_workspaces (workspace_id, kind) VALUES ($1, 'team')`, h.tenant)
	h.exec(t, `INSERT INTO platform_identities (sub, user_id, email, linked_from) VALUES ($1, $2, 'owner@id.test', 'legacy')`, h.sub, h.owner)
	return h
}

func (h *realHook) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := h.pool.Exec(context.Background(), q, args...); err != nil {
		t.Fatal(err)
	}
}

// At observe, with the real hook and the fake platform: a send's check
// makes no call and logs "stale at act"; a person's stop and resume ask the
// platform, log "would refuse" when it gets no answer, and go on all the
// same.
func TestFreshnessHookObserves(t *testing.T) {
	c := newRealHook(t)
	fake, logs, sub := c.fake, c.logs, c.sub
	ctx := context.Background()
	device := c.linkedDevice(t, "Vendas")
	c.reads(t, c.owner, device)
	owner := wsapi.Hello{Session: c.token}

	if f := ask(t, c.console, owner, wsapi.TypeSend, wsapi.SendRequest{DeviceID: device.String(), Chat: "5511999990000@s.whatsapp.net", Body: "oi"}); f.Type != wsapi.TypeError {
		t.Fatalf("a send: %s", f.Type)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(logs.Lines("freshness: stale at act", "act=message.send", sub.String())) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(logs.Lines("freshness: stale at act", "act=message.send", sub.String())) != 1 || fake.Count(contracttest.CallAccount) != 0 {
		t.Fatalf("a send's check: %d calls\n%s", fake.Count(contracttest.CallAccount), logs.String())
	}

	fake.SetDown(true)
	if f := ask(t, c.console, owner, wsapi.TypeDeviceStop, wsapi.DeviceRef{DeviceID: device.String()}); f.Type == wsapi.TypeError {
		t.Fatalf("a stop at observe: %s", f.Payload)
	}
	if d, err := c.devices.Get(ctx, c.tenant.String(), device.String()); err != nil || !d.Paused {
		t.Fatalf("the stop did not go on: %+v %v", d, err)
	}
	if len(logs.Lines("freshness: would refuse", "act=device.stop", "reason=unavailable", sub.String())) != 1 {
		t.Fatalf("no would-refuse:\n%s", logs.String())
	}
	if f := ask(t, c.console, owner, wsapi.TypeDeviceStart, wsapi.DeviceRef{DeviceID: device.String()}); payload[wsapi.Error](t, f).Code == wsapi.ErrCodeMembershipsUnconfirmed {
		t.Fatalf("a resume at observe: %s", f.Payload)
	}
	if len(logs.Lines("freshness: would refuse", "act=device.start", "reason=unavailable", sub.String())) != 1 {
		t.Fatalf("no would-refuse for the resume:\n%s", logs.String())
	}
}

// At enforce with the platform silent, over a real hook (the enforce plan's
// tests 18 and 19): what ends a call works while a send is refused, typing
// goes by the stored freshness with no GET, a paused number stays paused, a
// sync now by a reader and an API key's resume ask nothing, and a number
// deleted while the platform is asked answers not_found.
func TestFreshnessHookEnforces(t *testing.T) {
	c := newRealHook(t)
	ctx := context.Background()
	c.exec(t, `UPDATE contract_state SET mode = 'enforce', apply_read_generation = coalesce(generation, gen_random_uuid()),
		apply_read_at = clock_timestamp(), apply_read_by = 'test', apply_read_digest = sha256('test')`)
	owner, key := wsapi.Hello{Session: c.token}, wsapi.Hello{APIKey: c.apiKey}
	device := c.linkedDevice(t, "Vendas")
	c.reads(t, c.owner, device)
	ref := wsapi.DeviceRef{DeviceID: device.String()}
	chat := "5511999990000@s.whatsapp.net"
	code := func(hello wsapi.Hello, kind string, body any) string {
		t.Helper()
		f := ask(t, c.console, hello, kind, body)
		if f.Type != wsapi.TypeError {
			return ""
		}
		return payload[wsapi.Error](t, f).Code
	}
	unconfirmed := func(what, got string, want bool) {
		t.Helper()
		if (got == wsapi.ErrCodeMembershipsUnconfirmed) != want {
			t.Fatalf("%s: %q, want unconfirmed %v", what, got, want)
		}
	}

	c.fake.SetDown(true)
	typing := wsapi.ChatPresenceRequest{DeviceID: device.String(), Chat: chat, State: "composing"}
	unconfirmed("typing, stale", code(owner, wsapi.TypeChatTyping, typing), true)
	if n := c.fake.Count(contracttest.CallAccount); n != 0 {
		t.Fatalf("typing asked the platform %d times", n)
	}
	sending := wsapi.SendRequest{DeviceID: device.String(), Chat: chat, Body: "oi"}
	unconfirmed("a send", code(owner, wsapi.TypeSend, sending), true)
	call := wsapi.CallRequest{DeviceID: device.String(), CallID: "call-1"}
	for _, kind := range []string{wsapi.TypeCallHangup, wsapi.TypeCallReject, wsapi.TypeCallMedia} {
		unconfirmed(kind, code(owner, kind, call), false)
	}
	unconfirmed("answering a call", code(owner, wsapi.TypeCallAnswer, call), true)
	unconfirmed("a key's send", code(key, wsapi.TypeSend, sending), false)

	// A sync now asks nothing, by a reader who may not pause.
	reader, readerToken := c.person(t, "ana", "member")
	c.reads(t, reader, device)
	unconfirmed("a reader's sync now", code(wsapi.Hello{Session: readerToken}, wsapi.TypeDeviceStart, ref), false)
	// A paused number stays paused, and an API key's resume is not gated.
	pause := func() {
		t.Helper()
		if err := c.devices.SetPaused(ctx, c.tenant.String(), device.String(), true); err != nil {
			t.Fatal(err)
		}
	}
	pause()
	unconfirmed("a resume", code(owner, wsapi.TypeDeviceStart, ref), true)
	if !c.paused(t, c.tenant, device) {
		t.Fatal("a refused resume lifted the pause")
	}
	unconfirmed("a key's resume", code(key, wsapi.TypeDeviceStart, ref), false)

	// The platform answers, and the document does not list the team: stored at
	// observe, where a sign-in applies nothing, then asked for at enforce.
	// (At enforce that sign-in would have ended the membership.)
	other, _ := c.person(t, "bia", "admin")
	otherSub := uuid.New()
	if _, err := c.fake.AddAccount(otherSub.String()); err != nil {
		t.Fatal(err)
	}
	c.exec(t, `INSERT INTO platform_identities (sub, user_id, email, linked_from) VALUES ($1, $2, 'bia@id.test', 'legacy')`, otherSub, other)
	c.reads(t, other, device)
	c.fake.SetDown(false)
	c.exec(t, `UPDATE contract_state SET mode = 'observe'`)
	if err := c.members.SignIn(ctx, otherSub); err != nil {
		t.Fatal(err)
	}
	c.exec(t, `UPDATE contract_state SET mode = 'enforce'`)
	c.exec(t, `UPDATE contract_accounts SET fresh_at = clock_timestamp() - interval '2 hours' WHERE sub = $1`, otherSub)
	conn := dial(t, c.srv)
	send(t, conn, wsapi.TypeHello, wsapi.Hello{Session: c.sessionOf(t, c.tenant, other), Version: wsapi.Version})
	if f := read(t, conn); f.Type != wsapi.TypeWelcome {
		t.Fatalf("hello: %s %s", f.Type, f.Payload)
	}
	send(t, conn, wsapi.TypeSend, sending)
	// The refusal, or the close that the applied removal brings, whichever
	// is first.
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, raw, err := conn.Read(wait); err == nil {
		if !strings.Contains(string(raw), wsapi.ErrCodeMembershipsUnconfirmed) {
			t.Fatalf("a send of someone the team no longer lists: %s", raw)
		}
	} else if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatal(err)
	}
	refused := func() int {
		return len(c.logs.Lines("freshness: would refuse", "act=message.send", "reason=not_a_member", otherSub.String()))
	}
	// The close may come before the line.
	for deadline := time.Now().Add(5 * time.Second); refused() == 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if refused() != 1 {
		t.Fatalf("no not_a_member:\n%s", c.logs.String())
	}
}

// The number is deleted while a resume waits for the platform: not_found,
// and nothing is lifted. One resumed meanwhile goes on as a sync now.
func TestResumeReadsTheNumberAgain(t *testing.T) {
	rec := &freshRecorder{}
	c := newDeletionConsoleWith(t, deletionOptions{fresh: rec, registry: true})
	rec.pool = c.pool
	ctx := context.Background()
	owner := wsapi.Hello{Session: c.token}
	device := c.linkedDevice(t, "Vendas")
	c.reads(t, c.owner, device)
	pause := func(paused bool) {
		t.Helper()
		if err := c.devices.SetPaused(ctx, c.tenant.String(), device.String(), paused); err != nil {
			t.Fatal(err)
		}
	}
	pause(true)
	rec.during(func() { pause(false) })
	if f := ask(t, c.console, owner, wsapi.TypeDeviceStart, wsapi.DeviceRef{DeviceID: device.String()}); f.Type == wsapi.TypeError {
		t.Fatalf("resumed meanwhile: %s", f.Payload)
	}
	pause(true)
	rec.during(func() {
		c.scoped(ctx, t, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE devices SET deleted_at = clock_timestamp(), purge_after = clock_timestamp() + interval '30 days'
				WHERE id = $1`, device)
			return err
		})
	})
	wantError(t, ask(t, c.console, owner, wsapi.TypeDeviceStart, wsapi.DeviceRef{DeviceID: device.String()}), wsapi.ErrCodeNotFound)
}

// At enforce the frame waits for its verdict, every time (no once a
// minute), IfStale but for typing; the preview of a move asks as well.
func TestFreshnessHookBinds(t *testing.T) {
	rec := &freshRecorder{}
	c := newDeletionConsoleWith(t, deletionOptions{fresh: rec})
	rec.pool = c.pool
	rec.binding.Store(true)
	device := c.linkedDevice(t, "Vendas")
	c.reads(t, c.owner, device)
	conn := connect(t, c.console, wsapi.Hello{Session: c.token})
	id, chat, group := device.String(), "5511999990000@s.whatsapp.net", "120363000000000001@g.us"
	call := wsapi.CallRequest{DeviceID: id, CallID: "call-1"}
	for i, f := range []struct {
		kind string
		body any
		how  membership.How
		none bool
	}{
		{kind: wsapi.TypeSend, body: wsapi.SendRequest{DeviceID: id, Chat: chat, Body: "oi"}, how: membership.IfStale},
		{kind: wsapi.TypeSend, body: wsapi.SendRequest{DeviceID: id, Chat: chat, Body: "oi"}, how: membership.IfStale},
		{kind: wsapi.TypeGroupCreate, body: wsapi.GroupCreateRequest{DeviceID: id, Name: "Equipe", Participants: []string{"5511999990001"}}, how: membership.IfStale},
		{kind: wsapi.TypeGroupLeave, body: wsapi.GroupLeaveRequest{DeviceID: id, Chat: group}, how: membership.IfStale},
		{kind: wsapi.TypeCallStart, body: wsapi.CallStartRequest{DeviceID: id, Chat: chat}, how: membership.IfStale},
		{kind: wsapi.TypeCallAnswer, body: call, how: membership.IfStale},
		{kind: wsapi.TypeChatTyping, body: wsapi.ChatPresenceRequest{DeviceID: id, Chat: chat, State: "composing"}, how: membership.Stored},
		{kind: wsapi.TypeCallHangup, body: call, none: true},
		{kind: wsapi.TypeCallReject, body: call, none: true},
		{kind: wsapi.TypeCallMedia, body: call, none: true},
		{kind: wsapi.TypeCallsList, body: wsapi.CallsListRequest{DeviceID: id}, none: true},
		{kind: wsapi.TypeDeviceTransferPreview, body: wsapi.DeviceRef{DeviceID: id}, how: membership.IfStale},
	} {
		n := rec.count()
		request(t, conn, "r"+strconv.Itoa(i), f.kind, f.body)
		replyTo(t, conn, "r"+strconv.Itoa(i))
		// The verdict came before the answer, so the calls are all made.
		if f.none {
			if calls := rec.since(n); len(calls) != 0 {
				t.Fatalf("%s was gated: %+v", f.kind, calls)
			}
			continue
		}
		rec.one(t, n, "fresh", f.kind, membership.Party{User: c.owner, How: f.how})
	}
}

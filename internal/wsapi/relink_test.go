package wsapi_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.mau.fi/whatsmeow/types"

	"whatserver2/internal/crypto/seal"
	"whatserver2/internal/migrate"
	"whatserver2/internal/pg"
	"whatserver2/internal/pgtest"
	"whatserver2/internal/relink"
	"whatserver2/internal/store"
	"whatserver2/internal/wa"
	"whatserver2/internal/wsapi"
)

// Fictional accounts only.
const (
	relinkPN  = "155501000951"
	relinkLID = "100000000000951"
)

// scriptedPairer hands each started pairing to the test.
type scriptedPairer struct {
	mu      sync.Mutex
	started chan *scriptedPairing
	// busySince, when set, is a pairing of every number in this process.
	busySince time.Time
	// held: this process holds every number; released counts the holds
	// somebody asked it to release.
	held     bool
	released int
}

type scriptedPairing struct{ events chan wa.PairEvent }

func (p *scriptedPairing) Events() <-chan wa.PairEvent { return p.events }
func (p *scriptedPairing) Cancel()                     {}

func (p *scriptedPairer) PairingSince(string) (time.Time, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.busySince, !p.busySince.IsZero()
}
func (p *scriptedPairer) Holds(string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.held
}
func (p *scriptedPairer) ReleaseStale(context.Context, string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.released++
	return false
}
func (p *scriptedPairer) StartPairing(context.Context, string, string, wa.ReceiptPolicy, wa.PairOptions) (relink.Pairing, error) {
	s := &scriptedPairing{events: make(chan wa.PairEvent, 8)}
	p.started <- s
	return s, nil
}

// relinkConsole is newConsole with a relink service on a scripted pairer,
// and a log that keeps every line.
type relinkConsole struct {
	*console
	pairer *scriptedPairer
	log    *strings.Builder
	logMu  *sync.Mutex
}

type lockedWriter struct {
	mu *sync.Mutex
	b  *strings.Builder
}

func (w lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func newRelinkConsole(t *testing.T) *relinkConsole {
	t.Helper()
	return newRelinkConsoleOver(t, nil)
}

// newRelinkConsoleOver is newRelinkConsole with the relink service reading
// its numbers from over, the server's own when nil.
func newRelinkConsoleOver(t *testing.T, over *store.Devices) *relinkConsole {
	t.Helper()
	pool := pgtest.Fresh(t, migrate.Run)
	ctx := context.Background()
	var tenantID string
	if err := pool.QueryRow(ctx, `INSERT INTO tenants (name) VALUES ('acme') RETURNING id::text`).Scan(&tenantID); err != nil {
		t.Fatal(err)
	}
	keys := store.NewAPIKeys(pool)
	apiKey, err := keys.Issue(ctx, tenantID, "ci")
	if err != nil {
		t.Fatal(err)
	}
	users, devices := store.NewUsers(pool), store.NewDevices(pool)
	if over == nil {
		over = devices
	}
	rc := &relinkConsole{pairer: &scriptedPairer{started: make(chan *scriptedPairing, 4)}, log: &strings.Builder{}, logMu: &sync.Mutex{}}
	lg := slog.New(slog.NewTextHandler(lockedWriter{rc.logMu, rc.log}, nil))
	srv := httptest.NewServer(wsapi.NewServer(wsapi.Config{
		Keys: keys, Sessions: users, Accounts: users,
		Devices: devices, Messages: store.NewMessages(pool), Keys2: store.NewKeys(pool), Storage: store.NewStorage(pool),
		Relink: &relink.Service{Devices: over, Pairer: rc.pairer, Log: lg},
		Log:    lg,
	}))
	t.Cleanup(srv.Close)
	rc.console = &console{srv: srv, pool: pool, tenant: uuid.MustParse(tenantID), apiKey: apiKey, devices: devices, users: users, keys: keys}
	return rc
}

// loggedOut is a number its phone logged out, with the owner's key.
func (c *relinkConsole) loggedOut(t *testing.T, owner uuid.UUID) string {
	t.Helper()
	ctx := context.Background()
	dev, err := c.devices.Create(ctx, c.tenant.String(), "Loja", wa.ModePassive)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.devices.SetIdentity(ctx, c.tenant.String(), dev.ID, wa.Identity{
		PN:  types.JID{User: relinkPN, Device: 3, Server: types.DefaultUserServer},
		LID: types.JID{User: relinkLID, Device: 3, Server: types.HiddenUserServer},
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.devices.SetStatus(ctx, c.tenant.String(), dev.ID, wa.StatusLoggedOut, "unlinked (logged out)"); err != nil {
		t.Fatal(err)
	}
	pub, _, err := seal.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keys := store.NewKeys(c.pool)
	if err := keys.CreateArchiveKey(ctx, c.tenant, uuid.MustParse(dev.ID), 1, pub); err != nil {
		t.Fatal(err)
	}
	if err := keys.PutGrant(ctx, store.Grant{TenantID: c.tenant, DeviceID: uuid.MustParse(dev.ID), UserID: owner, Epoch: 1, SealedDSK: []byte("grant"), Fingerprint: grantFingerprint(t, keys, c.tenant, uuid.MustParse(dev.ID), 1)}, &owner); err != nil {
		t.Fatal(err)
	}
	return dev.ID
}

func (c *relinkConsole) open(t *testing.T, hello wsapi.Hello) *websocket.Conn {
	t.Helper()
	conn := dial(t, c.srv)
	hello.Version = wsapi.Version
	send(t, conn, wsapi.TypeHello, hello)
	if f := read(t, conn); f.Type != wsapi.TypeWelcome {
		t.Fatalf("handshake: %s %s", f.Type, f.Payload)
	}
	return conn
}

func relinkOf(device string) wsapi.PairRequest {
	return wsapi.PairRequest{DeviceID: device, Relink: true, Method: "qr"}
}

// Who may link a number again, refused in this order: a key of any scope
// (never step_up_required, which would read as if it could pass), a member,
// then an admin whose sign-in is older than the step-up window.
func TestRelinkWho(t *testing.T) {
	ctx := context.Background()
	c := newRelinkConsole(t)
	ownerToken := c.account(t, "owner@acme.test", "owner")
	owner, err := c.users.Session(ctx, ownerToken)
	if err != nil {
		t.Fatal(err)
	}
	device := c.loggedOut(t, owner.UserID)

	wantError(t, ask(t, c.console, wsapi.Hello{APIKey: c.apiKey}, wsapi.TypePair, relinkOf(device)), wsapi.ErrCodeNotAuthorized)
	member := c.account(t, "member@acme.test", "member")
	wantError(t, ask(t, c.console, wsapi.Hello{Session: member}, wsapi.TypePair, relinkOf(device)), wsapi.ErrCodeNotAuthorized)

	admin := c.account(t, "admin@acme.test", "admin")
	session, err := c.users.Session(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.pool.Exec(ctx, `UPDATE sessions SET authenticated_at = now() - interval '11 minutes' WHERE id = $1`, session.ID); err != nil {
		t.Fatal(err)
	}
	wantError(t, ask(t, c.console, wsapi.Hello{Session: admin}, wsapi.TypePair, relinkOf(device)), wsapi.ErrCodeStepUpRequired)

	select {
	case <-c.pairer.started:
		t.Fatal("a refused caller started a pairing")
	default:
	}
}

// A relink keeps the number as it is: anything a new number's pairing would
// carry is refused, and so is a typed code.
func TestRelinkRequestShape(t *testing.T) {
	c := newRelinkConsole(t)
	token := c.account(t, "owner@acme.test", "owner")
	device := uuid.NewString()
	for name, req := range map[string]wsapi.PairRequest{
		"by code":    {DeviceID: device, Relink: true, Method: "code"},
		"a phone":    {DeviceID: device, Relink: true, Phone: "155501000000"},
		"a label":    {DeviceID: device, Relink: true, Label: "x"},
		"a key":      {DeviceID: device, Relink: true, ArchivePublicKey: []byte("k")},
		"grants":     {DeviceID: device, Relink: true, Grants: []wsapi.KeyGrant{{UserID: device, SealedDSK: []byte("g")}}},
		"orphan":     {DeviceID: device, Relink: true, Orphan: true},
		"a resume":   {DeviceID: device, Relink: true, Resume: true},
		"a receipts": {DeviceID: device, Relink: true, ReceiptMode: "active"},
		"no uuid":    {DeviceID: "abc", Relink: true},
	} {
		t.Run(name, func(t *testing.T) {
			wantError(t, ask(t, c.console, wsapi.Hello{Session: token}, wsapi.TypePair, req), wsapi.ErrCodeBadRequest)
		})
	}
}

// The frames of a relink carry no phone number, no LID and no account, and
// item_busy carries whole seconds to wait: a refused scan, then a link.
func TestRelinkFramesCarryNoPhone(t *testing.T) {
	ctx := context.Background()
	c := newRelinkConsole(t)
	token := c.account(t, "owner@acme.test", "owner")
	owner, err := c.users.Session(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	device := c.loggedOut(t, owner.UserID)
	var frames []string

	conn := c.open(t, wsapi.Hello{Session: token})
	send(t, conn, wsapi.TypePair, relinkOf(device))
	p := <-c.pairer.started
	p.events <- wa.PairEvent{Kind: wa.PairEventQR, Code: "2@test-ref-not-real", Expires: time.Now().Add(time.Minute)}
	f := read(t, conn)
	if f.Type != wsapi.TypePairQR {
		t.Fatalf("frame %s %s, want the QR", f.Type, f.Payload)
	}
	frames = append(frames, string(f.Payload))
	p.events <- wa.PairEvent{Kind: wa.PairEventError, Err: &wa.OtherAccount{Half: "phone"}}
	close(p.events)
	f = read(t, conn)
	e := wantError(t, f, wsapi.ErrCodeOtherAccount)
	if e.RetryAfter != 0 {
		t.Fatalf("retry_after %d on other_account", e.RetryAfter)
	}
	frames = append(frames, string(f.Payload))

	send(t, conn, wsapi.TypePair, relinkOf(device))
	p = <-c.pairer.started
	p.events <- wa.PairEvent{Kind: wa.PairEventSuccess}
	close(p.events)
	f = read(t, conn)
	if f.Type != wsapi.TypePairSuccess {
		t.Fatalf("frame %s %s, want success", f.Type, f.Payload)
	}
	frames = append(frames, string(f.Payload))

	c.logMu.Lock()
	logged := c.log.String()
	c.logMu.Unlock()
	for _, text := range append(frames, logged) {
		if strings.Contains(text, relinkPN) || strings.Contains(text, relinkLID) {
			t.Fatalf("a frame or a log line names the account: %s", text)
		}
	}
	if strings.Contains(logged, "test-ref-not-real") {
		t.Fatal("a QR reached the log")
	}
	if !strings.Contains(logged, "relink refused") || !strings.Contains(logged, "code=other_account") || !strings.Contains(logged, "half=phone") {
		t.Fatalf("no refusal line with its code and half: %s", logged)
	}
}

// A second relink of a number while this process pairs it is item_busy,
// with the seconds left in WhatsApp's window, at least 1.
func TestRelinkItemBusyRetryAfter(t *testing.T) {
	ctx := context.Background()
	c := newRelinkConsole(t)
	token := c.account(t, "owner@acme.test", "owner")
	owner, err := c.users.Session(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	device := c.loggedOut(t, owner.UserID)
	for _, since := range []time.Duration{time.Second, wa.PairWindow - 300*time.Millisecond, wa.PairWindow + time.Minute} {
		c.pairer.mu.Lock()
		c.pairer.busySince = time.Now().Add(-since)
		c.pairer.mu.Unlock()
		e := wantError(t, ask(t, c.console, wsapi.Hello{Session: token}, wsapi.TypePair, relinkOf(device)), wsapi.ErrCodeItemBusy)
		if e.RetryAfter < 1 || e.RetryAfter > int(wa.PairWindow.Seconds()) {
			t.Fatalf("paired for %s: retry_after %d, want 1 to 160", since, e.RetryAfter)
		}
	}
}

// A stop keeps a logged-out number logged out, in the row, the answer and
// the broadcast: it stays a number to link again.
func TestPauseKeepsLoggedOut(t *testing.T) {
	ctx := context.Background()
	c := newRelinkConsole(t)
	token := c.account(t, "owner@acme.test", "owner")
	owner, err := c.users.Session(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	device := c.loggedOut(t, owner.UserID)
	f := ask(t, c.console, wsapi.Hello{Session: token}, wsapi.TypeDeviceStop, wsapi.DeviceRef{DeviceID: device})
	if f.Type != wsapi.TypeDeviceStatus {
		t.Fatalf("frame %s %s", f.Type, f.Payload)
	}
	if got := payload[wsapi.DeviceStatus](t, f); got.Status != string(wa.StatusLoggedOut) {
		t.Fatalf("the stop answered %q", got.Status)
	}
	d, err := c.devices.Get(ctx, c.tenant.String(), device)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Paused || d.Status != wa.StatusLoggedOut {
		t.Fatalf("after the stop paused=%v status=%s", d.Paused, d.Status)
	}
}

// Wappie's own relink while a move out of the workspace runs, in any
// process (its hold): workspace_busy with its wait, before any QR and
// before the storage pause (DS56). Once the move ended, the pause it left
// holds nothing: the relink starts.
func TestRelinkDuringAMove(t *testing.T) {
	ctx := context.Background()
	c := newRelinkConsole(t)
	token := c.account(t, "owner@acme.test", "owner")
	owner, err := c.users.Session(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	device := c.loggedOut(t, owner.UserID)
	release, err := c.devices.HoldMove(ctx, c.tenant, uuid.MustParse(device))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	e := wantError(t, ask(t, c.console, wsapi.Hello{Session: token}, wsapi.TypePair, relinkOf(device)), wsapi.ErrCodeWorkspaceBusy)
	if e.RetryAfter != int(store.MoveBusyRetry/time.Second) || e.Message == "" {
		t.Fatalf("a relink during a move: %+v", e)
	}
	if _, err := c.pool.Exec(ctx, `UPDATE tenants SET storage_paused_at = now() WHERE id = $1`, c.tenant); err != nil {
		t.Fatal(err)
	}
	wantError(t, ask(t, c.console, wsapi.Hello{Session: token}, wsapi.TypePair, relinkOf(device)), wsapi.ErrCodeWorkspaceBusy)
	release()
	wantError(t, ask(t, c.console, wsapi.Hello{Session: token}, wsapi.TypePair, relinkOf(device)), wsapi.ErrCodeStoragePaused)
	if _, err := c.pool.Exec(ctx, `UPDATE tenants SET storage_paused_at = NULL WHERE id = $1`, c.tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := c.devices.PauseForMove(ctx, c.tenant, uuid.MustParse(device)); err != nil {
		t.Fatal(err)
	}
	conn := c.open(t, wsapi.Hello{Session: token})
	send(t, conn, wsapi.TypePair, relinkOf(device))
	select {
	case p := <-c.pairer.started:
		close(p.events)
	case <-time.After(10 * time.Second):
		t.Fatal("a relink after the move did not start")
	}
}

// A recovered number that waits for a place is not linked again over the
// socket while there is none, and pairs nothing; any other logged-out number
// is, over the plan too.
func TestRelinkWithNoPlace(t *testing.T) {
	ctx := context.Background()
	c := newRelinkConsole(t)
	token := c.account(t, "owner@acme.test", "owner")
	owner, err := c.users.Session(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	device := c.loggedOut(t, owner.UserID)
	exec := func(query string, args ...any) {
		t.Helper()
		if err := pg.InTenantTx(ctx, c.pool, c.tenant.String(), func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, query, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO workspace_capacity (tenant_id, max_devices) VALUES ($1, 0)`, c.tenant)
	exec(`UPDATE devices SET paused = true, pause_cause = 'no_place' WHERE id = $1`, device)
	e := wantError(t, ask(t, c.console, wsapi.Hello{Session: token}, wsapi.TypePair, relinkOf(device)), wsapi.ErrCodeCapacityReached)
	if e.Message == "" || e.RetryAfter != 0 {
		t.Fatalf("the refusal: %+v", e)
	}
	select {
	case <-c.pairer.started:
		t.Fatal("a number with no place pairs")
	default:
	}
	exec(`UPDATE devices SET pause_cause = 'person' WHERE id = $1`, device)
	conn := c.open(t, wsapi.Hello{Session: token})
	send(t, conn, wsapi.TypePair, relinkOf(device))
	select {
	case p := <-c.pairer.started:
		p.events <- wa.PairEvent{Kind: wa.PairEventError, Err: wa.ErrLinkFailed}
		close(p.events)
		wantError(t, read(t, conn), wsapi.ErrCodeConnectFailed)
	case <-time.After(20 * time.Second):
		t.Fatal("a number that waits for nothing does not pair over the plan")
	}
}

// inTenant runs query in the workspace.
func (c *relinkConsole) inTenant(t *testing.T, query string, args ...any) {
	t.Helper()
	ctx := context.Background()
	if err := pg.InTenantTx(ctx, c.pool, c.tenant.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, query, args...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// detailOf is device.info's answer, decoded, and its relink as it is on the
// wire ("" when absent).
func (c *relinkConsole) detailOf(t *testing.T, hello wsapi.Hello, device string) (wsapi.DeviceDetail, string) {
	t.Helper()
	f := ask(t, c.console, hello, wsapi.TypeDeviceInfo, wsapi.DeviceRef{DeviceID: device})
	if f.Type != wsapi.TypeDeviceDetail {
		t.Fatalf("device.info: %s %s", f.Type, f.Payload)
	}
	var raw struct {
		Relink json.RawMessage `json:"relink"`
	}
	if err := json.Unmarshal(f.Payload, &raw); err != nil {
		t.Fatal(err)
	}
	return payload[wsapi.DeviceDetail](t, f), string(raw.Relink)
}

// device.info says why a logged-out number cannot be linked again now, with
// every code of the relink's checks, at once: the owner's sign-in here is an
// hour old. The relink itself then answers the same code.
func TestDeviceInfoSaysWhyNoRelink(t *testing.T) {
	ctx := context.Background()
	c := newRelinkConsole(t)
	token := c.account(t, "owner@acme.test", "owner")
	owner, err := c.users.Session(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	signedIn := func(ago string) {
		t.Helper()
		if _, err := c.pool.Exec(ctx, `UPDATE sessions SET authenticated_at = now() - $2::interval WHERE id = $1`, owner.ID, ago); err != nil {
			t.Fatal(err)
		}
	}
	hello := wsapi.Hello{Session: token}
	device := c.loggedOut(t, owner.UserID)
	other, err := c.devices.Create(ctx, c.tenant.String(), "Outro", wa.ModePassive)
	if err != nil {
		t.Fatal(err)
	}
	pairs := func(since time.Time) {
		c.pairer.mu.Lock()
		defer c.pairer.mu.Unlock()
		c.pairer.busySince = since
	}
	var release func()
	for _, tc := range []struct {
		code      string
		set, undo func()
	}{
		{wsapi.ErrCodeItemBusy, func() { pairs(time.Now().Add(-100 * time.Second)) }, func() { pairs(time.Time{}) }},
		{wsapi.ErrCodeWorkspaceBusy, func() {
			if release, err = c.devices.HoldMove(ctx, c.tenant, uuid.New()); err != nil {
				t.Fatal(err)
			}
		}, func() { release() }},
		{wsapi.ErrCodeReadOnly, func() { c.inTenant(t, `UPDATE devices SET lid = NULL WHERE id = $1`, device) },
			func() { c.inTenant(t, `UPDATE devices SET lid = $2 WHERE id = $1`, device, relinkLID+":3@lid") }},
		{wsapi.ErrCodeNoReader, func() {
			c.inTenant(t, `UPDATE workspace_memberships SET expires_at = now() + interval '1 day' WHERE user_id = $1`, owner.UserID)
		}, func() {
			c.inTenant(t, `UPDATE workspace_memberships SET expires_at = NULL WHERE user_id = $1`, owner.UserID)
		}},
		{wsapi.ErrCodeNumberHeld, func() {
			c.inTenant(t, `UPDATE devices SET pn = $2, status = 'online' WHERE id = $1`, other.ID, relinkPN+":9@s.whatsapp.net")
		}, func() { c.inTenant(t, `UPDATE devices SET pn = NULL, status = 'new' WHERE id = $1`, other.ID) }},
		{wsapi.ErrCodeCapacityReached, func() {
			c.inTenant(t, `INSERT INTO workspace_capacity (tenant_id, max_devices) VALUES ($1, 0)`, c.tenant)
			c.inTenant(t, `UPDATE devices SET paused = true, pause_cause = 'no_place' WHERE id = $1`, device)
		}, func() { c.inTenant(t, `UPDATE workspace_capacity SET max_devices = 50 WHERE tenant_id = $1`, c.tenant) }},
	} {
		tc.set()
		signedIn("1 hour")
		got, _ := c.detailOf(t, hello, device)
		if got.Relink == nil || got.Relink.Code != tc.code {
			t.Fatalf("%s: relink %+v", tc.code, got.Relink)
		}
		signedIn("1 minute")
		e := wantError(t, ask(t, c.console, hello, wsapi.TypePair, relinkOf(device)), tc.code)
		waits := tc.code == wsapi.ErrCodeItemBusy || tc.code == wsapi.ErrCodeWorkspaceBusy
		if d := got.Relink.RetryAfter - e.RetryAfter; (got.Relink.RetryAfter > 0) != waits || d < 0 || d > 20 {
			t.Fatalf("%s: retry_after %d, the relink's %d", tc.code, got.Relink.RetryAfter, e.RetryAfter)
		}
		tc.undo()
		// Explicit when it may be: this last one waited for a place, and
		// has one now.
		if _, wire := c.detailOf(t, hello, device); wire != `{"code":""}` {
			t.Fatalf("after %s: relink %s", tc.code, wire)
		}
	}

	// device.rename answers the same detail.
	f := ask(t, c.console, hello, wsapi.TypeDeviceRename, wsapi.DeviceRename{DeviceID: device, Label: "Loja 2"})
	if got := payload[wsapi.DeviceDetail](t, f); f.Type != wsapi.TypeDeviceDetail || got.Relink == nil || got.Relink.Code != "" {
		t.Fatalf("a rename: %s %s", f.Type, f.Payload)
	}

	// Absent for a number that is not logged out, a move running or not.
	if release, err = c.devices.HoldMove(ctx, c.tenant, uuid.New()); err != nil {
		t.Fatal(err)
	}
	defer release()
	for _, status := range []wa.Status{wa.StatusOnline, wa.StatusOffline, wa.StatusNew, wa.StatusPairing, wa.StatusBanned} {
		if err := c.devices.SetStatus(ctx, c.tenant.String(), device, status, "test"); err != nil {
			t.Fatal(err)
		}
		if _, wire := c.detailOf(t, hello, device); wire != "" {
			t.Fatalf("%s: relink %s", status, wire)
		}
	}
}

// A deleted number's relink, in the deleted list and in the recovery's
// preflight, is what device.info says once the number is back.
func TestDeletedNumberSaysWhyNoRelink(t *testing.T) {
	ctx := context.Background()
	c := newRelinkConsole(t)
	token := c.account(t, "owner@acme.test", "owner")
	session, err := c.users.Session(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	owner, hello := session.UserID, wsapi.Hello{Session: token}
	device := c.loggedOut(t, owner)
	id := uuid.MustParse(device)
	other, err := c.devices.Create(ctx, c.tenant.String(), "Outro", wa.ModePassive)
	if err != nil {
		t.Fatal(err)
	}
	suspended, err := c.users.Session(ctx, c.account(t, "reader@acme.test", "member"))
	if err != nil {
		t.Fatal(err)
	}
	// said is what the list and the preflight say of the number: the same.
	said := func(name string) (wsapi.DeletedNumber, string) {
		t.Helper()
		f := ask(t, c.console, hello, wsapi.TypeDevicesDeleted, nil)
		list := payload[wsapi.DeletedNumbers](t, f)
		if len(list.Numbers) != 1 {
			t.Fatalf("%s: the list %s", name, f.Payload)
		}
		var rows struct {
			Numbers []struct {
				Relink json.RawMessage `json:"relink"`
			} `json:"numbers"`
		}
		if err := json.Unmarshal(f.Payload, &rows); err != nil {
			t.Fatal(err)
		}
		f = ask(t, c.console, hello, wsapi.TypeDeviceRecoverCheck, wsapi.DeviceRef{DeviceID: device})
		var check struct {
			Relink json.RawMessage `json:"relink"`
			Purge  *bool           `json:"purge_started"`
		}
		if err := json.Unmarshal(f.Payload, &check); err != nil {
			t.Fatal(err)
		}
		n, wire := list.Numbers[0], string(rows.Numbers[0].Relink)
		if string(check.Relink) != wire || check.Purge == nil || *check.Purge != n.PurgeStarted {
			t.Fatalf("%s: the list says %s, purge_started %v; the preflight %s", name, wire, n.PurgeStarted, f.Payload)
		}
		return n, wire
	}
	exclude := func(readers ...uuid.UUID) {
		t.Helper()
		if _, err := c.devices.Quarantine(ctx, c.tenant, owner, id, readers); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, code string
		set, undo  func()
	}{
		{"nothing against it", "", func() {}, func() {}},
		{"half an identity", wsapi.ErrCodeReadOnly, func() { c.inTenant(t, `UPDATE devices SET lid = NULL WHERE id = $1`, device) },
			func() { c.inTenant(t, `UPDATE devices SET lid = $2 WHERE id = $1`, device, relinkLID+":3@lid") }},
		{"nobody holds its key", wsapi.ErrCodeNoReader, func() {
			c.inTenant(t, `UPDATE device_archive_keys SET retired_at = now() WHERE device_id = $1`, device)
		}, func() {
			c.inTenant(t, `UPDATE device_archive_keys SET retired_at = NULL WHERE device_id = $1`, device)
		}},
		{"its account linked as another number", wsapi.ErrCodeNumberHeld, func() {
			c.inTenant(t, `UPDATE devices SET pn = $2, status = 'online' WHERE id = $1`, other.ID, relinkPN+":9@s.whatsapp.net")
		}, func() { c.inTenant(t, `UPDATE devices SET pn = NULL, status = 'new' WHERE id = $1`, other.ID) }},
		{"no place", wsapi.ErrCodeCapacityReached, func() {
			c.inTenant(t, `INSERT INTO workspace_capacity (tenant_id, max_devices) VALUES ($1, 0)`, c.tenant)
		}, func() { c.inTenant(t, `DELETE FROM workspace_capacity WHERE tenant_id = $1`, c.tenant) }},
	} {
		tc.set()
		exclude()
		n, wire := said(tc.name)
		if want := `{"code":"` + tc.code + `"}`; wire != want || n.PurgeStarted || !n.Recoverable {
			t.Fatalf("%s: relink %s of %+v, want %s", tc.name, wire, n, want)
		}
		if _, err := c.devices.Recover(ctx, c.tenant, owner, id); err != nil {
			t.Fatal(err)
		}
		if _, back := c.detailOf(t, hello, device); back != wire {
			t.Fatalf("%s: relink %s while deleted, %s once back", tc.name, wire, back)
		}
		tc.undo()
	}

	// Only a suspended person holds the key: key_holders does not count the
	// copy, and the relink does.
	keys := store.NewKeys(c.pool)
	if err := keys.PutGrant(ctx, store.Grant{TenantID: c.tenant, DeviceID: id, UserID: suspended.UserID, Epoch: 1, SealedDSK: []byte("grant"),
		Fingerprint: grantFingerprint(t, keys, c.tenant, id, 1)}, &owner); err != nil {
		t.Fatal(err)
	}
	exclude(suspended.UserID)
	c.excluded(t, `DELETE FROM device_key_grants WHERE device_id = $1 AND user_id = $2`, id, owner)
	c.excluded(t, `UPDATE users SET status = 'disabled' WHERE id = $1`, suspended.UserID)
	if n, wire := said("a suspended holder"); wire != `{"code":""}` || n.KeyHolders != 0 {
		t.Fatalf("a suspended holder: relink %s, %d key holders", wire, n.KeyHolders)
	}

	// Absent for a banned number, and for one whose purge began, which says so.
	c.excluded(t, `UPDATE devices SET status = 'banned' WHERE id = $1`, id)
	if n, wire := said("banned"); wire != "" || n.PurgeStarted {
		t.Fatalf("banned: relink %s of %+v", wire, n)
	}
	c.excluded(t, `UPDATE devices SET status = 'logged_out', purge_started_at = clock_timestamp() WHERE id = $1`, id)
	if n, wire := said("half purged"); wire != "" || !n.PurgeStarted || n.Recoverable {
		t.Fatalf("half purged: relink %s of %+v", wire, n)
	}
}

// excluded is inTenant with deleted numbers visible.
func (c *relinkConsole) excluded(t *testing.T, query string, args ...any) {
	t.Helper()
	ctx := context.Background()
	if err := pg.InTenantTx(ctx, c.pool, c.tenant.String(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.device_quarantine', 'on', true)`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, query, args...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// Only a signed-in owner or admin is told why: a member who reads the number,
// or manages it too, and an API key of any scope get the detail without it.
func TestDeviceInfoRelinkWho(t *testing.T) {
	ctx := context.Background()
	c := newRelinkConsole(t)
	owner, err := c.users.Session(ctx, c.account(t, "owner@acme.test", "owner"))
	if err != nil {
		t.Fatal(err)
	}
	device := c.loggedOut(t, owner.UserID)
	c.inTenant(t, `UPDATE devices SET lid = NULL WHERE id = $1`, device)

	if _, wire := c.detailOf(t, wsapi.Hello{Session: c.account(t, "admin@acme.test", "admin")}, device); wire != `{"code":"read_only"}` {
		t.Fatalf("an admin: relink %q", wire)
	}
	memberToken := c.account(t, "member@acme.test", "member")
	member, err := c.users.Session(ctx, memberToken)
	if err != nil {
		t.Fatal(err)
	}
	keys, id := store.NewKeys(c.pool), uuid.MustParse(device)
	if err := keys.PutGrant(ctx, store.Grant{TenantID: c.tenant, DeviceID: id, UserID: member.UserID, Epoch: 1, SealedDSK: []byte("grant"),
		Fingerprint: grantFingerprint(t, keys, c.tenant, id, 1)}, &owner.UserID); err != nil {
		t.Fatal(err)
	}
	for _, manages := range []bool{false, true} {
		c.inTenant(t, `INSERT INTO device_permissions (tenant_id, device_id, user_id, can_read, can_manage) VALUES ($1, $2, $3, true, $4)
			ON CONFLICT (tenant_id, device_id, user_id) DO UPDATE SET can_manage = excluded.can_manage`, c.tenant, device, member.UserID, manages)
		got, wire := c.detailOf(t, wsapi.Hello{Session: memberToken}, device)
		if wire != "" || got.Device.Status != string(wa.StatusLoggedOut) || got.Device.CanManage != manages {
			t.Fatalf("a member, manage %v: relink %q, %+v", manages, wire, got.Device)
		}
	}
	for _, scope := range []store.KeyScope{store.ScopeRead, store.ScopeSend, store.ScopeFull} {
		key, err := c.keys.IssueScoped(ctx, c.tenant.String(), string(scope), scope, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, wire := c.detailOf(t, wsapi.Hello{APIKey: key}, device); wire != "" {
			t.Fatalf("a key of scope %s: relink %q", scope, wire)
		}
	}
}

// Asking changes nothing: every row of the database stays as it was, no hold
// is released, nothing pairs, and no refusal is logged.
func TestDeviceInfoRelinkOnlyReads(t *testing.T) {
	ctx := context.Background()
	c := newRelinkConsole(t)
	token := c.account(t, "owner@acme.test", "owner")
	owner, err := c.users.Session(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	device := c.loggedOut(t, owner.UserID)
	c.inTenant(t, `INSERT INTO workspace_capacity (tenant_id, max_devices) VALUES ($1, 0)`, c.tenant)
	c.inTenant(t, `UPDATE devices SET paused = true, pause_cause = 'no_place' WHERE id = $1`, device)
	c.pairer.mu.Lock()
	c.pairer.held = true
	c.pairer.mu.Unlock()

	conn := c.open(t, wsapi.Hello{Session: token})
	info := func() string {
		t.Helper()
		send(t, conn, wsapi.TypeDeviceInfo, wsapi.DeviceRef{DeviceID: device})
		f := read(t, conn)
		if f.Type != wsapi.TypeDeviceDetail {
			t.Fatalf("device.info: %s %s", f.Type, f.Payload)
		}
		return payload[wsapi.DeviceDetail](t, f).Relink.Code
	}
	// Every table with every row's version, so that a write of the same
	// values shows too. A session's last use is not this answer's.
	written := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		if err := pg.InTenantTx(ctx, c.pool, c.tenant.String(), func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT tablename::text FROM pg_tables WHERE schemaname = current_schema() AND tablename <> 'sessions'`)
			if err != nil {
				return err
			}
			tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			for _, table := range tables {
				var sum string
				if err := tx.QueryRow(ctx, `SELECT coalesce(md5(string_agg(t.xmin::text || t::text, ',' ORDER BY t.xmin::text || t::text)), '') FROM `+
					pgx.Identifier{table}.Sanitize()+` t`).Scan(&sum); err != nil {
					return err
				}
				out[table] = sum
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if out["devices"] == "" {
			t.Fatal("no device is looked at")
		}
		return out
	}
	before := written()
	for range 3 {
		if got := info(); got != wsapi.ErrCodeCapacityReached {
			t.Fatalf("relink %q", got)
		}
	}
	if after := written(); !maps.Equal(after, before) {
		t.Fatalf("asking wrote to the database:\n%v\n%v", before, after)
	}
	c.pairer.mu.Lock()
	released := c.pairer.released
	c.pairer.mu.Unlock()
	if released != 0 {
		t.Fatalf("asking tried to release a hold %d times", released)
	}
	select {
	case <-c.pairer.started:
		t.Fatal("asking started a pairing")
	default:
	}
	c.logMu.Lock()
	defer c.logMu.Unlock()
	if strings.Contains(c.log.String(), "relink refused") {
		t.Fatalf("asking logged a refusal: %s", c.log.String())
	}
}

// When the server cannot tell, the detail says nothing of the relink, never
// that the number may be linked, and the rest of it is answered: the read
// fails (with a warning in the log), or the number is gone or linked again
// since the detail read its row.
func TestDeviceInfoRelinkCannotTell(t *testing.T) {
	const warning = "could not tell whether a number may be linked again"
	for _, tc := range []struct {
		name string
		// later is what the relink's own read finds, in a database of its own.
		later func(t *testing.T, pool *pgxpool.Pool, tenant uuid.UUID, device string)
		warns bool
	}{
		{"the read fails", func(_ *testing.T, pool *pgxpool.Pool, _ uuid.UUID, _ string) { pool.Close() }, true},
		{"the number is gone", func(*testing.T, *pgxpool.Pool, uuid.UUID, string) {}, false},
		{"the number is linked again", func(t *testing.T, pool *pgxpool.Pool, tenant uuid.UUID, device string) {
			ctx := context.Background()
			if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1, 'acme')`, tenant); err != nil {
				t.Fatal(err)
			}
			if err := pg.InTenantTx(ctx, pool, tenant.String(), func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `INSERT INTO devices (id, tenant_id, label, status) VALUES ($1, $2, 'Loja', 'online')`, device, tenant)
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := pgtest.Fresh(t, migrate.Run)
			c := newRelinkConsoleOver(t, store.NewDevices(pool))
			token := c.account(t, "owner@acme.test", "owner")
			owner, err := c.users.Session(context.Background(), token)
			if err != nil {
				t.Fatal(err)
			}
			device := c.loggedOut(t, owner.UserID)
			tc.later(t, pool, c.tenant, device)

			got, wire := c.detailOf(t, wsapi.Hello{Session: token}, device)
			if wire != "" {
				t.Fatalf("relink %s, want none", wire)
			}
			if got.Device.ID != device || got.Device.Status != string(wa.StatusLoggedOut) || got.Epoch != 1 || len(got.Readers) != 1 {
				t.Fatalf("the rest of the detail: %+v", got)
			}
			c.logMu.Lock()
			defer c.logMu.Unlock()
			if warned := strings.Contains(c.log.String(), warning); warned != tc.warns {
				t.Fatalf("warned %v, want %v: %s", warned, tc.warns, c.log.String())
			}
		})
	}
}

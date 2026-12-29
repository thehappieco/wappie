package authapi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.mau.fi/whatsmeow/types"

	"whatserver2/internal/authapi"
	"whatserver2/internal/membership"
	"whatserver2/internal/pg"
	"whatserver2/internal/stepup"
	"whatserver2/internal/store"
	"whatserver2/internal/wa"
)

// POST /v1/devices/{id}/purge, an owner's purge at once (the console's
// purge-number act; decision 0045's conditions): owner_only for anyone
// else before any step-up prompt or hook, step_up_required without a
// recent step-up, the freshness hook (RequireFresh, the owner IfStale)
// before the store's transaction and its refusal answered 503, then the
// store's answers: the date brought to now, already for a number already
// due or already purged, not_found for another workspace's number or an
// unknown id, and not_deleted for a live one. No refusal moves the date.

type purgeAnswer struct {
	Code       string    `json:"code"`
	DeviceID   string    `json:"device_id"`
	DeletedAt  time.Time `json:"deleted_at"`
	PurgeAfter time.Time `json:"purge_after"`
	Already    bool      `json:"already"`
}

func purgeRequest(t *testing.T, h *harness, token, id string) (int, purgeAnswer) {
	t.Helper()
	var out purgeAnswer
	code := methodRequest(t, h, http.MethodPost, "/v1/devices/"+id+"/purge", nil, token, &out)
	return code, out
}

// excludedPurgeAfter is a deleted number's purge date, read with deleted
// numbers visible in tenant.
func excludedPurgeAfter(t *testing.T, h *harness, tenant, device uuid.UUID) time.Time {
	t.Helper()
	ctx := context.Background()
	var at time.Time
	if err := pg.InTenantTx(ctx, h.pool, tenant.String(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.device_quarantine', 'on', true)`); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT purge_after FROM devices WHERE id = $1 AND deleted_at IS NOT NULL`, device).Scan(&at)
	}); err != nil {
		t.Fatal(err)
	}
	return at
}

// The body, which may be left out, says what the page showed: a number that is
// not that any more is state_changed, and keeps its date. A body that is not
// whole is refused, never read as none.
func TestPurgeNowRouteSeen(t *testing.T) {
	h := newHarness(t)
	h.srv.Close()
	mux := http.NewServeMux()
	(&authapi.Handler{Users: h.users, Keys: h.keys, Devices: store.NewDevices(h.pool), Storage: store.NewStorage(h.pool)}).Mount(mux)
	h.srv = httptest.NewServer(mux)
	t.Cleanup(h.srv.Close)
	owner, token := memberAccount(t, h, "owner@purge.test", "owner")
	reader, _ := memberAccount(t, h, "reader@purge.test", "member")
	device := deletedNumberOf(t, h, owner, reader, "5511912349001")
	was := excludedPurgeAfter(t, h, h.tenant, device)
	listed, err := store.NewDevices(h.pool).ListDeleted(context.Background(), h.tenant, owner.ID)
	if err != nil || len(listed) != 1 {
		t.Fatalf("the list: %+v %v", listed, err)
	}
	at := listed[0].DeletedAt
	ask := func(body any) (int, purgeAnswer) {
		t.Helper()
		var out purgeAnswer
		code := methodRequest(t, h, http.MethodPost, "/v1/devices/"+device.String()+"/purge", body, token, &out)
		return code, out
	}
	seen := func(at any, recoverable bool) map[string]any {
		return map[string]any{"seen": map[string]any{"deleted_at": at, "recoverable": recoverable}}
	}
	for name, body := range map[string]any{
		"half of it": map[string]any{"seen": map[string]any{"deleted_at": at}}, "nothing in it": map[string]any{"seen": map[string]any{}},
		"another name": map[string]any{"saw": map[string]any{}}, "no date": seen("yesterday", true), "no object": "seen",
	} {
		if code, got := ask(body); code != http.StatusBadRequest || got.Code != "bad_request" {
			t.Fatalf("%s: %d %+v", name, code, got)
		}
	}
	for name, body := range map[string]any{"another deletion": seen(at.Add(-time.Hour), true), "one past recovering": seen(at, false)} {
		if code, got := ask(body); code != http.StatusConflict || got.Code != "state_changed" {
			t.Fatalf("%s: %d %+v", name, code, got)
		}
	}
	if got := excludedPurgeAfter(t, h, h.tenant, device); !got.Equal(was) {
		t.Fatalf("a refusal moved the date to %v, was %v", got, was)
	}
	for _, already := range []bool{false, true} {
		if code, got := ask(seen(at, true)); code != http.StatusOK || got.Already != already {
			t.Fatalf("as seen, already %v: %d %+v", already, code, got)
		}
	}
	// With nothing seen, and no body at all, as before.
	for _, body := range []any{map[string]any{}, map[string]any{"seen": nil}} {
		if code, got := ask(body); code != http.StatusOK || !got.Already {
			t.Fatalf("nothing seen: %d %+v", code, got)
		}
	}
	r, err := http.NewRequest(http.MethodPost, h.srv.URL+"/v1/devices/"+device.String()+"/purge", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+token)
	var none purgeAnswer
	if code := h.do(t, r, &none); code != http.StatusOK || !none.Already {
		t.Fatalf("no body: %d %+v", code, none)
	}
}

func TestPurgeNowRoute(t *testing.T) {
	h := newHarness(t)
	h.srv.Close()
	rec := &routeRecorder{pool: h.pool}
	mux := http.NewServeMux()
	(&authapi.Handler{Users: h.users, Keys: h.keys, Devices: store.NewDevices(h.pool), Storage: store.NewStorage(h.pool), Freshness: rec}).Mount(mux)
	h.srv = httptest.NewServer(mux)
	t.Cleanup(h.srv.Close)
	ctx := context.Background()

	owner, token := memberAccount(t, h, "owner@purge.test", "owner")
	_, adminToken := memberAccount(t, h, "admin@purge.test", "admin")
	_, memberToken := memberAccount(t, h, "member@purge.test", "member")
	reader, _ := memberAccount(t, h, "reader@purge.test", "member")
	device := deletedNumberOf(t, h, owner, reader, "5511912349001")
	was := excludedPurgeAfter(t, h, h.tenant, device)
	unchanged := func(what string) {
		t.Helper()
		if got := excludedPurgeAfter(t, h, h.tenant, device); !got.Equal(was) {
			t.Fatalf("%s moved the date to %v, was %v", what, got, was)
		}
	}

	// No session, an API key, and an id that is not a UUID.
	if code, _ := purgeRequest(t, h, "", device.String()); code != http.StatusUnauthorized {
		t.Fatalf("no session: %d", code)
	}
	// An API key, even a full one the owner made, is no session: 401, and
	// the hook is not asked.
	asked := rec.count()
	key, err := store.NewAPIKeys(h.pool).IssueActingAs(ctx, h.tenant.String(), "owner's key", store.ScopeFull, &owner.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := purgeRequest(t, h, key, device.String()); code != http.StatusUnauthorized {
		t.Fatalf("an API key: %d", code)
	}
	rec.none(t, asked, "a purge by an API key")
	unchanged("a purge by an API key")
	if code, got := purgeRequest(t, h, token, "not-a-uuid"); code != http.StatusBadRequest || got.Code != "bad_request" {
		t.Fatalf("a bad id: %d %+v", code, got)
	}

	// An admin and a member: owner_only, fresh or not, never a step-up
	// prompt, and the hook is not asked.
	n := rec.count()
	for _, stale := range []bool{false, true} {
		for name, tok := range map[string]string{"an admin": adminToken, "a member": memberToken} {
			if stale {
				h.age(t, tok)
			}
			if code, got := purgeRequest(t, h, tok, device.String()); code != http.StatusForbidden || got.Code != "owner_only" {
				t.Fatalf("%s (stale %v): %d %+v", name, stale, code, got)
			}
		}
	}
	rec.none(t, n, "a purge by an admin or a member")
	unchanged("a purge by an admin or a member")

	// An owner whose sign-in is over ten minutes old: step_up_required,
	// before the hook.
	h.age(t, token)
	if code, got := purgeRequest(t, h, token, device.String()); code != http.StatusForbidden || got.Code != stepup.Code {
		t.Fatalf("a stale owner: %d %+v", code, got)
	}
	rec.none(t, n, "a stale owner's purge")
	unchanged("a stale owner's purge")
	if code := h.post(t, "/v1/auth/step-up/password", map[string]string{"auth_key": "proof"}, nil, token); code != http.StatusOK {
		t.Fatalf("the owner's step-up: %d", code)
	}

	// The hook's refusal (the enforce flag): 503, and nothing changes.
	rec.refuse = membership.ErrMembershipsUnconfirmed
	if code, got := purgeRequest(t, h, token, device.String()); code != http.StatusServiceUnavailable || got.Code != "memberships_unconfirmed" {
		t.Fatalf("a refused hook: %d %+v", code, got)
	}
	unchanged("a refused hook")
	rec.refuse = nil

	// Not this workspace's: an unknown id, and another workspace's deleted
	// number, which keeps its date. A live number: not_deleted.
	if code, got := purgeRequest(t, h, token, uuid.NewString()); code != http.StatusNotFound || got.Code != "not_found" {
		t.Fatalf("an unknown id: %d %+v", code, got)
	}
	var other uuid.UUID
	if err := h.pool.QueryRow(ctx, `INSERT INTO tenants (name) VALUES ('other') RETURNING id`).Scan(&other); err != nil {
		t.Fatal(err)
	}
	devices := store.NewDevices(h.pool)
	d, err := devices.Create(ctx, other.String(), "Outro", wa.ModePassive)
	if err != nil {
		t.Fatal(err)
	}
	foreign := uuid.MustParse(d.ID)
	if err := devices.SetIdentity(ctx, other.String(), d.ID, wa.Identity{PN: types.NewJID("5521912349002", types.DefaultUserServer)}); err != nil {
		t.Fatal(err)
	}
	if err := pg.InTenantTx(ctx, h.pool, other.String(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.device_quarantine', 'on', true)`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE devices SET deleted_at = clock_timestamp(), purge_after = clock_timestamp() + interval '30 days',
			paused = true WHERE id = $1`, foreign)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	foreignWas := excludedPurgeAfter(t, h, other, foreign)
	if code, got := purgeRequest(t, h, token, foreign.String()); code != http.StatusNotFound || got.Code != "not_found" {
		t.Fatalf("another workspace's number: %d %+v", code, got)
	}
	if got := excludedPurgeAfter(t, h, other, foreign); !got.Equal(foreignWas) {
		t.Fatalf("another workspace's number moved to %v, was %v", got, foreignWas)
	}
	live := protectedNumber(t, h, reader)
	if code, got := purgeRequest(t, h, token, live.String()); code != http.StatusConflict || got.Code != "not_deleted" {
		t.Fatalf("a live number: %d %+v", code, got)
	}
	// The account is closing.
	if _, err := h.pool.Exec(ctx, `INSERT INTO contract_closings (sub, personal_workspace) VALUES ($1, $2)`, uuid.New(), h.tenant); err != nil {
		t.Fatal(err)
	}
	if code, got := purgeRequest(t, h, token, device.String()); code != http.StatusConflict || got.Code != "account_closing" {
		t.Fatalf("a number of a closing account: %d %+v", code, got)
	}
	if _, err := h.pool.Exec(ctx, `DELETE FROM contract_closings`); err != nil {
		t.Fatal(err)
	}
	unchanged("the refusals")

	// The owner: 200 with the date now, the hook asked once before the
	// store's transaction (its probe found the workspace unlocked), for
	// the owner IfStale.
	n = rec.count()
	code, got := purgeRequest(t, h, token, device.String())
	if code != http.StatusOK || got.Already || got.DeviceID != device.String() || !got.PurgeAfter.Before(was) || got.DeletedAt.IsZero() {
		t.Fatalf("the owner's purge now: %d %+v (was %v)", code, got, was)
	}
	calls := rec.since(n)
	if len(calls) != 1 || calls[0].kind != "fresh" || calls[0].act != "device.purge" || calls[0].tenant != h.tenant ||
		!slices.Equal(calls[0].parties, []membership.Party{{User: owner.ID, How: membership.IfStale}}) || calls[0].probe != nil {
		t.Fatalf("the hook: %+v", calls)
	}
	if at := excludedPurgeAfter(t, h, h.tenant, device); !at.Equal(got.PurgeAfter) {
		t.Fatalf("stored %v, answered %v", at, got.PurgeAfter)
	}
	var due bool
	if err := pg.InTenantTx(ctx, h.pool, h.tenant.String(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.device_quarantine', 'on', true)`); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT purge_after <= clock_timestamp() FROM devices WHERE id = $1`, device).Scan(&due)
	}); err != nil || !due {
		t.Fatalf("the number is not due: %v %v", due, err)
	}

	// Already due: done again, the same date.
	code, again := purgeRequest(t, h, token, device.String())
	if code != http.StatusOK || !again.Already || !again.PurgeAfter.Equal(got.PurgeAfter) || !again.DeletedAt.Equal(got.DeletedAt) {
		t.Fatalf("again: %d %+v, first %+v", code, again, got)
	}

	// Purged by the janitor, its row gone: done as well, with the dates of
	// its purged event (conformance fix 3; a retry after a lost reply).
	if res, err := store.PurgeDevice(ctx, h.pool, h.tenant, device, nil, store.PurgeOptions{}); err != nil || !res.Final {
		t.Fatalf("the janitor's purge: %+v %v", res, err)
	}
	code, gone := purgeRequest(t, h, token, device.String())
	if code != http.StatusOK || !gone.Already || gone.DeviceID != device.String() ||
		!gone.PurgeAfter.Equal(got.PurgeAfter) || !gone.DeletedAt.Equal(got.DeletedAt) {
		t.Fatalf("after the purge: %d %+v, first %+v", code, gone, got)
	}
}

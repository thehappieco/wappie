package wsapi_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"whatserver2/internal/crypto/seal"
	"whatserver2/internal/migrate"
	"whatserver2/internal/pgtest"
	"whatserver2/internal/wsapi"
)

// wrongTypes keeps the errors of the values Postgres could not read: each
// one is in Postgres's own log with the value whole.
type wrongTypes struct {
	mu   sync.Mutex
	seen []string
}

func (w *wrongTypes) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (w *wrongTypes) TraceQueryEnd(_ context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	var pgErr *pgconn.PgError
	if errors.As(data.Err, &pgErr) && pgErr.Code == "22P02" {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.seen = append(w.seen, pgErr.Message)
	}
}

func (w *wrongTypes) take() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	seen := w.seen
	w.seen = nil
	return seen
}

// An id is the client's own text until it is parsed, and Postgres logs what
// it cannot read as one.
func TestAnIDThatIsNoneNeverReachesPostgres(t *testing.T) {
	var wrong wrongTypes
	c := newConsoleOn(t, pgtest.FreshWith(t, migrate.Run, func(cfg *pgxpool.Config) { cfg.ConnConfig.Tracer = &wrong }), slog.New(slog.DiscardHandler))
	owner := wsapi.Hello{Session: c.account(t, "owner@acme.test", "owner")}
	pub, _, err := seal.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	for name, id := range map[string]string{
		"text": "5511999998888 Maria",
		// uuid.Parse takes any two characters where the braces go.
		"braced": "x" + uuid.NewString() + "x",
	} {
		grants := []wsapi.KeyGrant{{UserID: id, SealedDSK: []byte("sealed")}}
		for _, frame := range []struct {
			kind string
			req  any
		}{
			{wsapi.TypePair, wsapi.PairRequest{Method: "qr", DeviceID: id, ArchivePublicKey: pub.Bytes(), Grants: grants}},
			{wsapi.TypePair, wsapi.PairRequest{Method: "qr", DeviceID: id, Resume: true}},
			{wsapi.TypeGrantAdd, wsapi.GrantRequest{DeviceID: id, UserID: id, Epoch: 1, SealedDSK: []byte("sealed"), Fingerprint: strings.Repeat("a", 64)}},
			{wsapi.TypeGrantRevoke, wsapi.GrantRevoke{DeviceID: id, UserID: id}},
			{wsapi.TypeDeviceInfo, wsapi.DeviceRef{DeviceID: id}},
			{wsapi.TypeDeviceDelete, wsapi.DeleteRequest{DeviceID: id, Confirm: id}},
			// Every frame that names a number reads it as this one does.
			{wsapi.TypeDeviceStart, wsapi.DeviceRef{DeviceID: id}},
			{wsapi.TypeMessageGet, map[string]string{"uid": id}},
			{wsapi.TypeSubscribe, map[string]any{"devices": []string{id}}},
			{wsapi.TypeKeyCreate, wsapi.APIKeyRequest{Name: "erp", Scope: "read", ActsAs: id, DeviceIDs: []string{id}}},
		} {
			if f := ask(t, c, owner, frame.kind, frame.req); f.Type != wsapi.TypeError {
				t.Errorf("%s, %s: answered %s", frame.kind, name, f.Type)
			}
			if seen := wrong.take(); len(seen) > 0 {
				t.Errorf("%s, %s: %q", frame.kind, name, seen)
			}
		}
	}
}

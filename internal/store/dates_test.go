package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"whatserver2/internal/domain"
	"whatserver2/internal/store"
)

// timestamptz holds years encoding/json refuses to write, and one refused
// date takes the whole answer with it. Such a date is not stored, and one a
// row already has reads as none. Fictional number.
func TestADateNoAnswerCanCarryIsNoDate(t *testing.T) {
	const chat = "155501000777@s.whatsapp.net"
	sane := time.Now().Add(-time.Hour)
	for name, at := range map[string]time.Time{
		"after 9999": time.UnixMilli(253_402_387_200_000),
		"far beyond": time.UnixMilli(9_000_000_000_000_000),
		"before 1":   time.UnixMilli(-99_999_999_999_999),
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			m, tenant, device, pool := chatFixtureWithPool(t)
			answers := func(when string) {
				t.Helper()
				chats, err := m.Chats(ctx, tenant, device, 10)
				if err != nil || len(chats) != 1 {
					t.Fatalf("%s: chats = %d, %v", when, len(chats), err)
				}
				rows, err := m.Page(ctx, tenant, device, []string{chat}, store.Cursor{}, 10)
				if err != nil || len(rows) != 2 {
					t.Fatalf("%s: page = %d rows, %v", when, len(rows), err)
				}
				stats, err := store.NewDevices(pool).Stats(ctx, tenant.String())
				if err != nil {
					t.Fatal(err)
				}
				for what, v := range map[string]any{"chats": chats, "page": rows, "stats": stats} {
					if _, err := json.Marshal(v); err != nil {
						t.Errorf("%s: the %s cannot be answered: %v", when, what, err)
					}
				}
			}

			insert(t, m, tenant, device, chat, "OK", domain.KindMessage, sane, "hi")
			insert(t, m, tenant, device, chat, "BAD", domain.KindReaction, at, "x")
			answers("after the insert")
			if got := chatFor(t, m, tenant, device, chat).LastTS; got == nil || !got.Equal(sane.Truncate(time.Second)) {
				t.Errorf("the conversation's date = %v, want the sane message's", got)
			}

			// What an older build stored.
			inTenantTx(ctx, t, pool, tenant, func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, `UPDATE messages SET ts = $1, expires_at = $1 WHERE wa_id = 'BAD'`, at); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `UPDATE chats SET last_ts = $1, group_created_at = $1`, at)
				return err
			})
			answers("with the date stored")
		})
	}
}

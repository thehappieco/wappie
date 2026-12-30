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

// A conversation an older build dated wrongly takes the date of its newest
// sane message, and goes on from there.
func TestAConversationRecoversFromADate(t *testing.T) {
	const chat = "155501000777@s.whatsapp.net"
	for _, date := range []string{"infinity", "10000-01-01", "2090-01-01", "1200-01-01 BC", "-infinity"} {
		t.Run(date, func(t *testing.T) {
			ctx := context.Background()
			m, tenant, device, pool := chatFixtureWithPool(t)
			now := time.Now().Truncate(time.Second)
			insert(t, m, tenant, device, chat, "OK", domain.KindMessage, now.Add(-2*time.Hour), "hi")
			insert(t, m, tenant, device, chat, "BAD", domain.KindReaction, now.Add(-3*time.Hour), "x")
			inTenantTx(ctx, t, pool, tenant, func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, `UPDATE messages SET ts = $1::timestamptz, created_at = $2 WHERE wa_id = 'BAD'`, date, now.Add(-3*time.Hour)); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `UPDATE chats SET last_ts = $1::timestamptz, last_kind = 'reaction'`, date)
				return err
			})
			if got := chatFor(t, m, tenant, device, chat).LastTS; got == nil || !got.Equal(now.Add(-2*time.Hour)) {
				t.Errorf("the conversation's date = %v, want its sane message's", got)
			}

			// The phone read as far as the sane message, stored after the bad one.
			unread := store.NewUnread(pool)
			if err := unread.MarkChatReadAt(ctx, tenant, device, chat, &now); err != nil {
				t.Fatal(err)
			}
			if n, err := unread.Count(ctx, tenant, device, chat); err != nil || n != 0 {
				t.Errorf("unread = %d, %v", n, err)
			}

			insert(t, m, tenant, device, chat, "NEXT", domain.KindMessage, now.Add(-time.Hour), "there")
			if got := chatFor(t, m, tenant, device, chat); got.LastTS == nil || !got.LastTS.Equal(now.Add(-time.Hour)) || got.LastKind != string(domain.KindMessage) {
				t.Errorf("after the next message: %v %s", got.LastTS, got.LastKind)
			}

			// The retention goes by when the row was stored.
			if n, err := store.Purge(ctx, pool, tenant, now.Add(-4*time.Hour)); err != nil || n.Messages != 0 {
				t.Errorf("purged %d messages before their time, %v", n.Messages, err)
			}
			if n, err := store.Purge(ctx, pool, tenant, now.Add(-150*time.Minute)); err != nil || n.Messages != 1 {
				t.Errorf("purged %d messages, %v, want the one past its time", n.Messages, err)
			}
		})
	}
}

// The bounds written in SQL are the ones of domain.Plausible.
func TestTheBoundsAgree(t *testing.T) {
	ctx := context.Background()
	m, tenant, device, pool := chatFixtureWithPool(t)
	first := time.Date(2009, 1, 1, 0, 0, 0, 0, time.UTC)
	now := time.Now()
	insert(t, m, tenant, device, "155501000777@s.whatsapp.net", "A", domain.KindMessage, now, "hi")
	for _, at := range []time.Time{first.Add(-time.Second), first, now.Add(domain.ClockMargin - time.Minute), now.Add(domain.ClockMargin + time.Minute)} {
		inTenantTx(ctx, t, pool, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE messages SET ts = $1`, at)
			return err
		})
		rows, err := m.Page(ctx, tenant, device, []string{"155501000777@s.whatsapp.net"}, store.Cursor{}, 1)
		if err != nil || len(rows) != 1 {
			t.Fatalf("%d rows, %v", len(rows), err)
		}
		if got, want := rows[0].TS != nil, domain.Plausible(at, now); got != want {
			t.Errorf("%v: read %v, domain says %v", at, got, want)
		}
	}
}

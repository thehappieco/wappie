package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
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

// Page and Scan give each row once and in order, over ten years with ties and
// undated rows, plain first and then with dates an older build let in.
func TestOddDatesKeepOrderAndPaging(t *testing.T) {
	ctx := context.Background()
	m, tenant, device, pool := chatFixtureWithPool(t)
	r := rand.New(rand.NewSource(7))
	chats := []string{"155501000771@s.whatsapp.net", "999000111@lid"}
	now := time.Now().Truncate(time.Second)
	for i := range 160 {
		at := now.Add(-time.Duration(r.Intn(10*365*24/600)) * 600 * time.Hour)
		if i%10 == 0 {
			at = time.Time{}
		}
		if _, err := m.Insert(ctx, store.InsertMessage{UID: uuid.New(), TenantID: tenant, DeviceID: device, WAID: fmt.Sprint(i),
			ChatKey: chats[r.Intn(2)], TS: at, Kind: domain.KindMessage, Type: domain.TypeText, Source: domain.SourceHistory,
			ContentKeyID: 1, BodySealed: []byte("x")}); err != nil {
			t.Fatal(err)
		}
	}
	for _, odd := range []bool{false, true} {
		if odd {
			inTenantTx(ctx, t, pool, tenant, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE messages SET ts = (ARRAY['infinity','-infinity','2090-01-01','10000-01-01','1200-01-01 BC','2008-12-31'])[1+seq%6]::timestamptz WHERE seq % 5 = 1`)
				if err != nil {
					return err
				}
				_, err = tx.Exec(ctx, `UPDATE messages SET created_at = created_at - (seq % 7) * interval '400 days'`)
				return err
			})
		}
		// By date, or by when the row was stored.
		type k struct {
			id  string
			at  time.Time
			seq int64
		}
		var want []k
		inTenantTx(ctx, t, pool, tenant, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT wa_id, CASE WHEN ts BETWEEN '2009-01-01Z' AND now() + interval '10 min' THEN ts ELSE created_at END, seq FROM messages`)
			if err != nil {
				return err
			}
			want, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (x k, err error) { err = r.Scan(&x.id, &x.at, &x.seq); return })
			return err
		})
		slices.SortFunc(want, func(a, b k) int {
			if c := a.at.Compare(b.at); c != 0 {
				return c
			}
			return int(a.seq - b.seq)
		})
		var ids []string
		for _, w := range want {
			ids = append(ids, w.id)
		}
		for _, limit := range []int{1, 2, 7, 33, 500} {
			for what, read := range map[string]func(store.Cursor) ([]store.Row, error){
				"page": func(c store.Cursor) ([]store.Row, error) { return m.Page(ctx, tenant, device, chats, c, limit) },
				"scan": func(c store.Cursor) ([]store.Row, error) {
					return m.Scan(ctx, tenant, device, store.ScanFilter{From: now.AddDate(-30, 0, 0), Until: now.Add(time.Hour)}, c, limit)
				},
			} {
				var got []string
				var c store.Cursor
				for range 400 {
					rows, err := read(c)
					if err != nil {
						t.Fatal(err)
					}
					if len(rows) == 0 {
						break
					}
					var p []string
					for _, x := range rows {
						p = append(p, x.WAID)
					}
					got = append(p, got...)
					c = store.Before(rows)
				}
				if !slices.Equal(got, ids) {
					t.Errorf("odd=%v %s limit %d: %d rows want %d, order differs", odd, what, limit, len(got), len(ids))
				}
			}
		}
	}
}

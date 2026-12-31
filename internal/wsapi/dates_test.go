package wsapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/bus"
	"whatserver2/internal/domain"
	"whatserver2/internal/ingest"
	"whatserver2/internal/migrate"
	"whatserver2/internal/pg"
	"whatserver2/internal/pgtest"
	"whatserver2/internal/restapi"
	"whatserver2/internal/store"
	"whatserver2/internal/wa"
	"whatserver2/internal/wsapi"
)

// An older build stored any date it was given, and those rows are still there.
// Every answer that reads them has to be sent, with every row in it once and
// in its place. Fictional numbers.
func TestAStoredDateNeverStopsAnAnswer(t *testing.T) {
	ctx := context.Background()
	pool := pgtest.Fresh(t, migrate.Run)
	var name string
	if err := pool.QueryRow(ctx, `INSERT INTO tenants (name) VALUES ('acme') RETURNING id::text`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	tenant := uuid.MustParse(name)
	keys, devices, messages, receipts := store.NewAPIKeys(pool), store.NewDevices(pool), store.NewMessages(pool), store.NewReceipts(pool)
	groups, contacts, events := store.NewGroups(pool), store.NewContacts(pool), bus.New()
	key, err := keys.Issue(ctx, name, "test")
	if err != nil {
		t.Fatal(err)
	}
	dev, err := devices.Create(ctx, name, "test", wa.ModePassive)
	if err != nil {
		t.Fatal(err)
	}
	device := uuid.MustParse(dev.ID)
	socket := httptest.NewServer(wsapi.NewServer(wsapi.Config{
		Keys: keys, Devices: devices, Messages: messages, Receipts: receipts,
		Groups: groups, Contacts: contacts, Bus: events, Log: slog.New(slog.DiscardHandler),
	}))
	t.Cleanup(socket.Close)
	mux := http.NewServeMux()
	(&restapi.Handler{APIKeys: keys, Users: store.NewUsers(pool), Keys: store.NewKeys(pool), Devices: devices,
		Messages: messages, Contacts: contacts, Receipts: receipts}).Mount(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	// Each date has a group of its own: two sane messages, and between them
	// a message, an edit and a reaction with the bad date.
	bad := []string{"infinity", "287168-06-01", "10000-01-01", "2090-01-01", "1200-01-01 BC", "-infinity"}
	now := time.Now().Truncate(time.Second)
	chatOf := func(i int) string { return fmt.Sprintf("12036300000000000%d@g.us", i) }
	put := func(chat, id string, kind domain.Kind, target string, ago time.Duration) store.InsertResult {
		t.Helper()
		res, err := messages.Insert(ctx, store.InsertMessage{UID: uuid.New(), TenantID: tenant, DeviceID: device, WAID: id,
			ChatKey: chat, SenderKey: streamChat, IsGroup: true, Kind: kind, Type: domain.TypeText, TargetWAID: target,
			Source: domain.SourceLive, TS: now.Add(-ago), BodySealed: []byte("sealed " + id)})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := pg.InTenantTx(ctx, pool, name, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, sql, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	oldest := map[string]uuid.UUID{}
	for i, date := range bad {
		chat := chatOf(i)
		id := func(name string) string { return fmt.Sprintf("%d %s", i, name) }
		oldest[chat] = put(chat, id("OLD"), domain.KindMessage, "", 3*time.Hour).UID
		put(chat, id("BAD"), domain.KindMessage, "", 2*time.Hour)
		put(chat, id("BAD-E"), domain.KindEdit, id("OLD"), 2*time.Hour)
		put(chat, id("BAD-R"), domain.KindReaction, id("OLD"), 2*time.Hour)
		put(chat, id("NEW"), domain.KindMessage, "", time.Hour)
		for _, name := range []string{"OLD", "BAD"} {
			if _, err := receipts.Insert(ctx, store.InsertReceipt{TenantID: tenant, DeviceID: device, ChatKey: chat, ReaderKey: streamChat,
				WAIDs: []string{id(name)}, Kind: domain.ReceiptRead, TS: now}); err != nil {
				t.Fatal(err)
			}
		}
		if err := groups.Record(ctx, tenant, device, chat, store.GroupChange{TS: now, Action: store.ChangeTopic}); err != nil {
			t.Fatal(err)
		}
		exec(`UPDATE messages SET ts = $2::timestamptz, expires_at = $2::timestamptz, created_at = $3
		       WHERE chat_key = $1 AND wa_id LIKE '%BAD%'`, chat, date, now.Add(-2*time.Hour))
		exec(`UPDATE receipts SET ts = $2::timestamptz WHERE chat_key = $1`, chat, date)
		exec(`UPDATE group_changes SET ts = $2::timestamptz WHERE chat_key = $1`, chat, date)
		exec(`UPDATE chats SET last_ts = $2::timestamptz, group_created_at = $2::timestamptz WHERE chat_key = $1`, chat, date)
	}
	// The newest conversation, which no bad date may hold from the top.
	const top = "120363000000000099@g.us"
	put(top, "TOP", domain.KindMessage, "", time.Minute)

	open := func(t *testing.T) *websocket.Conn {
		t.Helper()
		conn := dial(t, socket)
		send(t, conn, wsapi.TypeHello, wsapi.Hello{APIKey: key, Version: wsapi.Version})
		if f := read(t, conn); f.Type != wsapi.TypeWelcome {
			t.Fatalf("handshake answered %q", f.Type)
		}
		return conn
	}
	ask := func(t *testing.T, what string, payload, into any) {
		t.Helper()
		conn := open(t)
		send(t, conn, what, payload)
		f := read(t, conn)
		if f.Type == wsapi.TypeError {
			t.Fatalf("%s answered an error: %s", what, f.Payload)
		}
		if err := json.Unmarshal(f.Payload, into); err != nil {
			t.Fatal(err)
		}
	}
	get := func(t *testing.T, path string, into any) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+key)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		if err := json.NewDecoder(res.Body).Decode(into); err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status %d, %v", path, res.StatusCode, err)
		}
	}
	// second is the second oldest of a conversation's five rows: a bad one.
	second := func(t *testing.T, chat string) store.Row {
		t.Helper()
		rows, err := messages.Page(ctx, tenant, device, []string{chat}, store.Cursor{}, 10)
		if err != nil || len(rows) != 5 {
			t.Fatalf("%d rows, %v", len(rows), err)
		}
		return rows[1]
	}
	// near is a date a person could believe: today's, or none.
	near := func(t *testing.T, what string, at *time.Time) {
		t.Helper()
		if at != nil && (at.Before(now.Add(-24*time.Hour)) || at.After(now.Add(time.Hour))) {
			t.Errorf("%s has the date %v", what, at)
		}
	}
	list := func(t *testing.T, chats []wsapi.ChatSummary) {
		t.Helper()
		if len(chats) != len(bad)+1 || chats[0].ChatKey != top {
			t.Fatalf("%d conversations, want %d with the newest one first: %+v", len(chats), len(bad)+1, chats)
		}
		for _, c := range chats[1:] {
			near(t, c.ChatKey, c.LastTS)
			near(t, c.ChatKey, c.GroupCreatedAt)
			if c.LastTS == nil || !c.LastTS.Equal(now.Add(-time.Hour)) || !strings.HasSuffix(string(c.LastBodySealed), " NEW") {
				t.Errorf("%s: last %v %q, want the newest message's", c.ChatKey, c.LastTS, c.LastBodySealed)
			}
		}
	}
	// walk pages through one conversation, two rows at a time.
	walk := func(t *testing.T, page func(before *time.Time, seq int64) wsapi.Page) {
		t.Helper()
		var got []string
		var before *time.Time
		var seq int64
		for more := true; more; {
			p := page(before, seq)
			var ids []string
			for _, m := range p.Messages {
				near(t, m.WAID, m.TS)
				_, name, _ := strings.Cut(m.WAID, " ")
				ids = append(ids, name)
			}
			for _, r := range p.Receipts {
				near(t, "the receipt of "+r.WAID, r.ReadAt)
			}
			got = append(ids, got...)
			before, seq, more = p.NextTS, p.NextSeq, p.HasMore
			if len(got) > 5 {
				break
			}
		}
		if want := "[OLD BAD BAD-E BAD-R NEW]"; fmt.Sprint(got) != want {
			t.Errorf("paged %v, want %s", got, want)
		}
	}
	told := func(t *testing.T, h wsapi.History) {
		t.Helper()
		if len(h.Versions) != 2 || len(h.Reactions) != 1 || len(h.Readers) != 1 {
			t.Fatalf("history has %d versions, %d reactions, %d readers", len(h.Versions), len(h.Reactions), len(h.Readers))
		}
		for _, v := range h.Versions {
			near(t, "a version", v.From)
			near(t, "a version", v.Until)
		}
		near(t, "a reader", h.Readers[0].Read)
	}

	t.Run("socket", func(t *testing.T) {
		t.Run("devices", func(t *testing.T) {
			var out wsapi.Devices
			ask(t, wsapi.TypeDevicesList, nil, &out)
		})
		t.Run("stats", func(t *testing.T) {
			var out wsapi.DeviceStats
			ask(t, wsapi.TypeDevicesStats, nil, &out)
			if len(out.Stats) != 1 || out.Stats[0].LastAt == nil || !out.Stats[0].LastAt.Equal(now.Add(-time.Minute)) {
				t.Errorf("stats = %+v, want the newest sane date", out.Stats)
			}
		})
		t.Run("device", func(t *testing.T) {
			var out wsapi.DeviceDetail
			ask(t, wsapi.TypeDeviceInfo, wsapi.DeviceRef{DeviceID: dev.ID}, &out)
		})
		t.Run("contacts", func(t *testing.T) {
			var out wsapi.Contacts
			ask(t, wsapi.TypeContacts, wsapi.DeviceRef{DeviceID: dev.ID}, &out)
		})
		t.Run("chats", func(t *testing.T) {
			var out wsapi.Chats
			ask(t, wsapi.TypeChatsList, wsapi.DeviceRef{DeviceID: dev.ID}, &out)
			list(t, out.Chats)
		})
		for i, date := range bad {
			chat := chatOf(i)
			t.Run(date, func(t *testing.T) {
				t.Run("page", func(t *testing.T) {
					walk(t, func(before *time.Time, seq int64) (out wsapi.Page) {
						ask(t, wsapi.TypeChatPage, wsapi.ChatPageRequest{DeviceID: dev.ID, ChatKey: chat, BeforeTS: before, BeforeSeq: seq, Limit: 2}, &out)
						return out
					})
				})
				t.Run("message", func(t *testing.T) {
					var out wsapi.SealedMessage
					ask(t, wsapi.TypeMessageGet, wsapi.MessageGetRequest{UID: second(t, chat).UID.String()}, &out)
					near(t, out.WAID, out.TS)
				})
				t.Run("history", func(t *testing.T) {
					var out wsapi.History
					ask(t, wsapi.TypeHistory, wsapi.HistoryRequest{DeviceID: dev.ID, UID: oldest[chat].String()}, &out)
					told(t, out)
				})
				t.Run("group", func(t *testing.T) {
					var out wsapi.Group
					ask(t, wsapi.TypeGroupGet, wsapi.GroupRequest{DeviceID: dev.ID, Chat: chat}, &out)
					if len(out.Changes) != 1 || out.Since == nil {
						t.Fatalf("group = %+v", out)
					}
					near(t, "a change", &out.Changes[0].TS)
					near(t, "the record", out.Since)
				})
			})
		}
		t.Run("replay and live", func(t *testing.T) {
			conn := open(t)
			send(t, conn, wsapi.TypeSubscribe, wsapi.Subscribe{})
			replay, _ := drainReplay(t, conn)
			assertOrdered(t, "the replay", replay)
			if want := len(bad)*7 + 1; len(replay) != want {
				t.Errorf("replayed %d events, want %d", len(replay), want)
			}
			row := second(t, chatOf(0))
			var last int64
			for _, ev := range replay {
				last = max(last, ev.seq)
			}
			events.Publish(tenant, ingest.Event{Class: ingest.ClassMessage, Seq: last + 1, TenantID: tenant, DeviceID: device,
				ChatKey: row.ChatKey, Kind: row.Kind, Type: row.Type, UID: row.UID})
			if got := readEvents(t, conn, 1); got[0].waID != row.WAID {
				t.Errorf("live event = %+v", got[0])
			}
		})
	})

	t.Run("rest", func(t *testing.T) {
		base := "/v1/devices/" + dev.ID
		t.Run("devices", func(t *testing.T) { get(t, "/v1/devices", &json.RawMessage{}) })
		t.Run("contacts", func(t *testing.T) { get(t, base+"/contacts", &json.RawMessage{}) })
		t.Run("chats", func(t *testing.T) {
			var out wsapi.Chats
			get(t, base+"/chats", &out)
			list(t, out.Chats)
		})
		t.Run("scan", func(t *testing.T) {
			seen := map[string]int{}
			query := url.Values{"from": {now.Add(-24 * time.Hour).Format(time.RFC3339)}, "until": {now.Add(time.Hour).Format(time.RFC3339)}, "limit": {"4"}}
			last := now.Add(time.Hour)
			for range 20 {
				var out restapi.ScanPage
				get(t, base+"/messages/scan?"+query.Encode(), &out)
				for i := len(out.Messages) - 1; i >= 0; i-- {
					m := out.Messages[i]
					seen[m.WAID]++
					if m.OrderTS.After(last) {
						t.Errorf("%s %s at %v comes after %v", m.ChatKey, m.WAID, m.OrderTS, last)
					}
					last = m.OrderTS
				}
				if !out.HasMore {
					break
				}
				query.Set("before_ts", out.NextTS.Format(time.RFC3339Nano))
				query.Set("before_seq", fmt.Sprint(out.NextSeq))
			}
			if want := len(bad)*5 + 1; len(seen) != want {
				t.Errorf("scanned %d messages, want %d", len(seen), want)
			}
			for id, n := range seen {
				if n != 1 {
					t.Errorf("%s came %d times", id, n)
				}
			}
		})
		for i, date := range bad {
			chat := chatOf(i)
			t.Run(date, func(t *testing.T) {
				t.Run("page", func(t *testing.T) {
					walk(t, func(before *time.Time, seq int64) (out wsapi.Page) {
						query := url.Values{"chat_key": {chat}, "limit": {"2"}}
						if before != nil {
							query.Set("before_ts", before.Format(time.RFC3339Nano))
							query.Set("before_seq", fmt.Sprint(seq))
						}
						get(t, base+"/messages?"+query.Encode(), &out)
						return out
					})
				})
				t.Run("history", func(t *testing.T) {
					var out wsapi.History
					get(t, "/v1/messages/"+oldest[chat].String()+"/history", &out)
					told(t, out)
				})
			})
		}
	})

	t.Run("usage", func(t *testing.T) {
		m, err := store.NewContract(pool).MeasureUsage(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := json.Marshal(m); err != nil {
			t.Error(err)
		}
	})
}

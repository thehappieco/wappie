package ingest_test

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"go.mau.fi/whatsmeow/proto/waCommon"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/proto/waSyncAction"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"

	"whatserver2/internal/crypto/seal"
	"whatserver2/internal/domain"
	"whatserver2/internal/store"
)

// implausible are dates nothing that reaches this server can have.
var implausible = map[string]time.Time{
	"none":     {},
	"-1199":    time.UnixMilli(-99_999_999_999_999),
	"1970":     time.Unix(1, 0),
	"tomorrow": time.Now().Add(24 * time.Hour),
	"2090":     time.Date(2090, 1, 1, 0, 0, 0, 0, time.UTC),
	"10000":    time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
	"287168":   time.UnixMilli(9_000_000_000_000_000),
}

func isNow(at *time.Time) bool {
	return at != nil && time.Since(*at) > -time.Second && time.Since(*at) < time.Minute
}

func (f *fixture) page(t *testing.T, chat string) map[string]store.Row {
	t.Helper()
	rows, err := store.NewMessages(f.pool).Page(context.Background(), f.tenant, f.device, []string{chat}, store.Cursor{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]store.Row{}
	for _, r := range rows {
		out[r.WAID] = r
	}
	return out
}

func (f *fixture) chat(t *testing.T, key string) store.ChatRow {
	t.Helper()
	rows, err := store.NewMessages(f.pool).Chats(context.Background(), f.tenant, f.device, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rows {
		if c.ChatKey == key {
			return c
		}
	}
	t.Fatalf("no conversation %s", key)
	return store.ChatRow{}
}

// A live message with a date that cannot be is kept as of its receipt.
func TestALiveMessagesDateIsHeldToItsReceipt(t *testing.T) {
	f := newFixture(t)
	r := f.router(t)
	ctx := context.Background()
	group := types.JID{User: "120363000000000001", Server: types.GroupServer}
	deliver := func(id string, at time.Time, msg *waE2E.Message) {
		t.Helper()
		evt := &events.Message{RawMessage: msg, Info: types.MessageInfo{ID: id, Timestamp: at,
			MessageSource: types.MessageSource{Chat: group, Sender: senderJID, IsGroup: true}}}
		evt.UnwrapRaw()
		r.Handle(ctx, f.device.String(), evt)
	}
	late := time.Now().Add(-72 * time.Hour).Truncate(time.Second)
	fast := time.Now().Add(2 * time.Minute).Truncate(time.Second)
	deliver("late", late, text("a"))
	deliver("fast", fast, text("b"))
	key := &waCommon.MessageKey{ID: proto.String("late"), RemoteJID: proto.String(group.String()), Participant: proto.String(senderJID.String())}
	for name, at := range implausible {
		deliver(name, at, text("c"))
		deliver(name+" edit", at, &waE2E.Message{ProtocolMessage: &waE2E.ProtocolMessage{Key: key,
			Type: waE2E.ProtocolMessage_MESSAGE_EDIT.Enum(), EditedMessage: text("d")}})
		deliver(name+" delete", at, &waE2E.Message{ProtocolMessage: &waE2E.ProtocolMessage{Key: key,
			Type: waE2E.ProtocolMessage_REVOKE.Enum()}})
	}

	rows := f.page(t, group.String())
	if want := 2 + 3*len(implausible); len(rows) != want {
		t.Errorf("%d rows, want %d", len(rows), want)
	}
	for id, want := range map[string]time.Time{"late": late, "fast": fast} {
		if got := rows[id].TS; got == nil || !got.Equal(want) {
			t.Errorf("the honest time of %q = %v, want %v", id, got, want)
		}
	}
	for name := range implausible {
		for _, id := range []string{name, name + " edit", name + " delete"} {
			if !isNow(rows[id].TS) {
				t.Errorf("%s is dated %v, want its receipt", id, rows[id].TS)
			}
		}
	}
}

// A past message with a date that cannot be carries none: it neither moves
// its conversation up nor counts as unread.
func TestAPastMessagesDateIsHeldToItsReceipt(t *testing.T) {
	f := newFixture(t)
	sane := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	good := historyMsg("good", text("a"), false)
	good.Message.MessageTimestamp = proto.Uint64(uint64(sane.Unix()))
	conv := conversation(good)
	conv.MuteEndTime = proto.Uint64(math.MaxInt64 / 4)
	conv.Name = proto.String("Fulano")
	bad := map[string]uint64{"none": 0, "1970": 1, "next week": uint64(time.Now().Add(7 * 24 * time.Hour).Unix()),
		"2090": 3_786_912_000, "10000": 253_402_300_800, "the largest": math.MaxUint64}
	for id, secs := range bad {
		m := historyMsg(id, text("b"), false)
		m.Message.MessageTimestamp = proto.Uint64(secs)
		conv.Messages = append(conv.Messages, m)
	}
	f.deliver(t, f.router(t), bootstrap(conv), 1+len(bad))

	rows := f.page(t, chatJID.String())
	if len(rows) != 1+len(bad) {
		t.Errorf("%d rows, want %d", len(rows), 1+len(bad))
	}
	for id := range bad {
		if at := rows[id].TS; at != nil {
			t.Errorf("%s is dated %v, want no date", id, at)
		}
	}
	c := f.chat(t, chatJID.String())
	if c.LastTS == nil || !c.LastTS.Equal(sane) || c.Unread != 0 {
		t.Errorf("the conversation is dated %v with %d unread, want %v and none", c.LastTS, c.Unread, sane)
	}
}

// A phone an hour fast dates its newest messages ahead: they keep their place.
func TestAPastMessageOfAFastPhoneIsTheNewest(t *testing.T) {
	f := newFixture(t)
	old, fast := historyMsg("old", text("a"), false), historyMsg("fast", text("b"), false)
	old.Message.MessageTimestamp = proto.Uint64(uint64(time.Now().Add(-90 * 24 * time.Hour).Unix()))
	fast.Message.MessageTimestamp = proto.Uint64(uint64(time.Now().Add(time.Hour).Unix()))
	f.deliver(t, f.router(t), bootstrap(conversation(fast, old)), 2)
	if at := f.page(t, chatJID.String())["fast"].TS; !isNow(at) {
		t.Errorf("the message is dated %v, want its receipt", at)
	}
	if c := f.chat(t, chatJID.String()); !isNow(c.LastTS) || c.Unread != 0 {
		t.Errorf("the conversation is dated %v with %d unread, want its receipt and none", c.LastTS, c.Unread)
	}
}

// What WhatsApp says of a group is dated the same way.
func TestAGroupsDatesAreHeldToTheirReceipt(t *testing.T) {
	f := newFixture(t)
	r := f.router(t)
	ctx := context.Background()
	groups := store.NewGroups(f.pool)
	i := 0
	for name, at := range implausible {
		i++
		group := types.JID{User: "12036300000000001" + string(rune('0'+i)), Server: types.GroupServer}
		r.Handle(ctx, f.device.String(), &events.JoinedGroup{GroupInfo: types.GroupInfo{JID: group, GroupCreated: at,
			GroupName: types.GroupName{Name: "Clube"}}})
		if got := f.chat(t, group.String()).GroupCreatedAt; got != nil {
			t.Errorf("%s: the group was made at %v, want unknown", name, got)
		}
		r.Handle(ctx, f.device.String(), &events.GroupInfo{JID: group, Timestamp: at, Topic: &types.GroupTopic{Topic: "x"}})
		changes, err := groups.Changes(ctx, f.tenant, f.device, group.String(), 10)
		if err != nil || len(changes) != 1 {
			t.Fatalf("%s: %d changes, %v", name, len(changes), err)
		}
		if !isNow(&changes[0].TS) {
			t.Errorf("%s: the change is dated %v, want its receipt", name, changes[0].TS)
		}
	}
}

// A last seen that cannot be is not shown, and a phone's read mark with one
// marks the whole conversation, as one with none does.
func TestALastSeenAndAReadMarkAreBounded(t *testing.T) {
	f := newFixture(t)
	r, unread := unreadRouter(t, f)
	ctx := context.Background()
	for name, at := range implausible {
		r.Handle(ctx, f.device.String(), &events.Presence{From: senderJID, Unavailable: true, LastSeen: at})
		all := f.bus.all()
		if p := all[len(all)-1].Presence; p == nil || p.LastSeen != nil {
			t.Errorf("%s: presence = %+v, want no last seen", name, p)
		}
		inbound(t, f, chatJID, "msg "+name)
		r.Handle(ctx, f.device.String(), &events.MarkChatAsRead{JID: chatJID, Timestamp: time.Now(), Action: &waSyncAction.MarkChatAsReadAction{
			Read: proto.Bool(true), MessageRange: &waSyncAction.SyncActionMessageRange{LastMessageTimestamp: proto.Int64(at.Unix())}}})
		if n, err := unread.Count(ctx, f.tenant, f.device, chatJID.String()); err != nil || n != 0 {
			t.Errorf("%s: %d unread, %v", name, n, err)
		}
	}
}

// Whatever a sender puts in a message, the message is stored.
func TestAMessageIsKeptWhateverItsFieldsHold(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	const odd = "a\xffb\x00c"

	env := f.envelope("id "+odd, domain.KindMessage, domain.TypeImage, "")
	env.ReplyTo = odd
	env.Content.Media = &domain.Media{MimeType: odd, DirectPath: odd, URL: odd, MediaKey: make([]byte, 32), FileEncSHA256: make([]byte, 32)}
	f.ingest(t, env)
	control := f.envelope("edit", domain.KindEdit, domain.TypeText, "x")
	control.TargetID = odd
	f.ingest(t, control)

	pin := f.envelope("pin", domain.KindMessage, domain.TypeLocation, "aqui")
	pin.Content.Location = &domain.Location{Latitude: math.NaN(), Longitude: 1}
	f.ingest(t, pin)

	rows := f.page(t, chatJID.String())
	if len(rows) != 3 {
		t.Fatalf("%d messages kept, want 3", len(rows))
	}
	row := rows["pin"]
	if got := f.open(t, row.UID, seal.KindBody, row.ContentKeyID, row.BodySealed); string(got) != "aqui" {
		t.Errorf("body = %q", got)
	}

	// Receipts name messages the same way.
	r, _ := unreadRouter(t, f)
	r.Handle(ctx, f.device.String(), &events.Receipt{MessageSource: types.MessageSource{Chat: chatJID, Sender: senderJID},
		MessageIDs: []string{odd, "pin"}, Timestamp: time.Now(), Type: types.ReceiptTypeRead})
	var n int
	if err := withTenant(ctx, f.pool, f.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM receipts`).Scan(&n)
	}); err != nil || n != 2 {
		t.Errorf("%d receipts, %v, want 2", n, err)
	}
}

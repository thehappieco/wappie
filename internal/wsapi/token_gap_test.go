package wsapi_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/domain"
	"whatserver2/internal/ingest"
	"whatserver2/internal/store"
	"whatserver2/internal/tokentest"
	"whatserver2/internal/wsapi"
)

// TestATokenIsToldOfTheMessagesItMissed: a's key is rotated while a
// token is subscribed, which closes nothing, and a's messages are withheld.
// Once a person seals the new key the client gets a lag at the first of
// them, with no traffic at all, once; b's frames pass all the while and no
// lag comes with them. A message published right after the grant never comes
// before the lag. A presence leaves no gap.
func TestATokenIsToldOfTheMessagesItMissed(t *testing.T) {
	ts := newTokenSocket(t)
	w := ts.w
	a, b := w.Number("Vendas"), w.Number("Suporte")
	tok := w.Token(tokentest.Read(a), tokentest.Read(b))
	publish := func(d uuid.UUID) int64 {
		t.Helper()
		uid := uuid.New()
		res, err := store.NewMessages(ts.pool).Insert(context.Background(), store.InsertMessage{UID: uid, TenantID: w.Tenant, DeviceID: d,
			WAID: "wa-" + uid.String(), ChatKey: streamChat, TS: time.Now(), Kind: domain.KindMessage, Type: domain.TypeText,
			Source: domain.SourceLive, BodySealed: []byte("text")})
		if err != nil {
			t.Fatal(err)
		}
		ts.bus.Publish(w.Tenant, ingest.Event{Class: ingest.ClassMessage, TenantID: w.Tenant, DeviceID: d, UID: uid, Seq: res.Seq,
			Kind: domain.KindMessage, Type: domain.TypeText})
		return res.Seq
	}
	presence := func(d uuid.UUID) {
		ts.bus.Publish(w.Tenant, ingest.Event{Class: ingest.ClassPresence, TenantID: w.Tenant, DeviceID: d, Ephemeral: true,
			Presence: &ingest.Presence{ChatKey: streamChat, State: "composing"}})
	}
	conn := ts.open(t, tok)
	frames := drain(conn)
	request(t, conn, "sub", wsapi.TypeSubscribe, wsapi.Subscribe{LiveOnly: true})
	next(t, frames, wsapi.TypeReplayEnd)
	// message is the next frame, which must be the message at seq.
	message := func(name string, seq int64) {
		t.Helper()
		f := next(t, frames, wsapi.TypeMessage, wsapi.TypeLag, wsapi.TypePresence)
		if f.Type != wsapi.TypeMessage || payload[wsapi.SealedMessage](t, f).Seq != seq {
			t.Fatalf("%s: %s %s, want the message at %d", name, f.Type, f.Payload, seq)
		}
	}
	lag := func(name string, from int64, dropped int) {
		t.Helper()
		f := next(t, frames, wsapi.TypeMessage, wsapi.TypeLag, wsapi.TypePresence)
		if f.Type != wsapi.TypeLag || f.ReqID != "sub" || payload[wsapi.Lag](t, f) != (wsapi.Lag{FromSeq: from, Dropped: dropped}) {
			t.Fatalf("%s: %s %q %s, want a lag from %d of %d", name, f.Type, f.ReqID, f.Payload, from, dropped)
		}
	}
	narrowed := func(epoch uint16) {
		t.Helper()
		w.Rotate(a, epoch)
		ts.checker.Watch.Notify(tok.ID.String())
		waitChecks(t, ts, 2)
	}

	message("before the rotation", publish(a))
	narrowed(2)
	// Only a presence of a was withheld: its return says nothing.
	presence(a)
	message("b, a's presence before it", publish(b))
	w.Seal(tok, a, 2)
	waitChecks(t, ts, 3)
	message("a again, with no gap", publish(a))

	narrowed(3)
	first := publish(a)
	publish(a)
	message("b while a is withheld", publish(b))
	publish(a)
	message("b again", publish(b))
	w.Seal(tok, a, 3)
	lag("the grant, with no traffic", first, 3)
	message("a after the lag", publish(a))

	// Traffic at once after the grant. The message may still meet a check
	// from before it, and is withheld too then; the lag comes first either
	// way.
	narrowed(4)
	first = publish(a)
	message("b, a's message before it", publish(b))
	w.Seal(tok, a, 4)
	second := publish(a)
	f := next(t, frames, wsapi.TypeMessage, wsapi.TypeLag)
	if f.Type != wsapi.TypeLag || payload[wsapi.Lag](t, f).FromSeq != first {
		t.Fatalf("right after the grant: %s %s, want a lag from %d", f.Type, f.Payload, first)
	}
	if payload[wsapi.Lag](t, f).Dropped == 1 {
		message("the message behind the lag", second)
	}
	message("told once", publish(a))
}

// TestATokensReplayNeverClaimsWhatItWithheld: the text switch goes off in
// the middle of a token's replay. The rows withheld are not in replay.end's
// count, and its last_seq is before the first of them. With the switch on
// again during the replay, the lag comes before the first row that passes;
// with it on only after, once the text is back.
func TestATokensReplayNeverClaimsWhatItWithheld(t *testing.T) {
	const page, pages = 500, 4
	for _, returns := range []bool{true, false} {
		t.Run(map[bool]string{true: "text back during the replay", false: "text back after it"}[returns], func(t *testing.T) {
			var ts *tokenSocket
			read := 0
			switched := func(off bool) {
				on := !off
				ts.w.Switches(&on, nil)
				waitChecks(t, ts, 3)
			}
			ts = newTokenSocket(t, func(cfg *wsapi.Config) {
				wsapi.SetSubscribeHook(cfg, func(stage string) {
					if stage != "page" {
						return
					}
					switch read++; {
					case read == 2:
						switched(true)
					case read == 3 && returns:
						switched(false)
					}
				})
			})
			w := ts.w
			a := w.Number("Vendas")
			tok := w.Token(tokentest.Read(a))
			(&stream{pool: ts.pool, tenant: w.Tenant, device: a}).bulk(t, "GAP", page*pages, []byte("text"))
			conn := ts.open(t, tok)
			frames := drain(conn)
			request(t, conn, "sub", wsapi.TypeSubscribe, wsapi.Subscribe{})

			got := map[int64]bool{}
			var highest, lagAfter int64
			var lag *wsapi.Lag
			var end wsapi.ReplayEnd
			for done := false; !done; {
				switch f := next(t, frames, wsapi.TypeMessage, wsapi.TypeLag, wsapi.TypeReplayEnd); f.Type {
				case wsapi.TypeMessage:
					seq := payload[wsapi.SealedMessage](t, f).Seq
					if seq != highest+1 && lag == nil {
						t.Fatalf("the row at %d came after %d with no lag before it", seq, highest)
					}
					highest = seq
					got[seq] = true
				case wsapi.TypeLag:
					if lag != nil {
						t.Fatal("a second lag")
					}
					l := payload[wsapi.Lag](t, f)
					lag, lagAfter = &l, highest
				default:
					end, done = payload[wsapi.ReplayEnd](t, f), true
				}
			}
			var missing []int64
			for seq := int64(1); seq <= page*pages; seq++ {
				if !got[seq] {
					missing = append(missing, seq)
				}
			}
			if len(missing) == 0 || len(got) == 0 {
				t.Fatalf("%d rows came and %d were withheld: the switch never met the replay", len(got), len(missing))
			}
			if end.Count != len(got) || end.LastSeq != missing[0]-1 {
				t.Fatalf("replay.end says %+v; %d rows came, the first missing is %d", end, len(got), missing[0])
			}
			if (lag != nil) != returns {
				t.Fatalf("the lag before replay.end: %+v", lag)
			}
			if !returns {
				switched(false)
				l := payload[wsapi.Lag](t, next(t, frames, wsapi.TypeLag))
				lag, lagAfter = &l, highest
			}
			if *lag != (wsapi.Lag{FromSeq: missing[0], Dropped: len(missing)}) || lagAfter != missing[0]-1 {
				t.Fatalf("the lag %+v after the row at %d; %d rows from %d are missing", lag, lagAfter, len(missing), missing[0])
			}

			// Resumed where the lag says, on a new socket: nothing is missing.
			again := ts.open(t, tok)
			frames = drain(again)
			request(t, again, "sub", wsapi.TypeSubscribe, wsapi.Subscribe{SinceSeq: lag.FromSeq - 1})
			for {
				f := next(t, frames, wsapi.TypeMessage, wsapi.TypeLag, wsapi.TypeReplayEnd)
				if f.Type == wsapi.TypeMessage {
					got[payload[wsapi.SealedMessage](t, f).Seq] = true
					continue
				}
				if f.Type != wsapi.TypeReplayEnd || payload[wsapi.ReplayEnd](t, f).LastSeq != page*pages || len(got) != page*pages {
					t.Fatalf("resumed: %s %s, %d rows in all", f.Type, f.Payload, len(got))
				}
				break
			}
		})
	}
}

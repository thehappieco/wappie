package normalize_test

import (
	"math"
	"testing"
	"time"

	"go.mau.fi/whatsmeow/proto/waE2E"
	"google.golang.org/protobuf/proto"

	"whatserver2/internal/domain"
)

// Coordinates that are no numbers cannot be written as JSON. The message is
// kept without the pin, with what it says.
func TestAPlaceWithNoCoordinatesKeepsItsMessage(t *testing.T) {
	nan, inf := math.NaN(), math.Inf(1)
	for name, tc := range map[string]struct {
		msg  *waE2E.Message
		typ  domain.Type
		body string
	}{
		"location": {&waE2E.Message{LocationMessage: &waE2E.LocationMessage{DegreesLatitude: &nan, DegreesLongitude: proto.Float64(1),
			Name: proto.String("Cais"), Address: proto.String("Rua 1")}}, domain.TypeLocation, "Cais\n\nRua 1"},
		"live location": {&waE2E.Message{LiveLocationMessage: &waE2E.LiveLocationMessage{DegreesLatitude: proto.Float64(1), DegreesLongitude: &inf,
			Caption: proto.String("a caminho")}}, domain.TypeLiveLocation, "a caminho"},
		"event": {&waE2E.Message{EventMessage: &waE2E.EventMessage{Name: proto.String("Jantar"),
			Location: &waE2E.LocationMessage{DegreesLatitude: &nan, DegreesLongitude: &nan, Name: proto.String("Cais")}}}, domain.TypeEvent, ""},
	} {
		t.Run(name, func(t *testing.T) {
			env := live(t, tc.msg)
			if env.Type != tc.typ || tc.body != "" && env.Content.Body != tc.body {
				t.Errorf("%s %q, want %s %q", env.Type, env.Content.Body, tc.typ, tc.body)
			}
			if _, err := env.Content.Payload().Marshal(); err != nil {
				t.Errorf("the payload cannot be written: %v", err)
			}
			if ev := env.Content.Event; ev != nil && (ev.Location == nil || ev.Location.Name != "Cais") {
				t.Errorf("the event's place = %+v", ev.Location)
			}
		})
	}

	speed := float32(math.NaN())
	env := live(t, &waE2E.Message{LocationMessage: &waE2E.LocationMessage{DegreesLatitude: proto.Float64(1), DegreesLongitude: proto.Float64(2), SpeedInMps: &speed}})
	if l := env.Content.Location; l == nil || l.Latitude != 1 || l.Longitude != 2 || l.Speed != 0 {
		t.Errorf("a pin with no speed = %+v", l)
	}
}

// An invitation ends in the future, and no later than an answer can say.
func TestAnInvitationsEndIsBounded(t *testing.T) {
	soon := time.Now().Add(72 * time.Hour).Unix()
	for end, want := range map[int64]int64{
		0: 0, soon: soon, domain.LatestUnix: domain.LatestUnix, domain.LatestUnix + 1: 0,
		-1: 0, math.MaxInt64: 0, math.MinInt64: 0,
	} {
		env := live(t, &waE2E.Message{GroupInviteMessage: &waE2E.GroupInviteMessage{GroupJID: proto.String("120363000000000001@g.us"),
			InviteCode: proto.String("code"), InviteExpiration: proto.Int64(end)}})
		if got := env.Content.GroupInvite.Expiration; got != want {
			t.Errorf("%d reads %d, want %d", end, got, want)
		}
	}
}

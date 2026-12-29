package wa_test

import (
	"context"
	"testing"

	"go.mau.fi/whatsmeow/types/events"

	"whatserver2/internal/wa"
)

// A 405 on whatsmeow's own reconnect after a Disconnected finds the status
// offline already, so the row keeps the Disconnected's empty reason; the
// device still says it was refused as outdated, until it is online again.
// A stream replaced is told the same way, and the last refusal wins.
func TestRefusalOutlivesAnUnchangedStatus(t *testing.T) {
	dev, fake, _ := newDevice(t, wa.ModePassive)
	if err := dev.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	check := func(step string, outdated, replaced bool) {
		t.Helper()
		if dev.Outdated() != outdated || dev.Replaced() != replaced {
			t.Fatalf("%s: outdated %v replaced %v, want %v %v", step, dev.Outdated(), dev.Replaced(), outdated, replaced)
		}
	}
	check("new", false, false)
	fake.Emit(&events.Connected{})
	fake.Emit(&events.Disconnected{})
	check("disconnected", false, false)
	fake.Emit(&events.ClientOutdated{})
	if dev.Status() != wa.StatusOffline {
		t.Fatalf("status %s", dev.Status())
	}
	check("405 after a drop", true, false)
	fake.Emit(&events.Disconnected{})
	check("a drop after the 405", true, false)
	fake.Emit(&events.StreamReplaced{})
	check("replaced", false, true)
	fake.Emit(&events.ClientOutdated{})
	check("405 after replaced", true, false)
	fake.Emit(&events.Connected{})
	check("online again", false, false)
}

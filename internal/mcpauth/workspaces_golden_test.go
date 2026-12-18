package mcpauth

import (
	"testing"

	"github.com/google/uuid"

	"whatserver2/internal/store"
)

// TestWorkspaceSwitchesGolden: the gates, now mcpview's one rule, answer
// as the formula they had before it, over every switch value (unset, on,
// off), both defaults, every operator gate and the platform's hook.
func TestWorkspaceSwitchesGolden(t *testing.T) {
	tenant := uuid.New()
	yes, no := true, false
	values := []*bool{nil, &yes, &no}
	for _, def := range []bool{false, true} {
		for _, text := range values {
			for _, media := range values {
				for _, send := range values {
					for _, ai := range values {
						for bits := 0; bits < 1<<7; bits++ {
							on := func(i int) bool { return bits&(1<<i) != 0 }
							gate := func(i int) func(uuid.UUID) bool {
								v := on(i)
								return func(uuid.UUID) bool { return v }
							}
							op := OperatorGates{Content: gate(0), Media: gate(1), Send: gate(2), SendSelf: gate(3), SendDirect: gate(4), AI: gate(5)}
							if on(6) {
								// A nil gate allows nothing.
								op.AI = nil
							}
							platform := func(uuid.UUID) bool { return bits%3 != 0 }
							a := store.AssistantSwitches{Text: text, Media: media, Send: send, AI: ai}
							w := &WorkspaceSwitches{Default: def, Operator: op, Platform: platform,
								switches: map[uuid.UUID]store.AssistantSwitches{tenant: a}}

							// The formula before mcpview.
							pick := func(v *bool) bool {
								if v == nil {
									return def
								}
								return *v
							}
							content := pick(text) && ask(op.Content, tenant) && platform(tenant)
							mediaOK := pick(media) && content && ask(op.Media, tenant)
							sendOK := pick(send) && content && ask(op.Send, tenant)
							aiOK := pick(ai) && mediaOK && ask(op.AI, tenant)
							got := []bool{w.Content(tenant), w.Media(tenant), w.Send(tenant), w.SendSelf(tenant), w.SendDirect(tenant), w.AI(tenant)}
							want := []bool{content, mediaOK, sendOK, sendOK && ask(op.SendSelf, tenant), sendOK && ask(op.SendDirect, tenant), aiOK}
							for i := range want {
								if got[i] != want[i] {
									t.Fatalf("default %v, switches %v %v %v %v, gates %07b: gate %d is %v, the old formula's %v",
										def, text, media, send, ai, bits, i, got[i], want[i])
								}
							}
						}
					}
				}
			}
		}
	}
}

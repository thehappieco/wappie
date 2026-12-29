package mcpview_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/config"
	"whatserver2/internal/mcpview"
)

// TestOperatorAllowedIsTheConfigs: Operator.Allowed answers as config.MCP's
// gates over every combination of the connector, the kill switches and the
// deny list, with the enclave reader absent, listing the workspace, listing
// another, or "*".
func TestOperatorAllowedIsTheConfigs(t *testing.T) {
	ws, other := uuid.New(), uuid.New()
	readers := []struct {
		name     string
		attested []config.MCPReader
		listed   bool
	}{
		{"no enclave", nil, false},
		{"the workspace listed", []config.MCPReader{{ID: config.ContentReader, Tenants: []uuid.UUID{ws}}}, true},
		{"another listed", []config.MCPReader{{ID: config.ContentReader, Tenants: []uuid.UUID{other}}}, false},
		{"every workspace", []config.MCPReader{{ID: config.ContentReader, AllTenants: true}}, true},
	}
	for _, r := range readers {
		for bits := 0; bits < 1<<6; bits++ {
			on := func(i int) bool { return bits&(1<<i) != 0 }
			m := config.MCP{Enabled: on(0), ContentEnabled: on(1), MediaEnabled: on(2), SendEnabled: on(3), AIEnabled: on(4),
				Attested: r.attested}
			if on(5) {
				m.DenyTenants = []uuid.UUID{ws}
			}
			o := mcpview.Operator{Enabled: m.Enabled, ContentEnabled: m.ContentEnabled, MediaEnabled: m.MediaEnabled,
				SendEnabled: m.SendEnabled, AIEnabled: m.AIEnabled, Denied: on(5), Listed: r.listed}
			got := o.Allowed()
			want := mcpview.Values{Text: m.ContentAllowed(ws), Attachments: m.MediaAllowed(ws), Drafts: m.SendAllowed(ws), AI: m.AIAllowed(ws)}
			if got != want {
				t.Errorf("%s, bits %06b: Allowed %+v, the configuration's %+v", r.name, bits, got, want)
			}
			own := o.Own()
			if own.Text != (m.Enabled && !on(5) && m.ContentEnabled) || own.AI != (m.Enabled && !on(5) && m.AIEnabled) {
				t.Errorf("%s, bits %06b: Own %+v", r.name, bits, own)
			}
		}
	}
}

// TestEffective: every switch rides on what it needs (attachments and
// drafts on text, AI on attachments), and never holds past what the
// operator allows, over every set value, default and gate.
func TestEffective(t *testing.T) {
	yes, no := true, false
	values := []*bool{nil, &yes, &no}
	for _, def := range []bool{false, true} {
		for _, text := range values {
			for _, att := range values {
				for _, drafts := range values {
					for _, ai := range values {
						for bits := 0; bits < 1<<4; bits++ {
							allowed := mcpview.Values{Text: bits&1 != 0, Attachments: bits&2 != 0, Drafts: bits&4 != 0, AI: bits&8 != 0}
							set := mcpview.Set{Text: text, Attachments: att, Drafts: drafts, AI: ai}
							v := mcpview.Effective(set, def, allowed)
							pick := func(p *bool) bool { return mcpview.Pick(p, def) }
							want := mcpview.Values{Text: pick(text) && allowed.Text}
							want.Attachments = want.Text && pick(att) && allowed.Attachments
							want.Drafts = want.Text && pick(drafts) && allowed.Drafts
							want.AI = want.Attachments && pick(ai) && allowed.AI
							if v != want {
								t.Fatalf("Effective(%+v, %v, %+v) = %+v, want %+v", set, def, allowed, v, want)
							}
						}
					}
				}
			}
		}
	}
}

func TestTokenEffective(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		name              string
		set               mcpview.Set
		def, denied       bool
		text, attachments bool
	}{
		{"defaults off", mcpview.Set{}, false, false, false, false},
		{"defaults on", mcpview.Set{}, true, false, true, true},
		{"denied", mcpview.Set{}, true, true, false, false},
		{"text off", mcpview.Set{Text: &no, Attachments: &yes}, true, false, false, false},
		{"attachments off", mcpview.Set{Text: &yes, Attachments: &no}, false, false, true, false},
		{"both on, default off", mcpview.Set{Text: &yes, Attachments: &yes}, false, false, true, true},
		// Drafts and AI tell a token nothing.
		{"drafts and AI off", mcpview.Set{Text: &yes, Attachments: &yes, Drafts: &no, AI: &no}, false, false, true, true},
	} {
		text, att := mcpview.TokenEffective(c.set, c.def, c.denied)
		if text != c.text || att != c.attachments {
			t.Errorf("%s: %v %v, want %v %v", c.name, text, att, c.text, c.attachments)
		}
	}
}

func TestStatuses(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ahead, past := now.Add(time.Hour), now.Add(-time.Hour)
	for _, c := range []struct {
		status        string
		expires       time.Time
		paused        bool
		listed, shown string
	}{
		{"pending", ahead, false, "pending", "pending"},
		{"pending", past, false, "pending", "ended"},
		{"active", ahead, false, "active", "active"},
		{"active", ahead, true, "active", "paused"},
		{"active", now, false, "expired", "ended"},
		{"active", past, true, "expired", "ended"},
		{"reseal", ahead, false, "reseal", "reseal"},
		{"reseal", ahead, true, "reseal", "paused"},
		{"reseal", past, false, "expired", "ended"},
		{"revoked", ahead, true, "revoked", "ended"},
		{"expired", ahead, false, "expired", "ended"},
	} {
		if got := mcpview.ListedStatus(c.status, c.expires, now); got != c.listed {
			t.Errorf("ListedStatus(%s, %v): %s, want %s", c.status, c.expires.Sub(now), got, c.listed)
		}
		if got := mcpview.IntegrationStatus(c.status, c.expires, now, c.paused); got != c.shown {
			t.Errorf("IntegrationStatus(%s, %v, paused %v): %s, want %s", c.status, c.expires.Sub(now), c.paused, got, c.shown)
		}
	}
}

func TestCapLimit(t *testing.T) {
	n := func(v int64) *int64 { return &v }
	for _, c := range []struct {
		capTokens    *int64
		budget, want int64
	}{
		{nil, 5_000_000, 5_000_000},
		{n(1000), 5_000_000, 1000},
		{n(5_000_000), 5_000_000, 5_000_000},
		// A budget below the cap: the budget.
		{n(9_000_000), 5_000_000, 5_000_000},
		{n(1), 1_000_000_000, 1},
		{nil, 1_000_000_000, 1_000_000_000},
	} {
		if got := mcpview.CapLimit(c.capTokens, c.budget); got != c.want {
			t.Errorf("CapLimit(%v, %d) = %d, want %d", c.capTokens, c.budget, got, c.want)
		}
	}
}

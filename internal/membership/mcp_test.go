package membership

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/mcpview"
	"whatserver2/internal/membership/membershiptest"
	"whatserver2/internal/store"
)

// The mcp section (R5): the switches against Wappie's own gates, the
// server's allows, the rows from the read model, the cut, drop and fit of
// the plan's 3.3, minimisation, the no-local-workspace zeros, the kit's
// vectors and the section sent end to end.

// mcpOn is a deployment with every gate on, the enclave reader admitting
// every workspace.
func mcpOn() AssistantsConfig {
	return AssistantsConfig{Enabled: true, ContentEnabled: true, MediaEnabled: true, SendEnabled: true, SendSelfEnabled: true,
		AIEnabled: true, WorkspaceDefault: true, EnclaveAllTenants: true, Hosted: true, AIOffFeatures: []string{}, AIOffProviders: []string{}}
}

// mcpRead is a measured local workspace with nothing in it.
func mcpRead(measured time.Time) store.ContractMCP {
	return store.ContractMCP{Workspace: uuid.New(), Seq: 20, SnapshotSeq: 19, MeasuredAt: measured, Local: true,
		Connections: []store.ContractMCPConnection{}, Renewals: []store.ContractRenewals{}, LegacyTokens: []store.ContractLegacyToken{},
		Activity: []store.ContractMCPActivity{}}
}

// mcpConnectionOf is a live content connection of a tested web client at
// measured, on one number, consented by a person with a sub.
func mcpConnectionOf(measured time.Time) store.ContractMCPConnection {
	sub := uuid.New()
	activated := measured.Add(-23 * time.Hour)
	return store.ContractMCPConnection{ID: uuid.New(), ConsenterSub: &sub, Kind: store.KindContent, Status: mcpview.StatusActive,
		ClientKind: store.ClientCIMD, Trust: store.TrustTested, SendMode: "draft", ClientName: "Claude",
		ClientID: "https://claude.ai/oauth/mcp-client.json", ClientHost: "claude.ai", RedirectHost: "claude.ai",
		CreatedAt: measured.Add(-24 * time.Hour), ExpiresAt: measured.Add(20 * 24 * time.Hour), ActivatedAt: &activated,
		Restricted: true, Items: []uuid.UUID{uuid.New()}, BudgetHits: []store.BudgetHit{}, SeenBy: []uuid.UUID{}}
}

func mcpDataOf(t *testing.T, doc kc.SettingsDoc) kc.MCPSettings {
	t.Helper()
	var data kc.MCPSettings
	if err := kc.DecodeStrict(doc.Data, &data); err != nil {
		t.Fatal(err)
	}
	return data
}

// switchOf is data's switch name.
func switchOf(t *testing.T, data kc.MCPSettings, name string) kc.MCPSwitch {
	t.Helper()
	for _, s := range data.Switches {
		if s.Switch == name {
			return s
		}
	}
	t.Fatalf("no %s switch: %+v", name, data.Switches)
	return kc.MCPSwitch{}
}

// TestMCPSwitches: over every operator gate and stored switch, each
// switch's operator is the operator's own half of it (the platform's P4),
// effective exactly Wappie's connector's gate, token_effective the token's
// (P2: the deny list alone) for text and attachments only, changeable
// while the operator allows it, and the section is one the kit takes.
func TestMCPSwitches(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	values := []*bool{nil, new(bool), func() *bool { v := true; return &v }()}
	cases := 0
	for mask := range 1 << 8 {
		on := func(bit int) bool { return mask&(1<<bit) != 0 }
		cfg := AssistantsConfig{Enabled: on(0), ContentEnabled: on(1), MediaEnabled: on(2), SendEnabled: on(3), AIEnabled: on(4),
			WorkspaceDefault: on(5), EnclaveAllTenants: on(6), SendSelfEnabled: true}
		read := mcpRead(now)
		if on(7) {
			cfg.DenyTenants = []uuid.UUID{uuid.New(), read.Workspace}
		}
		for _, text := range values {
			for _, media := range values {
				read.Switches = store.AssistantSwitches{Text: text, Media: media, Send: values[(mask+1)%3], AI: values[mask%3]}
				doc, dropped, seers, why, rule := mcpSection(read, store.SettingsOn, store.AssistantsOn, cfg)
				if why != "" || len(dropped) != 0 || len(seers) != 0 || doc.Truncated {
					t.Fatalf("config %08b: %q %v", mask, why, rule)
				}
				data := mcpDataOf(t, doc)
				op := operatorOf(cfg, read.Workspace)
				set := switchesSet(read.Switches)
				eff := mcpview.Effective(set, cfg.WorkspaceDefault, op.Allowed())
				tokText, tokAttachments := mcpview.TokenEffective(set, cfg.WorkspaceDefault, op.Denied)
				own := op.Own()
				for _, want := range []struct {
					name           string
					set            *bool
					own, effective bool
					token          *bool
				}{
					{kc.SwitchText, set.Text, own.Text, eff.Text, &tokText},
					{kc.SwitchAttachments, set.Attachments, own.Attachments, eff.Attachments, &tokAttachments},
					{kc.SwitchDrafts, set.Drafts, own.Drafts, eff.Drafts, nil},
					{kc.SwitchAI, set.AI, own.AI, eff.AI, nil},
				} {
					got := switchOf(t, data, want.name)
					operator := "deny"
					if want.own {
						operator = "allow"
					}
					sameSet := (got.Set == nil) == (want.set == nil) && (got.Set == nil || *got.Set == *want.set)
					sameToken := (got.TokenEffective == nil) == (want.token == nil) &&
						(got.TokenEffective == nil || *got.TokenEffective == *want.token)
					if !sameSet || got.Default != cfg.WorkspaceDefault || got.Operator != operator || got.Effective != want.effective ||
						!sameToken || got.Changeable != want.own {
						t.Fatalf("config %08b, %s: %+v", mask, want.name, got)
					}
				}
				cases++
			}
		}
	}
	if cases != 256*9 {
		t.Fatalf("%d cases", cases)
	}

	// The kit's own example: text set on, attachments by default, drafts
	// off by the default, AI denied by its kill switch.
	cfg := mcpOn()
	cfg.AIEnabled, cfg.WorkspaceDefault = false, true
	read := mcpRead(now)
	yes, no := true, false
	read.Switches = store.AssistantSwitches{Text: &yes, Send: &no}
	doc, _, _, why, rule := mcpSection(read, store.SettingsRead, store.AssistantsOff, cfg)
	if why != "" {
		t.Fatalf("%q %v", why, rule)
	}
	data := mcpDataOf(t, doc)
	if s := switchOf(t, data, kc.SwitchText); s.Set == nil || !*s.Set || !s.Effective || s.TokenEffective == nil || !*s.TokenEffective {
		t.Errorf("text: %+v", s)
	}
	if s := switchOf(t, data, kc.SwitchAttachments); s.Set != nil || !s.Effective || !*s.TokenEffective || !s.Changeable {
		t.Errorf("attachments: %+v", s)
	}
	if s := switchOf(t, data, kc.SwitchDrafts); s.Set == nil || *s.Set || s.Effective || s.TokenEffective != nil || !s.Changeable {
		t.Errorf("drafts: %+v", s)
	}
	if s := switchOf(t, data, kc.SwitchAI); s.Operator != "deny" || s.Effective || s.Changeable || s.TokenEffective != nil {
		t.Errorf("ai: %+v", s)
	}
	// The token reads past the reader list: a workspace the enclave reader
	// does not admit has no effective text, but its token still reads.
	cfg.EnclaveAllTenants = false
	doc, _, _, _, _ = mcpSection(read, store.SettingsRead, store.AssistantsOff, cfg)
	if s := switchOf(t, mcpDataOf(t, doc), kc.SwitchText); s.Effective || !*s.TokenEffective || s.Operator != "allow" {
		t.Errorf("text off the reader list: %+v", s)
	}
	// switched_at and switched_by go together.
	at := now.Add(-time.Hour)
	by, sub := uuid.New(), uuid.New()
	read.Switches.SwitchedAt, read.Switches.SwitchedBy, read.SwitchedBySub = &at, &by, &sub
	doc, _, _, _, _ = mcpSection(read, store.SettingsRead, store.AssistantsOff, cfg)
	if data := mcpDataOf(t, doc); data.SwitchedAt == nil || !data.SwitchedAt.Equal(at) || data.SwitchedBy == nil || *data.SwitchedBy != sub.String() {
		t.Errorf("switched: %v %v", data.SwitchedAt, data.SwitchedBy)
	}
	read.SwitchedBySub = nil
	doc, _, _, _, _ = mcpSection(read, store.SettingsRead, store.AssistantsOff, cfg)
	if data := mcpDataOf(t, doc); data.SwitchedAt == nil || data.SwitchedBy != nil {
		t.Errorf("switched by someone with no sub: %v %v", data.SwitchedAt, data.SwitchedBy)
	}
}

// TestMCPServerAllows: what the server allows, from configuration only,
// in the kit's order; [] with the connector off; never direct_send.
func TestMCPServerAllows(t *testing.T) {
	ws := uuid.New()
	for _, c := range []struct {
		name string
		cfg  func(*AssistantsConfig)
		want []string
	}{
		{"all on", func(*AssistantsConfig) {}, []string{kc.AllowMetadata, kc.AllowVerifiedReader, kc.AllowOwnChatNotes}},
		{"connector off", func(c *AssistantsConfig) { c.Enabled = false; c.UnknownAllowed = true }, []string{}},
		{"untested clients", func(c *AssistantsConfig) { c.UnknownAllowed = true },
			[]string{kc.AllowMetadata, kc.AllowVerifiedReader, kc.AllowUntestedClients, kc.AllowOwnChatNotes}},
		{"untested text", func(c *AssistantsConfig) { c.UnknownAllowed, c.NoticeMail = true, true },
			[]string{kc.AllowMetadata, kc.AllowVerifiedReader, kc.AllowUntestedClients, kc.AllowUntestedText, kc.AllowOwnChatNotes}},
		{"no hosted reader", func(c *AssistantsConfig) { c.Hosted = false },
			[]string{kc.AllowMetadata, kc.AllowVerifiedReader, kc.AllowOwnChatNotes}},
		{"not on the reader list", func(c *AssistantsConfig) { c.EnclaveAllTenants = false }, []string{kc.AllowMetadata}},
		{"no reader at all", func(c *AssistantsConfig) { c.EnclaveAllTenants, c.Hosted = false, false }, []string{}},
		{"listed by id", func(c *AssistantsConfig) { c.EnclaveAllTenants, c.EnclaveTenants = false, []uuid.UUID{ws} },
			[]string{kc.AllowMetadata, kc.AllowVerifiedReader, kc.AllowOwnChatNotes}},
		{"no own chat", func(c *AssistantsConfig) { c.SendSelfEnabled = false }, []string{kc.AllowMetadata, kc.AllowVerifiedReader}},
		{"no sending", func(c *AssistantsConfig) { c.SendEnabled = false }, []string{kc.AllowMetadata, kc.AllowVerifiedReader}},
		{"no content", func(c *AssistantsConfig) { c.ContentEnabled = false }, []string{kc.AllowMetadata, kc.AllowVerifiedReader}},
		{"denied", func(c *AssistantsConfig) { c.DenyTenants = []uuid.UUID{ws} }, []string{kc.AllowMetadata, kc.AllowVerifiedReader}},
	} {
		cfg := mcpOn()
		c.cfg(&cfg)
		if got := serverAllows(cfg, ws); !slices.Equal(got, c.want) || got == nil {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	// No workspace's switch counts: text off still allows its own chat.
	cfg := mcpOn()
	read := mcpRead(time.Now())
	off := false
	read.Workspace, read.Switches = ws, store.AssistantSwitches{Text: &off}
	doc, _, _, why, rule := mcpSection(read, store.SettingsRead, store.AssistantsOff, cfg)
	if data := mcpDataOf(t, doc); why != "" || !slices.Contains(data.ServerAllows, kc.AllowOwnChatNotes) {
		t.Fatalf("%q %v %v", why, rule, data.ServerAllows)
	}
}

// TestMCPNoLocalWorkspace: a workspace Wappie has no tenants row of sends
// true zeros: nothing set, effective or changeable, empty lists, and the
// server's own allows.
func TestMCPNoLocalWorkspace(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	read := mcpRead(now)
	read.Local = false
	doc, dropped, seers, why, rule := mcpSection(read, store.SettingsOn, store.AssistantsOn, mcpOn())
	if why != "" || len(dropped) != 0 || len(seers) != 0 || doc.Truncated {
		t.Fatalf("%q %v", why, rule)
	}
	data := mcpDataOf(t, doc)
	for _, s := range data.Switches {
		if s.Set != nil || s.Effective || s.Changeable || (s.TokenEffective != nil && *s.TokenEffective) || s.Operator != "allow" || !s.Default {
			t.Errorf("a switch: %+v", s)
		}
	}
	if data.SwitchedAt != nil || data.SwitchedBy != nil || len(data.Connections) != 0 || len(data.RenewalsWaiting) != 0 ||
		len(data.LegacyTokens) != 0 || len(data.Activity) != 0 || !slices.Equal(data.ServerAllows, serverAllows(mcpOn(), read.Workspace)) {
		t.Errorf("the zeros: %+v", data)
	}
	if !bytes.Contains(doc.Data, []byte(`"connections":[]`)) || !bytes.Contains(doc.Data, []byte(`"legacy_tokens":[]`)) {
		t.Errorf("lists not empty: %s", doc.Data)
	}
}

// TestMCPRows: each member of a connection's row from its source, by the
// plan's 3.2: the tier, the host and main domain (a legacy row's
// allowlisted redirect host and no main domain, P9; a token's none), the
// status as listed, ended_at and end_reason only beside an end, the
// consent, history, items, times, hits and people; and the other lists.
func TestMCPRows(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	read := mcpRead(now)
	web := mcpConnectionOf(now)
	web.SendGroups, web.SendSelf, web.Media, web.HistoryDays = true, true, true, 30
	web.ClaimedName, web.SendPaused = "Claude Desktop", true
	first, seen := now.Add(-22*time.Hour), now.Add(-time.Minute)
	web.FirstUsedAt, web.LastSeenAt = &first, &seen
	web.BudgetHits = []store.BudgetHit{{Code: "daily_messages", At: now.Add(-time.Hour)}}
	web.SeenBy = []uuid.UUID{uuid.New(), uuid.New()}
	local := mcpConnectionOf(now)
	local.ClientLocal, local.ClientHost, local.SendMode = true, "app.cursor.com", ""
	local.Kind, local.Items = store.KindMetadata, []uuid.UUID{uuid.New(), uuid.New()}
	unknown := mcpConnectionOf(now)
	unknown.ClientKind, unknown.Trust = store.ClientDCR, store.TrustUnknown
	unknown.ClientID, unknown.ClientHost = "", ""
	legacy := mcpConnectionOf(now)
	legacy.ClientKind, legacy.Trust, legacy.ClientID, legacy.ClientHost, legacy.RedirectHost = store.ClientLegacy, "", "", "", "chatgpt.com"
	legacy.ConsenterSub = nil
	token := mcpConnectionOf(now)
	token.ClientKind, token.Trust, token.ClientID, token.ClientHost, token.RedirectHost = store.ClientToken, store.TrustUnknown, "", "",
		store.TokenRedirectHost
	revokedAt := now.Add(-2 * time.Hour)
	revoked := mcpConnectionOf(now)
	revoked.Status, revoked.RevokeReason, revoked.RevokedAt = mcpview.StatusRevoked, "console", &revokedAt
	late := mcpConnectionOf(now)
	late.Status, late.ExpiresAt = mcpview.StatusReseal, now.Add(-time.Hour)
	expired := mcpConnectionOf(now)
	expired.Status, expired.RevokeReason, expired.ExpiresAt = mcpview.StatusExpired, "expired", now.Add(-3*time.Hour)
	pending := mcpConnectionOf(now)
	pending.Status, pending.ActivatedAt = mcpview.StatusPending, nil
	read.Connections = []store.ContractMCPConnection{web, local, unknown, legacy, token, revoked, late, expired, pending}
	sub, creator := uuid.New(), uuid.New()
	read.Renewals = []store.ContractRenewals{{ConsenterSub: &sub, Count: 2}, {Count: 1}}
	read.LegacyTokens = []store.ContractLegacyToken{{ID: uuid.New(), Name: "Claude Desktop", CreatedAt: now.Add(-48 * time.Hour), CreatedBySub: &creator},
		{ID: uuid.New(), Name: "", CreatedAt: now.Add(-72 * time.Hour)}}
	read.Activity = []store.ContractMCPActivity{{Day: "2026-12-17", Connection: web.ID, Drafts: 3, Sends: 1},
		{Day: "2026-12-18", Connection: web.ID, Sends: 2}}

	doc, dropped, seers, why, rule := mcpSection(read, store.SettingsOn, store.AssistantsOn, mcpOn())
	if why != "" || len(dropped) != 0 || len(seers) != 0 || doc.Truncated {
		t.Fatalf("the section: %q %v %v %v truncated %v", why, rule, dropped, seers, doc.Truncated)
	}
	if err := doc.Validate(); err != nil {
		t.Fatal(err)
	}
	if doc.Section != kc.SectionMCP || doc.Producer != kc.ProducerWappie || doc.SnapshotSeq == nil || *doc.SnapshotSeq != 19 ||
		doc.StateSeq != 20 || doc.WorkspaceID != read.Workspace.String() || doc.Accepts == nil {
		t.Fatalf("the document: %+v", doc)
	}
	data := mcpDataOf(t, doc)
	if len(data.Connections) != len(read.Connections) {
		t.Fatalf("connections: %+v", data.Connections)
	}
	row := func(i int) kc.MCPConnection { return data.Connections[i] }
	str := func(p *string) string {
		if p == nil {
			return "<nil>"
		}
		return *p
	}
	if r := row(0); r.ID != web.ID.String() || r.Kind != store.KindContent || r.Status != "active" || r.Tier != store.TierWebTested ||
		str(r.VerifiedHost) != "claude.ai" || str(r.MainDomain) != "claude.ai" || str(r.Name) != "Claude" ||
		str(r.CallsItself) != "Claude Desktop" || r.Consent != (kc.MCPConsent{Text: true, Attachments: true, Send: "draft", OwnChat: true, Groups: true}) ||
		r.HistoryDays == nil || *r.HistoryDays != 30 || !slices.Equal(r.Items, []string{web.Items[0].String()}) ||
		!r.CreatedAt.Equal(web.CreatedAt) || r.ActivatedAt == nil || r.FirstUsedAt == nil || !r.FirstUsedAt.Equal(first) ||
		r.LastUsedAt == nil || !r.LastUsedAt.Equal(seen) || r.ExpiresAt == nil || !r.ExpiresAt.Equal(web.ExpiresAt) ||
		r.EndedAt != nil || r.EndReason != nil || len(r.BudgetHits) != 1 || r.BudgetHits[0].Code != "daily_messages" ||
		str(r.Consenter) != web.ConsenterSub.String() || !slices.Equal(r.SeenBy, []string{web.SeenBy[0].String(), web.SeenBy[1].String()}) ||
		!r.SendPaused {
		t.Errorf("the web row: %+v", r)
	}
	if r := row(1); r.Tier != store.TierLocalTested || str(r.VerifiedHost) != "app.cursor.com" || str(r.MainDomain) != "cursor.com" ||
		r.Kind != store.KindMetadata || r.Consent.Text || r.Consent.Send != "off" || r.HistoryDays != nil || len(r.Items) != 2 ||
		r.SendPaused || r.LastUsedAt != nil {
		t.Errorf("the local row: %+v", r)
	}
	if r := row(2); r.Tier != store.TierUnknown || r.VerifiedHost != nil || r.MainDomain != nil {
		t.Errorf("the unknown row: %+v", r)
	}
	if r := row(3); r.Tier != store.TierWebTested || str(r.VerifiedHost) != "chatgpt.com" || r.MainDomain != nil || r.Consenter != nil {
		t.Errorf("the legacy row: %+v", r)
	}
	if r := row(4); r.Tier != store.TierToken || r.VerifiedHost != nil || r.MainDomain != nil {
		t.Errorf("the token row: %+v", r)
	}
	if r := row(5); r.Status != "revoked" || r.EndedAt == nil || !r.EndedAt.Equal(revokedAt) || str(r.EndReason) != "console" {
		t.Errorf("the revoked row: %+v", r)
	}
	if r := row(6); r.Status != "expired" || r.EndedAt == nil || !r.EndedAt.Equal(late.ExpiresAt) || str(r.EndReason) != "expired" {
		t.Errorf("the late row: %+v", r)
	}
	if r := row(7); r.Status != "expired" || r.EndedAt == nil || !r.EndedAt.Equal(expired.ExpiresAt) || str(r.EndReason) != "expired" {
		t.Errorf("the expired row: %+v", r)
	}
	if r := row(8); r.Status != "pending" || r.EndedAt != nil || r.EndReason != nil || r.ActivatedAt != nil {
		t.Errorf("the pending row: %+v", r)
	}
	if len(data.RenewalsWaiting) != 2 || str(data.RenewalsWaiting[0].Consenter) != sub.String() || data.RenewalsWaiting[0].Count != 2 ||
		data.RenewalsWaiting[1].Consenter != nil || data.RenewalsWaiting[1].Count != 1 {
		t.Errorf("renewals: %+v", data.RenewalsWaiting)
	}
	if len(data.LegacyTokens) != 2 || data.LegacyTokens[0].ID != read.LegacyTokens[0].ID.String() || str(data.LegacyTokens[0].Name) != "Claude Desktop" ||
		str(data.LegacyTokens[0].CreatedBy) != creator.String() || data.LegacyTokens[1].Name != nil || data.LegacyTokens[1].CreatedBy != nil {
		t.Errorf("legacy tokens: %+v", data.LegacyTokens)
	}
	if len(data.Activity) != 2 || data.Activity[0] != (kc.MCPActivity{Day: "2026-12-17", Connection: web.ID.String(), Drafts: 3, Sends: 1}) ||
		data.Activity[1].Day != "2026-12-18" {
		t.Errorf("activity: %+v", data.Activity)
	}
	// The accepts: none while the switch is off, none in read; the mode
	// on with the switch on gives what this binary runs.
	for _, c := range []struct{ mode, assistants string }{{store.SettingsOn, store.AssistantsOff}, {store.SettingsRead, store.AssistantsOn}} {
		if doc, _, _, _, _ := mcpSection(read, c.mode, c.assistants, mcpOn()); doc.Accepts == nil || len(doc.Accepts) != 0 {
			t.Errorf("%s/%s accepts: %v", c.mode, c.assistants, doc.Accepts)
		}
	}
	if !slices.Equal(doc.Accepts, acceptsUnder(store.SettingsOn, store.AssistantsOn, kc.SectionMCP)) {
		t.Errorf("accepts: %v", doc.Accepts)
	}
}

// TestMCPCutAndDrop: a list that says who or what has access, over its
// bound, goes [] with truncated, never cut; activity over its bound keeps
// its newest days; a connection whose stored host ValidHost refuses, or
// whose key is not restricted, is left out with truncated, as is a seer
// with no sub (the platform's P6), each reported for its ERROR.
func TestMCPCutAndDrop(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	cfg := mcpOn()
	section := func(read store.ContractMCP) (kc.MCPSettings, kc.SettingsDoc, []uuid.UUID, []uuid.UUID) {
		t.Helper()
		doc, dropped, seers, why, rule := mcpSection(read, store.SettingsOn, store.AssistantsOn, cfg)
		if why != "" {
			t.Fatalf("%q %v", why, rule)
		}
		if err := doc.Validate(); err != nil {
			t.Fatal(err)
		}
		return mcpDataOf(t, doc), doc, dropped, seers
	}
	for _, c := range []struct {
		name  string
		over  func(*store.ContractMCP)
		empty func(kc.MCPSettings) bool
	}{
		{"connections", func(r *store.ContractMCP) { r.ConnectionsOver = true }, func(d kc.MCPSettings) bool { return len(d.Connections) == 0 }},
		{"renewals", func(r *store.ContractMCP) { r.RenewalsOver = true }, func(d kc.MCPSettings) bool { return len(d.RenewalsWaiting) == 0 }},
		{"legacy tokens", func(r *store.ContractMCP) { r.LegacyTokensOver = true }, func(d kc.MCPSettings) bool { return len(d.LegacyTokens) == 0 }},
	} {
		read := mcpRead(now)
		read.Connections = []store.ContractMCPConnection{mcpConnectionOf(now)}
		read.Renewals = []store.ContractRenewals{{Count: 1}}
		read.LegacyTokens = []store.ContractLegacyToken{{ID: uuid.New(), Name: "Claude", CreatedAt: now}}
		c.over(&read)
		data, doc, _, _ := section(read)
		if !doc.Truncated || !c.empty(data) || len(data.Connections)+len(data.RenewalsWaiting)+len(data.LegacyTokens) != 2 {
			t.Errorf("%s over: truncated %v %+v", c.name, doc.Truncated, data)
		}
	}
	// Activity over its bound keeps what was read (the newest days).
	read := mcpRead(now)
	read.Activity, read.ActivityOver = []store.ContractMCPActivity{{Day: "2026-12-18", Connection: uuid.New(), Drafts: 1}}, true
	if data, doc, _, _ := section(read); !doc.Truncated || len(data.Activity) != 1 {
		t.Errorf("activity over: %v %+v", doc.Truncated, data.Activity)
	}
	// A connection's numbers over their bound go [] with truncated; its
	// seers over theirs keep the first.
	items := mcpConnectionOf(now)
	items.ItemsOver = true
	seenOver := mcpConnectionOf(now)
	seenOver.SeenBy, seenOver.SeenByOver = []uuid.UUID{uuid.New()}, true
	read = mcpRead(now)
	read.Connections = []store.ContractMCPConnection{items, seenOver}
	data, doc, dropped, seers := section(read)
	if !doc.Truncated || len(dropped) != 0 || len(seers) != 0 || len(data.Connections) != 2 || len(data.Connections[0].Items) != 0 ||
		len(data.Connections[1].Items) != 1 || len(data.Connections[1].SeenBy) != 1 {
		t.Errorf("items and seers over: %v %+v", doc.Truncated, data.Connections)
	}
	// A seer with no sub: the others stay, truncated, and the connection
	// is reported.
	noSub := mcpConnectionOf(now)
	noSub.SeenBy, noSub.SeenNoSub = []uuid.UUID{uuid.New()}, true
	read.Connections = []store.ContractMCPConnection{mcpConnectionOf(now), noSub}
	data, doc, dropped, seers = section(read)
	if !doc.Truncated || len(dropped) != 0 || !slices.Equal(seers, []uuid.UUID{noSub.ID}) || len(data.Connections) != 2 ||
		len(data.Connections[1].SeenBy) != 1 {
		t.Errorf("a seer with no sub: %v %v %v %+v", doc.Truncated, dropped, seers, data.Connections)
	}
	// Rows Wappie would not send as they are: a host ValidHost refuses
	// (an IP literal, a legacy redirect host with an upper-case letter), a
	// key not restricted to its numbers. Each is left out, never nulled.
	ip := mcpConnectionOf(now)
	ip.ClientHost = "127.0.0.1"
	badLegacy := mcpConnectionOf(now)
	badLegacy.ClientKind, badLegacy.ClientHost, badLegacy.RedirectHost = store.ClientLegacy, "", "Claude.AI"
	open := mcpConnectionOf(now)
	open.Restricted = false
	good := mcpConnectionOf(now)
	read.Connections = []store.ContractMCPConnection{ip, good, badLegacy, open}
	data, doc, dropped, seers = section(read)
	if !doc.Truncated || !slices.Equal(dropped, []uuid.UUID{ip.ID, badLegacy.ID, open.ID}) || len(seers) != 0 ||
		len(data.Connections) != 1 || data.Connections[0].ID != good.ID.String() {
		t.Errorf("rows left out: %v %v %+v", doc.Truncated, dropped, data.Connections)
	}
	// A row the wire refuses alone (a stored history the kit has not) is
	// left out too, and so is a legacy token that would not read.
	history := mcpConnectionOf(now)
	history.HistoryDays = 14
	read.Connections = []store.ContractMCPConnection{good, history}
	read.LegacyTokens = []store.ContractLegacyToken{{ID: uuid.New(), Name: "ok", CreatedAt: now}, {ID: uuid.New(), Name: "zero"}}
	data, doc, dropped, _ = section(read)
	if !doc.Truncated || !slices.Equal(dropped, []uuid.UUID{history.ID, read.LegacyTokens[1].ID}) || len(data.Connections) != 1 ||
		len(data.LegacyTokens) != 1 || data.LegacyTokens[0].ID != read.LegacyTokens[0].ID.String() {
		t.Errorf("rows the wire refuses: %v %v %+v %+v", doc.Truncated, dropped, data.Connections, data.LegacyTokens)
	}
}

// TestMCPFit: a section over the call's limit cuts first the lists that
// grant nothing, activity its oldest days first, then each connection's
// seen_by to its first 100, and only then empties the lists that say who
// or what has access, the largest first; every cut with truncated.
func TestMCPFit(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	cfg := mcpOn()
	seers := func(n int) []uuid.UUID {
		out := make([]uuid.UUID, n)
		for i := range out {
			out[i] = uuid.New()
		}
		return out
	}
	activity := func() []store.ContractMCPActivity {
		var out []store.ContractMCPActivity
		for d := range 30 {
			day := now.AddDate(0, 0, d-29).Format(time.DateOnly)
			for range 166 {
				out = append(out, store.ContractMCPActivity{Day: day, Connection: uuid.New(), Drafts: 1, Sends: 1})
			}
		}
		return out
	}
	fit := func(read store.ContractMCP) (kc.MCPSettings, kc.SettingsDoc) {
		t.Helper()
		doc, dropped, _, why, rule := mcpSection(read, store.SettingsOn, store.AssistantsOn, cfg)
		if why != "" || len(dropped) != 0 {
			t.Fatalf("%q %v %v", why, rule, dropped)
		}
		body, err := json.Marshal(doc)
		if err != nil || len(body) > kc.SettingsBodyLimit || !doc.Truncated {
			t.Fatalf("%d bytes, truncated %v: %v", len(body), doc.Truncated, err)
		}
		return mcpDataOf(t, doc), doc
	}

	// Activity goes first, oldest days first, while every seer stays.
	read := mcpRead(now)
	read.Activity = activity()
	for range 5 {
		c := mcpConnectionOf(now)
		c.SeenBy = seers(4000)
		read.Connections = append(read.Connections, c)
	}
	data, _ := fit(read)
	if len(data.Activity) == 0 || len(data.Activity) >= len(read.Activity) {
		t.Fatalf("activity: %d of %d", len(data.Activity), len(read.Activity))
	}
	kept := data.Activity[0].Day
	for _, a := range data.Activity {
		if a.Day < kept {
			t.Fatalf("activity out of order: %+v", data.Activity[:3])
		}
	}
	sent := map[string]bool{}
	for _, a := range data.Activity {
		sent[a.Connection] = true
	}
	for _, a := range read.Activity {
		if a.Day >= kept && !sent[a.Connection.String()] {
			t.Fatalf("a row of a day kept went: %+v", a)
		}
	}
	for i, c := range data.Connections {
		if len(c.SeenBy) != 4000 {
			t.Fatalf("connection %d's seers cut before activity went: %d", i, len(c.SeenBy))
		}
	}

	// Then each connection's seers, to their first 100.
	read = mcpRead(now)
	read.Activity = activity()[:10]
	for range 10 {
		c := mcpConnectionOf(now)
		c.SeenBy = seers(kc.MaxSeenBy)
		read.Connections = append(read.Connections, c)
	}
	data, _ = fit(read)
	if len(data.Activity) != 0 || len(data.Connections) != 10 {
		t.Fatalf("activity %d, connections %d", len(data.Activity), len(data.Connections))
	}
	for i, c := range data.Connections {
		want := make([]string, seenByFit)
		for j := range want {
			want[j] = read.Connections[i].SeenBy[j].String()
		}
		if !slices.Equal(c.SeenBy, want) {
			t.Fatalf("connection %d's seers: %d", i, len(c.SeenBy))
		}
	}

	// Then the largest list that says who or what has access, empty; the
	// smaller ones stay.
	read = mcpRead(now)
	for range 40 {
		c := mcpConnectionOf(now)
		c.Items = seers(kc.MaxSectionItems)
		read.Connections = append(read.Connections, c)
	}
	read.Renewals = []store.ContractRenewals{{Count: 3}}
	read.LegacyTokens = []store.ContractLegacyToken{{ID: uuid.New(), Name: "Claude", CreatedAt: now}}
	data, _ = fit(read)
	if len(data.Connections) != 0 || len(data.RenewalsWaiting) != 1 || len(data.LegacyTokens) != 1 {
		t.Fatalf("connections %d, renewals %d, legacy tokens %d", len(data.Connections), len(data.RenewalsWaiting), len(data.LegacyTokens))
	}
}

// TestMCPDocMatchesTheKit: every valid mcp case of the kit's
// wire-settings vectors decodes into the renderer's type, rebuilds through
// mcpDoc the same document and passes sectionRule; every invalid one that
// decodes fails it.
func TestMCPDocMatchesTheKit(t *testing.T) {
	var v struct {
		Sections []struct {
			Name  string          `json:"name"`
			Value json.RawMessage `json:"value"`
			Valid bool            `json:"valid"`
		} `json:"sections"`
	}
	readVectors(t, "wire-settings.json", &v)
	valid, invalid := 0, 0
	for _, c := range v.Sections {
		var head struct {
			App         string          `json:"app"`
			Section     string          `json:"section"`
			WorkspaceID string          `json:"workspace_id"`
			StateSeq    int64           `json:"state_seq"`
			SnapshotSeq int64           `json:"snapshot_seq"`
			MeasuredAt  string          `json:"measured_at"`
			Truncated   bool            `json:"truncated"`
			Accepts     []string        `json:"accepts"`
			Data        json.RawMessage `json:"data"`
		}
		if json.Unmarshal(c.Value, &head) != nil || head.App != App || head.Section != kc.SectionMCP {
			continue
		}
		if c.Valid {
			valid++
		} else {
			invalid++
		}
		var data kc.MCPSettings
		if err := kc.DecodeStrict(head.Data, &data); err != nil {
			if c.Valid {
				t.Errorf("%s: %v", c.Name, err)
			}
			continue
		}
		back, err := encodeData(data)
		if err != nil {
			t.Fatal(err)
		}
		if c.Valid && canonical(t, back) != canonical(t, head.Data) {
			t.Errorf("%s: the renderer's type does not keep it:\n%s\n%s", c.Name, back, head.Data)
			continue
		}
		ws, err := uuid.Parse(head.WorkspaceID)
		measured, terr := time.Parse(time.RFC3339Nano, head.MeasuredAt)
		if err != nil || terr != nil {
			if c.Valid {
				t.Errorf("%s: the envelope: %v %v", c.Name, err, terr)
			}
			continue
		}
		doc, err := mcpDoc(store.ContractMCP{Workspace: ws, Seq: head.StateSeq, SnapshotSeq: head.SnapshotSeq, MeasuredAt: measured},
			data, head.Truncated, head.Accepts)
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		same := canonical(t, body) == canonical(t, c.Value)
		why, rule := sectionRule(doc)
		switch {
		case c.Valid && (!same || why != ""):
			t.Errorf("%s: rebuilt %q %v, same as the vector: %v", c.Name, why, rule, same)
		case !c.Valid && why == "":
			t.Errorf("%s: an invalid vector passes sectionRule (rebuilt the same: %v)", c.Name, same)
		}
	}
	if valid == 0 || invalid == 0 {
		t.Fatalf("%d valid and %d invalid mcp cases in wire-settings.json", valid, invalid)
	}
}

// TestMCPCarriesNothingForbidden: a client's id, a redirect host, a name
// that is one of them, holds an e-mail or a key's shape, never leaves; a
// clean name goes as it is.
func TestMCPCarriesNothingForbidden(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	read := mcpRead(now)
	named := func(name, claimed string) store.ContractMCPConnection {
		c := mcpConnectionOf(now)
		c.ClientID, c.RedirectHost = "https://assistant.example.com/oauth/client-metadata.json", "callback.example.com"
		c.ClientHost = "assistant.example.com"
		c.ClientName, c.ClaimedName = name, claimed
		return c
	}
	read.Connections = []store.ContractMCPConnection{
		named("https://assistant.example.com/oauth/client-metadata.json", "callback.example.com"),
		named("ana@example.com", "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123"),
		named("Assistente", "Meu assistente"),
	}
	read.LegacyTokens = []store.ContractLegacyToken{{ID: uuid.New(), Name: "joao@example.com", CreatedAt: now},
		{ID: uuid.New(), Name: "Notebook", CreatedAt: now}}
	doc, dropped, _, why, rule := mcpSection(read, store.SettingsOn, store.AssistantsOn, mcpOn())
	if why != "" || len(dropped) != 0 {
		t.Fatalf("%q %v %v", why, rule, dropped)
	}
	data := mcpDataOf(t, doc)
	for i, want := range [][2]string{{"", ""}, {"", ""}, {"Assistente", "Meu assistente"}} {
		c := data.Connections[i]
		got := [2]string{}
		if c.Name != nil {
			got[0] = *c.Name
		}
		if c.CallsItself != nil {
			got[1] = *c.CallsItself
		}
		if got != want {
			t.Errorf("connection %d's names: %q", i, got)
		}
	}
	if data.LegacyTokens[0].Name != nil || data.LegacyTokens[1].Name == nil || *data.LegacyTokens[1].Name != "Notebook" {
		t.Errorf("legacy names: %+v", data.LegacyTokens)
	}
	for _, never := range []string{"client-metadata.json", "callback.example.com", "@example.com", "sk-ant", store.LegacyTokenPrefix} {
		if strings.Contains(string(doc.Data), never) {
			t.Errorf("the section carries %q: %s", never, doc.Data)
		}
	}
}

// TestMCPSectionSent: the leader sends every recorded workspace's mcp
// section, the kit's document the platform takes, with the workspace's
// switches as Wappie's gates answer them.
func TestMCPSectionSent(t *testing.T) {
	w := newSnapshotWorld(t)
	ctx := context.Background()
	w.settingsOn(t, store.SettingsOn)
	if !Renders(kc.SectionMCP) {
		t.Fatal("this binary does not render mcp")
	}
	cfg := settingsTimes()
	cfg.sections = nil
	cfg.Assistants = mcpOn()
	off := false
	w.exec(ctx, t, `UPDATE tenants SET mcp_media = $2 WHERE id = $1`, w.team, off)
	run(t, w.settingsLeader(w.members, &membershiptest.Logs{}, cfg))
	eventually(t, soon, "an mcp section", func() bool {
		for _, s := range w.fake.Sections(w.team.String()) {
			if s.Section != kc.SectionMCP || s.Status != http.StatusOK {
				continue
			}
			var doc kc.SettingsDoc
			if json.Unmarshal(s.Body, &doc) != nil || doc.Validate() != nil || doc.Accepts == nil || len(doc.Accepts) != 0 {
				continue
			}
			data := mcpDataOf(t, doc)
			text, media := switchOf(t, data, kc.SwitchText), switchOf(t, data, kc.SwitchAttachments)
			return text.Effective && text.Set == nil && media.Set != nil && !*media.Set && !media.Effective &&
				len(data.Connections) == 0 && doc.SnapshotSeq != nil && slices.Equal(data.ServerAllows, serverAllows(cfg.Assistants, w.team))
		}
		return false
	})
	// The row is accepted, as --check reads it.
	eventually(t, soon, "the mcp row accepted", func() bool {
		var ok bool
		err := w.pool.QueryRow(ctx, `SELECT ok_at IS NOT NULL FROM contract_sections WHERE workspace_id = $1 AND section = 'mcp'`, w.team).
			Scan(&ok)
		return err == nil && ok
	})
}

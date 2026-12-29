package membership

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/mcpview"
	"whatserver2/internal/membership/membershiptest"
	"whatserver2/internal/store"
)

// The integrations section (R4): its rows from the read model, the cut,
// drop and fit of the plan's 3.3, minimisation, the no-local-workspace
// zeros, the accepts under the switch, and the section sent end to end.

func randomText(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// aiConfigOn is an ai_config Wappie's store accepts, on devices: audio by
// google and document by anthropic, a budget of 5,000,000 tokens a month.
func aiConfigOn(t *testing.T, expires time.Time, devices ...uuid.UUID) []byte {
	t.Helper()
	epochs, ns, features, tags := map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}
	for _, d := range devices {
		epochs[d.String()] = 1
		ns[d.String()] = uuid.NewString()
		features[d.String()] = map[string]any{
			"audio":    map[string]any{"mode": "request", "requesters": "self"},
			"document": map[string]any{"mode": "request", "requesters": "self"},
		}
		tags[d.String()] = base64.RawURLEncoding.EncodeToString(randomText(t, 32))
	}
	key := func(label string) map[string]any {
		return map[string]any{"keychain_id": uuid.NewString(), "sha256": hex.EncodeToString(randomText(t, 32)), "label": label, "suffix": "a1B2"}
	}
	raw, err := json.Marshal(map[string]any{
		"version": 1, "request": base64.RawURLEncoding.EncodeToString(randomText(t, 16)), "kid": hex.EncodeToString(randomText(t, 8)),
		"service_user_id": uuid.NewString(), "epochs": epochs, "ns": ns,
		"keys": map[string]any{"google": key("google key"), "anthropic": key("anthropic key")},
		"functions": map[string]any{
			"audio":    map[string]any{"provider": "google", "model": "gemini-3.8-flash"},
			"document": map[string]any{"provider": "anthropic", "model": "claude-sonnet-5-5"},
		},
		"features": features, "budget": map[string]any{"monthly_tokens": 5_000_000, "request_items_per_day": 100},
		"expires_at": expires.UTC().Format(time.RFC3339), "key_mode": "ephemeral", "cfg_tags": tags,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ParseAIConfig(raw); err != nil {
		t.Fatalf("the fixture's ai_config: %v", err)
	}
	return raw
}

// integrationsRead is a measured workspace with one live key.
func integrationsRead(t *testing.T, measured time.Time) store.ContractIntegrations {
	t.Helper()
	sub := uuid.New()
	return store.ContractIntegrations{Workspace: uuid.New(), Seq: 10, SnapshotSeq: 9, MeasuredAt: measured, Local: true,
		Keys:         []store.ContractProviderKey{{ID: uuid.New(), Provider: "google", Label: "Chave Gemini", OwnerSub: &sub, CreatedAt: measured.Add(-time.Hour)}},
		Integrations: []store.ContractIntegration{}}
}

// integrationOf is an AI row of read's at measured.
func integrationOf(t *testing.T, measured time.Time, status string, expires time.Time) store.ContractIntegration {
	t.Helper()
	sub := uuid.New()
	return store.ContractIntegration{ID: uuid.New(), CreatedBySub: &sub, Status: status, CreatedAt: measured.Add(-24 * time.Hour),
		ExpiresAt: expires, Off: []string{}, Config: aiConfigOn(t, expires, uuid.New(), uuid.New()), Alerts: []store.AIAlert{}}
}

func dataOf(t *testing.T, doc kc.SettingsDoc) kc.IntegrationsSettings {
	t.Helper()
	var data kc.IntegrationsSettings
	if err := json.Unmarshal(doc.Data, &data); err != nil {
		t.Fatal(err)
	}
	return data
}

var aiKinds = []string{kc.OpAIProviderKeyDelete, kc.OpAIIntegrationNarrow, kc.OpAIIntegrationRevoke}

// TestIntegrationsRows: each member of a row from its source, by the
// plan's 3.1: the status by precedence, ended_at and end_reason only
// beside an end, the functions in the kit's order with the row's own off,
// the cap the least of both, never null, used not clamped, the items, and
// an alert's empty members null.
func TestIntegrationsRows(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ahead, past := now.Add(30*24*time.Hour), now.Add(-time.Hour)
	revokedAt := now.Add(-2 * time.Hour)
	capped := int64(1000)
	above := int64(9_000_000)
	read := integrationsRead(t, now)
	active := integrationOf(t, now, "active", ahead)
	active.Off = []string{"audio"}
	active.CapTokens = &capped
	active.UsedTokens = 5000
	active.Alerts = []store.AIAlert{{Code: "ai_quota", Provider: "google", At: past}, {Code: "ai_key_rejected", At: past}}
	paused := integrationOf(t, now, "reseal", ahead)
	paused.Paused, paused.CapTokens = true, &above
	reseal := integrationOf(t, now, "reseal", ahead)
	pending := integrationOf(t, now, "pending", ahead)
	revoked := integrationOf(t, now, "revoked", ahead)
	revoked.RevokeReason, revoked.RevokedAt, revoked.Paused = "console", &revokedAt, true
	late := integrationOf(t, now, "active", past)
	expired := integrationOf(t, now, "expired", past)
	expired.RevokeReason = "expired"
	read.Integrations = []store.ContractIntegration{active, paused, reseal, pending, revoked, late, expired}

	doc, dropped, why, rule := integrationsSection(read, store.SettingsOn, store.AssistantsOn, AssistantsConfig{})
	if why != "" || len(dropped) != 0 || doc.Truncated {
		t.Fatalf("the section: %q %v %v truncated %v", why, rule, dropped, doc.Truncated)
	}
	if err := doc.Validate(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(doc.Accepts, aiKinds) || doc.Section != kc.SectionIntegrations || doc.Producer != kc.ProducerWappie ||
		doc.SnapshotSeq == nil || *doc.SnapshotSeq != 9 || doc.StateSeq != 10 {
		t.Fatalf("the document: %+v", doc)
	}
	data := dataOf(t, doc)
	if len(data.Integrations) != 7 || len(data.ProviderKeys) != 1 {
		t.Fatalf("rows: %d %d", len(data.Integrations), len(data.ProviderKeys))
	}
	type want struct {
		status    string
		endedAt   *time.Time
		reason    string
		limit     int64
		audioOn   bool
		alerts    int
		nullAlert bool
	}
	end := func(at time.Time) *time.Time { return &at }
	for i, w := range []want{
		{status: "active", limit: 1000, audioOn: false, alerts: 2, nullAlert: true},
		{status: "paused", limit: 5_000_000, audioOn: true},
		{status: "reseal", limit: 5_000_000, audioOn: true},
		{status: "pending", limit: 5_000_000, audioOn: true},
		{status: "ended", endedAt: end(revokedAt), reason: "console", limit: 5_000_000, audioOn: true},
		{status: "ended", endedAt: end(past), reason: "expired", limit: 5_000_000, audioOn: true},
		{status: "ended", endedAt: end(past), reason: "expired", limit: 5_000_000, audioOn: true},
	} {
		row := data.Integrations[i]
		if row.ID != read.Integrations[i].ID.String() || row.Name != nil || row.CreatedBy == nil || row.Status != w.status {
			t.Errorf("row %d: %+v, want %+v", i, row, w)
			continue
		}
		if (row.EndedAt == nil) != (w.endedAt == nil) || w.endedAt != nil && !row.EndedAt.Equal(*w.endedAt) {
			t.Errorf("row %d's ended_at: %v, want %v", i, row.EndedAt, w.endedAt)
		}
		switch {
		case row.EndReason == nil && w.reason != "":
			t.Errorf("row %d has no end_reason, want %q", i, w.reason)
		case row.EndReason != nil && *row.EndReason != w.reason:
			t.Errorf("row %d's end_reason: %q, want %q", i, *row.EndReason, w.reason)
		}
		if row.Cap == nil || row.Cap.Limit != w.limit || row.Cap.Period != "month" || row.Cap.Used != read.Integrations[i].UsedTokens {
			t.Errorf("row %d's cap: %+v", i, row.Cap)
		}
		if len(row.Functions) != 2 || row.Functions[0].ID != "audio" || row.Functions[0].Provider != "google" ||
			row.Functions[0].On != w.audioOn || row.Functions[1].ID != "document" || !row.Functions[1].On {
			t.Errorf("row %d's functions: %+v", i, row.Functions)
		}
		if len(row.Items) != 2 || len(row.Alerts) != w.alerts {
			t.Errorf("row %d: items %v alerts %+v", i, row.Items, row.Alerts)
		}
		if w.nullAlert {
			a := row.Alerts[0]
			if a.Code != "ai_quota" || a.Function != nil || a.Provider == nil || *a.Provider != "google" || !a.At.Equal(past) {
				t.Errorf("row %d's alert: %+v", i, a)
			}
			if b := row.Alerts[1]; b.Code != "ai_key_rejected" || b.Function != nil || b.Provider != nil {
				t.Errorf("row %d's alert: %+v", i, b)
			}
		}
	}
	// The cap is used over the limit too: the kit has no used <= limit.
	read.Integrations[0].UsedTokens = 2_000_000_000
	if doc, _, why, _ := integrationsSection(read, store.SettingsOn, store.AssistantsOn, AssistantsConfig{}); why != "" ||
		dataOf(t, doc).Integrations[0].Cap.Used != 2_000_000_000 {
		t.Fatalf("used over the limit: %q", why)
	}
}

// TestIntegrationsAcceptsAndSwitch: the AI kinds only in on with the
// switch on; ai_enabled is mcpview's rule over the stored switches and the
// operator's configuration, as WorkspaceSwitches.AI answers it.
func TestIntegrationsAcceptsAndSwitch(t *testing.T) {
	now := time.Now()
	read := integrationsRead(t, now)
	for _, c := range []struct {
		mode, assistants string
		want             []string
	}{
		{store.SettingsOn, store.AssistantsOn, aiKinds},
		{store.SettingsOn, store.AssistantsOff, []string{}},
		{store.SettingsRead, store.AssistantsOn, []string{}},
		{store.SettingsRead, store.AssistantsOff, []string{}},
	} {
		doc, _, why, _ := integrationsSection(read, c.mode, c.assistants, AssistantsConfig{})
		if why != "" || doc.Accepts == nil || !slices.Equal(doc.Accepts, c.want) {
			t.Errorf("%s with the switch %s: %v %q", c.mode, c.assistants, doc.Accepts, why)
		}
	}
	all := AssistantsConfig{Enabled: true, ContentEnabled: true, MediaEnabled: true, SendEnabled: true, AIEnabled: true,
		WorkspaceDefault: true, EnclaveAllTenants: true, AIOffFeatures: []string{"video"}, AIOffProviders: []string{"openai"}}
	yes, no := true, false
	for _, c := range []struct {
		name string
		cfg  func(AssistantsConfig) AssistantsConfig
		set  store.AssistantSwitches
		want bool
	}{
		{"everything on", func(c AssistantsConfig) AssistantsConfig { return c }, store.AssistantSwitches{}, true},
		{"AI off by the operator", func(c AssistantsConfig) AssistantsConfig { c.AIEnabled = false; return c }, store.AssistantSwitches{}, false},
		{"media off by the operator", func(c AssistantsConfig) AssistantsConfig { c.MediaEnabled = false; return c }, store.AssistantSwitches{}, false},
		{"denied", func(c AssistantsConfig) AssistantsConfig { c.DenyTenants = []uuid.UUID{read.Workspace}; return c }, store.AssistantSwitches{}, false},
		{"not the enclave's", func(c AssistantsConfig) AssistantsConfig { c.EnclaveAllTenants = false; return c }, store.AssistantSwitches{}, false},
		{"listed by the enclave", func(c AssistantsConfig) AssistantsConfig {
			c.EnclaveAllTenants, c.EnclaveTenants = false, []uuid.UUID{read.Workspace}
			return c
		}, store.AssistantSwitches{}, true},
		{"the workspace's text off", func(c AssistantsConfig) AssistantsConfig { return c }, store.AssistantSwitches{Text: &no}, false},
		{"the workspace's AI off", func(c AssistantsConfig) AssistantsConfig { return c }, store.AssistantSwitches{AI: &no}, false},
		{"default off, every switch on", func(c AssistantsConfig) AssistantsConfig { c.WorkspaceDefault = false; return c },
			store.AssistantSwitches{Text: &yes, Media: &yes, AI: &yes}, true},
		{"default off, AI alone on", func(c AssistantsConfig) AssistantsConfig { c.WorkspaceDefault = false; return c },
			store.AssistantSwitches{AI: &yes}, false},
	} {
		cfg := c.cfg(all)
		read.Switches = c.set
		doc, _, why, _ := integrationsSection(read, store.SettingsOn, store.AssistantsOn, cfg)
		data := dataOf(t, doc)
		gate := mcpview.Effective(switchesSet(c.set), cfg.WorkspaceDefault, operatorOf(cfg, read.Workspace).Allowed()).AI
		if why != "" || data.AIEnabled != c.want || gate != c.want {
			t.Errorf("%s: ai_enabled %v (gate %v), want %v; %q", c.name, data.AIEnabled, gate, c.want, why)
		}
		if !slices.Equal(data.ServerOff.Functions, cfg.AIOffFeatures) || !slices.Equal(data.ServerOff.Providers, cfg.AIOffProviders) {
			t.Errorf("%s: server_off %+v", c.name, data.ServerOff)
		}
	}
}

// TestIntegrationsNoLocalWorkspace: a workspace Wappie has no tenants row
// of sends true zeros: ai_enabled false whatever the configuration, empty
// lists, the server's own off lists, never null.
func TestIntegrationsNoLocalWorkspace(t *testing.T) {
	read := store.ContractIntegrations{Workspace: uuid.New(), Seq: 3, SnapshotSeq: 2, MeasuredAt: time.Now(),
		Keys: []store.ContractProviderKey{}, Integrations: []store.ContractIntegration{}}
	cfg := AssistantsConfig{Enabled: true, ContentEnabled: true, MediaEnabled: true, AIEnabled: true, WorkspaceDefault: true,
		EnclaveAllTenants: true}
	doc, dropped, why, _ := integrationsSection(read, store.SettingsOn, store.AssistantsOn, cfg)
	if why != "" || len(dropped) != 0 || doc.Truncated || doc.Validate() != nil {
		t.Fatalf("%q %v %v", why, dropped, doc.Validate())
	}
	data := dataOf(t, doc)
	if data.AIEnabled || data.ProviderKeys == nil || len(data.ProviderKeys) != 0 || data.Integrations == nil || len(data.Integrations) != 0 ||
		data.ServerOff.Functions == nil || data.ServerOff.Providers == nil {
		t.Fatalf("not zeros: %+v", data)
	}
	if !bytes.Contains(doc.Data, []byte(`"functions":[]`)) || !bytes.Contains(doc.Data, []byte(`"provider_keys":[]`)) {
		t.Fatalf("a list is null: %s", doc.Data)
	}
}

// TestIntegrationsCutAndDrop: a list over its bound goes [] with
// truncated; a row whose configuration or alerts do not read, or that the
// wire refuses alone, is left out with truncated and named for its ERROR;
// the rest goes.
func TestIntegrationsCutAndDrop(t *testing.T) {
	now := time.Now()
	ahead := now.Add(24 * time.Hour)

	over := integrationsRead(t, now)
	over.KeysOver = true
	over.Integrations = []store.ContractIntegration{integrationOf(t, now, "active", ahead)}
	doc, dropped, why, _ := integrationsSection(over, store.SettingsOn, store.AssistantsOn, AssistantsConfig{})
	if data := dataOf(t, doc); why != "" || !doc.Truncated || len(dropped) != 0 || len(data.ProviderKeys) != 0 || len(data.Integrations) != 1 {
		t.Fatalf("keys over their bound: %q truncated %v %v %+v", why, doc.Truncated, dropped, data)
	}
	over.KeysOver, over.IntegrationsOver = false, true
	doc, _, why, _ = integrationsSection(over, store.SettingsOn, store.AssistantsOn, AssistantsConfig{})
	if data := dataOf(t, doc); why != "" || !doc.Truncated || len(data.ProviderKeys) != 1 || len(data.Integrations) != 0 {
		t.Fatalf("integrations over their bound: %q truncated %v %+v", why, doc.Truncated, data)
	}

	read := integrationsRead(t, now)
	good := integrationOf(t, now, "active", ahead)
	broken := integrationOf(t, now, "active", ahead)
	broken.Config = []byte(`{"version": 2}`)
	unread := integrationOf(t, now, "active", ahead)
	unread.AlertsUnreadable = true
	refused := integrationOf(t, now, "active", ahead)
	refused.Alerts = []store.AIAlert{{Code: "ai_something_new", At: now}}
	undated := integrationOf(t, now, "active", ahead)
	undated.Alerts = []store.AIAlert{{Code: "ai_quota"}}
	badKey := store.ContractProviderKey{ID: uuid.New(), Provider: "mistral", Label: "x", CreatedAt: now}
	read.Keys = append(read.Keys, badKey)
	read.Integrations = []store.ContractIntegration{good, broken, unread, refused, undated}
	doc, dropped, why, rule := integrationsSection(read, store.SettingsOn, store.AssistantsOn, AssistantsConfig{})
	if why != "" || !doc.Truncated || doc.Validate() != nil {
		t.Fatalf("the section: %q %v truncated %v", why, rule, doc.Truncated)
	}
	want := []uuid.UUID{broken.ID, unread.ID, badKey.ID, refused.ID, undated.ID}
	if !slices.Equal(dropped, want) {
		t.Fatalf("dropped %v, want %v", dropped, want)
	}
	data := dataOf(t, doc)
	if len(data.Integrations) != 1 || data.Integrations[0].ID != good.ID.String() || len(data.ProviderKeys) != 1 ||
		data.ProviderKeys[0].ID != read.Keys[0].ID.String() {
		t.Fatalf("kept: %+v", data)
	}
}

// TestIntegrationsFit: a section over the call's limit empties its larger
// list first, with truncated, and goes once it fits; the other list
// stays. Integrations are the only list that can pass the limit: 200 keys
// at their longest stay far under it, so the keys' turn (the loop's
// second list) is reached only with both over, which the kit's bounds
// rule out.
func TestIntegrationsFit(t *testing.T) {
	now := time.Now()
	ahead := now.Add(24 * time.Hour)
	devices := make([]uuid.UUID, store.AIDevicesMax)
	for i := range devices {
		devices[i] = uuid.New()
	}
	shared := aiConfigOn(t, ahead, devices...)
	var alerts []store.AIAlert
	for _, code := range kc.AIAlerts() {
		for _, fn := range append([]string{""}, kc.AIFunctions()...) {
			for _, p := range append([]string{""}, kc.AIProviders()...) {
				alerts = append(alerts, store.AIAlert{Code: code, Feature: fn, Provider: p, At: now})
			}
		}
	}
	read := integrationsRead(t, now)
	for range 300 {
		in := integrationOf(t, now, "active", ahead)
		in.Config, in.Alerts = shared, alerts
		read.Integrations = append(read.Integrations, in)
	}
	accepts := acceptsUnder(store.SettingsOn, store.AssistantsOn, kc.SectionIntegrations)
	// Over the limit as read, every row valid: the fit's own case, not a
	// bound's or a drop's.
	whole := kc.IntegrationsSettings{ServerOff: kc.ServerOff{Functions: []string{}, Providers: []string{}},
		ProviderKeys: []kc.ProviderKey{providerKey(read.Keys[0])}, Integrations: []kc.AIIntegration{}}
	for _, in := range read.Integrations {
		row, ok := integrationRow(in, now)
		if !ok {
			t.Fatal("a fixture's row does not read")
		}
		whole.Integrations = append(whole.Integrations, row)
	}
	fat, err := integrationsDoc(read, whole, false, accepts)
	if err != nil {
		t.Fatal(err)
	}
	if why, rule := sectionRule(fat); why != "too_large" {
		t.Fatalf("the fixture as read: %q %v, want too_large", why, rule)
	}
	doc, dropped, why, rule := integrationsSection(read, store.SettingsOn, store.AssistantsOn, AssistantsConfig{})
	if why != "" || rule != nil || len(dropped) != 0 || !doc.Truncated || doc.Validate() != nil {
		t.Fatalf("the fit: %q %v %v truncated %v %v", why, rule, dropped, doc.Truncated, doc.Validate())
	}
	data := dataOf(t, doc)
	if data.Integrations == nil || len(data.Integrations) != 0 || len(data.ProviderKeys) != 1 ||
		data.ProviderKeys[0].ID != read.Keys[0].ID.String() {
		t.Fatalf("kept: %d keys, %d integrations", len(data.ProviderKeys), len(data.Integrations))
	}
	if body, err := encodeData(doc); err != nil || len(body) > kc.SettingsBodyLimit {
		t.Fatalf("the fitted section: %d bytes %v", len(body), err)
	}
}

// TestIntegrationsDocMatchesTheKit: every Wappie integrations case of the
// kit's wire-settings.json through the renderer's type and sectionRule: a
// valid one decodes strictly into kc.IntegrationsSettings, is rebuilt by
// integrationsDoc byte for byte under JCS and passes sectionRule; an
// invalid one is refused, by the strict decode or by sectionRule.
func TestIntegrationsDocMatchesTheKit(t *testing.T) {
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
		if json.Unmarshal(c.Value, &head) != nil || head.App != App || head.Section != kc.SectionIntegrations {
			continue
		}
		if c.Valid {
			valid++
		} else {
			invalid++
		}
		var data kc.IntegrationsSettings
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
		doc, err := integrationsDoc(store.ContractIntegrations{Workspace: ws, Seq: head.StateSeq, SnapshotSeq: head.SnapshotSeq,
			MeasuredAt: measured}, data, head.Truncated, head.Accepts)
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
		t.Fatalf("%d valid and %d invalid integrations cases in wire-settings.json", valid, invalid)
	}
}

// TestIntegrationsCarryNothingForbidden: a key's label that holds a key's
// shape, an e-mail-like or an id leaves as null; a clean label goes as it
// is; no key suffix, e-mail or configuration's secret ever leaves, since
// the read model carries none, and the configuration's own labels and
// hashes stay home.
func TestIntegrationsCarryNothingForbidden(t *testing.T) {
	now := time.Now()
	read := integrationsRead(t, now)
	in := integrationOf(t, now, "active", now.Add(time.Hour))
	read.Integrations = []store.ContractIntegration{in}
	secretLabel := "sk-ant-api03-" + base64.RawURLEncoding.EncodeToString(randomText(t, 30))
	read.Keys = append(read.Keys,
		store.ContractProviderKey{ID: uuid.New(), Provider: "anthropic", Label: secretLabel, CreatedAt: now},
		store.ContractProviderKey{ID: uuid.New(), Provider: "openai", Label: uuid.NewString(), CreatedAt: now},
		store.ContractProviderKey{ID: uuid.New(), Provider: "openai", Label: "Chave\u200b de teste", CreatedAt: now})
	doc, _, why, _ := integrationsSection(read, store.SettingsOn, store.AssistantsOn, AssistantsConfig{})
	if why != "" {
		t.Fatal(why)
	}
	data := dataOf(t, doc)
	if l := data.ProviderKeys[0].Label; l == nil || *l != "Chave Gemini" {
		t.Errorf("a clean label: %v", l)
	}
	for i := 1; i <= 2; i++ {
		if l := data.ProviderKeys[i].Label; l != nil {
			t.Errorf("key %d's label leaves: %q", i, *l)
		}
	}
	if l := data.ProviderKeys[3].Label; l == nil || !kc.ValidLabel(*l) || *l != "Chave de teste" {
		t.Errorf("a label with a hidden character: %v", l)
	}
	cfg, err := store.ParseAIConfig(in.Config)
	if err != nil {
		t.Fatal(err)
	}
	forbidden := [][]byte{[]byte(secretLabel), []byte("a1B2"), []byte("@"), []byte(cfg.KID), []byte(cfg.Request),
		[]byte(cfg.ServiceUserID.String()), []byte("google key"), []byte(cfg.Keys["google"].SHA256), []byte(cfg.Keys["google"].KeychainID.String())}
	for _, f := range forbidden {
		if bytes.Contains(doc.Data, f) {
			t.Errorf("the section carries %q", f)
		}
	}
}

// TestIntegrationsSectionSent: the leader sends every recorded
// workspace's integrations section, the kit's document the platform takes,
// with accepts [] while the assistants switch is off and the AI kinds once
// it is on in the mode on.
func TestIntegrationsSectionSent(t *testing.T) {
	w := newSnapshotWorld(t)
	ctx := context.Background()
	w.settingsOn(t, store.SettingsOn)
	cfg := settingsTimes()
	cfg.sections = nil
	cfg.Assistants = AssistantsConfig{AIOffFeatures: []string{"video"}, AIOffProviders: []string{}}
	run(t, w.settingsLeader(w.members, &membershiptest.Logs{}, cfg))
	accepted := func(accepts int) func() bool {
		return func() bool {
			for _, s := range w.fake.Sections(w.team.String()) {
				if s.Section != kc.SectionIntegrations || s.Status != http.StatusOK {
					continue
				}
				var doc kc.SettingsDoc
				if json.Unmarshal(s.Body, &doc) != nil || doc.Validate() != nil || len(doc.Accepts) != accepts {
					continue
				}
				data := dataOf(t, doc)
				return !data.AIEnabled && slices.Equal(data.ServerOff.Functions, []string{"video"}) &&
					len(data.ProviderKeys) == 0 && len(data.Integrations) == 0 && doc.SnapshotSeq != nil
			}
			return false
		}
	}
	eventually(t, soon, "an integrations section with accepts []", accepted(0))
	if _, err := w.contract.SetAssistants(ctx, store.AssistantsOn, true); err != nil {
		t.Fatal(err)
	}
	eventually(t, soon, "an integrations section with the AI kinds", accepted(len(aiKinds)))
}

package membership

import (
	"slices"
	"time"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/label"
	"whatserver2/internal/mcpview"
	"whatserver2/internal/store"
)

// The integrations section (R4; the spec's 14.2 integrations section, the
// kit's IntegrationsSettings; the plan's 3.1 and 3.3): each recorded
// workspace's AI area, measured by store.IntegrationsOf on the workspace's
// one clock and sent by the leader as the numbers section is (sections.go).
// It carries every live key and every integration, unfiltered: the
// platform narrows them to Wappie's own rule (a key to its owner only, an
// integration to the workspace's owners and admins and to its creator),
// so the section is wider than Wappie's own AI tab. A person is a sub or
// null, a key's label what label.Name lets leave, never the key, its
// suffix, an e-mail or a client's id. A workspace Wappie has no tenants row of sends true
// zeros: ai_enabled false, empty lists, the server's own off lists.

// operatorOf is the operator's configuration of workspace ws.
func operatorOf(cfg AssistantsConfig, ws uuid.UUID) mcpview.Operator {
	return mcpview.Operator{Enabled: cfg.Enabled, ContentEnabled: cfg.ContentEnabled, MediaEnabled: cfg.MediaEnabled,
		SendEnabled: cfg.SendEnabled, AIEnabled: cfg.AIEnabled, Denied: slices.Contains(cfg.DenyTenants, ws),
		Listed: cfg.EnclaveAllTenants || slices.Contains(cfg.EnclaveTenants, ws)}
}

// switchesSet is a workspace's stored switches as mcpview reads them.
func switchesSet(a store.AssistantSwitches) mcpview.Set {
	return mcpview.Set{Text: a.Text, Attachments: a.Media, Drafts: a.Send, AI: a.AI}
}

// aiEnabled is the workspace's effective AI switch, as
// mcpauth.WorkspaceSwitches.AI answers it from the measured switches and
// the operator's configuration; false with no local workspace.
func aiEnabled(read store.ContractIntegrations, cfg AssistantsConfig) bool {
	if !read.Local {
		return false
	}
	return mcpview.Effective(switchesSet(read.Switches), cfg.WorkspaceDefault, operatorOf(cfg, read.Workspace).Allowed()).AI
}

// orEmpty is a list never null.
func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return slices.Clone(list)
}

// subOf is a sub as the wire carries it, or null.
func subOf(sub *uuid.UUID) *string {
	if sub == nil {
		return nil
	}
	s := sub.String()
	return &s
}

// codeOf is a stored code, "" for none, as the wire carries it.
func codeOf(code string) *string {
	if code == "" {
		return nil
	}
	return &code
}

// keyLabel is a provider key's label as it may leave Wappie
// (label.Name, DS36), or null.
func keyLabel(stored string) *string {
	l := label.Name(stored)
	if l == nil || !kc.ValidLabel(*l) {
		return nil
	}
	return l
}

// providerKey is one live provider key's row.
func providerKey(k store.ContractProviderKey) kc.ProviderKey {
	return kc.ProviderKey{ID: k.ID.String(), Provider: k.Provider, Label: keyLabel(k.Label), Owner: subOf(k.OwnerSub),
		CreatedAt: kc.T(k.CreatedAt)}
}

// integrationRow is one AI integration's row at measured, or false for a
// row whose stored configuration or alerts do not read (one Wappie never
// wrote: left out, with truncated and an ERROR).
func integrationRow(in store.ContractIntegration, measured time.Time) (kc.AIIntegration, bool) {
	if in.AlertsUnreadable {
		return kc.AIIntegration{}, false
	}
	cfg, err := store.ParseAIConfig(in.Config)
	if err != nil {
		return kc.AIIntegration{}, false
	}
	status := mcpview.IntegrationStatus(in.Status, in.ExpiresAt, measured, in.Paused)
	expires := kc.T(in.ExpiresAt)
	row := kc.AIIntegration{ID: in.ID.String(), Name: nil, CreatedBy: subOf(in.CreatedBySub), Status: status,
		Functions: []kc.AIFunction{}, Items: []string{}, Alerts: []kc.AIAlert{}, CreatedAt: kc.T(in.CreatedAt), ExpiresAt: &expires}
	for _, f := range kc.AIFunctions() {
		if fn, ok := cfg.Functions[f]; ok {
			row.Functions = append(row.Functions, kc.AIFunction{ID: f, On: !slices.Contains(in.Off, f), Provider: fn.Provider})
		}
	}
	row.Cap = &kc.AICap{Limit: mcpview.CapLimit(in.CapTokens, cfg.Budget.MonthlyTokens), Used: in.UsedTokens, Period: "month"}
	for _, d := range cfg.Devices() {
		row.Items = append(row.Items, d.String())
	}
	for _, a := range in.Alerts {
		row.Alerts = append(row.Alerts, kc.AIAlert{Code: a.Code, Function: codeOf(a.Feature), Provider: codeOf(a.Provider), At: kc.T(a.At)})
	}
	if status == mcpview.StatusEnded {
		ended := in.ExpiresAt
		if in.Status == mcpview.StatusRevoked && in.RevokedAt != nil {
			ended = *in.RevokedAt
		}
		at := kc.T(ended)
		row.EndedAt = &at
		switch {
		case slices.Contains(kc.EndReasons(), in.RevokeReason):
			row.EndReason = codeOf(in.RevokeReason)
		case mcpview.Live(in.Status):
			// Past its deadline, before the janitor writes it.
			row.EndReason = codeOf(store.ReasonExpired)
		}
	}
	return row, true
}

// integrationsDoc is the section of data at read's seq.
func integrationsDoc(read store.ContractIntegrations, data kc.IntegrationsSettings, truncated bool, accepts []string) (kc.SettingsDoc, error) {
	raw, err := encodeData(data)
	if err != nil {
		return kc.SettingsDoc{}, err
	}
	snapshotSeq := read.SnapshotSeq
	return kc.SettingsDoc{V: kc.SettingsV, Type: kc.SettingsType, App: App, Section: kc.SectionIntegrations,
		Producer: kc.ProducerWappie, WorkspaceID: read.Workspace.String(), StateSeq: read.Seq, SnapshotSeq: &snapshotSeq,
		MeasuredAt: kc.T(read.MeasuredAt), Truncated: truncated, Accepts: accepts, Data: raw}, nil
}

// integrationsSection renders read's section in mode with the assistants
// switch (accepts: the AI kinds only with both on), and checks it, in the
// plan's 3.3 order: a list over the kit's bound goes [] with truncated; a
// row that does not read, or that the wire refuses alone, is left out with
// truncated (dropped: their ids, for one ERROR per run); a section over the
// call's limit empties its larger list, then the other, with truncated.
// why is "" when doc may go, else why Wappie would not send it
// (sectionRule's words, "encode" for one that does not encode).
func integrationsSection(read store.ContractIntegrations, mode, assistants string, cfg AssistantsConfig) (doc kc.SettingsDoc,
	dropped []uuid.UUID, why string, rule error) {
	accepts := acceptsUnder(mode, assistants, kc.SectionIntegrations)
	data := kc.IntegrationsSettings{AIEnabled: aiEnabled(read, cfg),
		ServerOff:    kc.ServerOff{Functions: orEmpty(cfg.AIOffFeatures), Providers: orEmpty(cfg.AIOffProviders)},
		ProviderKeys: []kc.ProviderKey{}, Integrations: []kc.AIIntegration{}}
	truncated := read.KeysOver || read.IntegrationsOver
	var keyIDs, rowIDs []uuid.UUID
	if read.Local && !read.KeysOver {
		for _, k := range read.Keys {
			data.ProviderKeys = append(data.ProviderKeys, providerKey(k))
			keyIDs = append(keyIDs, k.ID)
		}
	}
	if read.Local && !read.IntegrationsOver {
		for _, in := range read.Integrations {
			row, ok := integrationRow(in, read.MeasuredAt)
			if !ok {
				dropped = append(dropped, in.ID)
				continue
			}
			data.Integrations = append(data.Integrations, row)
			rowIDs = append(rowIDs, in.ID)
		}
	}
	truncated = truncated || len(dropped) > 0
	doc, err := integrationsDoc(read, data, truncated, accepts)
	if err != nil {
		return doc, dropped, "encode", err
	}
	why, rule = sectionRule(doc)
	if why != "" && why != "too_large" {
		// Each row in a section with no other row: one the section refuses
		// with no row at all puts no row to blame.
		alone := data
		alone.ProviderKeys, alone.Integrations = []kc.ProviderKey{}, []kc.AIIntegration{}
		passes := func(one kc.IntegrationsSettings) bool {
			d, err := integrationsDoc(read, one, false, accepts)
			return err == nil && d.Validate() == nil
		}
		if !passes(alone) {
			return doc, dropped, why, rule
		}
		kept := alone
		for i, k := range data.ProviderKeys {
			one := alone
			one.ProviderKeys = []kc.ProviderKey{k}
			if passes(one) {
				kept.ProviderKeys = append(kept.ProviderKeys, k)
			} else {
				dropped = append(dropped, keyIDs[i])
			}
		}
		for i, in := range data.Integrations {
			one := alone
			one.Integrations = []kc.AIIntegration{in}
			if passes(one) {
				kept.Integrations = append(kept.Integrations, in)
			} else {
				dropped = append(dropped, rowIDs[i])
			}
		}
		data = kept
		truncated = truncated || len(dropped) > 0
		if doc, err = integrationsDoc(read, data, truncated, accepts); err != nil {
			return doc, dropped, "encode", err
		}
		why, rule = sectionRule(doc)
	}
	// Over the call's limit: the larger list empties first, then the
	// other, with truncated.
	size := func(v any) int {
		b, err := encodeData(v)
		if err != nil {
			return 0
		}
		return len(b)
	}
	for why == "too_large" && (len(data.ProviderKeys) > 0 || len(data.Integrations) > 0) {
		if len(data.ProviderKeys) == 0 || len(data.Integrations) > 0 && size(data.Integrations) >= size(data.ProviderKeys) {
			data.Integrations = []kc.AIIntegration{}
		} else {
			data.ProviderKeys = []kc.ProviderKey{}
		}
		truncated = true
		if doc, err = integrationsDoc(read, data, truncated, accepts); err != nil {
			return doc, dropped, "encode", err
		}
		why, rule = sectionRule(doc)
	}
	return doc, dropped, why, rule
}

package membership

import (
	"slices"
	"time"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"

	"whatserver2/internal/label"
	"whatserver2/internal/mcpview"
	"whatserver2/internal/netguard"
	"whatserver2/internal/store"
)

// The mcp section (R5; the spec's 14.2 mcp section, the kit's
// MCPSettings; the plan's 3.2 and 3.3): each recorded workspace's
// assistants, measured by store.MCPOf on the workspace's one clock and
// sent by the leader as the numbers section is (sections.go). It carries
// every connection, seer, renewal waiting and old local token, unfiltered:
// the platform narrows them (owners and admins see the section, every
// member its switches, a consenter their own connections and activity),
// and Wappie checks every command again. A person is a sub or null, a name
// what label.Name lets leave, a host only one the kit's ValidHost takes;
// never an e-mail, a key or its prefix, a client's id, a redirect URL or a
// chat. A workspace Wappie has no tenants row of sends true zeros: every
// switch unset, neither effective nor changeable, empty lists, the
// server's own server_allows.

// seenByFit is how many of each connection's seers stay when a section
// over the call's limit cuts them (the spec's "to its first 100").
const seenByFit = 100

// boolOf is a copy of a stored switch, nil for one never set.
func boolOf(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// nameOf is a stored name as it may leave Wappie (label.Name, DS36: an id
// or a key's shape, or a name equal to one of avoid, is null), or null.
func nameOf(stored string, avoid ...string) *string {
	l := label.Name(stored, avoid...)
	if l == nil || !kc.ValidLabel(*l) {
		return nil
	}
	return l
}

// mcpSwitches are the workspace's four switches, in the kit's order: set
// as stored, default the deployment's, operator the operator's own half
// of each (the connector, the workspace not denied, the switch's own kill
// switch: the platform's P4), effective what assistants get
// (mcpview.Effective, as mcpauth.WorkspaceSwitches answers every gate),
// token_effective the token's gate for text and attachments (the
// platform's P2: the deny list alone), changeable while the operator
// allows it. With no local workspace nothing is set, effective or
// changeable.
func mcpSwitches(read store.ContractMCP, cfg AssistantsConfig) []kc.MCPSwitch {
	op := operatorOf(cfg, read.Workspace)
	def := cfg.WorkspaceDefault
	own := op.Own()
	var set mcpview.Set
	var eff mcpview.Values
	var tokText, tokAttachments bool
	if read.Local {
		set = switchesSet(read.Switches)
		eff = mcpview.Effective(set, def, op.Allowed())
		tokText, tokAttachments = mcpview.TokenEffective(set, def, op.Denied)
	}
	one := func(name string, stored *bool, allowed, effective bool, token *bool) kc.MCPSwitch {
		operator := "deny"
		if allowed {
			operator = "allow"
		}
		return kc.MCPSwitch{Switch: name, Set: boolOf(stored), Default: def, Operator: operator, Effective: effective,
			TokenEffective: token, Changeable: allowed && read.Local}
	}
	return []kc.MCPSwitch{
		one(kc.SwitchText, set.Text, own.Text, eff.Text, &tokText),
		one(kc.SwitchAttachments, set.Attachments, own.Attachments, eff.Attachments, &tokAttachments),
		one(kc.SwitchDrafts, set.Drafts, own.Drafts, eff.Drafts, nil),
		one(kc.SwitchAI, set.AI, own.AI, eff.AI, nil),
	}
}

// serverAllows is what this server allows workspace ws, in the kit's
// order, [] with the connector off: configuration only, the reader lists
// included, never a workspace's switch (the platform's P15). metadata:
// the hosted reader is listed or the enclave reader admits ws;
// verified_reader: the enclave reader admits ws; untested_clients:
// WS_MCP_CIMD_MODE=any; untested_text: that, and the new-assistant e-mail
// can go; own_chat_notes: config.MCP.SendSelfAllowed; direct_send: never
// (no server has it yet).
func serverAllows(cfg AssistantsConfig, ws uuid.UUID) []string {
	out := []string{}
	if !cfg.Enabled {
		return out
	}
	op := operatorOf(cfg, ws)
	for _, a := range []struct {
		code string
		on   bool
	}{
		{kc.AllowMetadata, cfg.Hosted || op.Listed},
		{kc.AllowVerifiedReader, op.Listed},
		{kc.AllowUntestedClients, cfg.UnknownAllowed},
		{kc.AllowUntestedText, cfg.UnknownAllowed && cfg.NoticeMail},
		{kc.AllowOwnChatNotes, op.Allowed().Drafts && cfg.SendSelfEnabled},
		{kc.AllowDirectSend, false},
	} {
		if a.on {
			out = append(out, a.code)
		}
	}
	return out
}

// connectionHost is the host a connection's row names: none for a token,
// the redirect host allowlisted at consent for a legacy row (the
// platform's P9), else the client's verified host; "" for none.
func connectionHost(c store.ContractMCPConnection, tier string) string {
	switch {
	case tier == store.TierToken:
		return ""
	case c.ClientKind == store.ClientLegacy:
		return c.RedirectHost
	}
	return c.ClientHost
}

// connectionRow is one connection's row at measured, or false for a row
// Wappie would not send as it is: a stored host the kit's ValidHost
// refuses (never sent nulled: a row sent is whole and true), or a key not
// restricted to its numbers (one Wappie never made); either is left out,
// with truncated and an ERROR. Its status is as stored, but an active or
// reseal one past its deadline is expired before the janitor writes it,
// as Wappie's own list shows it; ended_at and end_reason go only beside
// revoked and expired.
func connectionRow(c store.ContractMCPConnection, measured time.Time) (kc.MCPConnection, bool) {
	if !c.Restricted {
		return kc.MCPConnection{}, false
	}
	tier := store.LimitsTier(c.Trust, c.ClientLocal, c.ClientKind)
	var verified, domain *string
	if host := connectionHost(c, tier); host != "" {
		if !kc.ValidHost(host) {
			return kc.MCPConnection{}, false
		}
		verified = &host
	}
	if tier != store.TierToken && c.ClientKind != store.ClientLegacy && c.ClientHost != "" {
		if h, reason := netguard.CheckHost(c.ClientHost); reason == "" && kc.ValidHost(h.Registrable) {
			registrable := h.Registrable
			domain = &registrable
		}
	}
	status := mcpview.ListedStatus(c.Status, c.ExpiresAt, measured)
	send := c.SendMode
	if send == "" {
		send = "off"
	}
	avoid := []string{c.ClientID, c.RedirectHost}
	expires := kc.T(c.ExpiresAt)
	row := kc.MCPConnection{ID: c.ID.String(), Name: nameOf(c.ClientName, avoid...), Kind: c.Kind, Status: status, Tier: tier,
		VerifiedHost: verified, MainDomain: domain, CallsItself: nameOf(c.ClaimedName, avoid...),
		Consent: kc.MCPConsent{Text: c.Kind == store.KindContent, Attachments: c.Media, Send: send, OwnChat: c.SendSelf, Groups: c.SendGroups},
		Items:   []string{}, CreatedAt: kc.T(c.CreatedAt), ActivatedAt: wireTime(c.ActivatedAt), FirstUsedAt: wireTime(c.FirstUsedAt),
		LastUsedAt: wireTime(c.LastSeenAt), ExpiresAt: &expires, BudgetHits: []kc.BudgetHit{}, Consenter: subOf(c.ConsenterSub),
		SeenBy: []string{}, SendPaused: c.SendPaused}
	if c.HistoryDays != 0 {
		days := c.HistoryDays
		row.HistoryDays = &days
	}
	if !c.ItemsOver {
		for _, d := range c.Items {
			row.Items = append(row.Items, d.String())
		}
	}
	for _, h := range c.BudgetHits {
		row.BudgetHits = append(row.BudgetHits, kc.BudgetHit{Code: h.Code, At: kc.T(h.At)})
	}
	for _, s := range c.SeenBy {
		row.SeenBy = append(row.SeenBy, s.String())
	}
	if status == mcpview.StatusRevoked || status == mcpview.StatusExpired {
		ended := c.ExpiresAt
		if c.Status == mcpview.StatusRevoked && c.RevokedAt != nil {
			ended = *c.RevokedAt
		}
		at := kc.T(ended)
		row.EndedAt = &at
		switch {
		case slices.Contains(kc.EndReasons(), c.RevokeReason):
			row.EndReason = codeOf(c.RevokeReason)
		case mcpview.Live(c.Status):
			// Past its deadline, before the janitor writes it.
			row.EndReason = codeOf(store.ReasonExpired)
		}
	}
	return row, true
}

// mcpDoc is the section of data at read's seq.
func mcpDoc(read store.ContractMCP, data kc.MCPSettings, truncated bool, accepts []string) (kc.SettingsDoc, error) {
	raw, err := encodeData(data)
	if err != nil {
		return kc.SettingsDoc{}, err
	}
	snapshotSeq := read.SnapshotSeq
	return kc.SettingsDoc{V: kc.SettingsV, Type: kc.SettingsType, App: App, Section: kc.SectionMCP,
		Producer: kc.ProducerWappie, WorkspaceID: read.Workspace.String(), StateSeq: read.Seq, SnapshotSeq: &snapshotSeq,
		MeasuredAt: kc.T(read.MeasuredAt), Truncated: truncated, Accepts: accepts, Data: raw}, nil
}

// mcpData is read's section data as read, before any row is left out or
// any list cut to fit: the connections each row of which is not sent
// (dropped, for one ERROR per run), those whose seers with no sub are left
// out (seers, the platform's P6: truncated and one ERROR per run too), and
// whether a list is cut or goes empty for its bound.
func mcpData(read store.ContractMCP, cfg AssistantsConfig) (data kc.MCPSettings, connIDs, tokenIDs, dropped, seers []uuid.UUID, truncated bool) {
	data = kc.MCPSettings{Switches: mcpSwitches(read, cfg), ServerAllows: serverAllows(cfg, read.Workspace),
		Connections: []kc.MCPConnection{}, RenewalsWaiting: []kc.RenewalsWaiting{}, LegacyTokens: []kc.LegacyToken{},
		Activity: []kc.MCPActivity{}}
	if !read.Local {
		return data, nil, nil, nil, nil, false
	}
	if read.Switches.SwitchedAt != nil {
		at := kc.T(*read.Switches.SwitchedAt)
		data.SwitchedAt, data.SwitchedBy = &at, subOf(read.SwitchedBySub)
	}
	truncated = read.ConnectionsOver || read.RenewalsOver || read.LegacyTokensOver || read.ActivityOver
	if !read.ConnectionsOver {
		for _, c := range read.Connections {
			row, ok := connectionRow(c, read.MeasuredAt)
			if !ok {
				dropped = append(dropped, c.ID)
				continue
			}
			if c.SeenNoSub {
				seers = append(seers, c.ID)
			}
			truncated = truncated || c.ItemsOver || c.SeenByOver || c.SeenNoSub
			data.Connections = append(data.Connections, row)
			connIDs = append(connIDs, c.ID)
		}
	}
	if !read.RenewalsOver {
		for _, r := range read.Renewals {
			data.RenewalsWaiting = append(data.RenewalsWaiting, kc.RenewalsWaiting{Consenter: subOf(r.ConsenterSub), Count: r.Count})
		}
	}
	if !read.LegacyTokensOver {
		for _, l := range read.LegacyTokens {
			data.LegacyTokens = append(data.LegacyTokens, kc.LegacyToken{ID: l.ID.String(), Name: nameOf(l.Name), CreatedAt: kc.T(l.CreatedAt),
				CreatedBy: subOf(l.CreatedBySub)})
			tokenIDs = append(tokenIDs, l.ID)
		}
	}
	for _, a := range read.Activity {
		data.Activity = append(data.Activity, kc.MCPActivity{Day: a.Day, Connection: a.Connection.String(), Drafts: a.Drafts, Sends: a.Sends})
	}
	return data, connIDs, tokenIDs, dropped, seers, truncated || len(dropped) > 0
}

// mcpSection renders read's section in mode with the assistants switch
// (accepts: the MCP kinds only with both on), and checks it, in the
// plan's 3.3 order: a list that says who or what has access, over the
// kit's bound, goes [] with truncated, and activity over its bound keeps
// its newest days; a row that does not read, or that the wire refuses
// alone, is left out with truncated (dropped: their ids, for one ERROR per
// run), and so is a seer with no sub (seers: the connections it saw); a
// section over the call's limit cuts first the lists that grant nothing,
// activity its oldest days first, then each connection's seen_by to its
// first 100, and only then empties the lists that say who or what has
// access, the largest first, with truncated: never one cut silently. why
// is "" when doc may go, else why Wappie would not send it (sectionRule's
// words, "encode" for one that does not encode).
func mcpSection(read store.ContractMCP, mode, assistants string, cfg AssistantsConfig) (doc kc.SettingsDoc,
	dropped, seers []uuid.UUID, why string, rule error) {
	accepts := acceptsUnder(mode, assistants, kc.SectionMCP)
	data, connIDs, tokenIDs, dropped, seers, truncated := mcpData(read, cfg)
	render := func() bool {
		var err error
		if doc, err = mcpDoc(read, data, truncated, accepts); err != nil {
			why, rule = "encode", err
			return false
		}
		why, rule = sectionRule(doc)
		return true
	}
	if !render() {
		return doc, dropped, seers, why, rule
	}
	if why != "" && why != "too_large" {
		// Each row in a section with no other row: one the section refuses
		// with no row at all puts no row to blame.
		alone := data
		alone.Connections, alone.RenewalsWaiting, alone.LegacyTokens, alone.Activity =
			[]kc.MCPConnection{}, []kc.RenewalsWaiting{}, []kc.LegacyToken{}, []kc.MCPActivity{}
		passes := func(one kc.MCPSettings) bool {
			d, err := mcpDoc(read, one, false, accepts)
			return err == nil && d.Validate() == nil
		}
		if !passes(alone) {
			return doc, dropped, seers, why, rule
		}
		kept := data
		kept.Connections, kept.LegacyTokens = []kc.MCPConnection{}, []kc.LegacyToken{}
		for i, c := range data.Connections {
			one := alone
			one.Connections = []kc.MCPConnection{c}
			if passes(one) {
				kept.Connections = append(kept.Connections, c)
			} else {
				dropped = append(dropped, connIDs[i])
			}
		}
		for i, l := range data.LegacyTokens {
			one := alone
			one.LegacyTokens = []kc.LegacyToken{l}
			if passes(one) {
				kept.LegacyTokens = append(kept.LegacyTokens, l)
			} else {
				dropped = append(dropped, tokenIDs[i])
			}
		}
		data = kept
		truncated = truncated || len(dropped) > 0
		if !render() {
			return doc, dropped, seers, why, rule
		}
	}
	// Over the call's limit: activity first, its oldest day at a time.
	for why == "too_large" && len(data.Activity) > 0 {
		oldest, i := data.Activity[0].Day, 0
		for i < len(data.Activity) && data.Activity[i].Day == oldest {
			i++
		}
		data.Activity, truncated = slices.Clone(data.Activity[i:]), true
		if data.Activity == nil {
			data.Activity = []kc.MCPActivity{}
		}
		if !render() {
			return doc, dropped, seers, why, rule
		}
	}
	// Then each connection's seers, to their first seenByFit.
	if why == "too_large" {
		cut := false
		connections := slices.Clone(data.Connections)
		for i := range connections {
			if len(connections[i].SeenBy) > seenByFit {
				connections[i].SeenBy, cut = slices.Clone(connections[i].SeenBy[:seenByFit]), true
			}
		}
		if cut {
			data.Connections, truncated = connections, true
			if !render() {
				return doc, dropped, seers, why, rule
			}
		}
	}
	// Then the lists that say who or what has access, empty, the largest
	// first.
	size := func(v any) int {
		b, err := encodeData(v)
		if err != nil {
			return 0
		}
		return len(b)
	}
	for why == "too_large" && (len(data.Connections) > 0 || len(data.RenewalsWaiting) > 0 || len(data.LegacyTokens) > 0) {
		sc, sr, sl := 0, 0, 0
		if len(data.Connections) > 0 {
			sc = size(data.Connections)
		}
		if len(data.RenewalsWaiting) > 0 {
			sr = size(data.RenewalsWaiting)
		}
		if len(data.LegacyTokens) > 0 {
			sl = size(data.LegacyTokens)
		}
		switch {
		case len(data.Connections) > 0 && sc >= sr && sc >= sl:
			data.Connections = []kc.MCPConnection{}
		case len(data.RenewalsWaiting) > 0 && sr >= sl:
			data.RenewalsWaiting = []kc.RenewalsWaiting{}
		default:
			data.LegacyTokens = []kc.LegacyToken{}
		}
		truncated = true
		if !render() {
			return doc, dropped, seers, why, rule
		}
	}
	return doc, dropped, seers, why, rule
}

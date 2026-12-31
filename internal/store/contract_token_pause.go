package store

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	kc "github.com/thehappieco/kit/contract"
)

// The api switch over a platform token (the platform's spec, 15.3 and 15.5;
// its answer of 2026-12-30): while the last applied entitlements document of
// a token's workspace says enforce and its api is off, every act of the
// token is refused as api_paused. While the document says observe nothing
// changes for a token, whatever its switches say: the exception that obeys
// a document at observe is Mailie's MCP alone (decision 0080). It is the
// one member of a document this release enforces.
//
// Only the document is read, never the local brake: E0 holds every
// workspace whose document says enforce at observe by itself
// (enforce_in_e0), an operator's hold included, because it enforces nothing
// else of it. The operator's way out is `contract entitlements off`, which
// stops the part and this with it.

// tokenPauseJoin adds to a statement over contract_tokens t the workspace's
// applied document as en, only while it says enforce and the part is not
// off: at observe no document is read. tokenPauseColumns are its columns,
// for tokenPause.dest, doc NULL without one. The state's one row is read by
// scalar subqueries, never joined: a table with no statistics yet is costed
// as hundreds of rows, and joined it made PostgreSQL compile the statement
// (JIT), over a second on each check of a socket or a download.
const (
	tokenPauseJoin = `LEFT JOIN contract_ent_docs en ON en.workspace_id = t.tenant_id AND en.mode = 'enforce' AND en.applied_at IS NOT NULL
				AND (SELECT es.mode <> 'off' FROM contract_ent_state es)`
	//nolint:gosec // G101: a query, not a credential
	tokenPauseColumns = `en.doc, coalesce(en.feed_held_back, false), en.feed_fresh_at, en.get_fresh_at,
				(SELECT es.published_through FROM contract_ent_state es)`
)

// tokenPause is what a statement read of the workspace's document.
type tokenPause struct {
	row              EntRow
	publishedThrough *time.Time
}

// dest are the scan targets of tokenPauseColumns.
func (p *tokenPause) dest() []any {
	return []any{&p.row.Doc, &p.row.FeedHeldBack, &p.row.FeedFreshAt, &p.row.GetFreshAt, &p.publishedThrough}
}

// paused reports whether the document pauses the api at now. A document
// that does not decode, which the store never keeps, is an error, and the
// act is refused.
func (p *tokenPause) paused(now time.Time) (bool, error) {
	if p.row.Doc == nil {
		return false, nil
	}
	var d kc.EntitlementsDoc
	if err := json.Unmarshal(p.row.Doc, &d); err != nil {
		return false, fmt.Errorf("store: a workspace's entitlements document: %w", err)
	}
	return apiPausedAt(d, entFreshness(p.row, p.publishedThrough), now), nil
}

// apiPausedAt reports whether d's api switch is off at now, by the spec's
// 15.6: off as the document says it, or by a step of its timeline whose
// time has come while the freshness was under EntFreshFor old then. A step
// frozen by an outage pauses nothing until the platform answers. With no
// freshness at all (a reset forgets it) nothing says whether a step whose
// time has passed had fired: it counts as fired, so a reset never loosens.
func apiPausedAt(d kc.EntitlementsDoc, fresh *time.Time, now time.Time) bool {
	if d.Switches.API == kc.SwitchOff {
		return true
	}
	return slices.ContainsFunc(d.Timeline, func(s kc.TimelineStep) bool {
		return slices.Contains(s.Off, kc.SwitchAPI) && !now.Before(s.At.Time) &&
			(fresh == nil || s.At.Sub(*fresh) < EntFreshFor)
	})
}

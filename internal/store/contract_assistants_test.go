package store_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"whatserver2/internal/store"
)

// The assistants' share of the settings part (R4/R5, migration 0056): the
// switch, and the per-section due statements its notices and acts use.

// sectionsDueSoon are the workspace's sections due within d and not
// parked, sorted.
func (w *actWorld) sectionsDueSoon(ctx context.Context, t *testing.T, d time.Duration) []string {
	t.Helper()
	rows, err := w.pool.Query(ctx, `SELECT section FROM contract_sections WHERE workspace_id = $1
		AND due_at <= clock_timestamp() + $2::interval AND parked_at IS NULL ORDER BY section`, w.tenant, d)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// sectionsLater makes every section of the workspace due in an hour, and
// parks them when parked.
func (w *actWorld) sectionsLater(ctx context.Context, t *testing.T, parked bool) {
	t.Helper()
	if _, err := w.pool.Exec(ctx, `UPDATE contract_sections SET due_at = clock_timestamp() + interval '1 hour',
		parked_at = CASE WHEN $2 THEN clock_timestamp() END WHERE workspace_id = $1`, w.tenant, parked); err != nil {
		t.Fatal(err)
	}
}

// TestSetAssistants: the switch starts off, refuses a value it does not
// have and any change the platform was not told of; a change makes every
// integrations and mcp section due now, parks released, and no other,
// writes a row missing, and notifies the mode channel; the same value
// again changes nothing.
func TestSetAssistants(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	if sst, err := w.c.SettingsState(ctx); err != nil || sst.Assistants != store.AssistantsOff {
		t.Fatalf("the switch at first: %q %v", sst.Assistants, err)
	}
	if _, err := w.c.SetAssistants(ctx, "read", true); !errors.Is(err, store.ErrAssistantsMode) {
		t.Fatalf("a value the switch has not: %v", err)
	}
	if _, err := w.c.SetAssistants(ctx, store.AssistantsOn, false); !errors.Is(err, store.ErrSettingsTellPlatform) {
		t.Fatalf("on, the platform not told: %v", err)
	}
	if _, err := w.c.SetAssistants(ctx, store.AssistantsOff, false); !errors.Is(err, store.ErrSettingsTellPlatform) {
		t.Fatalf("off, the platform not told: %v", err)
	}
	if sst, err := w.c.SettingsState(ctx); err != nil || sst.Assistants != store.AssistantsOff {
		t.Fatalf("after the refusals: %q %v", sst.Assistants, err)
	}

	w.sectionsLater(ctx, t, true)
	if _, err := w.pool.Exec(ctx, `DELETE FROM contract_sections WHERE workspace_id = $1 AND section = 'mcp'`, w.tenant); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.ConnectConfig(ctx, w.pool.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }() //nolint:errcheck // a test's listener
	if _, err := conn.Exec(ctx, `LISTEN `+store.ContractModeChannel); err != nil {
		t.Fatal(err)
	}
	change, err := w.c.SetAssistants(ctx, store.AssistantsOn, true)
	if err != nil || !change.Changed || change.From != store.AssistantsOff || change.To != store.AssistantsOn {
		t.Fatalf("on: %+v %v", change, err)
	}
	if got := w.sectionsDueSoon(ctx, t, 0); !slices.Equal(got, store.AssistantsSections) {
		t.Fatalf("due after the switch: %v, want %v", got, store.AssistantsSections)
	}
	waitNotice(ctx, t, conn, "assistants")
	if sst, err := w.c.SettingsState(ctx); err != nil || sst.Assistants != store.AssistantsOn {
		t.Fatalf("after on: %q %v", sst.Assistants, err)
	}

	w.sectionsLater(ctx, t, false)
	if change, err := w.c.SetAssistants(ctx, store.AssistantsOn, true); err != nil || change.Changed || change.From != store.AssistantsOn {
		t.Fatalf("on again: %+v %v", change, err)
	}
	if got := w.sectionsDueSoon(ctx, t, 0); len(got) != 0 {
		t.Fatalf("due after on again: %v", got)
	}
	if change, err := w.c.SetAssistants(ctx, store.AssistantsOff, true); err != nil || !change.Changed || change.To != store.AssistantsOff {
		t.Fatalf("off: %+v %v", change, err)
	}
	if got := w.sectionsDueSoon(ctx, t, 0); !slices.Equal(got, store.AssistantsSections) {
		t.Fatalf("due after off: %v", got)
	}
	if _, err := w.pool.Exec(ctx, `UPDATE contract_settings_state SET assistants = 'read'`); err == nil {
		t.Fatal("the switch took a value it has not")
	}
}

// TestSectionsDirtyIn: the named sections of the named workspaces go due
// within the debounce, no other; none named, or no workspace, writes
// nothing; all names every workspace.
func TestSectionsDirtyIn(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	w.sectionsLater(ctx, t, false)
	if err := w.c.SectionsDirtyIn(ctx, []uuid.UUID{w.tenant}, false, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := w.c.SectionsDirtyIn(ctx, nil, false, []string{store.SectionMCP}, 0); err != nil {
		t.Fatal(err)
	}
	if got := w.sectionsDueSoon(ctx, t, time.Minute); len(got) != 0 {
		t.Fatalf("due after nothing named: %v", got)
	}
	if err := w.c.SectionsDirtyIn(ctx, []uuid.UUID{uuid.New()}, false, []string{store.SectionMCP}, 0); err != nil {
		t.Fatal(err)
	}
	if got := w.sectionsDueSoon(ctx, t, time.Minute); len(got) != 0 {
		t.Fatalf("due after another workspace: %v", got)
	}
	if err := w.c.SectionsDirtyIn(ctx, []uuid.UUID{w.tenant}, false, []string{store.SectionMCP}, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := w.sectionsDueSoon(ctx, t, time.Minute); !slices.Equal(got, []string{store.SectionMCP}) {
		t.Fatalf("due after mcp: %v", got)
	}
	if err := w.c.SectionsDirtyIn(ctx, nil, true, []string{store.SectionInstallations, store.SectionNumbers}, 0); err != nil {
		t.Fatal(err)
	}
	if got := w.sectionsDueSoon(ctx, t, time.Minute); !slices.Contains(got, store.SectionNumbers) || slices.Contains(got, store.SectionIntegrations) {
		t.Fatalf("due after all, numbers and installations: %v", got)
	}
}

// TestSectionsDueIn: the named sections of every recorded workspace go
// due now, parks released, a row missing written; the others stay.
func TestSectionsDueIn(t *testing.T) {
	ctx := context.Background()
	w := newActWorld(t)
	w.sectionsLater(ctx, t, true)
	if _, err := w.pool.Exec(ctx, `DELETE FROM contract_sections WHERE workspace_id = $1 AND section = 'integrations'`, w.tenant); err != nil {
		t.Fatal(err)
	}
	if err := w.c.SectionsDueIn(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if got := w.sectionsDueSoon(ctx, t, 0); len(got) != 0 {
		t.Fatalf("due after none named: %v", got)
	}
	if err := w.c.SectionsDueIn(ctx, store.AssistantsSections); err != nil {
		t.Fatal(err)
	}
	if got := w.sectionsDueSoon(ctx, t, 0); !slices.Equal(got, store.AssistantsSections) {
		t.Fatalf("due after the assistants' sections: %v", got)
	}
	// A leader's start: every section, every row the binary knows written.
	w.sectionsLater(ctx, t, true)
	if err := w.c.SectionsDue(ctx); err != nil {
		t.Fatal(err)
	}
	if got := w.sectionsDueSoon(ctx, t, 0); !slices.Contains(got, store.SectionNumbers) || !slices.Contains(got, store.SectionMCP) ||
		!slices.Contains(got, store.SectionIntegrations) {
		t.Fatalf("due after a leader's start: %v", got)
	}
}

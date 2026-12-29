package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"whatserver2/internal/config"
	"whatserver2/internal/migrate"
	"whatserver2/internal/pgtest"
	"whatserver2/internal/store"
)

// assistantsRun is contract assistants status --check's output, findings
// and exit status.
func assistantsRun(t *testing.T, c *store.Contract) (string, []string, int) {
	t.Helper()
	var out bytes.Buffer
	err := contractAssistantsStatus(context.Background(), c, true, &out)
	code := 0
	var exit exitError
	switch {
	case errors.As(err, &exit):
		code = exit.code
	case err != nil:
		t.Fatal(err)
	}
	var findings []string
	for _, line := range strings.Split(out.String(), "\n") {
		if f, ok := strings.CutPrefix(line, "finding: "); ok {
			findings = append(findings, f)
		}
	}
	if (code == 1) != (len(findings) > 0) {
		t.Fatalf("exit %d with %d findings:\n%s", code, len(findings), out.String())
	}
	return out.String(), findings, code
}

// TestContractAssistantsCommand: contract assistants on|off need
// --platform-told (exit 4, nothing changed) and say what they did; status's
// lines; --check's findings at both sides of their bound, on the database's
// clock (an ai.* row delivered again open 4 and 6 minutes; a numbers row
// delivered again and an answered one never count), in contract settings
// status --check and contract status --check too; a local_invalid mcp
// section is a finding only while the switch is on and settings are
// followed; and an mcp section, which this binary does not send, is owed
// nothing however old (TestAssistantsSectionsOwed).
func TestContractAssistantsCommand(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	ctx := context.Background()
	c := store.NewContract(pool)
	mode := func(m string, told bool) (string, int) {
		t.Helper()
		var out bytes.Buffer
		err := contractAssistantsMode(ctx, c, m, told, &out)
		var exit exitError
		switch {
		case errors.As(err, &exit):
			return exit.Error(), exit.code
		case err != nil:
			t.Fatal(err)
		}
		return out.String(), 0
	}
	stored := func() string {
		t.Helper()
		sst, err := c.SettingsState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return sst.Assistants
	}

	if out, code := mode(store.AssistantsOn, false); code != exitTellPlatform || !strings.Contains(out, "--platform-told") ||
		!strings.Contains(out, "nothing changed") || stored() != store.AssistantsOff {
		t.Fatalf("on without --platform-told: %d %q", code, out)
	}
	if out, code := mode(store.AssistantsOff, true); code != 0 || !strings.Contains(out, "contract assistants: already off; nothing changed") {
		t.Fatalf("off while off: %d %q", code, out)
	}

	ws := uuid.New()
	execSQL(t, pool, `INSERT INTO contract_workspaces (workspace_id, kind, named_at, status) VALUES ($1, 'team', clock_timestamp(), 'open')`, ws)
	// Old and failing: both are sent (R4's integrations, R5's mcp), and
	// owed nothing while settings are off. Each was accepted once.
	execSQL(t, pool, `UPDATE contract_sections SET ok_at = clock_timestamp() - interval '3 hours', error = 'refused:unavailable', tries = 3
		WHERE workspace_id = $1 AND section IN ('integrations', 'mcp')`, ws)
	out, findings, _ := assistantsRun(t, c)
	if len(findings) != 0 || !strings.Contains(out, "assistants: off") ||
		!strings.Contains(out, "assistants: integrations sections 1 (sent; 1 accepted, 0 parked, 0 local_invalid)") ||
		!strings.Contains(out, "assistants: mcp sections 1 (sent; 1 accepted, 0 parked, 0 local_invalid)") ||
		!strings.Contains(out, "assistants: ai.* and mcp.* commands delivered again and open 0") {
		t.Fatalf("status, nothing open:\n%s", out)
	}

	// A row delivered again, 4 then 6 minutes open; a numbers one and an
	// answered one beside it never count.
	again := ledgerRowSQL(t, pool, "kind", "'ai.integration_revoke'", "section", "'integrations'", "workspace_id", "'"+ws.String()+"'",
		"wseq", "1", "actor", "gen_random_uuid()", "issued_at", "clock_timestamp()", "again", "true",
		"taken_at", "clock_timestamp() - interval '4 minutes'")
	ledgerRowSQL(t, pool, "kind", "'item.rename'", "section", "'numbers'", "workspace_id", "'"+ws.String()+"'",
		"wseq", "2", "actor", "gen_random_uuid()", "issued_at", "clock_timestamp()", "again", "true",
		"taken_at", "clock_timestamp() - interval '1 hour'")
	ledgerRowSQL(t, pool, "kind", "'mcp.connection_revoke'", "section", "'mcp'", "workspace_id", "'"+ws.String()+"'",
		"wseq", "3", "actor", "gen_random_uuid()", "issued_at", "clock_timestamp()", "again", "true",
		"taken_at", "clock_timestamp() - interval '1 hour'", "outcome", "'ran'", "state_seq", "1", "result_at", "clock_timestamp()")
	if out, findings, _ := assistantsRun(t, c); len(findings) != 0 ||
		!strings.Contains(out, "assistants: ai.* and mcp.* commands delivered again and open 1 (oldest taken ") {
		t.Fatalf("a row delivered again open 4 minutes:\n%s", out)
	}
	execSQL(t, pool, `UPDATE contract_commands SET taken_at = clock_timestamp() - interval '6 minutes' WHERE id = $1`, again)
	const againFinding = "1 ai.* and mcp.* commands delivered again are open, the oldest taken over 5 minutes ago, at "
	if _, findings, code := assistantsRun(t, c); code != 1 || len(findings) != 1 || !has(findings, againFinding) ||
		!has(findings, "0056's down-step refuses while one is open") {
		t.Fatalf("a row delivered again open 6 minutes: %d %v", code, findings)
	}
	if _, all, _ := settingsRun(t, c); !has(all, againFinding) {
		t.Fatalf("contract settings status --check: %v", all)
	}
	if out, all, _ := statusRun(t, c, config.Contract{}); !has(all, againFinding) || !strings.Contains(out, "assistants: off") {
		t.Fatalf("contract status --check: %v\n%s", all, out)
	}
	execSQL(t, pool, `UPDATE contract_commands SET outcome = 'ran', state_seq = 1, result_at = clock_timestamp() WHERE id = $1`, again)

	// A local_invalid mcp section: a finding only with the switch on and
	// settings followed.
	execSQL(t, pool, `UPDATE contract_sections SET error = 'local_invalid:invalid' WHERE workspace_id = $1 AND section = 'mcp'`, ws)
	if out, code := mode(store.AssistantsOn, true); code != 0 || !strings.Contains(out, "contract assistants: off -> on") {
		t.Fatalf("on: %d %q", code, out)
	}
	if stored() != store.AssistantsOn {
		t.Fatal("the switch is not on")
	}
	const invalidFinding = "'s mcp section is not sent: Wappie would not send it (local_invalid:invalid)"
	if out, findings, _ := assistantsRun(t, c); has(findings, invalidFinding) || !strings.Contains(out, "1 local_invalid") {
		t.Fatalf("local_invalid, settings off:\n%s", out)
	}
	execSQL(t, pool, `UPDATE contract_settings_state SET mode = 'read', mode_changed_at = clock_timestamp()`)
	if _, findings, _ := assistantsRun(t, c); !has(findings, "workspace "+ws.String()+invalidFinding) {
		t.Fatalf("local_invalid, settings read: %v", findings)
	}
	if _, all, _ := settingsRun(t, c); !has(all, invalidFinding) || has(all, "'s integrations section") {
		t.Fatalf("contract settings status --check: %v", all)
	}
	if out, code := mode(store.AssistantsOff, true); code != 0 || !strings.Contains(out, "contract assistants: on -> off") {
		t.Fatalf("off: %d %q", code, out)
	}
	if _, findings, _ := assistantsRun(t, c); has(findings, invalidFinding) {
		t.Fatalf("local_invalid, the switch off: %v", findings)
	}
}

// TestAssistantsSectionsOwed: while settings are followed, the stale
// finding owes the integrations and mcp sections whatever the assistants
// switch (the leader sends both with accepts [] while off, and the
// release's checks wait for them accepted so); neither is owed once
// accepted within the hour.
func TestAssistantsSectionsOwed(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	ctx := context.Background()
	c := store.NewContract(pool)
	ws := uuid.New()
	execSQL(t, pool, `INSERT INTO contract_workspaces (workspace_id, kind, named_at, status) VALUES ($1, 'team', clock_timestamp(), 'open')`, ws)
	execSQL(t, pool, `UPDATE contract_settings_state SET mode = 'read', mode_changed_at = clock_timestamp() - interval '2 hours',
		read_at = clock_timestamp(), first_read_at = clock_timestamp()`)
	execSQL(t, pool, `UPDATE contract_sections SET ok_at = clock_timestamp(), due_at = clock_timestamp() + interval '1 hour'
		WHERE workspace_id = $1 AND section = 'numbers'`, ws)
	execSQL(t, pool, `UPDATE contract_sections SET ok_at = clock_timestamp() - interval '3 hours', due_at = clock_timestamp() + interval '1 hour'
		WHERE workspace_id = $1 AND section IN ('integrations', 'mcp')`, ws)
	stale := func(section string) string {
		return "workspace " + ws.String() + " has no " + section + " section accepted for over 60 minutes"
	}
	for _, mode := range []string{store.AssistantsOff, store.AssistantsOn} {
		if mode == store.AssistantsOn {
			if _, err := c.SetAssistants(ctx, store.AssistantsOn, true); err != nil {
				t.Fatal(err)
			}
		}
		_, findings, _ := settingsRun(t, c)
		if !has(findings, stale(store.SectionIntegrations)) || !has(findings, stale(store.SectionMCP)) || has(findings, stale(store.SectionNumbers)) {
			t.Fatalf("assistants %s, the integrations and mcp sections 3 hours old: %v", mode, findings)
		}
		if _, all, _ := statusRun(t, c, config.Contract{}); !has(all, stale(store.SectionIntegrations)) || !has(all, stale(store.SectionMCP)) {
			t.Fatalf("contract status --check, assistants %s: %v", mode, all)
		}
	}
	execSQL(t, pool, `UPDATE contract_sections SET ok_at = clock_timestamp() - interval '59 minutes' WHERE workspace_id = $1
		AND section = 'integrations'`, ws)
	if _, findings, _ := settingsRun(t, c); has(findings, stale(store.SectionIntegrations)) || !has(findings, stale(store.SectionMCP)) {
		t.Fatalf("the integrations section accepted 59 minutes ago: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_sections SET ok_at = clock_timestamp() - interval '59 minutes' WHERE workspace_id = $1
		AND section = 'mcp'`, ws)
	if _, findings, _ := settingsRun(t, c); has(findings, "workspace "+ws.String()+" has no ") {
		t.Fatalf("both sections accepted 59 minutes ago: %v", findings)
	}
}

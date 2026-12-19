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

// cloudRun is contract cloud status --check's output, findings and exit
// status.
func cloudRun(t *testing.T, c *store.Contract) (string, []string, int) {
	t.Helper()
	var out bytes.Buffer
	err := contractCloudStatus(context.Background(), c, true, &out)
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

// TestContractCloudCommand: contract cloud on|off need --platform-told
// (exit 4, nothing changed), say what they did, and off makes the
// installations sections with a Cloud document due; status's lines; and
// --check's findings at both sides of their bounds, on the database's
// clock (a heartbeat 100 s and 121 s old while on, none while off; a row
// a fresh Cloud left open 4 and 6 minutes; a row delivered again open 4
// and 6 minutes), in contract status --check too;
// an installations section with no Cloud document is no settings finding,
// a parked one with a document is.
func TestContractCloudCommand(t *testing.T) {
	pool := pgtest.Fresh(t, migrate.Run)
	ctx := context.Background()
	c := store.NewContract(pool)
	mode := func(m string, told bool) (string, int) {
		t.Helper()
		var out bytes.Buffer
		err := contractCloudMode(ctx, c, m, told, &out)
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
		m, err := c.CloudMode(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}

	if out, code := mode(store.CloudOn, false); code != exitTellPlatform || !strings.Contains(out, "--platform-told") || stored() != "off" {
		t.Fatalf("on without --platform-told: %d %q", code, out)
	}
	if out, code := mode(store.CloudOn, true); code != 0 || !strings.Contains(out, "contract cloud: off -> on") {
		t.Fatalf("on: %d %q", code, out)
	}
	if out, _ := mode(store.CloudOn, true); !strings.Contains(out, "contract cloud: already on; nothing changed") {
		t.Fatalf("on again: %q", out)
	}

	// On with no heartbeat, then one 100 s old, then 121 s (the margins
	// leave the database's clock room to drift under load).
	out, findings, _ := cloudRun(t, c)
	if !has(findings, "Wappie Cloud is on but its heartbeat was last never") || !strings.Contains(out, "cloud: on (since ") {
		t.Fatalf("on, never beat:\n%s", out)
	}
	execSQL(t, pool, `UPDATE contract_cloud_state SET beat_at = clock_timestamp() - interval '100 seconds', version = 'v1'`)
	if out, findings, _ := cloudRun(t, c); len(findings) != 0 || !strings.Contains(out, "fresh until ") || !strings.Contains(out, "version v1") {
		t.Fatalf("a beat 100 s ago:\n%s", out)
	}
	// A row not delivered again, which a fresh Cloud leaves open 4 minutes,
	// then 6: its runner is not answering; none counted once Cloud is not
	// fresh (the leader answers it then).
	open := uuid.New()
	execSQL(t, pool, `INSERT INTO contract_workspaces (workspace_id, kind, named_at, status, snapshot_seq) VALUES ($1, 'team', clock_timestamp(), 'open', 1)`, open)
	unanswered := ledgerRowSQL(t, pool, "kind", "'installation.add'", "section", "'installations'", "producer", "'wappie-cloud'",
		"workspace_id", "'"+open.String()+"'", "wseq", "1", "actor", "gen_random_uuid()", "issued_at", "clock_timestamp()",
		"taken_at", "clock_timestamp() - interval '4 minutes'")
	execSQL(t, pool, `UPDATE contract_cloud_state SET beat_at = clock_timestamp()`)
	if out, findings, _ := cloudRun(t, c); len(findings) != 0 || !strings.Contains(out, "unanswered while fresh over 5 minutes 0") {
		t.Fatalf("a row a fresh Cloud left open 4 minutes:\n%s", out)
	}
	execSQL(t, pool, `UPDATE contract_commands SET taken_at = clock_timestamp() - interval '6 minutes' WHERE id = $1`, unanswered)
	if out, findings, _ := cloudRun(t, c); len(findings) != 1 || !has(findings, "1 wappie-cloud commands have had no answer for over 5 minutes "+
		"while Wappie Cloud is fresh") || !has(findings, "(look at wappie-billing)") || !strings.Contains(out, "unanswered while fresh over 5 minutes 1") {
		t.Fatalf("a row a fresh Cloud left open 6 minutes: %v", findings)
	}
	if _, all, _ := statusRun(t, c, config.Contract{}); !has(all, "wappie-cloud commands have had no answer for over 5 minutes") {
		t.Fatalf("contract status --check: %v", all)
	}
	execSQL(t, pool, `UPDATE contract_cloud_state SET beat_at = clock_timestamp() - interval '121 seconds'`)
	if _, findings, _ := cloudRun(t, c); has(findings, "have had no answer") {
		t.Fatalf("Cloud stale: %v", findings)
	}
	execSQL(t, pool, `DELETE FROM contract_commands WHERE id = $1`, unanswered)
	execSQL(t, pool, `UPDATE contract_cloud_state SET beat_at = clock_timestamp() - interval '121 seconds'`)
	if _, findings, _ := cloudRun(t, c); !has(findings, "Wappie Cloud is on but its heartbeat was last 2m") ||
		!has(findings, "(look at wappie-billing)") {
		t.Fatalf("a beat 121 s ago: %v", findings)
	}
	if _, all, _ := statusRun(t, c, config.Contract{}); !has(all, "Wappie Cloud is on but its heartbeat was last") {
		t.Fatalf("contract status --check: %v", all)
	}

	// Off: the sections with a Cloud document due, none without; no
	// heartbeat finding.
	ws, bare := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{ws, bare} {
		execSQL(t, pool, `INSERT INTO contract_workspaces (workspace_id, kind, named_at, status, snapshot_seq) VALUES ($1, 'team', clock_timestamp(), 'open', 1)`, id)
		execSQL(t, pool, `INSERT INTO contract_sections (workspace_id, section, due_at) VALUES ($1, 'installations', clock_timestamp() + interval '1 hour')`, id)
	}
	execSQL(t, pool, `INSERT INTO contract_cloud_sections (workspace_id, section, doc_seq, measured_at, truncated, accepts, data)
		VALUES ($1, 'installations', 1, clock_timestamp(), false, '{}', '\x7b7d')`, ws)
	if out, code := mode(store.CloudOff, false); code != exitTellPlatform || stored() != "on" {
		t.Fatalf("off without --platform-told: %d %q", code, out)
	}
	if out, code := mode(store.CloudOff, true); code != 0 || !strings.Contains(out, "contract cloud: on -> off") ||
		!strings.Contains(out, "sends a stand-in with accepts []") {
		t.Fatalf("off: %d %q", code, out)
	}
	due := func(id uuid.UUID) bool {
		t.Helper()
		var due bool
		if err := pool.QueryRow(ctx, `SELECT due_at <= clock_timestamp() FROM contract_sections WHERE workspace_id = $1
			AND section = 'installations'`, id).Scan(&due); err != nil {
			t.Fatal(err)
		}
		return due
	}
	if !due(ws) || due(bare) {
		t.Fatalf("after off: due with a document %v, without %v", due(ws), due(bare))
	}
	if out, findings, _ := cloudRun(t, c); len(findings) != 0 || !strings.Contains(out, "cloud: off (since ") ||
		!strings.Contains(out, "documents 1,") {
		t.Fatalf("off:\n%s", out)
	}

	// A wappie-cloud row delivered again, open 4 minutes, then 6.
	again := ledgerRowSQL(t, pool, "kind", "'licence.release'", "section", "'installations'", "producer", "'wappie-cloud'",
		"workspace_id", "'"+ws.String()+"'", "wseq", "1", "actor", "gen_random_uuid()", "issued_at", "clock_timestamp()", "again", "true",
		"taken_at", "clock_timestamp() - interval '4 minutes'")
	if _, findings, _ := cloudRun(t, c); len(findings) != 0 {
		t.Fatalf("a row delivered again 4 minutes ago: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_commands SET taken_at = clock_timestamp() - interval '6 minutes' WHERE id = $1`, again)
	if _, findings, _ := cloudRun(t, c); !has(findings, "1 wappie-cloud commands delivered again have waited over 5 minutes for Wappie Cloud") {
		t.Fatalf("a row delivered again 6 minutes ago: %v", findings)
	}

	// The settings part's findings: no installations section with no Cloud
	// document is owed; a parked one with a document is told.
	if _, err := c.SetMode(ctx, store.ContractObserve); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetSettingsMode(ctx, store.SettingsRead, true); err != nil {
		t.Fatal(err)
	}
	execSQL(t, pool, `UPDATE contract_settings_state SET mode_changed_at = clock_timestamp() - interval '2 hours',
		read_at = clock_timestamp(), first_read_at = clock_timestamp()`)
	// The numbers, integrations and mcp sections accepted (all are sent,
	// the integrations and mcp ones with accepts [] while the assistants
	// switch is off): only the installations ones are looked at.
	execSQL(t, pool, `UPDATE contract_sections SET ok_at = clock_timestamp(), due_at = clock_timestamp() + interval '1 hour'
		WHERE section IN ('numbers', 'integrations', 'mcp')`)
	_, findings, _ = settingsRun(t, c)
	if has(findings, "workspace "+bare.String()) || !has(findings, "workspace "+ws.String()+" has no installations section accepted") {
		t.Fatalf("installations sections, one with a document: %v", findings)
	}
	execSQL(t, pool, `UPDATE contract_sections SET parked_at = clock_timestamp(), error = 'refused:invalid_request' WHERE workspace_id = $1
		AND section = 'installations'`, ws)
	if _, findings, _ := settingsRun(t, c); !has(findings, "workspace "+ws.String()+"'s installations section is parked since ") {
		t.Fatalf("a parked installations section: %v", findings)
	}
	if out, _, _ := cloudRun(t, c); !strings.Contains(out, "installations sections parked 1") {
		t.Fatalf("contract cloud status:\n%s", out)
	}

	for _, args := range [][]string{nil, {"sideways"}, {"on", "extra"}, {"status", "extra"}, {"read"}} {
		if err := contractCloudCommand(args, &bytes.Buffer{}); !errors.As(err, new(usageError)) {
			t.Errorf("contract cloud %v: %v", args, err)
		}
	}
}

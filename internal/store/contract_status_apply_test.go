package store_test

import (
	"context"
	"testing"
	"time"

	"whatserver2/internal/store"
)

// TestStatusCountsWhatWaits: Status counts the documents the leader's pass
// still has to apply, from the oldest one's storing, and names the oldest's
// reason; a failure recorded before it was stored, or before the switch to
// the mode, is not its reason.
func TestStatusCountsWhatWaits(t *testing.T) {
	w := newApplyWorld(t)
	ctx := context.Background()
	first, second := w.person(t), w.person(t)
	owner := applyMember{user: first.user, role: "owner"}
	team := w.team(t, "Vendas", owner)
	w.put(t, first, docSpec{teams: []docTeam{{id: team, role: "owner"}}})
	w.put(t, second, docSpec{})
	status := func(pending, workspaces int, why string) store.ContractStatus {
		t.Helper()
		st, err := w.c.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		n, err := w.c.CountPendingApply(ctx)
		if err != nil || st.ApplyPending != n || n != pending || st.ApplyWorkspaces != workspaces || st.ApplyError != why ||
			(st.ApplyPendingSince == nil) != (pending == 0) {
			t.Fatalf("pending %d (counted %d %v) since %v, workspaces %d, why %q; want %d, %d, %q",
				st.ApplyPending, n, err, st.ApplyPendingSince, st.ApplyWorkspaces, st.ApplyError, pending, workspaces, why)
		}
		return st
	}
	age := func(p applyPerson, ago string) {
		t.Helper()
		w.exec(t, `UPDATE contract_accounts SET applied_at = clock_timestamp() - $2::interval WHERE sub = $1`, p.sub, ago)
	}
	age(first, "2 hours")
	age(second, "3 hours")
	w.exec(t, `UPDATE contract_state SET mode_changed_at = clock_timestamp() - interval '1 day'`)
	st := status(2, 3, "")
	if got := st.Now.Sub(*st.ApplyPendingSince); got < 3*time.Hour || got > 3*time.Hour+10*time.Minute {
		t.Fatalf("the oldest waits for %s", got)
	}

	// The class: only a failure since the oldest was stored, in this mode.
	fail := func(sql string) {
		t.Helper()
		w.exec(t, `UPDATE contract_state SET error_class = 'apply_failed', `+sql)
	}
	fail(`error_at = clock_timestamp() - interval '4 hours'`)
	status(2, 3, "")
	fail(`error_at = clock_timestamp() - interval '1 hour'`)
	status(2, 3, store.ContractErrorApplyFailed)
	fail(`error_at = clock_timestamp() - interval '1 hour', mode_changed_at = clock_timestamp() - interval '30 minutes'`)
	status(2, 3, "")

	w.apply(t, second)
	status(1, 2, "")
	w.exec(t, `UPDATE contract_accounts SET apply_held = 'workspace_busy', apply_held_since = clock_timestamp() WHERE sub = $1`, first.sub)
	if st := status(1, 2, store.HeldWorkspaceBusy); len(st.ApplyParts) != 1 || st.ApplyParts[0].Sub != first.sub || st.ApplyParts[0].Reason != store.HeldWorkspaceBusy {
		t.Fatalf("the parts: %+v", st.ApplyParts)
	}
	w.apply(t, first)
	if st := status(0, 0, ""); len(st.ApplyParts) != 0 || st.ApplyReadGeneration == nil || *st.ApplyReadGeneration != w.gen || st.ApplyReadBy != "test" {
		t.Fatalf("all applied: %+v", st)
	}

	// A team whose name no stored document has yet stays ahead, and leaves
	// no document pending.
	w.exec(t, `UPDATE contract_workspaces SET wversion = wversion + 1 WHERE workspace_id = $1`, team)
	status(0, 1, "")
}

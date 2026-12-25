package main

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/membership"
	"whatserver2/internal/store"
)

// TestContractApplyDryRun: the command prints the plan's lines, its
// generation, its totals and its digest, by ids alone, exits 0 whatever it
// lists, and writes nothing; -read takes that digest at enforce, and no
// other.
func TestContractApplyDryRun(t *testing.T) {
	w := newReader(t)
	w.put(t, w.p, "active", nil)
	plan, err := w.c.PlanAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	before := w.state(t)
	want := fmt.Sprintf("%s\ngeneration %s confirmed=true\n2 people, 1 actions, 1 held, 0 findings\ndigest %x\n", strings.Join(plan.Lines(), "\n"), w.gen, plan.Digest())
	if out := w.does(t, 0, words("apply -dry-run")); out != want || len(plan.Lines()) != 3 || !slices.ContainsFunc(plan.Lines(), func(l string) bool {
		return strings.HasPrefix(l, "member_lost ")
	}) {
		t.Fatalf("it says:\n%s\nwant:\n%s", out, want)
	}
	out := w.does(t, 0, words("apply -dry-run -sub %s", w.p.sub), "member_lost sub="+w.p.sub.String(), "1 people, 1 actions, 1 held, 0 findings")
	if strings.Contains(out, "digest") || strings.Contains(out, w.owner.sub.String()) {
		t.Fatalf("of one person:\n%s", out)
	}
	if left := lineID.ReplaceAllString(want+out, ""); strings.ContainsAny(left, "@") || strings.Contains(left, "Vendas") {
		t.Fatalf("personal data in:\n%s", left)
	}
	if w.state(t) != before {
		t.Fatal("a dry run wrote")
	}
	// Any mode, and no generation at all.
	execSQL(t, w.pool, `UPDATE contract_state SET mode = 'off', events_paused_at = clock_timestamp()`)
	w.does(t, 0, words("apply -dry-run"), "member_lost ")
	execSQL(t, w.pool, `UPDATE contract_state SET mode = 'observe', events_paused_at = NULL`)

	read := func(digest [32]byte) []string { return words("apply -read %x -by ana", digest) }
	w.refuses(t, read(plan.Digest()), "not ready: mode; nothing changed")
	w.enforce(t)
	execSQL(t, w.pool, `UPDATE contract_state SET apply_read_generation = gen_random_uuid(), generation_confirmed = false`)
	w.refuses(t, read(plan.Digest()), "generation_unconfirmed")
	execSQL(t, w.pool, `UPDATE contract_state SET generation_confirmed = true`)
	w.refuses(t, read([32]byte{1}), "no longer the dry run of that digest", fmt.Sprintf("digest %x", plan.Digest()))
	w.does(t, 0, read(plan.Digest()), fmt.Sprintf("read: digest %x", plan.Digest()))
	if got := w.acts(t); !slices.Equal(got, []string{"plan_read ana"}) {
		t.Fatalf("the acts: %v", got)
	}
}

// TestContractAsk: the command has only the database: it sends the leader
// one notice and counts a person once they answered since, with the stored
// document. One the feed says is fresh has not answered, and one who
// answered another version is behind.
func TestContractAsk(t *testing.T) {
	w := newReader(t)
	execSQL(t, w.pool, `UPDATE contract_state SET mode = 'off', events_paused_at = clock_timestamp()`)
	w.refuses(t, words("ask"), "the contract is off")
	execSQL(t, w.pool, `UPDATE contract_state SET mode = 'observe', events_paused_at = NULL`)

	// Nobody leads: the feed's freshness is no answer.
	execSQL(t, w.pool, `UPDATE contract_state SET published_through = clock_timestamp() + interval '1 hour', feed_read_at = clock_timestamp()`)
	execSQL(t, w.pool, `UPDATE contract_accounts SET fresh_at = clock_timestamp() + interval '1 hour'`)
	out := w.does(t, 1, words("ask -wait 300ms"), "asked 2, answered 0")
	for _, p := range []opPerson{w.owner, w.p} {
		if !strings.Contains(out, fmt.Sprintf("waiting: sub %s has not answered\n", p.sub)) {
			t.Fatalf("it says:\n%s", out)
		}
	}

	lower := w.last[w.p.sub]
	w.put(t, w.p, "active", nil, opTeam{id: w.team, role: "member"})
	replies := make(chan map[uuid.UUID]store.ContractDoc, 1)
	w.answering(t, func(payload string) {
		if payload != membership.AskAll {
			t.Errorf("the command sent %q", payload)
			return
		}
		for _, d := range <-replies {
			if _, err := w.c.StoreDocuments(context.Background(), store.ContractAnswer, d); err != nil {
				t.Error(err)
			}
		}
	})
	// A new map each time: the one that answers may still be reading the last.
	replies <- map[uuid.UUID]store.ContractDoc{w.owner.sub: w.last[w.owner.sub], w.p.sub: w.last[w.p.sub]}
	if out := w.does(t, 0, words("ask -wait 20s")); out != "asked 2, answered 2\n" {
		t.Fatalf("it says:\n%s", out)
	}
	replies <- map[uuid.UUID]store.ContractDoc{w.owner.sub: w.last[w.owner.sub], w.p.sub: lower}
	w.does(t, 1, words("ask -wait 20s"), fmt.Sprintf("behind: sub %s answers version 1, stored 2\n", w.p.sub), "asked 2, answered 2\n")

	// Told at once, not at the end of the wait.
	replies <- map[uuid.UUID]store.ContractDoc{w.p.sub: lower}
	var said lockedBuffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- contractAsk(ctx, w.c, time.Minute, &said) }()
	eventually(t, "the one behind", func() bool { return bytes.Contains([]byte(said.String()), []byte("behind: sub")) })
	cancel()
	if err := <-done; exitStatus(err) != 1 {
		t.Fatalf("stopped: %v", err)
	}
}

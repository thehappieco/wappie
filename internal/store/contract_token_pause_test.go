package store_test

import (
	"context"
	"encoding/json"
	"io/fs"
	"testing"
	"time"

	"github.com/google/uuid"
	kc "github.com/thehappieco/kit/contract"
	kitvectors "github.com/thehappieco/kit/vectors"

	"whatserver2/internal/store"
	"whatserver2/internal/tokentest"
)

// TestThePausedAPIRefusesATokenOnlyAtEnforce (the platform's 15.3 and
// 15.5): the api switch off in a document that says enforce refuses every
// act as api_paused and empties the token's sets, and the token stays live;
// the same switch in a document that says observe changes nothing. The
// contract's own mode does not count, nor does E0's own hold of the
// workspace. A closed workspace keeps its code; the entitlements part
// turned off by the operator stops the pause.
func TestThePausedAPIRefusesATokenOnlyAtEnforce(t *testing.T) {
	ctx := context.Background()
	w := newAuthWorld(t)
	device := w.Number("Vendas")
	tok := w.Token(tokentest.Read(device), tokentest.Send(device), tokentest.Manage(device))
	sw := store.TokenSwitches{Default: true}
	paused := func(when string, want bool) {
		t.Helper()
		auth := w.Auth(tok) //nolint:contextcheck // the world's helpers run on a context of their own
		for perm, need := range map[string]store.TokenNeed{
			kc.CanRead:   {Action: store.ActionRead, Media: true},
			kc.CanSend:   {Action: store.ActionSend},
			kc.CanManage: {Action: store.ActionPause},
		} {
			v, err := w.Tokens.Allows(ctx, auth, device, need, sw, time.Now())
			if err != nil || !v.Live || v.OK == want || v.Paused != want ||
				(want && (v.Code != kc.UseAPIPaused || v.Perm != perm)) || (!want && v.Code != "") {
				t.Errorf("%s: %s: %+v %v", when, perm, v, err)
			}
		}
		// A made-up number: the pause too, with nothing to count.
		v, err := w.Tokens.Allows(ctx, auth, uuid.New(), store.TokenNeed{Action: store.ActionRead}, sw, time.Now())
		if err != nil || v.OK || v.Number || v.Code != "" || v.Paused != want {
			t.Errorf("%s: a made-up number: %+v %v", when, v, err)
		}
		live, err := w.Tokens.ConnectionToken(ctx, auth, sw, time.Now())
		sets := len(live.Reads) + len(live.Sends) + len(live.Manages)
		if err != nil || !live.Live || live.Paused != want || (want && sets != 0) || (!want && sets != 3) {
			t.Errorf("%s: the sets: %+v %v", when, live, err)
		}
	}
	paused("no document", false)
	w.Entitlements(kc.ModeObserve, kc.SwitchOff)
	paused("observe, the api off", false)
	w.Entitlements(kc.ModeObserve, kc.SwitchOn, time.Now().Add(-time.Minute))
	paused("observe, a step past", false)
	w.Enforce()
	paused("the contract at enforce, the document at observe", false)
	w.Entitlements(kc.ModeEnforce, kc.SwitchOn)
	paused("enforce, the api on", false)
	w.Entitlements(kc.ModeEnforce, kc.SwitchOn, time.Now().Add(time.Hour))
	paused("enforce, a step to come", false)
	w.Entitlements(kc.ModeEnforce, kc.SwitchOn, time.Now().Add(-time.Minute))
	paused("enforce, a step past", true)
	w.Entitlements(kc.ModeEnforce, kc.SwitchOff)
	paused("enforce, the api off", true)
	var held bool
	if err := w.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM contract_ent_brakes WHERE workspace_id = $1)`, w.Tenant).Scan(&held); err != nil || !held {
		t.Fatalf("E0 did not hold the workspace: %v %v", held, err)
	}

	// A reset keeps the document until the next, so it never loosens.
	if ok, err := store.NewContract(w.Pool).RestartFromTokens(ctx, w.Gen, &w.Gen, true); err != nil || !ok {
		t.Fatalf("the reset: %v %v", ok, err)
	}
	w.Exec(`UPDATE contract_token_state SET published_through = $1`, time.Now())
	paused("after a reset", true)

	w.Exec(`UPDATE contract_workspaces SET status = 'closed' WHERE workspace_id = $1`, w.Tenant)
	v, err := w.Tokens.Allows(ctx, w.Auth(tok), device, store.TokenNeed{Action: store.ActionRead}, sw, time.Now())
	if err != nil || v.OK || v.Paused || v.Code != kc.UseWorkspaceClosed {
		t.Fatalf("closed: %+v %v", v, err)
	}
	w.Exec(`UPDATE contract_workspaces SET status = 'open' WHERE workspace_id = $1`, w.Tenant)
	w.Exec(`UPDATE contract_ent_state SET mode = 'off'`)
	paused("the entitlements part off", false)
	w.Exec(`UPDATE contract_ent_state SET mode = 'observe'`)
	paused("and on again", true)
	w.Entitlements(kc.ModeEnforce, kc.SwitchOn)
	paused("lifted", false)
}

// TestAnAPIStepFiresAsTheVectorsSay: the kit's freeze cases of a timeline
// step (wire-entitlements.json): it pauses the api exactly when it fires.
// With no freshness left, a step whose time has passed counts as fired, and
// one to come does not.
func TestAnAPIStepFiresAsTheVectorsSay(t *testing.T) {
	data, err := fs.ReadFile(kitvectors.FS, "platform/contract-v1/wire-entitlements.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Freeze []struct {
			Name    string    `json:"name"`
			Cause   string    `json:"cause"`
			At      time.Time `json:"at"`
			Now     time.Time `json:"now"`
			FreshAt time.Time `json:"fresh_at"`
			Action  string    `json:"action"`
		} `json:"freeze"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	doc := func(off string, at time.Time) kc.EntitlementsDoc {
		return kc.EntitlementsDoc{Switches: kc.Switches{API: kc.SwitchOn}, Timeline: []kc.TimelineStep{{At: kc.T(at), Off: []string{off}}}}
	}
	seen := map[string]int{}
	for _, c := range v.Freeze {
		if c.Cause != "timeline" {
			continue
		}
		seen[c.Action]++
		if got := store.APIPausedAtForTest(doc(kc.SwitchAPI, c.At), &c.FreshAt, c.Now); got != (c.Action == "fire") {
			t.Errorf("%s: paused %v, the step's action is %s", c.Name, got, c.Action)
		}
		if store.APIPausedAtForTest(doc(kc.SwitchSend, c.At), &c.FreshAt, c.Now) {
			t.Errorf("%s: a step of another switch paused the api", c.Name)
		}
	}
	if seen["fire"] == 0 || seen["wait"] == 0 || seen["hold"] == 0 {
		t.Fatalf("the timeline's cases: %v", seen)
	}
	now := time.Now()
	if !store.APIPausedAtForTest(doc(kc.SwitchAPI, now), nil, now) || store.APIPausedAtForTest(doc(kc.SwitchAPI, now.Add(time.Second)), nil, now) {
		t.Error("with no freshness, a step past must count as fired and one to come must not")
	}
}

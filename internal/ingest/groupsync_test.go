package ingest_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"

	"whatserver2/internal/store"
)

// A start writes all the groups from one answer while people are connected
// (DS65). A group that changed after the answer was read is asked for again,
// one that cannot be read again keeps what its change wrote, and the rest are
// written from the answer.
func TestGroupSyncKeepsWhatChangedMeanwhile(t *testing.T) {
	f := newFixture(t)
	r := f.router(t)
	ctx := context.Background()

	group := func(user string) types.JID { return types.NewJID(user, types.GroupServer) }
	person := func(user string) types.GroupParticipant {
		return types.GroupParticipant{JID: types.NewJID(user, types.HiddenUserServer)}
	}
	info := func(g types.JID, timer uint32, people ...types.GroupParticipant) *types.GroupInfo {
		return &types.GroupInfo{JID: g, Participants: people,
			GroupEphemeral: types.GroupEphemeral{IsEphemeral: timer > 0, DisappearingTimer: timer}}
	}
	quiet, removed, left := group("120363000000000011"), group("120363000000000012"), group("120363000000000013")
	ana, bia := person("111"), person("222")
	r.SyncGroups(ctx, f.tenant, f.device, []*types.GroupInfo{
		info(quiet, 0, ana), info(removed, 0, ana, bia), info(left, 0, ana, bia)})

	pass := r.BeginGroupSync(f.tenant, f.device)
	// The answer, read now and already old when it is written.
	answer := []*types.GroupInfo{info(quiet, 0, ana, bia), info(removed, 0, ana, bia), info(left, 0, ana, bia)}
	at := time.Now()
	r.Handle(ctx, f.device.String(), &events.GroupInfo{JID: removed, Timestamp: at,
		Leave: []types.JID{bia.JID}, Ephemeral: &types.GroupEphemeral{IsEphemeral: true, DisappearingTimer: 86400}})
	r.Handle(ctx, f.device.String(), &events.GroupInfo{JID: left, Timestamp: at, Leave: []types.JID{bia.JID}})

	var asked []types.JID
	n := pass.Record(ctx, answer, func(_ context.Context, g types.JID) (*types.GroupInfo, error) {
		asked = append(asked, g)
		if g == left {
			return nil, errors.New("not a participant")
		}
		return info(g, 86400, ana), nil
	})
	pass.End()
	if n != 2 || len(asked) != 2 || asked[0] != removed || asked[1] != left {
		t.Fatalf("stored %d, asked again for %v; want 2 stored, and the two changed groups asked for", n, asked)
	}

	groups := store.NewGroups(f.pool)
	present := func(g types.JID) int {
		t.Helper()
		all, err := groups.Participants(ctx, f.tenant, f.device, g.String())
		if err != nil {
			t.Fatal(err)
		}
		var in int
		for _, p := range all {
			if p.LeftAt == nil {
				in++
			}
		}
		return in
	}
	if got := present(quiet); got != 2 {
		t.Errorf("the unchanged group has %d members, want the answer's 2", got)
	}
	for _, g := range []types.JID{removed, left} {
		if got := present(g); got != 1 {
			t.Errorf("%s has %d members: the old answer brought back someone removed", g, got)
		}
		changes, err := groups.Changes(ctx, f.tenant, f.device, g.String(), 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range changes {
			if c.Action == store.ChangeAdd {
				t.Errorf("%s: the history has an add that never happened", g)
			}
		}
	}
	timer, err := store.NewMessages(f.pool).ChatTimer(ctx, f.tenant, f.device, removed.String())
	if err != nil || timer != 86400 {
		t.Errorf("the timer is %d (%v), want the 86400 just set", timer, err)
	}
}

// Each writer of a group is seen by the pass that is running, and by no pass
// that ended or is another device's.
func TestGroupSyncSeesEveryWriter(t *testing.T) {
	f := newFixture(t)
	r := f.router(t)
	ctx := context.Background()
	g := types.NewJID("120363000000000021", types.GroupServer)
	whole := &types.GroupInfo{JID: g, Participants: []types.GroupParticipant{{JID: types.NewJID("111", types.HiddenUserServer)}}}

	for name, change := range map[string]func(){
		"an event":              func() { r.Handle(ctx, f.device.String(), &events.GroupInfo{JID: g, Timestamp: time.Now()}) },
		"joining":               func() { r.Handle(ctx, f.device.String(), &events.JoinedGroup{GroupInfo: *whole}) },
		"an act in the console": func() { r.SyncGroups(ctx, f.tenant, f.device, []*types.GroupInfo{whole}) },
		"a timer or leaving":    func() { r.GroupChanging(f.device, g) },
	} {
		asks := func(do func()) (asked int) {
			pass := r.BeginGroupSync(f.tenant, f.device)
			defer pass.End()
			do()
			pass.Record(ctx, []*types.GroupInfo{whole}, func(context.Context, types.JID) (*types.GroupInfo, error) {
				asked++
				return whole, nil
			})
			return asked
		}
		if got := asks(change); got != 1 {
			t.Errorf("%s: asked again %d times, want 1", name, got)
		}
		change()
		if got := asks(func() {}); got != 0 {
			t.Errorf("%s before the pass: asked again %d times, want 0", name, got)
		}
	}
	pass := r.BeginGroupSync(f.tenant, uuid.New())
	defer pass.End()
	r.GroupChanging(f.device, g)
	pass.Record(ctx, []*types.GroupInfo{whole}, func(context.Context, types.JID) (*types.GroupInfo, error) {
		t.Error("another device's change was taken for this one's")
		return nil, errors.New("no")
	})
}

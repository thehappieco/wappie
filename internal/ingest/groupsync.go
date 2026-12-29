package ingest

import (
	"context"
	"sync"

	"github.com/google/uuid"
	"go.mau.fi/whatsmeow/types"
)

// GroupSync is one pass over all of a device's groups, read from WhatsApp in
// one answer and written one by one, which takes a while. A group that changed
// after the answer was read is not written from it: the timer somebody just
// turned on would go off again, and a member somebody just removed would come
// back, with an "add" in the history that never happened.
//
// Begin it before asking for the groups, and end it.
type GroupSync struct {
	r              *Router
	tenant, device uuid.UUID

	// mu is held while one group is written, so a change either finds the old
	// answer written already and is written over it, or is seen here first.
	mu      sync.Mutex
	changed map[string]bool
}

// BeginGroupSync starts a pass over a device's groups. One at a time per
// device: a second one takes the first one's place.
func (r *Router) BeginGroupSync(tenant, device uuid.UUID) *GroupSync {
	s := &GroupSync{r: r, tenant: tenant, device: device, changed: map[string]bool{}}
	r.syncMu.Lock()
	r.syncs[device] = s
	r.syncMu.Unlock()
	return s
}

// End stops the pass's watch for changes.
func (s *GroupSync) End() {
	s.r.syncMu.Lock()
	if s.r.syncs[s.device] == s {
		delete(s.r.syncs, s.device)
	}
	s.r.syncMu.Unlock()
}

// GroupChanging says that what follows writes something newer about a chat
// than a pass that is running may hold. Every writer of a group's row, timer
// or members calls it before it writes.
func (r *Router) GroupChanging(device uuid.UUID, chat types.JID) {
	if r == nil {
		return
	}
	r.syncMu.Lock()
	s := r.syncs[device]
	r.syncMu.Unlock()
	if s == nil {
		return
	}
	s.mu.Lock()
	s.changed[chat.ToNonAD().String()] = true
	s.mu.Unlock()
}

// Record writes the groups read, and returns how many it stored. One that
// changed since is asked for again, alone; when WhatsApp does not answer, as
// for a group just left, what the change itself wrote stands.
func (s *GroupSync) Record(ctx context.Context, groups []*types.GroupInfo,
	again func(context.Context, types.JID) (*types.GroupInfo, error)) int {
	var n int
	for _, g := range groups {
		if ctx.Err() != nil {
			return n
		}
		if g == nil || g.JID.IsEmpty() {
			continue
		}
		stored, changed := s.write(ctx, g)
		if changed {
			fresh, err := again(ctx, g.JID)
			if err != nil || fresh == nil {
				s.r.log.Debug("could not read a changed group again", "chat", g.JID, "error", err)
				continue
			}
			stored = s.r.syncGroup(ctx, s.tenant, s.device, fresh)
		}
		if stored {
			n++
		}
	}
	return n
}

// write stores one group, unless it changed since the pass began.
func (s *GroupSync) write(ctx context.Context, g *types.GroupInfo) (stored, changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.changed[g.JID.ToNonAD().String()] {
		return false, true
	}
	return s.r.syncGroup(ctx, s.tenant, s.device, g), false
}

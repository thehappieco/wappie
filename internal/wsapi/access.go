package wsapi

import (
	"context"
	"errors"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"whatserver2/internal/access"
	"whatserver2/internal/store"
)

// RevalidateAccess wakes all local connections after an HTTP mutation commits.
// The database remains authoritative; other processes and direct DB changes
// are covered by the periodic check and checks before commands/delivery.
func (s *Server) RevalidateAccess() {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for sess := range s.sessions {
		select {
		case sess.accessWake <- struct{}{}:
		default:
		}
	}
}

func (s *session) validAccess(ctx context.Context) bool {
	_, valid := s.checkAccess(ctx)
	return valid
}

// checkAccess is validAccess that also returns, for a token, what its
// check read: the writer judges its batch under it.
func (s *session) checkAccess(ctx context.Context) (store.TokenLive, bool) {
	who := s.actor()
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	valid := true
	var live store.TokenLive
	if who.isToken() {
		// What the token reaches now: a token no longer live, or one that
		// narrowed (a new version), closes the socket; anything else
		// renews the sets frames are written under.
		live, valid = s.refreshToken(checkCtx, who)
	} else if !who.person {
		valid = s.srv.cfg.Keys != nil && s.srv.cfg.Keys.ConnectionKey(checkCtx, who.keyID, who.tenant, who.scope, who.userID, who.keyVersion) == nil
	}
	if valid && (who.person || who.service) {
		accounts := s.srv.cfg.Accounts
		if who.person {
			accounts = s.srv.cfg.Sessions
		}
		if accounts == nil {
			valid = false
		} else {
			tenant, err := uuid.Parse(who.tenant)
			if err != nil {
				valid = false
			} else {
				role, version, err := accounts.ConnectionAccess(checkCtx, tenant, who.userID, who.sessionID)
				valid = err == nil && role == who.role && version == who.accessVersion
			}
		}
	}
	if !valid {
		s.closeWith(websocket.StatusPolicyViolation, "access changed or expired; reconnect")
	}
	return live, valid
}

func (s *session) accessLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	s.mu.Lock()
	tokenWake := s.tokenWake
	s.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.accessWake:
		case <-tokenWake:
		}
		if !s.validAccess(ctx) {
			return
		}
		s.wakeForGaps()
	}
}

// grantDevices snapshots the readable device set for a subscription/directory.
// A removed grant changes access_version and closes the connection, including
// frames already queued under this snapshot.
func (s *session) grantDevices(ctx context.Context) (map[uuid.UUID]struct{}, error) {
	return s.actionDevices(ctx, store.ActionRead)
}

func (s *session) actionDevices(ctx context.Context, action store.DeviceAction) (map[uuid.UUID]struct{}, error) {
	who := s.actor()
	if s.srv.cfg.Devices == nil {
		return nil, errors.New("device access is not configured")
	}
	tenant, err := uuid.Parse(who.tenant)
	if err != nil {
		return nil, err
	}
	if who.isToken() {
		return s.tokenDevices(ctx, tenant, who, action)
	}
	devices, err := s.srv.cfg.Devices.List(ctx, who.tenant)
	if err != nil {
		return nil, err
	}
	allowed := map[uuid.UUID]struct{}{}
	for _, d := range devices {
		id, err := uuid.Parse(d.ID)
		if err != nil {
			return nil, err
		}
		has, err := s.checker().Probe(ctx, who.accessActor(tenant), id, action)
		if err != nil {
			return nil, err
		}
		if has {
			allowed[id] = struct{}{}
		}
	}
	return allowed, nil
}

// checker is the server's Checker with this session's stores: the API
// keys, and the accounts of a person's sessions or of a key's service
// account.
func (s *session) checker() *access.Checker {
	var c access.Checker
	if s.srv.cfg.Access != nil {
		c = *s.srv.cfg.Access
	}
	c.Keys, c.Users = s.srv.cfg.Keys, s.accountStore()
	return &c
}

// accessActor is who as the access package names it.
func (a actor) accessActor(tenant uuid.UUID) access.Actor {
	return access.Actor{Tenant: tenant, User: a.userID, Key: a.keyID, Scope: a.scope, Role: a.role, Token: a.token}
}

func (s *session) accountStore() *store.Users {
	if s.actor().person {
		return s.srv.cfg.Sessions
	}
	return s.srv.cfg.Accounts
}

// tokenDevices is actionDevices for a token: what it reaches now, in one
// query, never counted. A list built from its reads is read under each.
func (s *session) tokenDevices(ctx context.Context, tenant uuid.UUID, who actor, action store.DeviceAction) (map[uuid.UUID]struct{}, error) {
	live, err := s.checker().TokenSets(ctx, access.Actor{Tenant: tenant, Token: who.token})
	if err != nil {
		return nil, err
	}
	set := live.Reads
	switch action {
	case store.ActionSend:
		set = live.Sends
	case store.ActionManage, store.ActionPause:
		set = live.Manages
	default:
		for d := range set {
			readUnder(ctx, d)
		}
	}
	return set, nil
}

func frameAction(kind string) store.DeviceAction {
	switch kind {
	case TypeCallsList, TypeCallStart, TypeCallAnswer, TypeCallReject, TypeCallHangup, TypeCallMedia, TypeCallInvite:
		return store.ActionSend
	case TypeChatStart, TypePollCreate, TypeLocationSend, TypeEventCreate, TypeSend, TypeSendMedia, TypeEdit, TypeRevoke, TypeReact, TypePollVote, TypeMarkRead, TypeChatTyping, TypeChatTimer:
		return store.ActionSend
	case TypeDeviceStop, TypeDeviceStart:
		// A number's capture, paused and resumed by role (store.ActionPause).
		// device.start on a number that is not paused is "sync now": a
		// person's Read, a key's Manage (resolveDevice). A platform token's
		// is its manage permission for both, from its rules (token.go).
		return store.ActionPause
	case TypeGroupCreate, TypeGroupParticipants, TypeGroupLeave, TypeDeviceRename, TypeDeviceMode, TypeDeviceDelete, TypeBackfill, TypeGroupJoin, TypeReprojectPut, TypeGrantAdd, TypeGrantRevoke,
		TypeDeviceDeleteCheck, TypeDevicesDeleted, TypeDeviceRecoverCheck, TypeDeviceRecover, TypeTokenGrant:
		return store.ActionManage
	case TypeDeviceInfo:
		return store.ActionView
	default:
		return store.ActionRead
	}
}

func (s *session) authorizeDevice(ctx context.Context, f Frame, device uuid.UUID, action store.DeviceAction) bool {
	who := s.actor()
	if who.isToken() {
		return s.authorizeToken(ctx, f, device, store.TokenNeed{Action: action, Media: ruleOf(f.Type).media})
	}
	tenant, err := uuid.Parse(who.tenant)
	if err != nil {
		s.replyError(f.ReqID, ErrCodeInternal, "invalid workspace")
		return false
	}
	allowed, err := s.checker().Allows(ctx, who.accessActor(tenant), device, action)
	if err != nil {
		s.replyError(f.ReqID, ErrCodeInternal, "could not check device permissions")
		return false
	}
	if !allowed {
		s.replyError(f.ReqID, ErrCodeNotAuthorized, refusal(who, action))
		return false
	}
	return true
}

// refusal is what not_authorized says to who for action. Pausing and
// resuming names its rule, the role, so a member with Manage reads why
// Manage is not enough (store.ActionPause).
func refusal(who actor, action store.DeviceAction) string {
	if action == store.ActionPause {
		switch {
		case who.person:
			return "only an owner or an admin of this workspace pauses or resumes a number's sync (in a personal workspace, its person); " +
				"the Manage permission does not include it"
		case who.service:
			return "pausing or resuming a number's sync needs an API key with full scope that reaches the number, " +
				"acting as a service account with the number's Manage permission"
		}
		return "pausing or resuming a number's sync needs an API key with full scope that reaches the number"
	}
	return "this account or token lacks the required " + string(action) + " permission or API key scope; reading also requires a key grant"
}

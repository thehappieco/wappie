package wsapi

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/crypto/seal"
	"whatserver2/internal/membership"
	"whatserver2/internal/store"
	"whatserver2/internal/wa"
)

// freshPairing is the freshness hook of a person's pairing, before
// anything is written (README 7.1, "linking a number ... to a team"): the
// person IfStale, and each other account the pairing's grants hand the
// number's key to Always, as a grant's recipient (the hook leaves service
// accounts out). A key's pairing is the workspace's own act, never gated.
func (s *session) freshPairing(ctx context.Context, reqID string, grants []KeyGrant) bool {
	who := s.actor()
	if !who.person {
		return true
	}
	parties := []membership.Party{person(who, membership.IfStale)}
	seen := map[uuid.UUID]bool{who.userID: true}
	for _, g := range grants {
		if user, err := uuid.Parse(g.UserID); err == nil && !seen[user] {
			seen[user] = true
			parties = append(parties, membership.Party{User: user, How: membership.Always})
		}
	}
	return s.fresh(ctx, reqID, TypePair, parties...)
}

// handlePair creates a device row and starts a pairing attempt, streaming
// codes back to the client until the phone accepts or the window closes.
func (s *session) handlePair(ctx context.Context, f Frame) {
	// Pairing links a phone number to this tenant and decides who can read
	// it. That is an operator's act: the command line with a full key, or an
	// owner or admin in the browser.
	var req PairRequest
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		s.replyError(f.ReqID, ErrCodeBadRequest, "malformed pair request: "+err.Error())
		return
	}
	// No pairing of any kind for a platform token, the retry and a relink
	// included (F1): its rules refuse the frame, and this says so again
	// before any branch.
	if s.actor().isToken() {
		s.replyError(f.ReqID, ErrCodeNotAuthorized, tokenFrameRefused)
		return
	}
	if req.Relink {
		s.handleRelink(ctx, f, req)
		return
	}

	if !req.Resume {
		if _, ok := s.requireOperator(f.ReqID); !ok {
			return
		}
	}
	mode := wa.ModePassive
	if req.ReceiptMode != "" {
		parsed, err := wa.ParseReceiptMode(req.ReceiptMode)
		if err != nil {
			s.replyError(f.ReqID, ErrCodeBadRequest, err.Error())
			return
		}
		mode = parsed
	}

	opts := wa.PairOptions{
		Method:      wa.PairMethod(req.Method),
		Phone:       req.Phone,
		DisplayName: req.DisplayName,
	}
	// Validated before the row is created, so a typo does not leave an
	// orphaned device behind.
	if err := opts.Validate(); err != nil {
		s.replyError(f.ReqID, ErrCodeBadRequest, err.Error())
		return
	}

	tenant := s.tenantID()
	var dev store.Device
	var err error
	if req.Resume {
		dev, err = s.srv.cfg.Devices.Get(ctx, tenant, req.DeviceID)
		if err != nil {
			s.replyError(f.ReqID, ErrCodeNotFound, "no such device")
			return
		}
		if !s.authorizeDevice(ctx, f, uuid.MustParse(dev.ID), store.ActionManage) {
			return
		}
		// A retry is Manage's; a retry of a paused registration also lifts
		// its pause, and that is resuming, by role (store.ActionPause).
		if dev.Paused && !s.authorizeDevice(ctx, f, uuid.MustParse(dev.ID), store.ActionPause) {
			return
		}
		if s.running(dev.ID) {
			s.replyError(f.ReqID, ErrCodeConflict, "pairing is already in progress for this device")
			return
		}
		if dev.Identity.Known() || !dev.LastConnectedAt.IsZero() {
			s.replyError(f.ReqID, ErrCodeConflict, "this device is already linked; resume its connection instead")
			return
		}
		// The original grants remain the sole source of access. A retry cannot
		// silently replace the key and make existing history unreadable.
		if dev.Epoch == 0 {
			s.replyError(f.ReqID, ErrCodeConflict, "this incomplete device has no encryption key; delete it and connect a new number")
			return
		}
		if len(req.ArchivePublicKey) > 0 || len(req.Grants) > 0 || req.Orphan {
			s.replyError(f.ReqID, ErrCodeBadRequest, "retry pairing must preserve existing keys and grants")
			return
		}
		if !s.freshPairing(ctx, f.ReqID, nil) {
			return
		}
		mode = dev.ReceiptMode
	} else {
		// The archive key has to exist before the device does anything, because the
		// first message can arrive seconds after the phone accepts and a device
		// with no key cannot seal. Refusing here is the difference between a clear
		// error now and a stream of ingest failures later.
		pub, err := seal.ParsePublicKey(req.ArchivePublicKey)
		if err != nil {
			s.replyError(f.ReqID, ErrCodeBadRequest,
				"pairing needs this device's archive public key: "+err.Error())
			return
		}
		if len(req.Grants) == 0 && !req.Orphan {
			// Refused rather than warned. A device with no grant is an archive
			// only whoever kept the generated key can read, and that is how the
			// first archive of this project was lost. The caller has to say it
			// meant that.
			s.replyError(f.ReqID, ErrCodeBadRequest,
				"no grants: nobody could read this device. Seal its key to at least one "+
					"account, or set orphan to pair anyway and keep the key yourself")
			return
		}

		tenantUUID, err := uuid.Parse(tenant)
		if err != nil {
			s.replyError(f.ReqID, ErrCodeInternal, "bad tenant")
			return
		}
		if !s.freshPairing(ctx, f.ReqID, req.Grants) {
			return
		}
		label := req.Label
		if label == "" {
			label = "device"
		}
		dev, err = s.srv.cfg.Devices.CreateWithID(ctx, tenant, req.DeviceID, label, mode)
		if err != nil {
			if strings.Contains(err.Error(), "workspace device capacity reached") {
				s.replyError(f.ReqID, ErrCodeBadRequest, "workspace device capacity reached; remove a device or increase capacity in the console")
				return
			}
			s.log.Error("creating a device row failed", "error", err)
			s.replyError(f.ReqID, ErrCodeInternal, "could not create the device")
			return
		}
		deviceUUID := uuid.MustParse(dev.ID)

		if err := s.srv.cfg.Keys2.CreateArchiveKey(ctx, tenantUUID, deviceUUID, 1, pub); err != nil {
			s.log.Error("could not record the archive key", "device", dev.ID, "error", err)
			s.cleanupFailedPairing(ctx, tenant, dev.ID)
			s.replyError(f.ReqID, ErrCodeInternal, "could not record the archive key")
			return
		}
		// Grants next, and failures are fatal to the pairing rather than tolerated:
		// a device paired with no way to read it is an archive nobody can open, and
		// finding that out later means throwing the messages away.
		for _, g := range req.Grants {
			user, err := uuid.Parse(g.UserID)
			if err != nil {
				s.cleanupFailedPairing(ctx, tenant, dev.ID)
				s.replyError(f.ReqID, ErrCodeBadRequest, "a grant names an account id that is not a uuid")
				return
			}
			// The key is the one this request carries, made just above.
			if err := s.srv.cfg.Keys2.PutGrant(ctx, store.Grant{
				TenantID: tenantUUID, DeviceID: deviceUUID, UserID: user,
				Epoch: 1, SealedDSK: g.SealedDSK, Fingerprint: store.ArchiveKeyFingerprint(pub.Bytes()),
			}, nil); err != nil {
				if errors.Is(err, store.ErrArchiveKeyChanged) {
					// A reset and a device-key between the key and its
					// grants (DS49).
					s.cleanupFailedPairing(ctx, tenant, dev.ID)
					s.replyError(f.ReqID, ErrCodeConflict, "this number's archive key changed while it was paired; pair it again")
					return
				}
				if errors.Is(err, store.ErrConnectionAccountGrant) {
					// A new number is no assistant connection's (DS48).
					s.cleanupFailedPairing(ctx, tenant, dev.ID)
					s.replyError(f.ReqID, ErrCodeNotAuthorized,
						"a grant names an assistant connection's account, which takes only the numbers it was consented to")
					return
				}
				if errors.Is(err, store.ErrServiceKept) {
					s.cleanupFailedPairing(ctx, tenant, dev.ID)
					s.replyError(f.ReqID, ErrCodeConflict, serviceKept)
					return
				}
				s.log.Error("could not record a key grant", "device", dev.ID, "error", err)
				s.cleanupFailedPairing(ctx, tenant, dev.ID)
				s.replyError(f.ReqID, ErrCodeInternal, "could not record a key grant")
				return
			}
		}
		if len(req.Grants) == 0 {
			s.log.Warn("a device was paired with no key grants; only whoever holds the "+
				"generated key can read it", "device", dev.ID)
		}

	}
	if s.srv.cfg.Registry == nil {
		if !req.Resume {
			s.cleanupFailedPairing(ctx, tenant, dev.ID)
		}
		s.replyError(f.ReqID, ErrCodeInternal, "WhatsApp connection is unavailable")
		return
	}

	// Only the pause checked above is lifted: one that lands meanwhile
	// stays, and cancels the attempt once it is published (below).
	if req.Resume && dev.Paused {
		if err := s.srv.cfg.Devices.SetPaused(ctx, tenant, dev.ID, false); err != nil {
			s.replyError(f.ReqID, ErrCodeInternal, "could not resume pairing")
			return
		}
		// A resume, as device.start's: the open pause notices say so.
		resumeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		if err := s.srv.cfg.Devices.MarkResumed(resumeCtx, uuid.MustParse(tenant), uuid.MustParse(dev.ID)); err != nil {
			s.log.Warn("could not mark a resumed registration's notices", "device", dev.ID, "error", err)
		}
		cancel()
	}
	if links := s.srv.cfg.Links; links != nil {
		// The link, once WhatsApp completed it: item.linked, placed_at and
		// the link check, in the background (E0 slice 19). A person's
		// pairing is theirs; a full key's has nobody behind it.
		var actor *uuid.UUID
		if who := s.actor(); who.person {
			id := who.userID
			actor = &id
		}
		tenantID, deviceID := uuid.MustParse(tenant), uuid.MustParse(dev.ID)
		opts.OnLinked = func(ctx context.Context, linked wa.Identity) {
			links.Linked(ctx, tenantID, deviceID, actor, linked)
		}
	}
	pair, err := s.srv.cfg.Registry.StartPairing(ctx, tenant, dev.ID,
		wa.ReceiptPolicy{Mode: mode, Recorder: s.recordReceipt}, opts)
	if err != nil {
		// The row is removed on failure: an unpaired device that never even
		// started is noise, not history.
		if delErr := func() error {
			if req.Resume {
				return nil
			}
			return s.srv.cfg.Devices.DeleteUnpaired(context.WithoutCancel(ctx), tenant, dev.ID)
		}(); delErr != nil {
			s.log.Warn("could not clean up an abandoned device row", "device", dev.ID, "error", delErr)
		}
		code := ErrCodeInternal
		if errors.Is(err, wa.ErrAlreadyRunning) {
			code = ErrCodeConflict
		}
		s.replyError(f.ReqID, code, err.Error())
		return
	}

	s.pairMu.Lock()
	s.pairings[dev.ID] = pair
	s.pairMu.Unlock()
	// Once published, a concurrent pause/delete can cancel this attempt.
	// Recheck the interval before it was published as well.
	if current, err := s.srv.cfg.Devices.Get(ctx, tenant, dev.ID); err != nil || current.Paused {
		pair.Cancel()
	}

	defer func() {
		s.pairMu.Lock()
		delete(s.pairings, dev.ID)
		s.pairMu.Unlock()
	}()

	completed := false
	terminal := false
	defer func() {
		if !completed {
			s.cleanupFailedPairing(ctx, tenant, dev.ID)
		}
	}()
	for evt := range pair.Events() {
		switch evt.Kind {
		case wa.PairEventCode:
			s.reply(TypePairCode, f.ReqID, PairCode{
				DeviceID: dev.ID, Code: evt.Code, Expires: evt.Expires,
			})
		case wa.PairEventQR:
			s.reply(TypePairQR, f.ReqID, PairQR{
				DeviceID: dev.ID, Code: evt.Code, Expires: evt.Expires,
			})
		case wa.PairEventSuccess:
			completed = true
			s.reply(TypePairSuccess, f.ReqID, PairResult{DeviceID: dev.ID})
		case wa.PairEventTimeout:
			terminal = true
			s.cleanupFailedPairing(ctx, tenant, dev.ID)
			s.reply(TypePairTimeout, f.ReqID, PairResult{DeviceID: dev.ID})
		case wa.PairEventError:
			terminal = true
			s.cleanupFailedPairing(ctx, tenant, dev.ID)
			s.replyError(f.ReqID, ErrCodeInternal, evt.Err.Error())
		}
	}
	if !completed && !terminal {
		s.reply(TypePairTimeout, f.ReqID, PairResult{DeviceID: dev.ID})
	}
}

// cleanupFailedPairing removes the device row for an attempt that never
// completed. Leaving it would accumulate rows in status "new" that no operator
// can account for.
func (s *session) cleanupFailedPairing(ctx context.Context, tenant, deviceID string) {
	if err := s.srv.cfg.Devices.DeleteUnpaired(context.WithoutCancel(ctx), tenant, deviceID); err != nil &&
		!errors.Is(err, store.ErrNotFound) {
		s.log.Warn("could not clean up a failed pairing", "device", deviceID, "error", err)
	}
}

func (s *session) handlePairCancel(f Frame) {
	var ref DeviceRef
	if err := json.Unmarshal(f.Payload, &ref); err != nil {
		s.replyError(f.ReqID, ErrCodeBadRequest, err.Error())
		return
	}
	s.pairMu.Lock()
	pair, ok := s.pairings[ref.DeviceID]
	s.pairMu.Unlock()
	if !ok {
		s.replyError(f.ReqID, ErrCodeNotFound, "no pairing in progress for that device")
		return
	}
	pair.Cancel()
}

func (s *session) handleDevicesList(ctx context.Context, f Frame) {
	tenant := s.tenantID()
	allowed, err := s.actionDevices(ctx, store.ActionView)
	if err != nil {
		s.replyError(f.ReqID, ErrCodeInternal, "could not check device access")
		return
	}
	rows, err := s.srv.cfg.Devices.List(ctx, tenant)
	if err != nil {
		s.log.Error("listing devices failed", "error", err)
		s.replyError(f.ReqID, ErrCodeInternal, "could not list devices")
		return
	}
	out := make([]DeviceInfo, 0, len(rows))
	for _, d := range rows {
		if allowed != nil {
			if _, ok := allowed[uuid.MustParse(d.ID)]; !ok {
				continue
			}
		}
		out = append(out, s.toDeviceInfo(ctx, d))
	}
	reply := Devices{Devices: out}
	if s.actor().isToken() {
		s.replyRead(ctx, TypeDevices, f.ReqID, reply)
		return
	}
	if who := s.actor(); who.person {
		notices, err := s.srv.cfg.Devices.Notices(ctx, uuid.MustParse(tenant), who.userID)
		if err != nil {
			// The list still answers; the notices come with the next one.
			s.log.Warn("reading notices failed", "error", err)
		}
		reply.Notices = wireNotices(notices)
		if len(reply.Notices) == 0 {
			reply.Notices = nil
		}
	}
	s.reply(TypeDevices, f.ReqID, reply)
}

// handleUsersList reports the accounts a device key can be granted to.
//
// Public keys only. It is what a pairing client needs in order to seal a grant
// per account, and it is the whole reason the server holds a public key at all.
func (s *session) handleUsersList(ctx context.Context, f Frame) {
	// Who has an account here is tenant configuration, and the reason to ask
	// is to seal a grant, which is an operator's act.
	if _, ok := s.requireOperator(f.ReqID); !ok {
		return
	}
	if s.srv.cfg.Accounts == nil {
		s.replyError(f.ReqID, ErrCodeInternal, "accounts are not configured on this server")
		return
	}
	tenant, err := uuid.Parse(s.tenantID())
	if err != nil {
		s.replyError(f.ReqID, ErrCodeInternal, "bad tenant")
		return
	}
	rows, err := s.srv.cfg.Accounts.List(ctx, tenant)
	if err != nil {
		s.log.Error("listing accounts failed", "error", err)
		s.replyError(f.ReqID, ErrCodeInternal, "could not list accounts")
		return
	}
	out := make([]UserSummary, 0, len(rows))
	for _, u := range rows {
		out = append(out, UserSummary{
			ID: u.ID.String(), Email: store.ServiceName(u), Role: u.Role, PublicKey: u.PublicKey,
		})
	}
	s.reply(TypeUsers, f.ReqID, Users{Users: out})
}

func (s *session) handleDeviceStop(ctx context.Context, f Frame) {
	var ref DeviceRef
	if err := json.Unmarshal(f.Payload, &ref); err != nil {
		s.replyError(f.ReqID, ErrCodeBadRequest, err.Error())
		return
	}
	// Stopping a device stops the archive for every reader of it. A key
	// that was issued to read or to send does not get to do that.
	_, resolved, ok := s.resolveDevice(ctx, f, ref.DeviceID)
	if !ok {
		return
	}
	ref.DeviceID = resolved.String()
	tenant := s.tenantID()
	// Confirm ownership before acting. Row-level security answers a
	// cross-tenant lookup with "not found", so this both authorises and
	// validates in one step.
	if _, err := s.srv.cfg.Devices.Get(ctx, tenant, ref.DeviceID); err != nil {
		s.replyError(f.ReqID, ErrCodeNotFound, "no such device")
		return
	}
	// A person's or a key's stop tells the number's readers (decision 0039),
	// in the same transaction as the pause. No platform call runs inside it
	// (the plan's D13): a person's stop asks the freshness hook before it,
	// never inside (README 7.1, "turning off a team item's sync"); a key's
	// stop is the workspace's own act, never gated.
	who := s.actor()
	by := store.PauseActor{User: who.userID}
	switch {
	case who.isToken():
		// Its record's creator's act (F3); membership freshness never
		// gates a token (F14).
		by = store.PauseActor{Token: who.token.ID}
	case !who.person:
		by = store.PauseActor{Key: who.keyID}
	case !s.fresh(ctx, f.ReqID, TypeDeviceStop, person(who, membership.IfStale)):
		return
	}
	paused, err := s.srv.cfg.Devices.Pause(ctx, uuid.MustParse(tenant), resolved, by)
	if errors.Is(err, store.ErrNotFound) {
		s.replyError(f.ReqID, ErrCodeNotFound, "no such device")
		return
	}
	if err != nil {
		s.log.Error("pausing a device failed", "device", ref.DeviceID, "error", err)
		s.replyError(f.ReqID, ErrCodeInternal, "could not pause the device")
		return
	}
	if paused.Changed {
		actorID := who.userID.String()
		switch {
		case who.isToken():
			actorID = who.token.ID.String()
		case !who.person:
			actorID = who.keyID.String()
		}
		s.log.Info("sync paused", "device", ref.DeviceID, "actor_kind", paused.ActorKind, "actor", actorID,
			"readers_told", len(paused.Notices), "event", paused.Recorded)
	}
	s.srv.cancelDevicePairing(tenant, ref.DeviceID)
	if s.srv.cfg.Registry != nil {
		s.srv.cfg.Registry.Stop(ctx, ref.DeviceID)
	}
	statusCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	// A logged-out or banned number keeps its status: it stays one to link
	// again, and its snapshot keeps saying why.
	status, reason, err := s.srv.cfg.Devices.MarkPausedOffline(statusCtx, tenant, ref.DeviceID)
	if err != nil {
		// The durable pause already succeeded and supervision has stopped.
		s.log.Warn("device paused but display status could not be updated", "device", ref.DeviceID, "error", err)
		status, reason = wa.StatusOffline, "paused by request"
	}
	s.srv.BroadcastDeviceStatus(tenant, ref.DeviceID, string(status), reason)
	full := func(ctx context.Context) {
		s.replyRead(ctx, TypeDeviceStatus, f.ReqID, DeviceStatus{
			DeviceID: ref.DeviceID, Status: string(status), Reason: reason,
		})
	}
	if who.isToken() {
		// Without Read, the status and its reason (logged out, banned) are
		// not the token's to know.
		paused := true
		s.replyTokenAct(ctx, TypeDeviceStatus, f.ReqID, resolved, TokenAct{Paused: &paused}, full)
	} else {
		full(ctx)
	}
	s.srv.pushNotices(tenant, paused.Notices)
}

// recordReceipt funnels receipt decisions into the metrics counter. In passive
// mode the suppressed series should be the only one moving.
func (s *session) recordReceipt(kind, decision string) {
	if s.srv.cfg.Metrics != nil {
		s.srv.cfg.Metrics.ReceiptDecisions.WithLabelValues(kind, decision).Inc()
	}
}

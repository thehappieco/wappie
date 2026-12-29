package wsapi

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/membership"
	"whatserver2/internal/store"
	"whatserver2/internal/wa"
)

func (s *session) handleDeviceRename(ctx context.Context, f Frame) {
	var req DeviceRename
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		s.replyError(f.ReqID, ErrCodeBadRequest, "invalid device name")
		return
	}
	_, resolved, ok := s.resolveDevice(ctx, f, req.DeviceID)
	if !ok {
		return
	}
	req.DeviceID = resolved.String()
	req.Label = strings.TrimSpace(req.Label)
	if req.Label == "" || len([]rune(req.Label)) > 100 {
		s.replyError(f.ReqID, ErrCodeBadRequest, "device name must contain 1 to 100 characters")
		return
	}
	if err := s.srv.cfg.Devices.Rename(ctx, s.tenantID(), req.DeviceID, req.Label); err != nil {
		s.replyError(f.ReqID, ErrCodeInternal, "could not rename the device")
		return
	}
	if s.actor().isToken() {
		// device.info needs Read: a Manage-only token's rename answers with
		// what it changed (F9).
		s.replyTokenAct(ctx, TypeDeviceDetail, f.ReqID, resolved, TokenAct{Label: &req.Label}, func(ctx context.Context) {
			s.deviceDetail(ctx, f, resolved)
		})
		return
	}
	s.handleDeviceInfo(ctx, f)
}

func (s *session) handleDeviceStart(ctx context.Context, f Frame) {
	var ref DeviceRef
	if err := json.Unmarshal(f.Payload, &ref); err != nil {
		s.replyError(f.ReqID, ErrCodeBadRequest, "invalid device")
		return
	}
	_, resolved, ok := s.resolveDevice(ctx, f, ref.DeviceID)
	if !ok {
		return
	}
	ref.DeviceID = resolved.String()
	tenant := s.tenantID()
	// refuse answers a start that failed. A token without Read on the
	// number gets one answer for every failure: whether the number is
	// linked, whether its session is gone and why a resume failed are the
	// number's, which it cannot read, as device.stop hides its status.
	refuse := func(code, message string) {
		if s.actor().isToken() && !s.tokenReadsNow(ctx, resolved) {
			code, message = ErrCodeConflict, tokenStartRefused
		}
		s.replyError(f.ReqID, code, message)
	}
	dev, err := s.srv.cfg.Devices.Get(ctx, tenant, ref.DeviceID)
	if err != nil {
		refuse(ErrCodeNotFound, "no such device")
		return
	}
	// Lifting a pause is resuming, by role (store.ActionPause). resolveDevice
	// let a number that was not paused through as "sync now", under a
	// person's Read or a key's Manage; a stop may have landed since, so this
	// read, the one the pause is lifted on, decides.
	if dev.Paused && !s.authorizeDevice(ctx, f, resolved, store.ActionPause) {
		return
	}
	if !dev.Identity.Known() {
		refuse(ErrCodeConflict, "this number must be linked first")
		return
	}
	if s.srv.cfg.Registry == nil {
		refuse(ErrCodeInternal, "WhatsApp connection is unavailable")
		return
	}
	if dev.Status == wa.StatusLoggedOut || dev.Status == wa.StatusBanned {
		refuse(ErrCodeConflict, "the WhatsApp session is no longer available")
		return
	}
	// A person's resume asks the freshness hook (freshness.go); an API key's
	// and a sync now never do. The hook may wait on the platform for seconds,
	// so the number is read again after it: one gone is not found, and one
	// resumed meanwhile goes on as a sync now.
	if who := s.actor(); dev.Paused && who.person {
		if !s.fresh(ctx, f.ReqID, TypeDeviceStart, person(who, membership.IfStale)) {
			return
		}
		if dev, err = s.srv.cfg.Devices.Get(ctx, tenant, ref.DeviceID); err != nil {
			s.replyError(f.ReqID, ErrCodeNotFound, "no such device")
			return
		}
	}
	// A sync now (a number that was not paused) lifts nothing: a stop that
	// lands meanwhile stays, and the check after the start below stops the
	// connection it paused.
	if dev.Paused {
		if err = s.srv.cfg.Devices.SetPaused(ctx, tenant, ref.DeviceID, false); errors.Is(err, store.ErrNoReader) {
			refuse(ErrCodeConflict, "nobody holds this number's key, so it cannot be resumed; give a person access first")
			return
		} else if errors.Is(err, store.ErrCapacity) {
			refuse(ErrCodeCapacityReached, "the plan has no free place for this number to sync; delete another number or change the plan")
			return
		} else if err != nil {
			refuse(ErrCodeInternal, "could not resume the device")
			return
		}
	}
	_, err = s.srv.cfg.Registry.StartExisting(ctx, tenant, dev.ID, wa.ReceiptPolicy{Mode: dev.ReceiptMode, Recorder: s.recordReceipt}, dev.Identity.PN, dev.Identity.LID)
	if err != nil && !errors.Is(err, wa.ErrAlreadyRunning) {
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		// The pause it took away comes back with its cause: a move's
		// stays a move's, never a person's. A sync now took none, and
		// leaves the number unpaused: a reader never pauses.
		if dev.Paused {
			if pauseErr := s.srv.cfg.Devices.RestorePause(restoreCtx, tenant, dev.ID, dev.PauseCause); pauseErr != nil {
				s.log.Error("could not preserve pause after failed resume", "device", dev.ID, "error", pauseErr)
			}
		}
		if errors.Is(err, wa.ErrNoSession) {
			if statusErr := s.srv.cfg.Devices.SetStatus(restoreCtx, tenant, dev.ID, wa.StatusLoggedOut, "session missing"); statusErr != nil {
				s.log.Error("could not record missing WhatsApp session", "device", dev.ID, "error", statusErr)
			}
		}
		refuse(ErrCodeConflict, "could not resume this connection: "+err.Error())
		return
	}
	// Report the persisted state; connection may still be completing.
	current, err := s.srv.cfg.Devices.Get(ctx, tenant, dev.ID)
	if err != nil || current.Paused {
		s.srv.cfg.Registry.Stop(context.WithoutCancel(ctx), dev.ID)
		refuse(ErrCodeConflict, "this connection was paused or removed while resuming")
		return
	}
	// The readers' pause notices stay until each one sees them, now in the
	// past tense: a resume deletes none. A stop that came after the check
	// above keeps them open: the store marks nothing on a paused number.
	resumedCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.srv.cfg.Devices.MarkResumed(resumedCtx, uuid.MustParse(tenant), resolved); err != nil {
		s.log.Warn("could not mark the pause notices resumed", "device", dev.ID, "error", err)
	}
	if s.actor().isToken() {
		paused := false
		s.replyTokenAct(ctx, TypeDeviceStatus, f.ReqID, resolved, TokenAct{Paused: &paused}, func(ctx context.Context) {
			s.replyRead(ctx, TypeDeviceStatus, f.ReqID, DeviceStatus{DeviceID: dev.ID, Status: string(current.Status)})
		})
		return
	}
	s.reply(TypeDeviceStatus, f.ReqID, DeviceStatus{DeviceID: dev.ID, Status: string(current.Status)})
}

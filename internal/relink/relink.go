// Package relink links a logged-out number again into the number Wappie
// already holds (decision 0057, spec 14.13): a new QR, the same row, key,
// epoch, grants, readers and receipt mode, kept only when the account that
// scans is the number's own.
//
// One path for Wappie's own sheet now and for the console's command later.
// Each caller makes its own checks of who asks; this package makes the
// checks of the number, starts the pairing and names its end with a code of
// the contract's 14.9, so the console's runner maps them one to one.
package relink

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"go.mau.fi/whatsmeow/types"

	"whatserver2/internal/store"
	"whatserver2/internal/wa"
)

// The codes of a relink's refusals, as the contract's 14.9 names them.
const (
	CodeOtherAccount  = "other_account"
	CodeLinkTimeout   = "link_timeout"
	CodeConnectFailed = "connect_failed"
	CodeNumberHeld    = "number_held"
	CodeReadOnly      = "read_only"
	CodeNoReader      = "no_reader"
	// CodeCapacityReached is a recovered number that waits for a place in
	// the plan, with none for it. Every other logged-out number keeps the
	// place it has: a relink never asks for a new one.
	CodeCapacityReached = "capacity_reached"
	CodeStoragePaused   = "storage_paused"
	CodeItemBusy        = "item_busy"
	CodeWorkspaceBusy   = "workspace_busy"
	CodeStateChanged    = "state_changed"
)

// Refusal is a relink's end other than linked: a code, a fixed English
// message that names no account, and for item_busy and workspace_busy the
// time to wait.
type Refusal struct {
	Code       string
	Message    string
	RetryAfter time.Duration
	// Stage and Half are for the log: where it was decided (entry, start,
	// scan, attach or end), and for a scan which half of the account
	// differed.
	Stage, Half string
}

func (r *Refusal) Error() string { return "relink: " + r.Code + ": " + r.Message }

var messages = map[string]string{
	CodeOtherAccount:    "the QR code was scanned by another WhatsApp account, or by this account under another phone number; nothing was stored",
	CodeLinkTimeout:     "the QR code was not scanned in time",
	CodeConnectFailed:   "the link did not start or did not finish",
	CodeNumberHeld:      "this WhatsApp account is already linked here as another number",
	CodeReadOnly:        "Wappie does not hold this number's full WhatsApp identity to compare the scan with",
	CodeNoReader:        "nobody holds this number's key",
	CodeCapacityReached: "there is no free place for this number to sync",
	CodeStoragePaused:   "the workspace's storage is paused",
	CodeItemBusy:        "this number is being linked already",
	CodeWorkspaceBusy:   "a number is being moved out of this workspace",
	CodeStateChanged:    "this number is no longer one to link again, or it changed meanwhile",
}

func refuse(code, stage string) *Refusal {
	return &Refusal{Code: code, Message: messages[code], Stage: stage}
}

// busyElsewhere is item_busy's wait when the number's lock is held
// somewhere this process cannot date: WhatsApp's whole window.
const busyElsewhere = wa.PairWindow

func busy(wait time.Duration, stage string) *Refusal {
	r := refuse(CodeItemBusy, stage)
	r.RetryAfter = max(time.Second, wait)
	return r
}

// MoveBusy is the entry's workspace_busy, for a caller that judges a
// running move before its own gates (the socket's storage gate).
func MoveBusy() *Refusal { return moveBusy("entry") }

// moveBusy is workspace_busy: a move out of the number's workspace runs
// (store.ErrRelinkWorkspaceBusy), a retry after store.MoveBusyRetry.
func moveBusy(stage string) *Refusal {
	r := refuse(CodeWorkspaceBusy, stage)
	r.RetryAfter = store.MoveBusyRetry
	return r
}

// Pairer is what a relink needs of the registry: *wa.Registry through
// FromRegistry, a fake in a test.
type Pairer interface {
	PairingSince(deviceID string) (time.Time, bool)
	Holds(deviceID string) bool
	ReleaseStale(ctx context.Context, deviceID string) bool
	StartPairing(ctx context.Context, tenantID, deviceID string, policy wa.ReceiptPolicy, opts wa.PairOptions) (Pairing, error)
}

// Pairing is a pairing in progress.
type Pairing interface {
	Events() <-chan wa.PairEvent
	Cancel()
}

// FromRegistry is the registry as a Pairer.
func FromRegistry(r *wa.Registry) Pairer { return registryPairer{r} }

type registryPairer struct{ *wa.Registry }

func (p registryPairer) StartPairing(ctx context.Context, tenantID, deviceID string, policy wa.ReceiptPolicy, opts wa.PairOptions) (Pairing, error) {
	s, err := p.Registry.StartPairing(ctx, tenantID, deviceID, policy, opts)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// PhoneBook is whatsmeow's shared map of LIDs and phone numbers, which may
// fill a half of the identity a number's row lacks.
type PhoneBook interface {
	PhoneFor(ctx context.Context, lid types.JID) (types.JID, bool)
	LIDFor(ctx context.Context, pn types.JID) (types.JID, bool)
}

// Service links numbers again.
type Service struct {
	Devices *store.Devices
	Pairer  Pairer
	// LIDs fills a missing half of a row's identity. Nil fills nothing.
	LIDs PhoneBook
	// Receipts records the receipt policy's decisions.
	Receipts func(kind, decision string)
	Log      *slog.Logger
	// Relinked is told of each relink attached, in the background: the
	// contract's observe log of a relink new_links would refuse (E0 slice
	// 19). Nil tells nobody.
	Relinked func(ctx context.Context, tenant, device uuid.UUID)
}

// Target is a number that passed the checks before the pairing.
type Target struct {
	Tenant, Device uuid.UUID
	// Expect is the number's account, non-AD: the halves the scan must
	// match.
	Expect wa.Identity
	// FromMap says a half came from whatsmeow's map, not the row.
	FromMap     bool
	Seen        store.RelinkSeen
	Paused      bool
	ReceiptMode wa.ReceiptMode
}

// Actor is who asked, for the log only.
type Actor struct {
	Kind string
	ID   uuid.UUID
}

func (s *Service) log() *slog.Logger {
	if s.Log == nil {
		return slog.Default()
	}
	return s.Log
}

// Check makes the checks of the number before any QR, in the order of spec
// 14.13: item_busy, then workspace_busy, before state_changed, then
// read_only, no_reader, number_held and capacity_reached. A number with no
// live row is store.ErrNotFound, the caller's not_found. A refusal is a
// *Refusal.
func (s *Service) Check(ctx context.Context, tenant, device uuid.UUID) (Target, error) {
	t, r, err := s.judge(ctx, tenant, device, func(id string) bool {
		// A number logged out while this process held it keeps a stopped
		// entry and its lock until something releases them. Any other hold
		// of a logged-out number (a deletion's logout, a start) is busy.
		return s.Pairer.Holds(id) && !s.Pairer.ReleaseStale(ctx, id)
	})
	if err != nil {
		return Target{}, err
	}
	if r != nil {
		s.logRefused(t, Actor{}, r)
		return Target{}, r
	}
	return t, nil
}

// Look is Check's answer to somebody who only asks: the refusal a relink of
// the number would meet now, nil for none. It reads and nothing else: it
// starts nothing, releases no hold and logs no refusal. So a hold of the
// process reads as passing, as in the numbers section's can_relink (Facts),
// and the two agree. A number with no live row is store.ErrNotFound.
func (s *Service) Look(ctx context.Context, tenant, device uuid.UUID) (*Refusal, error) {
	_, r, err := s.judge(ctx, tenant, device, func(string) bool { return false })
	return r, err
}

// LookBack is Look's answer about a deleted number, had it been recovered now
// and logged out: read_only, no_reader, number_held, capacity_reached with
// noPlace, or nil. n is the row's (store.ListDeleted, store.RecoverCheck),
// for a deleted number is hidden from Look. What passes by itself is left
// out: a pairing, a hold and a move that runs.
func (s *Service) LookBack(ctx context.Context, tenant, device uuid.UUID, n store.RelinkFacts, noPlace bool) (*Refusal, error) {
	f := Facts{Status: wa.StatusLoggedOut, Epoch: n.Epoch, KeyHeld: n.KeyHeld}
	f.PN, f.LID, _ = FillIdentity(ctx, s.LIDs, n.Identity.PN, n.Identity.LID)
	if r := Judge(f); r != nil {
		return r, nil
	}
	var err error
	if f.HeldElsewhere, err = s.Devices.HeldElsewhere(ctx, tenant, device, wa.Identity{PN: f.PN, LID: f.LID}); err != nil {
		return nil, err
	}
	f.NoPlace = noPlace
	return Judge(f), nil
}

// judge is Judge's answer on a number, its facts read in the table's order.
// A read that a check before it refuses is never made, held's among them:
// it is asked only of a logged-out number nothing pairs, in a workspace no
// move holds. A fact not read yet is the passing one, so a refusal at a
// stage is the whole table's.
func (s *Service) judge(ctx context.Context, tenant, device uuid.UUID, held func(id string) bool) (Target, *Refusal, error) {
	row, err := s.Devices.RelinkRow(ctx, tenant, device)
	if err != nil {
		return Target{}, nil, err
	}
	id := device.String()
	t := Target{Tenant: tenant, Device: device, Seen: store.RelinkSeen{PauseSeq: row.PauseSeq},
		Paused: row.Paused, ReceiptMode: row.ReceiptMode}
	f := Facts{Status: row.Status, MoveRunning: row.MoveRunning, Epoch: row.Epoch, KeyHeld: true}
	f.PairingSince, f.Pairing = s.Pairer.PairingSince(id)
	if r := judgeEntry(f); r != nil {
		return t, r, nil
	}
	f.Held = held(id)
	f.PN, f.LID, t.FromMap = FillIdentity(ctx, s.LIDs, row.Identity.PN, row.Identity.LID)
	if r := Judge(f); r != nil {
		return t, r, nil
	}
	t.Expect = wa.Identity{PN: f.PN, LID: f.LID}
	if f.KeyHeld, err = s.Devices.KeyHeld(ctx, tenant, device); err != nil {
		return Target{}, nil, err
	}
	if r := Judge(f); r != nil {
		return t, r, nil
	}
	if f.HeldElsewhere, err = s.Devices.HeldElsewhere(ctx, tenant, device, t.Expect); err != nil {
		return Target{}, nil, err
	}
	f.NoPlace = row.NoPlace
	return t, Judge(f), nil
}

// Session is a relink in progress.
type Session struct {
	svc    *Service
	target Target
	actor  Actor
	pair   Pairing
	events chan wa.PairEvent
	// cause is set before a cancel this package makes, to name the end.
	cause  chan error
	result error
	// release lets go of the relink's hold (store.Devices.HoldRelink).
	release func()
}

// Events yields the pairing's QR events until it ends, then closes. They
// carry a link code: never log one.
func (s *Session) Events() <-chan wa.PairEvent { return s.events }

// Cancel ends the pairing. A cancel that finds the number changed is
// state_changed; else connect_failed.
func (s *Session) Cancel() { s.pair.Cancel() }

// Result is nil once the number names the new link, else a *Refusal. Only
// valid after Events closed.
func (s *Session) Result() error { return s.result }

// AttachFunc writes the new link into the number, once WhatsApp confirmed
// the link of its own account: a compare-and-set on what the relink saw
// at its start (store.Devices.AttachRelink). The console's command writes
// its final result in the same transaction (store.Contract's
// AttachRelinkCommand).
type AttachFunc func(ctx context.Context, linked wa.Identity) (store.Attached, error)

// Start starts the pairing of a number Check passed, attaching the new
// link with attach (nil: Devices.AttachRelink). Its error is a *Refusal;
// the end comes through Session.Result.
func (s *Service) Start(ctx context.Context, t Target, who Actor, attach AttachFunc) (*Session, error) {
	// Before the closures below, which read t: a person removed or demoted
	// while it pairs never attaches the link.
	if who.Kind == "person" {
		t.Seen.Actor = who.ID
	}
	if attach == nil {
		attach = func(ctx context.Context, linked wa.Identity) (store.Attached, error) {
			return s.Devices.AttachRelink(ctx, t.Tenant, t.Device, t.Seen, linked)
		}
	}
	s.log().Info("relink started", "device", t.Device, "tenant", t.Tenant, "actor_kind", who.Kind, "actor", who.ID,
		"paused", t.Paused, "identity_from_map", t.FromMap)
	rl := &wa.Relink{
		Expect: t.Expect,
		Recheck: func(ctx context.Context) error {
			return s.Devices.RelinkRecheck(ctx, t.Tenant, t.Device, t.Seen, t.Expect)
		},
		Attach: func(ctx context.Context, linked wa.Identity) error {
			a, err := attach(ctx, linked)
			if err == nil {
				s.log().Info("relink attached", "device", t.Device, "tenant", t.Tenant, "actor", who.ID,
					"resumed_pause", a.ResumedPause, "old_session_left", a.OldSessionLeft)
				if s.Relinked != nil {
					// Observe only, in the background: never in the
					// relink's way.
					go s.Relinked(context.WithoutCancel(ctx), t.Tenant, t.Device)
				}
			}
			return err
		},
		Discarded: func(ctx context.Context, jid types.JID) {
			if err := s.Devices.ForgetDiscardedSession(ctx, t.Tenant, jid.String()); err != nil {
				s.log().Warn("relink could not forget a refused link's tokens", "device", t.Device, "error", err)
			}
		},
	}
	// The relink's hold, for the life of the pairing: a move of the
	// number, in any process, sees it and is refused item_busy before its
	// pause (store.Devices.RelinkLook). Taken before the start's look at
	// the move hold.
	release, ok, err := s.Devices.HoldRelink(ctx, t.Device)
	if err != nil || !ok {
		r := busy(busyElsewhere, "start")
		if err != nil {
			r = refuse(CodeConnectFailed, "start")
			s.log().Warn("relink could not start", "device", t.Device, "error", err)
		}
		s.logRefused(t, who, r)
		return nil, r
	}
	pair, err := s.Pairer.StartPairing(ctx, t.Tenant.String(), t.Device.String(),
		wa.ReceiptPolicy{Mode: t.ReceiptMode, Recorder: s.Receipts}, wa.PairOptions{Method: wa.PairByQR, Relink: rl})
	if err != nil {
		release()
		var r *Refusal
		switch {
		case errors.Is(err, wa.ErrAlreadyRunning):
			r = busy(busyElsewhere, "start")
		case errors.Is(err, store.ErrStoragePaused):
			r = refuse(CodeStoragePaused, "start")
		default:
			r = refuse(CodeConnectFailed, "start")
			s.log().Warn("relink could not start", "device", t.Device, "error", err)
		}
		s.logRefused(t, who, r)
		return nil, r
	}
	sess := &Session{svc: s, target: t, actor: who, pair: pair, events: make(chan wa.PairEvent, 8), cause: make(chan error, 1),
		release: release}
	// The check above ran before the holds: read once more now that the
	// relink holds the number and its pairing the device lock, as a new
	// number's pairing does, any move of the workspace included
	// (RelinkStartCheck: a move that started meanwhile either saw the
	// relink's hold or is seen here).
	if err := s.Devices.RelinkStartCheck(ctx, t.Tenant, t.Device, t.Seen, t.Expect); err != nil {
		sess.cause <- err
		pair.Cancel()
	}
	go sess.run(context.WithoutCancel(ctx))
	return sess, nil
}

func (s *Session) run(ctx context.Context) {
	defer close(s.events)
	// Let go of the relink's hold once its end is named, before Events
	// closes.
	defer s.release()
	var end error
	for e := range s.pair.Events() {
		switch e.Kind {
		case wa.PairEventQR:
			select {
			case s.events <- e:
			default:
				// A reader that does not keep up misses a rotation, never
				// the pairing.
			}
		case wa.PairEventSuccess:
			s.result = nil
			return
		case wa.PairEventError, wa.PairEventTimeout:
			end = e.Err
			if end == nil {
				end = wa.ErrLinkTimeout
			}
		}
	}
	select {
	case cause := <-s.cause:
		end = cause
	default:
	}
	if end == nil {
		end = wa.ErrLinkFailed
	}
	r := s.svc.classify(ctx, s.target, end)
	s.svc.logRefused(s.target, s.actor, r)
	s.result = r
}

// classify names a pairing's end. A window that closed, or a link that
// failed, is first set against the number as it is now: a cancel by a
// pause, a deletion, a move, a storage stop or a place gone (a plan lowered,
// an earlier waiting number) is its cause. A move that
// still runs is workspace_busy (ErrRelinkWorkspaceBusy, DS56), a number
// the move has moved away state_changed.
func (s *Service) classify(ctx context.Context, t Target, err error) *Refusal {
	var other *wa.OtherAccount
	switch {
	case errors.As(err, &other):
		r := refuse(CodeOtherAccount, "scan")
		r.Half = other.Half
		return r
	case errors.Is(err, wa.ErrOtherAccount):
		return refuse(CodeOtherAccount, "scan")
	case errors.Is(err, store.ErrRelinkNumberHeld):
		return refuse(CodeNumberHeld, "attach")
	case errors.Is(err, store.ErrRelinkWorkspaceBusy):
		return moveBusy("attach")
	case errors.Is(err, store.ErrRelinkStateChanged):
		return refuse(CodeStateChanged, "attach")
	case errors.Is(err, store.ErrStoragePaused):
		return refuse(CodeStoragePaused, "attach")
	case errors.Is(err, store.ErrCapacity):
		return refuse(CodeCapacityReached, "attach")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	switch now := s.Devices.RelinkState(ctx, t.Tenant, t.Device, t.Seen); {
	case errors.Is(now, store.ErrRelinkWorkspaceBusy):
		// A move's pause met the pairing while the move runs (a move
		// another process started as this pairing began): a retry,
		// workspace_busy, as at the entry (DS56), never state_changed.
		return moveBusy("end")
	case errors.Is(now, store.ErrRelinkStateChanged):
		return refuse(CodeStateChanged, "end")
	case errors.Is(now, store.ErrStoragePaused):
		return refuse(CodeStoragePaused, "end")
	case errors.Is(now, store.ErrCapacity):
		return refuse(CodeCapacityReached, "end")
	}
	if errors.Is(err, wa.ErrLinkTimeout) {
		return refuse(CodeLinkTimeout, "end")
	}
	s.log().Info("relink did not finish", "device", t.Device, "error", err)
	return refuse(CodeConnectFailed, "end")
}

func (s *Service) logRefused(t Target, who Actor, r *Refusal) {
	args := []any{"device", t.Device, "tenant", t.Tenant, "code", r.Code, "stage", r.Stage}
	if who.ID != uuid.Nil {
		args = append(args, "actor", who.ID)
	}
	if r.Half != "" {
		args = append(args, "half", r.Half)
	}
	s.log().Info("relink refused", args...)
}

// String is a refusal's code, for a log line.
func (r *Refusal) String() string { return fmt.Sprintf("%s (%s)", r.Code, r.Stage) }

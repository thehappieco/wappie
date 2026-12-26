package store

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

// What the closing of an account is made of, for everything that takes part
// in it: the gate (closing_gate.go), the apply (contract_apply_closing.go),
// and the steps, commands and mails that go on from there.

// ClosingHoldDate is the purge_after of a number an account's closing
// deleted, until an operator approves the closing: no purge ever finds it
// due, one of an older release or over a restored copy included. It is never
// shown (purgeShownSQL).
var ClosingHoldDate = time.Date(2999, 1, 1, 0, 0, 0, 0, time.UTC)

// closingHoldSQL is ClosingHoldDate in SQL.
const closingHoldSQL = `timestamptz '2999-01-01 00:00:00+00'`

var (
	// ErrClosingWaits keeps a deleted number whose account is closing and
	// not approved, or whose platform no longer says closed.
	ErrClosingWaits = errors.New("store: this number waits for the closing of its account")
	// ErrLogoutWaits keeps a closing's number whose WhatsApp session is not
	// logged out yet, with attempts left.
	ErrLogoutWaits = errors.New("store: this number waits for its WhatsApp logout")

	// ErrClosingUnconfirmed: the platform gave no fresh answer about the
	// account.
	ErrClosingUnconfirmed = errors.New("store: no fresh answer from the platform confirms this closing")
	// ErrClosingContradicted: its last answer is not that the account is
	// closed.
	ErrClosingContradicted = errors.New("store: the platform now answers something else than this closing")
	// ErrClosingUnsettled: the generation is not confirmed, or its dry run
	// was not read.
	ErrClosingUnsettled = errors.New("store: the platform's generation is not confirmed, or its dry run was not read")
	// ErrClosingMismatch is a closing whose record names another person or
	// another personal workspace than the account has.
	ErrClosingMismatch = errors.New("store: this closing's record is not of the account's person and workspace")
	// ErrClosingActive is a closing whose person's account is not disabled.
	ErrClosingActive = errors.New("store: this closing's account is active")
	// ErrClosingNumbersLeft refuses a confirmation or an approval while a
	// linked number is not deleted, or a deleted one is not held back.
	ErrClosingNumbersLeft = errors.New("store: a number of this closing is not deleted, or not held back, yet")
	// ErrClosingNotRecorded is an act on a closing whose document is stored
	// and that no apply recorded yet.
	ErrClosingNotRecorded = errors.New("store: the platform says closed, and no closing is recorded yet")
	// ErrClosingNotConfirmed is an approval of a closing not confirmed yet.
	ErrClosingNotConfirmed = errors.New("store: this closing is not confirmed yet")
	// ErrClosingCount is an approval that names another count of numbers.
	ErrClosingCount = errors.New("store: this closing has another number of numbers")
	// ErrClosingBilling is live billing in the closing's workspace.
	ErrClosingBilling = errors.New("store: a subscription, checkout or billing event is live in this closing's workspace")
	// ErrClosingOpen refuses what an open closing decides.
	ErrClosingOpen = errors.New("store: this account has an open closing")
	// ErrClosingCancelled is a closing an operator cancelled.
	ErrClosingCancelled = errors.New("store: this closing was cancelled")
	// ErrClosingForgotten is a closing with nothing left to act on.
	ErrClosingForgotten = errors.New("store: this account is already forgotten")
	// ErrClosingPurging refuses a cancel once a number's purge began.
	ErrClosingPurging = errors.New("store: the purge of this closing's numbers began and cannot be undone")
	// ErrClosingLook is a forgetting whose look through every workspace took
	// longer than closingLookBudget. Nothing is held by another: trying
	// again is no use.
	ErrClosingLook = errors.New("store: the look for the person in every workspace took too long")
	// ErrClosingScrubbed refuses a cancel once the person's name and
	// address are gone.
	ErrClosingScrubbed = errors.New("store: this closing's name and address are already gone")
)

// Closing is one row of contract_closings.
type Closing struct {
	Sub uuid.UUID
	// User and Workspace, the personal one, are nil once forgotten;
	// Workspace also for a person who had none.
	User, Workspace *uuid.UUID
	SeenAt          time.Time
	ConfirmedAt     *time.Time
	// PurgeDueAt is when its numbers' purges are due, once approved.
	PurgeDueAt     *time.Time
	ApprovedAt     *time.Time
	ApprovedBy     string
	CanceledAt     *time.Time
	CanceledBy     string
	ForgottenAt    *time.Time
	UnsubscribedAt *time.Time
}

// Open is a closing neither cancelled nor forgotten.
func (c Closing) Open() bool { return c.CanceledAt == nil && c.ForgottenAt == nil }

// ClosingState is where a closing stands, as an operator reads it.
type ClosingState string

const (
	// ClosingNotRecorded: the stored document says closed and no closing is
	// recorded.
	ClosingNotRecorded ClosingState = "not_recorded"
	ClosingSeen        ClosingState = "seen"
	// ClosingWaiting: confirmed, and waiting for an operator's approval.
	ClosingWaiting  ClosingState = "waiting"
	ClosingApproved ClosingState = "approved"
	// ClosingHeld: approved, and all but done, with an open hold of the
	// person elsewhere.
	ClosingHeld      ClosingState = "held"
	ClosingCancelled ClosingState = "cancelled"
	ClosingForgotten ClosingState = "forgotten"
	ClosingDone      ClosingState = "done"
)

// ClosingBlocker is why a closing's person cannot be forgotten yet.
type ClosingBlocker string

const (
	BlockerNotAllowed     ClosingBlocker = "not_allowed"
	BlockerNumbersLeft    ClosingBlocker = "numbers_left"
	BlockerLogoutWaits    ClosingBlocker = "logout_waits"
	BlockerObjectsLeft    ClosingBlocker = "objects_left"
	BlockerFilesLeft      ClosingBlocker = "files_left"
	BlockerEventsLeft     ClosingBlocker = "events_left"
	BlockerAssistantsLeft ClosingBlocker = "assistants_left"
	BlockerBillingLive    ClosingBlocker = "billing_live"
	BlockerMoving         ClosingBlocker = "moving"
	BlockerStillMember    ClosingBlocker = "still_member"
	BlockerTracesLeft     ClosingBlocker = "traces_left"
	BlockerHoldOpen       ClosingBlocker = "hold_open"
	// BlockerRefused: the database refused a statement; the log has its
	// SQLSTATE and constraint.
	BlockerRefused ClosingBlocker = "refused_by_database"
	// BlockerPurgesHeld: WS_DELETED_NUMBER_PURGE=hold, which stops every
	// step that deletes for good; what runs those steps says it.
	BlockerPurgesHeld ClosingBlocker = "purges_held"
	// BlockerLook: the look for the person in every workspace took too long
	// (ErrClosingLook).
	BlockerLook ClosingBlocker = "look_too_long"
)

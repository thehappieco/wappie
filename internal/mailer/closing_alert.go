package mailer

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// The contract closing alert (docs/deployment.md, "Contract closing
// alerts"): an account was closed at the platform, and what an operator has
// to do about it, or to hear. One mail is about one closing, to the
// operator's address alone.
//
// It names the person by their sub, the workspace and any number by their
// ids, UUIDs all, what stops the closing by fixed words, counts, and times in
// UTC: never a name, an address, a phone number or a label. Every value is
// checked here, so nothing else can reach the mail whatever the caller
// passes. It never carries a command that approves.

// The kinds of closing alert.
const (
	ClosingAlertWaits       = "waits"
	ClosingAlertLate        = "late"
	ClosingAlertUnfinished  = "unfinished"
	ClosingAlertUnconfirmed = "unconfirmed"
	ClosingAlertStopped     = "stopped"
	ClosingAlertCancelled   = "cancelled"
	ClosingAlertForgotten   = "forgotten"
	ClosingAlertEnded       = "ended"
)

// ClosingAlert is the closing a closing alert is about.
type ClosingAlert struct {
	// Sub is the person's and Workspace the personal one's, UUIDs;
	// Workspace is "" for none.
	Sub, Workspace string
	// State is where the closing stands, one of closingAlertStates, "" once
	// its row is gone, and Mode the contract's.
	State, Mode string
	// Seen is when it was first seen, and DaysLeft what is left of the 30
	// days from there. The other times are zero until each came.
	Seen, Confirmed, PurgeDue, Approved, Cancelled, Forgotten time.Time
	DaysLeft                                                  int
	// Numbers are the workspace's deleted numbers not purged, Live those not
	// deleted yet, Begun those whose purge began, and Purged those gone.
	Numbers, Live, Begun, Purged int
	// Sooner are the numbers the person had deleted that go before PurgeDue,
	// each on its own date.
	Sooner []ClosingAlertNumber
	// StoredClosed: the platform's stored document still says closed, and
	// Reopened: it says something else.
	StoredClosed, Reopened bool
	// Blockers are keys of ClosingAlertBlockers; BlockersUnknown: they could
	// not be read; FilesUnknown: the bucket could not; NoBucket: there is
	// none.
	Blockers                                []string
	BlockersUnknown, FilesUnknown, NoBucket bool
	// Hold: a hold elsewhere keeps the person's keys.
	Hold bool
	// EndedAs is how it ended, a key of ClosingAlertEnds, for an ended
	// alert, HalfPurged the numbers whose purge had begun, by id, and Held
	// those that did not come back: still deleted, and held back.
	// Scrubbed: only the account is left, or was at the end: its name and
	// address, its numbers and its workspace are gone.
	EndedAs          string
	HalfPurged, Held []string
	Scrubbed         bool
}

// ClosingAlertNumber is a number with a purge date of its own.
type ClosingAlertNumber struct {
	ID    string
	Purge time.Time
}

// ClosingAlertBlockers are what keeps a closing from its end, each with what
// it means.
var ClosingAlertBlockers = map[string]string{
	"not_allowed":         "the approval, its date, enforce, or a fresh answer of the platform is missing.",
	"numbers_left":        "a number is not purged yet. The hourly pass purges them, but not while WS_DELETED_NUMBER_PURGE=hold.",
	"logout_waits":        "a number's purge waits for its WhatsApp logout.",
	"objects_left":        "a file is still recorded as the workspace's.",
	"files_left":          "the bucket holds files under the workspace's prefix that no row names. Nothing deletes them by itself: look at them before deciding.",
	"events_left":         "an event of the workspace is not delivered to the platform yet.",
	"assistants_left":     "an assistant of the person's is not deleted yet.",
	"billing_live":        "a subscription, a checkout or a billing event is live in the workspace. End it at the platform first: no approval passes while it is.",
	"moving":              "a number of the workspace is being moved.",
	"still_member":        "the person is still in another workspace.",
	"traces_left":         "a row elsewhere still names the person.",
	"hold_open":           "a removal of the person is held in another workspace.",
	"refused_by_database": "the database refused to delete the account: the server's log says which statement.",
	"purges_held":         "WS_DELETED_NUMBER_PURGE=hold: nothing is purged, and nobody is forgotten, until it is on again.",
	"look_too_long":       "the look for the person in every workspace took too long: the server's log says so at each try.",
}

// ClosingAlertEnds are how a closing ends, each with what it means.
var ClosingAlertEnds = map[string]string{
	"forgotten": "the account and its personal workspace are deleted, and nothing can bring them back.",
	"cancelled": "an operator cancelled it. The numbers not purged are back, paused, and the account is enabled, unless an operator had disabled it.",
	"answered":  "the platform answered something else: its newer document no longer says closed, so any number it had deleted and that is not purged is back, paused.",
}

// closingAlertHeld are the ends that left numbers held back, in place of
// ClosingAlertEnds.
var closingAlertHeld = map[string]string{
	"cancelled": "an operator cancelled it. The numbers below did not come back: they are still deleted, and held back, so nothing purges them.",
	"answered":  "its record here is gone, and the platform's document does not say closed. The numbers below did not come back: they are still deleted, and held back, so nothing purges them.",
}

var closingAlertStates = map[string]bool{"not_recorded": true, "seen": true, "waiting": true, "approved": true, "held": true,
	"cancelled": true, "forgotten": true, "done": true}

// ClosingAlertHold is what an open hold means for the history it keeps.
const ClosingAlertHold = "An open hold keeps the account's id and keys until an operator ends it. The history of the numbers it holds can be read again only with the person's own key bundle, opened by their password or recovery code, or after the platform goes back to a copy from before the closing, which it keeps for 90 days at most. No other member can be given access to it."

const closingAlertHalf = "A number half purged never comes back whole. To finish it: whatserverd devices purge-deleted -device ID -now."

const closingAlertScrubbed = "The person's name, picture and address were already deleted here, and do not come back: their next sign-in through the platform writes the address again."

const closingAlertFooter = "Times are UTC. This mail names no person, address or phone number. Every closing: whatserverd contract closings. What each step does: docs/contract.md, Closing an account."

// ClosingAlert sends the closing alert of kind for c to one address.
func (s Sender) ClosingAlert(ctx context.Context, to, kind string, c ClosingAlert) error {
	model, err := closingAlertEmail(kind, s.AppURL, c, time.Now())
	if err != nil {
		return err
	}
	return s.send(ctx, to, model)
}

// closingAlertDays says what is left of the 30 days.
func closingAlertDays(n int) string {
	switch n {
	case 0:
		return "the 30 days are over"
	case 1:
		return "1 day left"
	}
	return strconv.Itoa(n) + " days left"
}

// closingAlertEmail builds a closing alert of kind for c at at, laid out as
// a number alert.
func closingAlertEmail(kind, server string, c ClosingAlert, at time.Time) (numberAlert, error) {
	if strings.ContainsAny(server, "\r\n") {
		return numberAlert{}, errors.New("mailer: invalid server URL")
	}
	if err := c.check(kind); err != nil {
		return numberAlert{}, err
	}
	m := numberAlert{Server: server, Footer: closingAlertFooter, Time: utc(at)}
	nothing := "Nothing of it is deleted until an operator approves it. "
	gone := "The numbers, the workspace and the account must be gone 30 days after the closing was first seen."
	unconfirmed := "its numbers are not all deleted, or the platform did not answer again that it is closed."
	if c.Scrubbed {
		nothing = "Everything else of it is deleted: only the account is left, which a hold elsewhere needed, and it needs a new approval to be deleted. "
		gone = "The account must be gone 30 days after the closing was first seen, or once no hold keeps it."
		unconfirmed = "the platform did not answer again that it is closed. Everything else of it is deleted: only the account is left."
	}
	var subject string
	switch kind {
	case ClosingAlertWaits:
		subject = "waits for approval, " + closingAlertDays(c.DaysLeft)
		m.Text = "A person closed their account at the platform, and the platform confirmed it. " + nothing + gone
	case ClosingAlertLate:
		subject = "LATE, " + closingAlertDays(c.DaysLeft)
		m.Text = "A closed account is not approved yet. " + nothing + gone
	case ClosingAlertUnfinished:
		subject = "approved and not finished"
		m.Text = "An approved closing is past its date, and the account is not gone. What stops it is below."
	case ClosingAlertUnconfirmed:
		subject = "not confirmed"
		m.Text = "A closed account is not confirmed: " + unconfirmed + " It cannot be approved until it is."
	case ClosingAlertStopped:
		subject = "stopped, the mode is " + c.Mode
		m.Text = "An account is closed at the platform, and at " + c.Mode + " nothing of its closing goes on. Its 30 days do."
	case ClosingAlertCancelled:
		subject = "cancelled, and the platform still says closed"
		m.Text = "An operator cancelled this closing, and the platform's document still says closed. The person cannot sign in through the platform, and their 30 days go on. Either the platform sends the account as active, or the closing is taken up again."
	case ClosingAlertForgotten:
		subject = "forgotten and not unsubscribed"
		m.Text = "The account is deleted here, and the platform still sends us its sub: the subscription's end did not reach it."
	case ClosingAlertEnded:
		subject = "ended"
		m.Text = "A closing ended: " + ClosingAlertEnds[c.EndedAs]
		if held := closingAlertHeld[c.EndedAs]; held != "" && len(c.Held) > 0 {
			m.Text = "A closing ended: " + held
		}
	}
	if c.Reopened && kind != ClosingAlertEnded && kind != ClosingAlertCancelled && kind != ClosingAlertForgotten {
		if kind != ClosingAlertStopped {
			subject = "not ended"
		}
		subject += ", and the platform no longer says closed"
		m.Text = "The platform's document of a closed account no longer says closed, and its closing is not ended yet. At enforce the next pass ends it, and the numbers come back, paused; at any other mode nothing does. Until then the account stays disabled."
	}
	m.Subject = "Wappie closing: " + subject
	if kind != ClosingAlertEnded {
		m.Text += " This mail comes again every day until that changes."
	}
	m.Numbers = [][]string{c.lines(kind)}
	m.Advice = c.advice(kind)
	return m, nil
}

// check refuses what no closing alert may carry.
func (c ClosingAlert) check(kind string) error {
	switch kind {
	case ClosingAlertWaits, ClosingAlertLate, ClosingAlertUnfinished, ClosingAlertUnconfirmed, ClosingAlertStopped, ClosingAlertCancelled, ClosingAlertForgotten:
		if c.State == "" {
			return errors.New("mailer: a closing alert says no state")
		}
	case ClosingAlertEnded:
		if ClosingAlertEnds[c.EndedAs] == "" {
			return errors.New("mailer: not a closing alert end")
		}
	default:
		return errors.New("mailer: not a closing alert kind")
	}
	ids := slices.Concat([]string{c.Sub}, c.HalfPurged, c.Held)
	for _, n := range c.Sooner {
		ids = append(ids, n.ID)
	}
	if c.Workspace != "" {
		ids = append(ids, c.Workspace)
	}
	for _, id := range ids {
		if err := uuid.Validate(id); err != nil || len(id) != 36 {
			return errors.New("mailer: a closing alert's id is not a UUID")
		}
	}
	if c.State != "" && !closingAlertStates[c.State] {
		return errors.New("mailer: not a closing alert state")
	}
	if c.Mode != "off" && c.Mode != "observe" && c.Mode != "enforce" {
		return errors.New("mailer: not a mode of the contract")
	}
	for _, b := range c.Blockers {
		if ClosingAlertBlockers[b] == "" {
			return errors.New("mailer: not a closing alert blocker")
		}
	}
	if c.Seen.IsZero() || c.DaysLeft < 0 || c.Numbers < 0 || c.Live < 0 || c.Begun < 0 || c.Purged < 0 {
		return errors.New("mailer: a closing alert says no time, or a count under zero")
	}
	return nil
}

func (c ClosingAlert) lines(kind string) []string {
	lines := []string{"sub: " + c.Sub}
	if c.Workspace != "" {
		lines = append(lines, "workspace: "+c.Workspace)
	}
	if c.State != "" {
		lines = append(lines, "state: "+c.State)
	}
	when := func(what string, t time.Time) {
		if !t.IsZero() {
			lines = append(lines, what+": "+utc(t))
		}
	}
	when("first seen", c.Seen)
	when("confirmed", c.Confirmed)
	when("purges due", c.PurgeDue)
	for _, n := range c.Sooner {
		when("goes sooner, deleted by the person, "+n.ID, n.Purge)
	}
	when("approved", c.Approved)
	when("cancelled", c.Cancelled)
	when("forgotten", c.Forgotten)
	if kind == ClosingAlertEnded {
		lines = append(lines, "ended as: "+c.EndedAs)
		for _, id := range c.HalfPurged {
			lines = append(lines, "half purged: "+id)
		}
		for _, id := range c.Held {
			lines = append(lines, "still deleted, held back: "+id)
		}
		return lines
	}
	if kind == ClosingAlertForgotten {
		return lines
	}
	if !c.Reopened {
		lines = append(lines, "30 days: "+closingAlertDays(c.DaysLeft))
	}
	if kind == ClosingAlertCancelled {
		return lines
	}
	if c.Scrubbed {
		lines = append(lines, "numbers: none is left, and the workspace is gone")
	} else {
		lines = append(lines, "numbers purged: "+strconv.Itoa(c.Purged), "numbers deleted and not purged yet: "+strconv.Itoa(c.Numbers),
			"numbers not deleted yet: "+strconv.Itoa(c.Live), "purges begun: "+strconv.Itoa(c.Begun))
	}
	switch {
	case c.BlockersUnknown:
		lines = append(lines, "blockers: could not be read")
	case len(c.Blockers) > 0:
		lines = append(lines, "blockers: "+strings.Join(c.Blockers, ", "))
	default:
		lines = append(lines, "blockers: none seen from here")
	}
	switch {
	case c.FilesUnknown:
		lines = append(lines, "files: the bucket could not be read")
	case c.NoBucket:
		lines = append(lines, "files: no bucket is configured, and the account is never deleted without a look at it")
	}
	return lines
}

func (c ClosingAlert) advice(kind string) []string {
	var out []string
	show := "To see all of it: whatserverd contract closings show " + c.Sub + "."
	restart := "To take it up again: whatserverd contract closings restart " + c.Sub + " -by NAME."
	switch kind {
	case ClosingAlertEnded:
		if len(c.HalfPurged) > 0 {
			out = append(out, closingAlertHalf)
		}
		if len(c.Held) > 0 {
			out = append(out, "To bring back the numbers held back: whatserverd contract closings cancel "+c.Sub+" -by NAME.")
		}
		if c.EndedAs == "answered" && c.Scrubbed {
			out = append(out, closingAlertScrubbed)
		}
		if c.EndedAs == "cancelled" && c.StoredClosed {
			out = append(out, "The platform still says closed. "+restart)
		}
		return out
	case ClosingAlertForgotten:
		return []string{show}
	case ClosingAlertCancelled:
		return []string{restart, show}
	}
	for _, b := range c.Blockers {
		out = append(out, b+": "+ClosingAlertBlockers[b])
	}
	if kind == ClosingAlertUnfinished && len(c.Blockers) == 0 && !c.BlockersUnknown && !c.FilesUnknown {
		out = append(out, "Nothing seen from here stops it: the server's log has why, in its lines contract closing.")
	}
	if c.Hold {
		out = append(out, ClosingAlertHold, "Their holds: whatserverd contract holds -sub "+c.Sub+".")
	}
	out = append(out, show)
	// A cancel needs a record, and passes no more once the name and address
	// are gone.
	if c.State != "not_recorded" && !c.Scrubbed {
		out = append(out, "To undo it: whatserverd contract closings cancel "+c.Sub+" -by NAME.")
	}
	return out
}

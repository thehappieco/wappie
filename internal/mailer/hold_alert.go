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

// The contract hold alert (docs/deployment.md, "Contract hold alerts"): a
// person's removal is held, their keys kept aside, and an operator has to
// decide; again every day while it is; and once more when it ended. All to
// the operator's address alone.
//
// It names each hold by its id, its workspace's and its person's sub, all
// UUIDs, why it is held by fixed words, counts, and times in UTC: never a
// name, an address, a phone number or a device. Every value is checked here,
// as for the number alert, so nothing else can reach the mail whatever the
// caller passes.

// The three kinds of hold alert.
const (
	HoldAlertOpen     = "open"
	HoldAlertReminder = "reminder"
	HoldAlertClosed   = "closed"
)

// HoldAlert is one held removal in a hold alert.
type HoldAlert struct {
	// ID is the hold's id, Workspace the workspace's and Sub the person's,
	// UUIDs all.
	ID, Workspace, Sub string
	// Reasons are keys of HoldAlertReasons.
	Reasons []string
	// Numbers are how many numbers the hold keeps something of, and Keys how
	// many key envelopes.
	Numbers, Keys int
	// Covered: the hold keeps keys, and another person has every one of
	// them, by their rows.
	Covered bool
	// Told: the platform was told.
	Told bool
	// Opened is when the hold opened; Closed, for a closed alert, when it
	// ended, and ClosedAs how, a key of HoldAlertEnds.
	Opened, Closed time.Time
	ClosedAs       string
}

// HoldAlertReasons are why a removal is held, each with what it means.
var HoldAlertReasons = map[string]string{
	"strands":    "the removal leaves a number with no person able to read it. Its messages still arrive and are archived, and nobody can read them while it is held.",
	"last_owner": "the removal leaves the team with no active owner here.",
	"unsettled":  "the removal comes from a generation of the platform's documents that is not confirmed, or whose dry run no operator read. Look at it before believing it.",
}

// HoldAlertEnds are how a hold ends, each with what it did.
var HoldAlertEnds = map[string]string{
	"released": "an operator deleted the kept keys, for good.",
	"returned": "the person is back in the workspace, with their flags and keys.",
	"gone":     "no key was left to keep.",
}

// HoldRemovedAnyway is what the documents cannot tell of a removal: the mail
// and whatserverd contract holds both say it.
const HoldRemovedAnyway = "An owner may have confirmed this removal on Members. The platform's activity log shows it as member.removed_anyway."

// holdAlertAdvice is what an operator does with an open hold.
var holdAlertAdvice = []string{
	"release deletes the kept keys for good, and nothing undoes it. It needs a new answer of the platform that repeats the removal. A number nobody else can read stays unreadable, and its capture stops. To see what would go, with nothing changed: whatserverd contract holds release HOLD.",
	"lift gives the person back their place, flags and keys, never their sessions, API keys or assistants. At enforce it needs the platform's document to list them again: whatserverd contract holds lift HOLD -by NAME.",
	"\"another person has every key\" is what the rows say and proves nothing: before a release, ask one of them to open an old message of each number.",
	HoldRemovedAnyway,
}

// holdAlertUntold follows when a hold the mail names was not told of.
const holdAlertUntold = "The platform must be told of every hold, an ended one too. Tell it, then record it: whatserverd contract holds told HOLD -by NAME."

// holdAlertFooter ends every hold alert.
const holdAlertFooter = "Times are UTC. This mail names no person, address or phone number. Every hold, with its numbers: whatserverd contract holds -all."

// HoldAlert sends the hold alert of kind for holds to one address.
func (s Sender) HoldAlert(ctx context.Context, to, kind string, holds []HoldAlert) error {
	model, err := holdAlertEmail(kind, s.AppURL, holds, time.Now())
	if err != nil {
		return err
	}
	return s.send(ctx, to, model)
}

// holdAlertEmail builds a hold alert of kind for holds at at, laid out as a
// number alert. Every id must be a UUID, every reason and end one of the
// fixed words, and no hold may be named twice.
func holdAlertEmail(kind, server string, holds []HoldAlert, at time.Time) (numberAlert, error) {
	if len(holds) == 0 {
		return numberAlert{}, errors.New("mailer: a hold alert names no hold")
	}
	if strings.ContainsAny(server, "\r\n") {
		return numberAlert{}, errors.New("mailer: invalid server URL")
	}
	m := numberAlert{Server: server, Footer: holdAlertFooter, Time: utc(at)}
	n := strconv.Itoa(len(holds))
	one := len(holds) == 1
	const held = "Their access ended, and their keys are kept aside: they have no access, and nobody can use the kept keys until an operator ends the hold."
	switch kind {
	case HoldAlertOpen:
		m.Subject, m.Text = "Wappie: "+n+" removals are held", n+" people were removed, each from a workspace, and their keys were not deleted. "+held
		if one {
			m.Subject, m.Text = "Wappie: a removal is held", "A person was removed from a workspace, and their keys were not deleted. "+held
		}
		m.Text += " This mail comes again every day until then."
	case HoldAlertReminder:
		m.Subject, m.Text = "Wappie: "+n+" removals are still held", n+" removals are still held. "+held
		if one {
			m.Subject, m.Text = "Wappie: a removal is still held", "A removal is still held. "+held
		}
	case HoldAlertClosed:
		m.Subject, m.Text = "Wappie: "+n+" held removals ended", n+" removals an alert named are no longer held."
		if one {
			m.Subject, m.Text = "Wappie: a held removal ended", "A removal an alert named is no longer held."
		}
	default:
		return numberAlert{}, errors.New("mailer: not a hold alert kind")
	}
	seen := map[string]bool{}
	named := map[string]bool{}
	untold := false
	for _, h := range holds {
		for _, id := range []string{h.ID, h.Workspace, h.Sub} {
			if err := uuid.Validate(id); err != nil || len(id) != 36 {
				return numberAlert{}, errors.New("mailer: a hold alert's id is not a UUID")
			}
		}
		if seen[h.ID] {
			return numberAlert{}, errors.New("mailer: a hold alert names a hold twice")
		}
		seen[h.ID] = true
		if len(h.Reasons) == 0 || h.Numbers < 0 || h.Keys < 0 || h.Opened.IsZero() {
			return numberAlert{}, errors.New("mailer: a hold alert says no reason, count or time")
		}
		for _, r := range h.Reasons {
			if _, ok := HoldAlertReasons[r]; !ok {
				return numberAlert{}, errors.New("mailer: not a hold alert reason")
			}
		}
		lines := []string{"hold: " + h.ID, "workspace: " + h.Workspace, "sub: " + h.Sub, "held for: " + strings.Join(h.Reasons, ", "),
			"opened: " + utc(h.Opened)}
		if kind == HoldAlertClosed {
			if _, ok := HoldAlertEnds[h.ClosedAs]; !ok || h.Closed.IsZero() {
				return numberAlert{}, errors.New("mailer: not a hold alert end")
			}
			lines = append(lines, "ended: "+utc(h.Closed), "ended as: "+h.ClosedAs)
			named[h.ClosedAs] = true
		} else {
			lines = append(lines, "numbers: "+strconv.Itoa(h.Numbers), "keys kept: "+strconv.Itoa(h.Keys))
			if h.Keys > 0 {
				lines = append(lines, "another person has every key: "+yesNo(h.Covered))
			}
			for _, r := range h.Reasons {
				named[r] = true
			}
		}
		lines = append(lines, "platform told: "+yesNo(h.Told))
		untold = untold || !h.Told
		m.Numbers = append(m.Numbers, lines)
	}
	texts := HoldAlertReasons
	if kind == HoldAlertClosed {
		texts = HoldAlertEnds
	}
	words := make([]string, 0, len(named))
	for w := range named {
		words = append(words, w)
	}
	slices.Sort(words)
	for _, w := range words {
		m.Advice = append(m.Advice, w+": "+texts[w])
	}
	if kind != HoldAlertClosed {
		m.Advice = append(m.Advice, holdAlertAdvice...)
	}
	if untold {
		m.Advice = append(m.Advice, holdAlertUntold)
	}
	return m, nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

package mailer

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"whatserver2/internal/config"
)

const alertNumber = "4d5e6f7a-8b9c-4d4e-bf5a-6b7c8d9e0f1a"

var closingKinds = []string{ClosingAlertWaits, ClosingAlertLate, ClosingAlertUnfinished, ClosingAlertUnconfirmed, ClosingAlertStopped,
	ClosingAlertCancelled, ClosingAlertForgotten, ClosingAlertEnded}

func openClosing() ClosingAlert {
	seen := time.Date(2026, 12, 28, 12, 0, 0, 0, time.FixedZone("x", -3*3600))
	return ClosingAlert{Sub: alertSub, Workspace: alertTenant, State: "waiting", Mode: "enforce", Seen: seen, Confirmed: seen.Add(time.Minute),
		PurgeDue: seen.Add(28 * 24 * time.Hour), DaysLeft: 27, Numbers: 2, Live: 1, StoredClosed: true, Blockers: []string{"billing_live", "hold_open"}, Hold: true}
}

func closingParts(t *testing.T, kind string, c ClosingAlert) (string, string) {
	t.Helper()
	model, err := closingAlertEmail(kind, "https://app.example.test", c, c.Seen)
	if err != nil {
		t.Fatal(err)
	}
	subject, plain, html := readerAlertParts(t, model)
	for _, id := range slices.Concat([]string{c.Sub, c.Workspace}, c.HalfPurged, c.Held) {
		if !strings.Contains(html, id) {
			t.Errorf("%s: no %q in the HTML", kind, id)
		}
	}
	return subject, plain
}

// Each kind has its subject, with the days left where they count.
func TestClosingAlertSubjects(t *testing.T) {
	for _, tc := range []struct {
		kind    string
		days    int
		mode    string
		subject string
	}{
		{ClosingAlertWaits, 27, "enforce", "Wappie closing: waits for approval, 27 days left"},
		{ClosingAlertLate, 9, "enforce", "Wappie closing: LATE, 9 days left"},
		{ClosingAlertLate, 1, "enforce", "Wappie closing: LATE, 1 day left"},
		{ClosingAlertLate, 0, "enforce", "Wappie closing: LATE, the 30 days are over"},
		{ClosingAlertUnfinished, 2, "enforce", "Wappie closing: approved and not finished"},
		{ClosingAlertUnconfirmed, 29, "enforce", "Wappie closing: not confirmed"},
		{ClosingAlertStopped, 29, "observe", "Wappie closing: stopped, the mode is observe"},
		{ClosingAlertStopped, 29, "off", "Wappie closing: stopped, the mode is off"},
		{ClosingAlertCancelled, 20, "enforce", "Wappie closing: cancelled, and the platform still says closed"},
		{ClosingAlertForgotten, 1, "enforce", "Wappie closing: forgotten and not unsubscribed"},
		{ClosingAlertEnded, 5, "enforce", "Wappie closing: ended"},
	} {
		c := openClosing()
		c.DaysLeft, c.Mode, c.EndedAs = tc.days, tc.mode, "answered"
		if got, _ := closingParts(t, tc.kind, c); got != tc.subject {
			t.Errorf("%q, want %q", got, tc.subject)
		}
	}
	for kind, want := range map[string]string{ClosingAlertStopped: "stopped, the mode is observe", ClosingAlertLate: "not ended"} {
		c := openClosing()
		c.Mode, c.StoredClosed, c.Reopened = "observe", false, true
		if got, _ := closingParts(t, kind, c); got != "Wappie closing: "+want+", and the platform no longer says closed" {
			t.Errorf("no longer closed: %q", got)
		}
	}
}

// The body names the closing by ids, fixed words, counts and UTC times, says
// what stops it and what an open hold means for the history, and how to look
// and to cancel. No mail of any kind says how to approve.
func TestClosingAlertBody(t *testing.T) {
	c := openClosing()
	_, plain := closingParts(t, ClosingAlertWaits, c)
	lines := strings.Split(plain, "\n")
	for _, want := range []string{"sub: " + alertSub, "workspace: " + alertTenant, "state: waiting", "first seen: 2026-12-28T15:00:00Z",
		"confirmed: 2026-12-28T15:01:00Z", "purges due: 2027-01-25T15:00:00Z", "30 days: 27 days left", "numbers purged: 0", "numbers deleted and not purged yet: 2", "numbers not deleted yet: 1",
		"purges begun: 0", "blockers: billing_live, hold_open", "billing_live: " + ClosingAlertBlockers["billing_live"],
		"hold_open: " + ClosingAlertBlockers["hold_open"], ClosingAlertHold, "Their holds: whatserverd contract holds -sub " + alertSub + ".",
		"To see all of it: whatserverd contract closings show " + alertSub + ".",
		"To undo it: whatserverd contract closings cancel " + alertSub + " -by NAME."} {
		if !slices.Contains(lines, want) {
			t.Errorf("no line %q in:\n%s", want, plain)
		}
	}
	for _, want := range []string{"own key bundle", "password or recovery code", "90 days at most", "No other member can be given access"} {
		if !strings.Contains(plain, want) {
			t.Errorf("the hold's text does not say %q", want)
		}
	}
	for _, kind := range closingKinds {
		c.EndedAs = "cancelled"
		if _, plain := closingParts(t, kind, c); strings.Contains(plain, "closings approve") || strings.Contains(plain, "-numbers") {
			t.Errorf("%s says how to approve:\n%s", kind, plain)
		}
	}

	for _, tc := range []struct {
		kind       string
		change     func(*ClosingAlert)
		says, hush []string
	}{
		{ClosingAlertWaits, func(c *ClosingAlert) { c.Blockers, c.Hold = nil, false }, []string{"blockers: none seen from here"}, []string{ClosingAlertHold, "holds -sub"}},
		{ClosingAlertWaits, func(c *ClosingAlert) { c.Blockers, c.BlockersUnknown, c.FilesUnknown = nil, true, true },
			[]string{"blockers: could not be read", "files: the bucket could not be read"}, []string{"none seen"}},
		{ClosingAlertStopped, func(c *ClosingAlert) { c.State, c.Mode = "not_recorded", "observe" }, []string{"closings show"}, []string{"closings cancel"}},
		{ClosingAlertUnfinished, func(c *ClosingAlert) { c.State, c.Scrubbed = "held", true }, []string{"closings show", ClosingAlertHold, "the workspace is gone"}, []string{"closings cancel", "purges begun"}},
		// An emptied account that lost its approval, whatever its state.
		{ClosingAlertWaits, func(c *ClosingAlert) { c.Scrubbed = true }, []string{"only the account is left", "needs a new approval"}, []string{"closings cancel", "Nothing of it is deleted"}},
		{ClosingAlertUnconfirmed, func(c *ClosingAlert) { c.State, c.Scrubbed = "seen", true }, []string{"only the account is left"}, []string{"closings cancel", "its numbers are not all deleted"}},
		{ClosingAlertUnfinished, func(c *ClosingAlert) { c.Blockers, c.Hold = nil, false }, []string{"the server's log has why"}, nil},
		{ClosingAlertUnfinished, func(c *ClosingAlert) { c.Blockers, c.FilesUnknown = nil, true }, []string{"the bucket could not be read"}, []string{"the server's log has why"}},
		{ClosingAlertUnfinished, func(c *ClosingAlert) { c.Blockers, c.NoBucket = []string{"files_left"}, true }, []string{"no bucket is configured"}, []string{"could not be read"}},
		{ClosingAlertStopped, func(c *ClosingAlert) { c.Mode, c.StoredClosed, c.Reopened = "observe", false, true },
			[]string{"no longer says closed, and its closing is not ended", "closings cancel"}, []string{"30 days", "An account is closed at the platform"}},
		{ClosingAlertWaits, func(c *ClosingAlert) {
			c.Purged, c.Sooner = 1, []ClosingAlertNumber{{ID: alertNumber, Purge: c.Seen.Add(72 * time.Hour)}}
		}, []string{"numbers purged: 1", "goes sooner, deleted by the person, " + alertNumber + ": 2026-12-31T15:00:00Z"}, nil},
		{ClosingAlertCancelled, func(c *ClosingAlert) { c.State = "cancelled" }, []string{"closings restart " + alertSub + " -by NAME", "30 days: 27 days left"}, []string{"blockers"}},
		{ClosingAlertForgotten, func(c *ClosingAlert) { c.State = "forgotten" }, []string{"closings show"}, []string{"closings cancel", "days left"}},
		{ClosingAlertEnded, func(c *ClosingAlert) { c.EndedAs = "forgotten" }, []string{"ended as: forgotten", "nothing can bring them back"}, []string{"contract closings c", "every day"}},
		{ClosingAlertEnded, func(c *ClosingAlert) { c.EndedAs, c.HalfPurged = "answered", []string{alertNumber} },
			[]string{"the platform answered something else", "half purged: " + alertNumber, closingAlertHalf}, []string{closingAlertScrubbed}},
		{ClosingAlertEnded, func(c *ClosingAlert) { c.EndedAs, c.Scrubbed = "answered", true }, []string{closingAlertScrubbed}, []string{closingAlertHalf}},
		{ClosingAlertEnded, func(c *ClosingAlert) { c.EndedAs = "cancelled" }, []string{"The platform still says closed.", "closings restart", "are back, paused"}, []string{"closings cancel"}},
		// The row is gone, or cancelled, and its numbers never came back.
		{ClosingAlertEnded, func(c *ClosingAlert) { c.EndedAs, c.Held = "answered", []string{alertNumber} },
			[]string{"still deleted, held back: " + alertNumber, "did not come back", "closings cancel " + alertSub + " -by NAME."}, []string{"is back, paused", closingAlertHalf}},
		{ClosingAlertEnded, func(c *ClosingAlert) { c.EndedAs, c.Held = "cancelled", []string{alertNumber} },
			[]string{"still deleted, held back: " + alertNumber, "closings cancel " + alertSub, "closings restart " + alertSub}, []string{"are back, paused"}},
		{ClosingAlertEnded, func(c *ClosingAlert) { c.EndedAs, c.StoredClosed = "cancelled", false }, nil, []string{"closings restart"}},
	} {
		c := openClosing()
		tc.change(&c)
		_, plain := closingParts(t, tc.kind, c)
		for _, s := range tc.says {
			if !strings.Contains(plain, s) {
				t.Errorf("%s of %+v does not say %q:\n%s", tc.kind, c, s, plain)
			}
		}
		for _, s := range tc.hush {
			if strings.Contains(plain, s) {
				t.Errorf("%s of %+v says %q:\n%s", tc.kind, c, s, plain)
			}
		}
	}
}

// Nothing but ids, fixed words, counts and times reaches the mail.
func TestClosingAlertRefusesAnythingElse(t *testing.T) {
	good := openClosing()
	good.EndedAs, good.HalfPurged = "answered", []string{alertNumber}
	for _, kind := range closingKinds {
		if _, err := closingAlertEmail(kind, "", good, good.Seen); err != nil {
			t.Fatal(err)
		}
	}
	for what, change := range map[string]func(*ClosingAlert){
		"an address as a sub":      func(c *ClosingAlert) { c.Sub = "maria@example.test" },
		"no sub":                   func(c *ClosingAlert) { c.Sub = "" },
		"a name as a workspace":    func(c *ClosingAlert) { c.Workspace = "Vendas" },
		"a UUID in another form":   func(c *ClosingAlert) { c.Sub = "{" + alertSub + "}" },
		"a phone number purged":    func(c *ClosingAlert) { c.HalfPurged = []string{"5511999999999"} },
		"a phone number held":      func(c *ClosingAlert) { c.Held = []string{"5511999999999"} },
		"free text as a state":     func(c *ClosingAlert) { c.State = "Maria" },
		"free text as a mode":      func(c *ClosingAlert) { c.Mode = "Maria" },
		"free text as a blocker":   func(c *ClosingAlert) { c.Blockers = []string{"hold_open", "Maria's phone"} },
		"an end that is none":      func(c *ClosingAlert) { c.EndedAs = "Maria" },
		"no time":                  func(c *ClosingAlert) { c.Seen = time.Time{} },
		"days under zero":          func(c *ClosingAlert) { c.DaysLeft = -1 },
		"a phone number sooner":    func(c *ClosingAlert) { c.Sooner = []ClosingAlertNumber{{ID: "5511999999999"}} },
		"a count of numbers below": func(c *ClosingAlert) { c.Numbers = -1 },
	} {
		bad := good
		change(&bad)
		if _, err := closingAlertEmail(ClosingAlertEnded, "", bad, good.Seen); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	if _, err := closingAlertEmail("maybe", "", good, good.Seen); err == nil {
		t.Error("a kind that is none was accepted")
	}
	if _, err := closingAlertEmail(ClosingAlertEnded, "https://x\r\nBcc: y", good, good.Seen); err == nil {
		t.Error("a header was accepted")
	}
	good.State = ""
	if _, err := closingAlertEmail(ClosingAlertWaits, "", good, good.Seen); err == nil {
		t.Error("an open closing with no state was accepted")
	}
}

// A closing alert the server refused is an error: the state file would else
// say it was mailed.
func TestClosingAlertIsSent(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	reached := make(chan struct{}, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		reached <- struct{}{}
		c.Close() //nolint:errcheck,gosec // the refusal
	}()
	s := Sender{Config: config.SMTP{Address: listener.Addr().String(), TLSMode: "starttls", From: "a@example.test"}, AppURL: "https://app.example.test"}
	if err := s.ClosingAlert(context.Background(), "ops@example.test", ClosingAlertWaits, openClosing()); err == nil {
		t.Error("a mail the server refused was sent")
	}
	listener.Close() //nolint:errcheck,gosec // ends the accept
	select {
	case <-reached:
	default:
		t.Fatal("the mail server was not reached")
	}
}

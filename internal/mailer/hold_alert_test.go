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

const (
	alertHold  = "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"
	alertHold2 = "2b3c4d5e-6f7a-4b2c-9d3e-4f5a6b7c8d9e"
	alertSub   = "3c4d5e6f-7a8b-4c3d-ae4f-5a6b7c8d9e0f"
)

func openHold() HoldAlert {
	return HoldAlert{ID: alertHold, Workspace: alertTenant, Sub: alertSub, Reasons: []string{"last_owner", "strands"}, Numbers: 2, Keys: 3,
		Opened: time.Date(2026, 12, 28, 12, 0, 0, 0, time.FixedZone("x", -3*3600))}
}

// The hold alert names each hold by ids, fixed words, counts and UTC times,
// and says what to do: every plain line is one of those, so nothing else can
// reach it.
func TestHoldAlertCarriesOnlyIds(t *testing.T) {
	at := time.Date(2026, 12, 28, 15, 5, 0, 0, time.UTC)
	const server = "https://app.example.test"
	for _, kind := range []string{HoldAlertOpen, HoldAlertReminder, HoldAlertClosed} {
		h, told := openHold(), openHold()
		told.ID, told.Told, told.Covered, told.Reasons = alertHold2, true, true, []string{"unsettled"}
		want := []string{"hold: " + alertHold, "hold: " + alertHold2, "workspace: " + alertTenant, "sub: " + alertSub,
			"held for: last_owner, strands", "held for: unsettled", "opened: 2026-12-28T15:00:00Z",
			"platform told: no", "platform told: yes", "server: " + server, "time: 2026-12-28T15:05:00Z"}
		var advice []string
		if kind == HoldAlertClosed {
			h.Closed, h.ClosedAs = at, "returned"
			told.Closed, told.ClosedAs = at, "released"
			want = append(want, "ended: 2026-12-28T15:05:00Z", "ended as: returned", "ended as: released")
			advice = []string{"returned: " + HoldAlertEnds["returned"], "released: " + HoldAlertEnds["released"]}
		} else {
			want = append(want, "numbers: 2", "keys kept: 3", "another person has every key: no", "another person has every key: yes")
			for r, text := range HoldAlertReasons {
				advice = append(advice, r+": "+text)
			}
			advice = append(advice, holdAlertAdvice...)
		}
		advice = append(advice, holdAlertUntold)
		model, err := holdAlertEmail(kind, server, []HoldAlert{h, told}, at)
		if err != nil {
			t.Fatal(err)
		}
		subject, plain, html := readerAlertParts(t, model)
		if !strings.HasPrefix(subject, "Wappie: 2 ") {
			t.Errorf("%s: subject %q", kind, subject)
		}
		lines := strings.Split(plain, "\n")
		for _, w := range append(slices.Clone(want), advice...) {
			if !slices.Contains(lines, w) {
				t.Errorf("%s: no line %q in:\n%s", kind, w, plain)
			}
		}
		for _, w := range want {
			if !strings.Contains(html, w) {
				t.Errorf("%s: no %q in the HTML", kind, w)
			}
		}
		allowed := append(append(want, advice...), model.Text, holdAlertFooter, "")
		for _, line := range lines {
			if !slices.Contains(allowed, line) {
				t.Errorf("%s: unexpected line %q", kind, line)
			}
		}
	}
	for what, h := range map[string]func(*HoldAlert){
		"a phone number as a hold": func(h *HoldAlert) { h.ID = "5511999999999" },
		"a name as a workspace":    func(h *HoldAlert) { h.Workspace = "Vendas" },
		"an address as a sub":      func(h *HoldAlert) { h.Sub = "maria@example.test" },
		"a UUID in another form":   func(h *HoldAlert) { h.Sub = "{" + alertSub + "}" },
		"free text as a reason":    func(h *HoldAlert) { h.Reasons = []string{"strands", "Maria's phone"} },
		"no reason":                func(h *HoldAlert) { h.Reasons = nil },
		"a count under zero":       func(h *HoldAlert) { h.Numbers = -1 },
		"no opening":               func(h *HoldAlert) { h.Opened = time.Time{} },
		"an end that is none":      func(h *HoldAlert) { h.ClosedAs = "Maria" },
		"an end at no time":        func(h *HoldAlert) { h.Closed = time.Time{} },
		"an open hold as ended":    func(h *HoldAlert) { h.Closed, h.ClosedAs = time.Time{}, "" },
	} {
		bad := openHold()
		bad.Closed, bad.ClosedAs = at, "gone"
		if _, err := holdAlertEmail(HoldAlertClosed, server, []HoldAlert{bad}, at); err != nil {
			t.Fatal(err)
		}
		h(&bad)
		if _, err := holdAlertEmail(HoldAlertClosed, server, []HoldAlert{bad}, at); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	ok := []HoldAlert{openHold()}
	for what, build := range map[string]func() error{
		"no hold":      func() error { _, err := holdAlertEmail(HoldAlertOpen, server, nil, at); return err },
		"a hold twice": func() error { _, err := holdAlertEmail(HoldAlertOpen, server, append(ok, ok...), at); return err },
		"a kind":       func() error { _, err := holdAlertEmail("maybe", server, ok, at); return err },
		"a header":     func() error { _, err := holdAlertEmail(HoldAlertOpen, "https://x\r\nBcc: y", ok, at); return err },
	} {
		if build() == nil {
			t.Errorf("%s was accepted", what)
		}
	}
}

// A hold alert goes to the mail server, and one that does not go is an
// error: the state file would else say it was mailed.
func TestHoldAlertIsSent(t *testing.T) {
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
	if err := s.HoldAlert(context.Background(), "ops@example.test", HoldAlertOpen, []HoldAlert{openHold()}); err == nil {
		t.Error("a mail the server refused was sent")
	}
	listener.Close() //nolint:errcheck,gosec // ends the accept
	select {
	case <-reached:
	default:
		t.Fatal("the mail server was not reached")
	}
}

// What an operator has to read is in the mail of an open hold: who can do
// what, both ways out with their commands, telling the platform, and that an
// owner may have confirmed the removal. One hold is said in the singular.
func TestHoldAlertSaysWhatToDo(t *testing.T) {
	for kind, subject := range map[string]string{
		HoldAlertOpen: "Wappie: a removal is held", HoldAlertReminder: "Wappie: a removal is still held", HoldAlertClosed: "Wappie: a held removal ended",
	} {
		h := openHold()
		h.Closed, h.ClosedAs = h.Opened, "gone"
		model, err := holdAlertEmail(kind, "", []HoldAlert{h}, h.Opened)
		if err != nil {
			t.Fatal(err)
		}
		got, plain, _ := readerAlertParts(t, model)
		if got != subject || strings.Contains(plain, "server:") {
			t.Errorf("%s: %q\n%s", kind, got, plain)
		}
		says := []string{"whatserverd contract holds told HOLD -by NAME"}
		if kind != HoldAlertClosed {
			says = append(says, "they have no access, and nobody can use the kept keys", "whatserverd contract holds release HOLD.",
				"whatserverd contract holds lift HOLD -by NAME", "Its messages still arrive", "another person has every key: no",
				HoldRemovedAnyway)
		}
		for _, s := range says {
			if !strings.Contains(plain, s) {
				t.Errorf("%s does not say %q:\n%s", kind, s, plain)
			}
		}
	}
	// A hold that keeps no key says nothing of who else has one, and one the
	// platform was told of asks nobody to tell it.
	h := openHold()
	h.Numbers, h.Keys, h.Told, h.Reasons = 0, 0, true, []string{"last_owner"}
	model, err := holdAlertEmail(HoldAlertOpen, "", []HoldAlert{h}, h.Opened)
	if err != nil {
		t.Fatal(err)
	}
	if _, plain, _ := readerAlertParts(t, model); strings.Contains(plain, "every key: ") || strings.Contains(plain, "contract holds told") {
		t.Errorf("no key kept, and told:\n%s", plain)
	}
}

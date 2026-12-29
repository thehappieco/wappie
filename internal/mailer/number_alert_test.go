package mailer

import (
	"strings"
	"testing"
	"time"
)

const (
	alertDevice  = "0f8f3c52-6a4e-4d43-9a43-7d1f4c1c8b11"
	alertDevice2 = "5b0e9f0e-8a77-4f5e-9d2c-3b2a1c0d9e88"
	alertTenant  = "c2b0a4f4-1d0e-4b8f-a3a6-5e6f7a8b9c0d"
)

// The offline alert names each number by its ids, its state and reason
// words and when it went offline, says what each reason means, and carries
// the server's URL, the time and the footer: every plain line is one of
// those, so nothing else can reach it.
func TestNumberOfflineAlertEmail(t *testing.T) {
	since := time.Date(2026, 12, 7, 23, 23, 0, 0, time.FixedZone("x", -3*3600))
	at := since.Add(31 * time.Minute)
	model, err := numberAlertEmail(NumberAlertOffline, 30*time.Minute, "https://app.example.test", []NumberAlert{
		{Device: alertDevice, Tenant: alertTenant, State: "offline", Reason: "client_outdated", Since: since},
	}, at)
	if err != nil {
		t.Fatal(err)
	}
	subject, plain, html := readerAlertParts(t, model)
	if subject != "Wappie: a number has been offline for 30 minutes" {
		t.Fatalf("subject = %q", subject)
	}
	want := []string{
		"device: " + alertDevice,
		"workspace: " + alertTenant,
		"state: offline",
		"reason: client_outdated",
		"offline since: 2026-12-08T02:23:00Z",
		"server: https://app.example.test",
		"time: 2026-12-08T02:54:00Z",
	}
	for _, w := range want {
		if !strings.Contains(plain, w+"\n") || !strings.Contains(html, w) {
			t.Errorf("missing %q:\n%s", w, plain)
		}
	}
	if !strings.Contains(plain, "client_outdated: WhatsApp refused") || !strings.Contains(plain, "405") {
		t.Errorf("no advice for the reason:\n%s", plain)
	}
	allowed := append(want, model.Text, "client_outdated: "+NumberAlertReasons["client_outdated"], numberAlertFooter, "")
	for _, line := range strings.Split(plain, "\n") {
		found := false
		for _, a := range allowed {
			if line == a {
				found = true
			}
		}
		if !found {
			t.Errorf("unexpected line %q", line)
		}
	}
}

// Several numbers go in one mail, each reason's advice once, and the back
// online mail says when each was offline and for how long.
func TestNumberAlertEmailSeveral(t *testing.T) {
	since := time.Date(2026, 12, 7, 23, 23, 0, 0, time.UTC)
	nums := []NumberAlert{
		{Device: alertDevice, Tenant: alertTenant, State: "logged_out", Reason: "logged_out", Since: since},
		{Device: alertDevice2, Tenant: alertTenant, State: "offline", Reason: "logged_out", Since: since},
	}
	model, err := numberAlertEmail(NumberAlertOffline, time.Hour, "", nums, since)
	if err != nil {
		t.Fatal(err)
	}
	subject, plain, _ := readerAlertParts(t, model)
	if subject != "Wappie: 2 numbers have been offline for 1 hour" || strings.Count(plain, "logged_out: ") != 1 ||
		strings.Contains(plain, "server:") {
		t.Fatalf("%s\n%s", subject, plain)
	}

	back := []NumberAlert{{Device: alertDevice, Tenant: alertTenant, Since: since, Online: since.Add(20*time.Hour + 5*time.Minute)}}
	model, err = numberAlertEmail(NumberAlertOnline, 0, "https://app.example.test", back, since)
	if err != nil {
		t.Fatal(err)
	}
	subject, plain, _ = readerAlertParts(t, model)
	if subject != "Wappie: a number is back online" || !strings.Contains(plain, "online again: 2026-12-08T19:28:00Z\n") ||
		!strings.Contains(plain, "minutes offline: 1205\n") || strings.Contains(plain, "reason:") {
		t.Fatalf("%s\n%s", subject, plain)
	}
}

// Anything that is not a UUID, a fixed word or one number once is refused:
// a phone number or a JID where an id goes never reaches a mail.
func TestNumberAlertEmailRefuses(t *testing.T) {
	ok := NumberAlert{Device: alertDevice, Tenant: alertTenant, State: "offline", Reason: "disconnected"}
	for name, n := range map[string][]NumberAlert{
		"none":           nil,
		"phone device":   {{Device: "5511999999999", Tenant: alertTenant, State: "offline", Reason: "disconnected"}},
		"jid device":     {{Device: "5511999999999@s.whatsapp.net", Tenant: alertTenant, State: "offline", Reason: "disconnected"}},
		"jid tenant":     {{Device: alertDevice, Tenant: "5511999999999@s.whatsapp.net", State: "offline", Reason: "disconnected"}},
		"free state":     {{Device: alertDevice, Tenant: alertTenant, State: "Maria's phone", Reason: "disconnected"}},
		"free reason":    {{Device: alertDevice, Tenant: alertTenant, State: "offline", Reason: "unlinked (+55 11 99999-9999)"}},
		"named twice":    {ok, ok},
		"empty reason":   {{Device: alertDevice, Tenant: alertTenant, State: "offline"}},
		"empty everyone": {{}},
	} {
		if _, err := numberAlertEmail(NumberAlertOffline, 30*time.Minute, "", n, time.Now()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := numberAlertEmail("maybe", 30*time.Minute, "", []NumberAlert{ok}, time.Now()); err == nil {
		t.Error("an unknown kind was accepted")
	}
	if _, err := numberAlertEmail(NumberAlertOffline, 0, "", []NumberAlert{ok}, time.Now()); err == nil {
		t.Error("an offline alert with no threshold was accepted")
	}
	if _, err := numberAlertEmail(NumberAlertOffline, 30*time.Minute, "https://x\r\nBcc: y", []NumberAlert{ok}, time.Now()); err == nil {
		t.Error("a server URL with a line break was accepted")
	}
}

func TestSpanWords(t *testing.T) {
	for d, want := range map[time.Duration]string{
		30 * time.Minute: "30 minutes",
		time.Minute:      "1 minute",
		time.Hour:        "1 hour",
		24 * time.Hour:   "24 hours",
		90 * time.Minute: "90 minutes",
		90 * time.Second: "1m30s",
	} {
		if got := spanWords(d); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
}

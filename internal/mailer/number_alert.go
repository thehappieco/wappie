package mailer

import (
	"bytes"
	"context"
	"errors"
	"html/template"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// The number offline alert (docs/deployment.md, "Number offline alerts"):
// a WhatsApp number this server is supposed to keep connected has not been
// online for the alert's threshold, and the mail that says it is back,
// both to the operator's address alone.
//
// What it may carry decides its shape, as for the reader clock alert. It
// names each number by its device id and its workspace id, both UUIDs, its
// state and reason by fixed words, and times in UTC: never a phone number,
// a JID, a push name, a label or a message. Every value is checked here,
// so nothing else can reach the mail whatever the caller passes.

// The two kinds of number alert.
const (
	NumberAlertOffline = "offline"
	NumberAlertOnline  = "online"
)

// NumberAlert is one number in a number alert.
type NumberAlert struct {
	// Device and Tenant are the number's device id and its workspace id,
	// UUIDs both.
	Device, Tenant string
	// State is one of NumberAlertStates and Reason one of the keys of
	// NumberAlertReasons; an online alert carries neither.
	State, Reason string
	// Since is when this server first saw the number not online in this
	// episode; Online, for an online alert, when it saw it online again.
	Since, Online time.Time
}

// NumberAlertStates are the device statuses an offline alert may name.
var NumberAlertStates = []string{"new", "pairing", "online", "offline", "logged_out", "banned"}

// NumberAlertReasons are the reasons an offline alert may name, each with
// what it means and what to do. The texts are drafts for the owner.
var NumberAlertReasons = map[string]string{
	"client_outdated": "WhatsApp refused this build's WhatsApp Web version (405, client outdated). Wappie looks for a newer version and reconnects by itself; if the number stays offline, deploy a build with a current whatsmeow (docs/deployment.md, WhatsApp client version).",
	"logged_out":      "The number was unlinked from its phone (logged out). An owner or an admin links it again from the console; until then nothing is archived and nothing can be sent.",
	"session_missing": "The number's WhatsApp session is gone from this server's store, so it must be linked again from the console.",
	"banned":          "WhatsApp banned the number temporarily. Wappie stops supervising a banned number and does not reconnect it when the ban lifts: it needs operator action, and today there is no console resume or relink for a banned number.",
	"replaced":        "Another session with the same credentials replaced this one, and Wappie does not reconnect over it. Look for a second server or a copied session store.",
	"disconnected":    "The connection dropped and has not come back. Look at the server's network and at WhatsApp's status; the log has the connect failures.",
	"not_connected":   "This server holds no connection for the number: its start failed or keeps failing, or another process holds its lock. Look in the log for \"supervise: could not start device\" or \"device status\" lines for the device.",
	"connecting":      "The number was paired and has been connecting since, without coming online.",
	"unknown":         "This server does not know why. The log's \"device status\" lines for the device say what happened.",
}

// numberAlertFooter ends every number alert.
const numberAlertFooter = "Times are UTC. Offline since is when this server first saw the number not connected; a number that has not connected since a restart counts from the restart. This mail names no phone number, contact or message: find the number by its device id in the console."

// NumberOfflineAlert sends the offline alert for nums, the numbers that
// have not been online for after, to one address.
func (s Sender) NumberOfflineAlert(ctx context.Context, to string, after time.Duration, nums []NumberAlert) error {
	model, err := numberAlertEmail(NumberAlertOffline, after, s.AppURL, nums, time.Now())
	if err != nil {
		return err
	}
	return s.send(ctx, to, model)
}

// NumberOnlineAlert sends the back-online mail for nums, numbers an offline
// alert named, to one address.
func (s Sender) NumberOnlineAlert(ctx context.Context, to string, nums []NumberAlert) error {
	model, err := numberAlertEmail(NumberAlertOnline, 0, s.AppURL, nums, time.Now())
	if err != nil {
		return err
	}
	return s.send(ctx, to, model)
}

// numberAlert is one number alert, ready to render.
type numberAlert struct {
	Subject, Text, Server, Footer, Time string
	// Numbers are each number's lines; Advice what each reason named means.
	Numbers [][]string
	Advice  []string
}

func (m numberAlert) subject() string { return m.Subject }

var numberAlertHTML = template.Must(template.New("number-alert").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{{.Subject}}</title></head>
<body style="font-family:sans-serif;color:#111">
<p>{{.Text}}</p>
{{range .Numbers}}<pre style="font-size:14px">{{range .}}{{.}}
{{end}}</pre>
{{end}}{{range .Advice}}<p>{{.}}</p>
{{end}}<pre style="font-size:14px">{{if .Server}}server: {{.Server}}
{{end}}time: {{.Time}}</pre>
<p style="color:#555;font-size:12px">{{.Footer}}</p>
</body></html>
`))

func (m numberAlert) render() (string, string, error) {
	var plain strings.Builder
	plain.WriteString(m.Text + "\n\n")
	for _, lines := range m.Numbers {
		for _, l := range lines {
			plain.WriteString(l + "\n")
		}
		plain.WriteString("\n")
	}
	for _, a := range m.Advice {
		plain.WriteString(a + "\n\n")
	}
	if m.Server != "" {
		plain.WriteString("server: " + m.Server + "\n")
	}
	plain.WriteString("time: " + m.Time + "\n\n" + m.Footer + "\n")
	var html bytes.Buffer
	if err := numberAlertHTML.Execute(&html, m); err != nil {
		return "", "", err
	}
	return plain.String(), html.String(), nil
}

// numberAlertEmail builds a number alert of kind for nums at at. Every
// device and workspace id must be a UUID, every state and reason one of
// the fixed words, and no number may be named twice.
func numberAlertEmail(kind string, after time.Duration, server string, nums []NumberAlert, at time.Time) (numberAlert, error) {
	if len(nums) == 0 {
		return numberAlert{}, errors.New("mailer: a number alert names no number")
	}
	if strings.ContainsAny(server, "\r\n") {
		return numberAlert{}, errors.New("mailer: invalid server URL")
	}
	m := numberAlert{Server: server, Footer: numberAlertFooter, Time: at.UTC().Format(time.RFC3339)}
	switch kind {
	case NumberAlertOffline:
		if after <= 0 {
			return numberAlert{}, errors.New("mailer: an offline alert needs its threshold")
		}
		span := spanWords(after)
		if len(nums) == 1 {
			m.Subject = "Wappie: a number has been offline for " + span
			m.Text = "A WhatsApp number that Wappie is supposed to keep connected has not been online for " + span + " or more. Nothing from it is archived, and nothing can be sent through it, until it is back. One more mail follows when it is."
		} else {
			m.Subject = "Wappie: " + strconv.Itoa(len(nums)) + " numbers have been offline for " + span
			m.Text = "WhatsApp numbers that Wappie is supposed to keep connected have not been online for " + span + " or more. Nothing from them is archived, and nothing can be sent through them, until they are back. One more mail follows when they are."
		}
	case NumberAlertOnline:
		if len(nums) == 1 {
			m.Subject = "Wappie: a number is back online"
			m.Text = "A WhatsApp number an offline alert named is online again."
		} else {
			m.Subject = "Wappie: " + strconv.Itoa(len(nums)) + " numbers are back online"
			m.Text = "WhatsApp numbers an offline alert named are online again."
		}
	default:
		return numberAlert{}, errors.New("mailer: not a number alert kind")
	}
	seen := map[string]bool{}
	var reasons []string
	for _, n := range nums {
		if _, err := uuid.Parse(n.Device); err != nil {
			return numberAlert{}, errors.New("mailer: a number alert's device is not a UUID")
		}
		if _, err := uuid.Parse(n.Tenant); err != nil {
			return numberAlert{}, errors.New("mailer: a number alert's workspace is not a UUID")
		}
		if seen[n.Device] {
			return numberAlert{}, errors.New("mailer: a number alert names a number twice")
		}
		seen[n.Device] = true
		lines := []string{"device: " + n.Device, "workspace: " + n.Tenant}
		if kind == NumberAlertOffline {
			if !slices.Contains(NumberAlertStates, n.State) {
				return numberAlert{}, errors.New("mailer: not a number alert state")
			}
			if _, ok := NumberAlertReasons[n.Reason]; !ok {
				return numberAlert{}, errors.New("mailer: not a number alert reason")
			}
			lines = append(lines, "state: "+n.State, "reason: "+n.Reason, "offline since: "+utc(n.Since))
			if !slices.Contains(reasons, n.Reason) {
				reasons = append(reasons, n.Reason)
			}
		} else {
			lines = append(lines, "offline since: "+utc(n.Since), "online again: "+utc(n.Online))
			if mins := n.Online.Sub(n.Since); mins > 0 {
				lines = append(lines, "minutes offline: "+strconv.FormatInt(int64(mins/time.Minute), 10))
			}
		}
		m.Numbers = append(m.Numbers, lines)
	}
	slices.Sort(reasons)
	for _, r := range reasons {
		m.Advice = append(m.Advice, r+": "+NumberAlertReasons[r])
	}
	return m, nil
}

// utc is a time in RFC 3339, UTC.
func utc(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// spanWords says a threshold in words: "30 minutes", "1 hour", "90 minutes".
func spanWords(d time.Duration) string {
	switch {
	case d%time.Hour == 0:
		if h := int64(d / time.Hour); h != 1 {
			return strconv.FormatInt(h, 10) + " hours"
		}
		return "1 hour"
	case d%time.Minute == 0:
		if m := int64(d / time.Minute); m != 1 {
			return strconv.FormatInt(m, 10) + " minutes"
		}
		return "1 minute"
	}
	return d.String()
}

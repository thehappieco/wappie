package obs

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
)

// Redaction of identifiers in log output.
//
// The archive seals content and leaves routing in the clear, and the README
// says so. What it did not say is that the same routing reached the logs:
// phone numbers at INFO every boot, chat and contact JIDs on every error path,
// the account's email on every line of a session. A log aggregator then held
// the social graph the database holds — without the row-level security, and
// with whatever retention the aggregator has.
//
// So the logger masks them on the way out, at every level. A JID keeps its
// server and last four digits, which is enough to match a line to a row for
// somebody who has the database, and not enough to name anyone for somebody
// who has only the logs. An email keeps its first letter and its domain.
//
// Applied to every attribute and to the message, not to a list of known keys:
// the list would drift the first time somebody logged a JID under a new name.
// An error counts like any other text, and is the likeliest to repeat what we
// sent: net/http's own names the whole URL, and WhatsApp's media URLs carry a
// token in their query. So a URL keeps its scheme, host and path here, and
// loses its query and its password.

var (
	// tokenRE matches anything shaped like user@host: a WhatsApp identifier
	// or an email. Which it is decides how it is masked; one pass, so the
	// masked form of one cannot be re-read as the other. The colon is for
	// the device suffix a JID may carry (…:26@lid).
	tokenRE = regexp.MustCompile(`[A-Za-z0-9._%+:-]+@[A-Za-z0-9.-]+`)
	// jidRE is the WhatsApp shape: digits (a group adds a hyphen and more
	// digits), an optional device suffix, at one of the servers whatsmeow
	// routes to.
	jidRE = regexp.MustCompile(`^(\d[\d-]*?)(\d{4})(:\d+)?@(s\.whatsapp\.net|lid|g\.us|c\.us|newsletter|hosted|bot)$`)
	// emailRE is an address with a real domain.
	emailRE = regexp.MustCompile(`^([A-Za-z0-9])[A-Za-z0-9._%+-]*(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})$`)
	// phoneRE is a bare number: ten to fifteen digits standing alone, the
	// way Identity.String() prints one in parentheses. A shorter run is a
	// count or a sequence; a longer one is not a phone number.
	phoneRE = regexp.MustCompile(`(^|[^0-9A-Za-z@:.-])\+?(\d{6,11})(\d{4})($|[^0-9A-Za-z@:.-])`)
	// signalRE is the address the Signal library prints: the number or LID,
	// its server's number, and the device.
	signalRE = regexp.MustCompile(`(^|[^0-9A-Za-z@:.-])\+?(\d{6,16})(\d{4})(_\d{1,3})?(:\d{1,3})($|[^0-9A-Za-z@:.-])`)
	// urlRE is a URL up to the first space or quote. A password may hold
	// anything else, so what follows the host is not looked at more closely.
	urlRE = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>` + "`" + `]+`)
	// secretRE is a secret written as key=value outside a URL: a DSN in its
	// other form, or a signed header sent back to us.
	secretRE = regexp.MustCompile(`(?i)\b(password|passwd|sslpassword|secret|token|auth|signature|credential)=("[^"]*"|'[^']*'|[^\s&,;"']+)`)
	// jwtRE is a signed token, and secretShapeRE a run that could be one of
	// ours: 32 random bytes in base64url, as every key, session, invitation
	// and ticket here is.
	jwtRE         = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	secretShapeRE = regexp.MustCompile(`[A-Za-z0-9_-]{43,}`)
)

const digits = "0123456789"

// Redact masks the identifiers and the secrets in s.
func Redact(s string) string {
	s = urlRE.ReplaceAllStringFunc(s, redactURL)
	s = secretRE.ReplaceAllString(s, "$1=…")
	s = jwtRE.ReplaceAllString(s, "…")
	s = secretShapeRE.ReplaceAllStringFunc(s, func(run string) string {
		if len(run) == 43 && strings.ContainsAny(run, digits) && strings.ToLower(run) != run && strings.ToUpper(run) != run {
			return "…"
		}
		return run
	})
	s = tokenRE.ReplaceAllStringFunc(s, func(token string) string {
		if m := jidRE.FindStringSubmatch(token); m != nil {
			return "…" + m[2] + m[3] + "@" + m[4]
		}
		if m := emailRE.FindStringSubmatch(token); m != nil {
			return m[1] + "…" + m[2]
		}
		return token
	})
	// Twice: a match takes the space after it, which the number beside it
	// needs as its own beginning.
	for range 2 {
		s = signalRE.ReplaceAllString(s, "$1…$3$4$5$6")
		s = phoneRE.ReplaceAllString(s, "$1…$3$4")
	}
	return s
}

// redactURL cuts a URL's query and fragment, and its password. The password
// ends at the last @: one with an @ or a / of its own is no valid URL, and is
// just what an error about it quotes.
func redactURL(u string) string {
	scheme, rest, _ := strings.Cut(u, "://")
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		if user, _, has := strings.Cut(rest[:at], ":"); has && !strings.Contains(user, "/") {
			rest = user + ":…" + rest[at:]
		}
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i] + "?…"
	}
	return scheme + "://" + rest
}

// redactAttr is the slog ReplaceAttr hook. Groups are irrelevant: a JID is a
// JID wherever it is nested.
func redactAttr(_ []string, a slog.Attr) slog.Attr {
	switch a.Value.Kind() {
	case slog.KindString:
		return slog.String(a.Key, Redact(a.Value.String()))
	case slog.KindAny:
		if a.Value.Any() == nil {
			return a
		}
		text, whole := anyText(a.Value.Any())
		if masked := Redact(text); whole || masked != text {
			return slog.String(a.Key, masked)
		}
	}
	return a
}

// anyText is a value's text as the log would show it. whole says that the
// text is all the value is, as an error's or a JID's; any other keeps its
// shape in the log unless something in it has to be masked.
func anyText(v any) (text string, whole bool) {
	if err, ok := v.(error); ok {
		// fmt, not Error itself: it survives a nil pointer.
		return fmt.Sprint(err), true
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%+v", v), true
	}
	if json.Unmarshal(b, &text) == nil && b[0] == '"' {
		return text, true
	}
	return string(b), false
}

// Stderr returns w behind the same mask, for what a program writes there
// without its logger: the error it stops with, and Go's own log package,
// which net/http's servers and slog's default logger write to. A write is
// masked by itself, so a line must come in one.
func Stderr(w io.Writer) io.Writer { return maskedWriter{w} }

type maskedWriter struct{ w io.Writer }

func (m maskedWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(m.w, Redact(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

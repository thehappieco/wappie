package obs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/url"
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
	// digits), an optional agent and device, at one of the servers whatsmeow
	// routes to.
	jidRE = regexp.MustCompile(`(\d[\d-]*)(\d{4})((?:\.\d{1,3})?(?::\d{1,3})?)@` + servers)
	// shortRE is a JID that needs no mask: a masked one's last digits, or a
	// server's own "0@s.whatsapp.net".
	shortRE = regexp.MustCompile(`^[\d.:_-]{1,12}@` + servers)
	// emailRE is an address with a real domain.
	emailRE = regexp.MustCompile(`([A-Za-z0-9])[A-Za-z0-9._%+-]*(@[A-Za-z0-9.-]*[A-Za-z0-9]\.[A-Za-z]{2,})`)
	// phoneRE is a bare number: ten to fifteen digits standing alone, the
	// way Identity.String() prints one in parentheses. A shorter run is a
	// count or a sequence; a longer one is not a phone number, and nor is a
	// count of bytes.
	phoneRE = regexp.MustCompile(before + `\+?(\d{6,11})(\d{4})( bytes?\b)?` + after)
	// signalRE is the address the Signal library prints: the number or LID,
	// its server's number, and the device.
	signalRE = regexp.MustCompile(before + `\+?(\d{6,16})(\d{4})((?:_\d{1,3})?:\d{1,3})` + after)
	// urlRE is a URL up to the first space or quote. A password may hold
	// anything else, so what follows the host is not looked at more closely.
	urlRE = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>` + "`" + `]+`)
	// secretRE is a secret written as key=value outside a URL: a DSN in its
	// other form, or a signed header sent back to us. stateRE is what our own
	// lines say of one, such as the contract's "secret=loaded".
	secretRE = regexp.MustCompile(`(?i)\b(password|passwd|sslpassword|secret|token|auth|signature|credential)(\s*=\s*)("[^"]*"|'[^']*'|[^\s&,;"']+)`)
	stateRE  = regexp.MustCompile(`^(loaded|pending|missing|none|on|off)$`)
	// jwtRE is a signed token, and secretShapeRE a run that could be one of
	// ours: 32 random bytes in base64url, as every key, session, invitation
	// and ticket here is.
	jwtRE         = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	secretShapeRE = regexp.MustCompile(`[A-Za-z0-9_-]{43,}`)
	// platformTokenRE is a platform token, whole or cut: its selector is no
	// secret and names it in the logs, and whatever follows goes. By its
	// shape alone, a secret with no digit in it would pass secretShapeRE.
	platformTokenRE = regexp.MustCompile(`(?i)(thc_[0-9a-f]{1,16}\.)[A-Za-z0-9_-]+`)
	// nodeRE is a WhatsApp node as whatsmeow's errors quote one, from its
	// first tag to the last: names, subjects and tokens may be anywhere in
	// it. Neither "<nil>" nor a tag's bare name is one.
	nodeRE = regexp.MustCompile(`(?s)<([a-z][a-z0-9_:-]*)(?:\s+[A-Za-z0-9_:-]+=".*>|>.*</[a-z][a-z0-9_:-]*>)`)
	// What follows quotes a value as it was given, which may be anybody's
	// words.
	//
	// codeRE is how pgx ends an error of Postgres's, with its class; class 22
	// is about a value. severityRE is how pgx begins one. Postgres writes both
	// the severity and the message in its own language, with its own quotes.
	codeRE     = regexp.MustCompile(`\(SQLSTATE ([0-9A-Z]{2})[0-9A-Z]{3}\)`)
	severityRE = regexp.MustCompile(`[\p{Lu}\p{Lo}]{2,}: `)
	quoteRE    = regexp.MustCompile(quote)
	quotedRE   = regexp.MustCompile(`(?s)(` + quote + `).*(` + quote + `)`)
	// syntaxRE is the messages that say what they are without such a code.
	syntaxRE = regexp.MustCompile(`(?s)(invalid input syntax for type [^":]*: |(?:error|operand|too long) in ts(?:query|vector): )".*"`)
	// encodeRE is pgx's own error, with its reason: only the plain one names
	// no value.
	encodeRE = regexp.MustCompile(`(?s)(unable to encode ).*?(?:( into (?:binary|text) format for [^"]*? \(OID \d+\): )([^"]*)$|$)`)
	// httpRE is net/http's errors about a reply it cannot read, and its line
	// about one no request asked for. It escapes what it quotes, so that ends
	// at the last quote of the line.
	httpRE = regexp.MustCompile(`((?:malformed (?:HTTP|MIME)|Content-Length|[Tt]railer key|transfer encodings?:|Location header|idle HTTP channel)[^"\n]*)"[^\n]*"`)
)

const (
	digits  = "0123456789"
	quote   = `["«»„“”‹›「」『』]`
	servers = `(s\.whatsapp\.net|lid|g\.us|c\.us|newsletter|hosted\.lid|hosted|bot|msgr|interop)\b`
	// before and after are what a number standing alone has beside it: a
	// colon only after a word, and a stop or a colon only at the end of one.
	before = `(^|[^0-9A-Za-z@:.-]|[A-Za-z]:)`
	after  = `($|[^0-9A-Za-z@:.-]|[.:]$|[.:][^0-9A-Za-z])`
)

// Redact masks the identifiers and the secrets in s.
func Redact(s string) string {
	s = redactSQL(s)
	s = replaceMatches(encodeRE, s, func(m []string) string {
		if m[2] != "" && !strings.HasPrefix(m[3], "cannot find encode plan") {
			m[3] = "…"
		}
		return m[1] + "…" + m[2] + m[3]
	})
	s = httpRE.ReplaceAllString(s, `$1"…"`)
	s = nodeRE.ReplaceAllString(s, "<$1 …>")
	s = urlRE.ReplaceAllStringFunc(s, redactURL)
	s = replaceMatches(secretRE, s, func(m []string) string {
		if stateRE.MatchString(m[3]) || m[3] == dsnMask {
			return m[0]
		}
		return m[1] + m[2] + "…"
	})
	s = jwtRE.ReplaceAllString(s, "…")
	s = platformTokenRE.ReplaceAllString(s, "$1…")
	s = secretShapeRE.ReplaceAllStringFunc(s, func(run string) string {
		if len(run) == 43 && strings.ContainsAny(run, digits) && strings.ToLower(run) != run && strings.ToUpper(run) != run {
			return "…"
		}
		return run
	})
	s = tokenRE.ReplaceAllStringFunc(s, func(token string) string {
		if jidRE.MatchString(token) {
			return jidRE.ReplaceAllString(token, "…$2$3@$4")
		}
		if shortRE.MatchString(token) || strings.Contains(token, dsnMask+"@") {
			return token
		}
		return emailRE.ReplaceAllString(token, "$1…$2")
	})
	// Twice: a match takes the space after it, which the number beside it
	// needs as its own beginning.
	for range 2 {
		s = signalRE.ReplaceAllString(s, "$1…$3$4$5")
		s = replaceMatches(phoneRE, s, func(m []string) string {
			if m[4] != "" {
				return m[0]
			}
			return m[1] + "…" + m[3] + m[5]
		})
	}
	return s
}

// redactSQL cuts the values that Postgres's errors in s quote. A text may hold
// several errors, and each keeps its own words and code. A value may hold what
// looks like an error's end, though: so one ends where its quotes are closed
// and another begins, and in doubt more is cut.
func redactSQL(s string) string {
	var out strings.Builder
	from, start, prev, quotes, data := 0, 0, 0, 0, false
	codes := codeRE.FindAllStringSubmatchIndex(s, -1)
	for i, m := range codes {
		if prev == from {
			start, quotes, data = from, 0, false
			if at := severityRE.FindStringIndex(s[from:m[0]]); at != nil {
				start += at[1]
			}
			prev = start
		}
		quotes += len(quoteRE.FindAllString(s[prev:m[0]], -1))
		data = data || s[m[2]:m[3]] == "22"
		prev = m[1]
		if i+1 < len(codes) && (quotes%2 != 0 || !severityRE.MatchString(s[prev:codes[i+1][0]])) {
			continue
		}
		message := s[start:m[0]]
		if data {
			message = quotedRE.ReplaceAllString(message, "$1…$2")
		}
		out.WriteString(s[from:start] + syntaxRE.ReplaceAllString(message, `$1"…"`) + s[m[0]:m[1]])
		from = m[1]
	}
	out.WriteString(syntaxRE.ReplaceAllString(s[from:], `$1"…"`))
	return out.String()
}

// dsnMask stands for a password in a URL, as config.RedactedDSN writes it. One
// already there stays as it is: the deploy compares the start's configuration
// line before and after.
const dsnMask = "xxxxx"

// replaceMatches replaces each match of re in s with what f makes of its
// groups.
func replaceMatches(re *regexp.Regexp, s string, f func(m []string) string) string {
	return re.ReplaceAllStringFunc(s, func(match string) string { return f(re.FindStringSubmatch(match)) })
}

// redactURL cuts a URL's query and fragment, and its password. A database's
// address keeps its settings, which say how it is reached, but for a password
// among them.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return redactBadURL(raw)
	}
	scheme, rest, _ := strings.Cut(raw, "://")
	host, path := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		host, path = rest[:i], rest[i:]
	}
	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		if user, password, has := strings.Cut(host[:at], ":"); has && password != dsnMask {
			host = user + ":" + dsnMask + host[at:]
		}
	}
	// secretRE takes a password in a database's query.
	if i := strings.IndexAny(path, "?#"); i >= 0 && u.Scheme != "postgres" && u.Scheme != "postgresql" {
		path = path[:i] + "?…"
	}
	return scheme + "://" + host + path
}

// redactBadURL is redactURL for one no parser takes, which is just what an
// error about it quotes: a password with an @ or a / of its own ends at the
// last @.
func redactBadURL(raw string) string {
	scheme, rest, _ := strings.Cut(raw, "://")
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		if user, _, has := strings.Cut(rest[:at], ":"); has {
			rest = user + ":" + dsnMask + rest[at:]
		}
	}
	if i := strings.IndexAny(rest, "?#&"); i >= 0 {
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
		if v := a.Value.Any(); v != nil {
			return slog.Attr{Key: a.Key, Value: redactAny(v)}
		}
	}
	return a
}

// redactAny is v as the log may show it. An error becomes its text, and
// anything else keeps its shape: only the strings in it that have to be are
// masked, and one that has none is v itself.
func redactAny(v any) (out slog.Value) {
	defer func() {
		// slog survives a value whose own methods panic, and so does this.
		if p := recover(); p != nil {
			out = slog.StringValue(Redact(fmt.Sprintf("!PANIC: %v", p)))
		}
	}()
	if err, ok := v.(error); ok {
		// fmt, not Error itself: it survives a nil pointer.
		return slog.StringValue(Redact(fmt.Sprint(err)))
	}
	b, err := json.Marshal(v)
	if err != nil {
		return slog.StringValue(Redact(fmt.Sprintf("%+v", v)))
	}
	var plain any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if dec.Decode(&plain) != nil {
		return slog.StringValue(Redact(string(b)))
	}
	if masked, changed := redactJSON(plain); changed {
		return slog.AnyValue(masked)
	}
	return slog.AnyValue(v)
}

// redactJSON masks every string in a decoded JSON value, and says whether
// that changed any.
func redactJSON(v any) (any, bool) {
	changed := false
	switch v := v.(type) {
	case string:
		masked := Redact(v)
		return masked, masked != v
	case []any:
		for i := range v {
			var c bool
			v[i], c = redactJSON(v[i])
			changed = changed || c
		}
		return v, changed
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, e := range v {
			name := Redact(k)
			masked, c := redactJSON(e)
			out[name] = masked
			changed = changed || c || name != k
		}
		return out, changed
	}
	return v, false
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

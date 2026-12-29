package obs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestIdentifiersAreMaskedOnTheWayOut(t *testing.T) {
	cases := map[string]string{
		"5511999998888@s.whatsapp.net":                               "…8888@s.whatsapp.net",
		"123456789012345@lid":                                        "…2345@lid",
		"120363012345678901@g.us":                                    "…8901@g.us",
		"5511999998888-1600000000@g.us":                              "…0000@g.us",
		"resumed 5511999998888@s.whatsapp.net / 123456789012345@lid": "resumed …8888@s.whatsapp.net / …2345@lid",
		"felipe.restum@example.com":                                  "f…@example.com",
		"status@broadcast":                                           "status@broadcast",
		"no identifier here":                                         "no identifier here",
		// Two numbers with one space between them.
		"5511999998888 5511777776666": "…8888 …6666",
		// The Signal library's addresses: a number, and a hidden contact.
		"no signal session established with 5511999998888:26": "no signal session established with …8888:26",
		"no session with 123456789012345_1:0 yet":             "no session with …2345_1:0 yet",
		// URLs: the query, a password, and one that no parser takes.
		`Get "https://mmg.whatsapp.net/v/t62?ccb=1&oh=abc": EOF`:   `Get "https://mmg.whatsapp.net/v/t62?…": EOF`,
		"postgres://user:hunter2@db:5432/x?sslmode=disable":        "postgres://user:xxxxx@db:5432/x?sslmode=disable",
		`parse "postgres://user:hun/t@er%2@db:5432/x": bad escape`: `parse "postgres://user:xxxxx@db:5432/x": bad escape`,
		"http://127.0.0.1:18093/healthz":                           "http://127.0.0.1:18093/healthz",
		// A key of ours keeps the prefix that names it; a digest is no secret.
		"key 0a1b2c3d.Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OWFiY2RlZmdoaWo refused":               "key 0a1b2c3d.… refused",
		"Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln-_bmF0dXJl":                     "Bearer …",
		"sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855":        "sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"/opt/wappie/releases/window-pilot-20261226T041756Z-0123456789ab-and-more-of-it": "/opt/wappie/releases/window-pilot-20261226T041756Z-0123456789ab-and-more-of-it",
		"postgres://user:hunt%65r2@db/x?password=other&sslmode=no":                       "postgres://user:xxxxx@db/x?password=…&sslmode=no",
		"http://127.0.0.1:9000/b/k?user=bob@x&ticket=LIVE":                               "http://127.0.0.1:9000/b/k?…",
		"http://127.0.0.1:9000/b%zz?user=bob@x&ticket=LIVE":                              "http://127.0.0.1:xxxxx@x?…",
		"https://host/path#fragment":                                                     "https://host/path?…",
		// What a deploy reads on these two lines stays to the letter.
		"contract: mode=enforce transport=socket secret=loaded":                                              "contract: mode=enforce transport=socket secret=loaded",
		"postgres=postgres://wappie:xxxxx@db.example.com:5432/w?sslmode=verify-full&pool_max_conns=4 pools=": "postgres=postgres://wappie:xxxxx@db.example.com:5432/w?sslmode=verify-full&pool_max_conns=4 pools=",
		// Wherever a sentence puts an identifier.
		"sending to 5511999998888@s.whatsapp.net. Some devices": "sending to …8888@s.whatsapp.net. Some devices",
		"chat:5511999998888@lid":                                "chat:…8888@lid",
		"123456789012345.1:26@lid":                              "…2345.1:26@lid",
		"5511999998888@msgr":                                    "…8888@msgr",
		"to:ana@example.com.":                                   "to:a…@example.com.",
		"5511999998888: not found":                              "…8888: not found",
		"number 5511999998888.":                                 "number …8888.",
		"phone:5511999998888":                                   "phone:…8888",
		// Numbers that are nobody's.
		"2147483648 bytes announced":                   "2147483648 bytes announced",
		"took 12.1234567890s at 05:12:47.123456789012": "took 12.1234567890s at 05:12:47.123456789012",
		// A node as an error quotes it, and what only looks like one.
		`info query returned <iq notify="Ana Push Name" code="0">` + "\n" + `<group subject="Dinner"/></iq>: retry`: "info query returned <iq …>: retry",
		"unexpected <iq><token>abc</token></iq>":            "unexpected <iq …>",
		"Failed to parse <meta> node: <nil>, <unparseable>": "Failed to parse <meta> node: <nil>, <unparseable>",
		// The same secrets outside a URL.
		"host=db password = hunter2 port=zz":       "host=db password = … port=zz",
		"host=db user=u password=hunter2 dbname=x": "host=db user=u password=… dbname=x",
		`password='two words' dbname=x`:            "password=… dbname=x",
		"Credential=AKIA/2026, Signature=abc":      "Credential=…, Signature=…",
	}
	for in, want := range cases {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
		if got := Redact(want); got != want {
			t.Errorf("a second mask changed %q to %q", want, got)
		}
	}
}

func TestTheProcessLoggerRedactsEveryStringAttribute(t *testing.T) {
	var buf bytes.Buffer
	lg := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{ReplaceAttr: redactAttr}))
	lg.With("account", "ana@example.com").
		WithGroup("device").
		Info("resumed device 5511999998888@s.whatsapp.net", "chat", "5511777776666@s.whatsapp.net")
	out := buf.String()
	for _, secret := range []string{"5511999998888", "5511777776666", "ana@"} {
		if strings.Contains(out, secret) {
			t.Errorf("%q reached the log: %s", secret, out)
		}
	}
	if !strings.Contains(out, "…8888@s.whatsapp.net") || !strings.Contains(out, "a…@example.com") {
		t.Errorf("the masked forms are missing: %s", out)
	}
}

// net/http's own error, not one written here: it is what an upload to
// WhatsApp that fails puts in the log, with the whole URL in it.
func TestAnHTTPErrorLosesItsURLsQuery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://media.example/mms/image/x?auth=live-token&token=other", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = http.DefaultClient.Do(req) //nolint:bodyclose // it never answers
	if err == nil || !strings.Contains(err.Error(), "live-token") {
		t.Fatalf("the error no longer names the URL, so this test proves nothing: %v", err)
	}
	for name, handler := range map[string]func(*bytes.Buffer, *slog.HandlerOptions) slog.Handler{
		"json": func(b *bytes.Buffer, o *slog.HandlerOptions) slog.Handler { return slog.NewJSONHandler(b, o) },
		"text": func(b *bytes.Buffer, o *slog.HandlerOptions) slog.Handler { return slog.NewTextHandler(b, o) },
	} {
		var buf bytes.Buffer
		slog.New(handler(&buf, &slog.HandlerOptions{ReplaceAttr: redactAttr})).
			Error("upload to WhatsApp failed", "error", fmt.Errorf("sending: %w", err))
		if out := buf.String(); strings.Contains(out, "live-token") || strings.Contains(out, "other") ||
			!strings.Contains(out, "media.example/mms/image/x?…") || !strings.Contains(out, "context canceled") {
			t.Errorf("%s: %s", name, out)
		}
	}
}

type stringer struct{ to string }

func (s stringer) MarshalText() ([]byte, error) { return []byte(s.to), nil }

type panics struct{ with string }

func (p panics) MarshalJSON() ([]byte, error) { panic(p.with) }

type nilError struct{ text string }

func (e *nilError) Error() string { return e.text }

func TestEveryKindOfAttributeIsRedacted(t *testing.T) {
	const phone = "5511999998888"
	for name, v := range map[string]any{
		"error":       errors.New("no session for " + phone + "@s.whatsapp.net"),
		"text value":  stringer{phone + "@s.whatsapp.net"},
		"list":        []string{"a", phone + "@lid"},
		"struct":      struct{ Chat string }{phone + "@g.us"},
		"map":         map[string]any{phone + "@lid": 1},
		"unencodable": map[string]any{phone + "@lid": func() {}},
		"panics":      panics{phone + "@lid"},
	} {
		var buf bytes.Buffer
		slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{ReplaceAttr: redactAttr})).Warn("x", "v", v)
		if out := buf.String(); strings.Contains(out, phone) || !strings.Contains(out, "…8888@") || !json.Valid(buf.Bytes()) {
			t.Errorf("%s: %s", name, out)
		}
	}
}

// What holds nothing to mask is logged exactly as before.
func TestOtherAttributesKeepTheirShape(t *testing.T) {
	var none *nilError
	attrs := []any{
		"n", 1234567890123, "d", time.Second, "at", time.Unix(0, 0).UTC(), "b", true, "nil", nil,
		"list", []int64{1766700000123, 2}, "map", map[string]int{"a": 1}, "level", slog.LevelWarn,
		"id", uuid.MustParse("019a0000-0000-7000-8000-000000000001"),
	}
	var plain, redacted bytes.Buffer
	drop := func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}
	slog.New(slog.NewJSONHandler(&plain, &slog.HandlerOptions{ReplaceAttr: drop})).Info("x", attrs...)
	slog.New(slog.NewJSONHandler(&redacted, &slog.HandlerOptions{ReplaceAttr: func(g []string, a slog.Attr) slog.Attr {
		return redactAttr(g, drop(g, a))
	}})).Info("x", attrs...)
	if plain.String() != redacted.String() {
		t.Errorf("changed:\n%s%s", plain.String(), redacted.String())
	}
	redacted.Reset()
	slog.New(slog.NewJSONHandler(&redacted, &slog.HandlerOptions{ReplaceAttr: redactAttr})).Info("x", "error", error(none))
	if !strings.Contains(redacted.String(), "nil") {
		t.Errorf("a nil error in an interface: %s", redacted.String())
	}
}

// Only what has to be masked in a value changes: a number beside it is still
// a number.
func TestAMaskedValueKeepsItsShape(t *testing.T) {
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{ReplaceAttr: redactAttr})).
		Info("x", "v", struct {
			Chat string  `json:"chat"`
			At   []int64 `json:"at"`
		}{"5511999998888@lid", []int64{1766700000123}})
	if !strings.Contains(buf.String(), `"v":{"at":[1766700000123],"chat":"…8888@lid"}`) {
		t.Error(buf.String())
	}
}

func TestStderrIsMasked(t *testing.T) {
	var out bytes.Buffer
	const line = "fatal: 5511999998888@lid password=hunter2\n"
	n, err := io.WriteString(Stderr(&out), line)
	if err != nil || n != len(line) || out.String() != "fatal: …8888@lid password=…\n" {
		t.Errorf("%d %v %q", n, err, out.String())
	}
}

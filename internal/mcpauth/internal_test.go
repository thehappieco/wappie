package mcpauth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"whatserver2/internal/store"
)

// The replay cache refuses a nonce it holds, forgets one once its timestamp
// could no longer pass, and fails closed when full of live nonces.
func TestReplayCache(t *testing.T) {
	now := time.Unix(1_790_300_000, 0)
	c := newReplayCache(2)
	if err := c.admit(DirectionToGo, "enclave", "a", now.Unix(), now); err != nil {
		t.Fatal(err)
	}
	if err := c.admit(DirectionToGo, "enclave", "a", now.Unix(), now); !errors.Is(err, errReplay) {
		t.Fatalf("same nonce: %v", err)
	}
	// The key includes direction and reader.
	if err := c.admit(DirectionToReader, "enclave", "a", now.Unix(), now); err != nil {
		t.Fatalf("other direction: %v", err)
	}
	if err := c.admit(DirectionToGo, "staging", "a", now.Unix(), now); !errors.Is(err, errReplayFull) {
		t.Fatalf("a third live nonce in a cache of two: %v", err)
	}
	// Sixty-one seconds on, every entry has lapsed and the sweep frees room.
	later := now.Add(61 * time.Second)
	if err := c.admit(DirectionToGo, "staging", "a", later.Unix(), later); err != nil {
		t.Fatalf("after the entries lapsed: %v", err)
	}
	if err := c.admit(DirectionToGo, "enclave", "a", later.Unix(), later); err != nil {
		t.Fatalf("a lapsed nonce is new again: %v", err)
	}
	if c.Len() != 2 {
		t.Fatalf("cache holds %d entries after the sweep", c.Len())
	}
}

// A full replay cache answers 503 to a request that is otherwise good.
func TestReplayCacheFullAnswers503(t *testing.T) {
	h := &Handler{
		Attested: []*AttestedReader{{ID: "enclave", Secrets: []string{"s"}, Peers: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}},
		Log:      slog.New(slog.DiscardHandler),
	}
	mux := http.NewServeMux()
	h.Mount(mux)
	h.replay = newReplayCache(1)
	send := func(nonce string) int {
		ts := time.Now().Unix()
		req := httptest.NewRequest(http.MethodPost, "/v1/mcp/enclave/connections/not-a-uuid/revoke", nil)
		req.RemoteAddr = "127.0.0.1:1"
		req.Header.Set(HeaderReader, "enclave")
		req.Header.Set(HeaderTimestamp, itoa(ts))
		req.Header.Set(HeaderNonce, nonce)
		req.Header.Set(HeaderSignature, Signature("s", DirectionToGo, "enclave", "POST", req.RequestURI, itoa(ts), nonce, nil))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code == http.StatusServiceUnavailable && !strings.Contains(w.Body.String(), `"replay_cache_full"`) {
			t.Fatalf("503 without its code: %s", w.Body)
		}
		return w.Code
	}
	// The first passes the guard and the route answers 404 for a bad id.
	if code := send(strings.Repeat("A", 22)); code != http.StatusNotFound {
		t.Fatalf("first: %d", code)
	}
	if code := send(strings.Repeat("B", 22)); code != http.StatusServiceUnavailable {
		t.Fatalf("second: %d", code)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// The request map expires entries, and when full forgets the one closest to
// expiry rather than refusing to learn a new request.
func TestRequestCacheBounds(t *testing.T) {
	c := newRequestCache()
	now := time.Now()
	c.put("old", requestEntry{reader: "hosted"}, now.Add(-requestTTL))
	if _, ok := c.get("old", now); ok {
		t.Fatal("an expired entry was returned")
	}
	for i := range requestCap {
		c.put(itoa(int64(i)), requestEntry{reader: "enclave"}, now.Add(time.Duration(i)*time.Millisecond))
	}
	c.put("new", requestEntry{reader: "enclave", prepared: true, kid: "k"}, now.Add(time.Hour))
	if len(c.entries) > requestCap {
		t.Fatalf("map grew to %d", len(c.entries))
	}
	if e, ok := c.get("new", now.Add(time.Hour)); !ok || !e.prepared || e.kid != "k" {
		t.Fatalf("new entry = %+v %v", e, ok)
	}
	if _, ok := c.entries["old"]; ok {
		t.Fatal("the expired entry survived a sweep")
	}
	if _, ok := c.entries["0"]; ok {
		t.Fatal("the entry closest to expiry survived a full map")
	}
}

// capture collects log records for the health test.
type capture struct {
	records []slog.Record
}

func (c *capture) Enabled(context.Context, slog.Level) bool { return true }
func (c *capture) Handle(_ context.Context, r slog.Record) error {
	c.records = append(c.records, r)
	return nil
}
func (c *capture) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *capture) WithGroup(string) slog.Handler      { return c }

func (c *capture) last() (slog.Level, string, map[string]string) {
	r := c.records[len(c.records)-1]
	attrs := map[string]string{}
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.String()
		return true
	})
	return r.Level, r.Message, attrs
}

// The health check logs fingerprints, never whole values it does not need,
// warns after three misses in a row and when the certificate is short.
func TestCheckReader(t *testing.T) {
	answer := `{}`
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		//nolint:errcheck // test server
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)
	logs := &capture{}
	h := &Handler{Log: slog.New(logs)}
	a := &AttestedReader{ID: "enclave", Relay: &SignedRelay{ReaderID: "enclave", BaseURL: srv.URL, Secret: "s", Client: srv.Client()}}
	ctx := context.Background()

	health := func(days int) string {
		b, err := json.Marshal(map[string]any{
			"ok": true, "reader_id": "enclave", "reader_version": "0.2.0", "boot_id": "0011223344556677", "state": "ready",
			"pcr0": strings.Repeat("ab", 48), "tls_spki_sha256": strings.Repeat("cd", 32), "policy_sha256": strings.Repeat("ef", 32),
			"cert_not_after": time.Now().Add(time.Duration(days)*24*time.Hour + time.Hour), "relay_secrets": 2,
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	answer = health(60)
	if failures := h.checkReader(ctx, a, 0); failures != 0 {
		t.Fatalf("failures = %d", failures)
	}
	level, _, attrs := logs.last()
	if level != slog.LevelInfo || attrs["pcr0"] != strings.Repeat("ab", 6) || attrs["spki"] != strings.Repeat("cd", 6) ||
		attrs["policy"] != strings.Repeat("ef", 6) || attrs["cert_days_left"] != "60" || attrs["relay_secrets"] != "2" {
		t.Fatalf("health line = %v %v", level, attrs)
	}

	status, answer = http.StatusServiceUnavailable, `{"code":"starting"}`
	failures := 0
	for i := 1; i <= 3; i++ {
		failures = h.checkReader(ctx, a, failures)
		want := slog.LevelInfo
		if i == healthFailures {
			want = slog.LevelWarn
		}
		if level, _, _ := logs.last(); level != want {
			t.Fatalf("miss %d logged at %v, want %v", i, level, want)
		}
	}
	if failures != 3 {
		t.Fatalf("failures = %d", failures)
	}

	status, answer = http.StatusOK, health(10)
	if failures = h.checkReader(ctx, a, failures); failures != 0 {
		t.Fatalf("failures after recovery = %d", failures)
	}
	if level, msg, _ := logs.last(); level != slog.LevelWarn || !strings.Contains(msg, "expiry") {
		t.Fatalf("a ten-day certificate: %v %q", level, msg)
	}
}

// A connection's standing carries its expiry in UTC, for the hosted and the
// attested reply alike, whatever zone the database driver handed it in.
func TestStandingReplyExpiryIsUTC(t *testing.T) {
	zone := time.FixedZone("UTC+2", 2*60*60)
	at := time.Date(2026, 10, 26, 14, 30, 0, 0, zone)
	service := uuid.New()
	for name, attested := range map[string]bool{"hosted": false, "attested": true} {
		raw, err := json.Marshal(standingReply(store.StatusAnswer{Status: "active", ExpiresAt: at, Kind: "content", ServiceUserID: &service}, attested, standingNow{}))
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got["expires_at"] != "2026-10-26T12:30:00Z" {
			t.Fatalf("%s: expires_at = %v", name, got["expires_at"])
		}
		if _, carries := got["service_user_id"]; carries != attested {
			t.Fatalf("%s: reply = %s", name, raw)
		}
	}
}

// The attested reply always carries media and media_off, the list never as
// null, and send and send_self, send as null when the connection may not
// send; the hosted reader's keeps its two fields whatever it is handed.
func TestStandingReplyMediaAndSend(t *testing.T) {
	service := uuid.New()
	answer := store.StatusAnswer{Status: "active", ExpiresAt: time.Now(), Kind: "content", ServiceUserID: &service, Media: true}
	for name, tc := range map[string]struct {
		attested bool
		now      standingNow
		want     string
	}{
		"hosted":             {false, standingNow{media: true, mediaOff: []string{"pdf"}, send: "draft", sendSelf: true}, ``},
		"attested, no media": {true, standingNow{}, `"media":false,"media_off":[],"send":null,"send_self":false`},
		"attested, media":    {true, standingNow{media: true, mediaOff: []string{"pdf", "zip"}}, `"media":true,"media_off":["pdf","zip"],"send":null,"send_self":false`},
		"attested, drafts":   {true, standingNow{send: "draft"}, `"media":false,"media_off":[],"send":"draft","send_self":false`},
		"attested, own chat": {true, standingNow{send: "draft", sendSelf: true}, `"media":false,"media_off":[],"send":"draft","send_self":true`},
		// The own chat rides on send: without it, never true.
		"attested, own chat alone": {true, standingNow{sendSelf: true}, `"media":false,"media_off":[],"send":null,"send_self":false`},
	} {
		raw, err := json.Marshal(standingReply(answer, tc.attested, tc.now))
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		if !tc.attested {
			if len(fields) != 2 {
				t.Fatalf("%s: reply = %s", name, raw)
			}
			continue
		}
		if !strings.HasSuffix(string(raw), ","+tc.want+"}") {
			t.Fatalf("%s: reply = %s", name, raw)
		}
	}
}

// The sends' background checks: one per connection and number a minute,
// at most sendChecksInFlight at once, the rest skipped; a key checked over
// a minute ago is checked again, and the old keys are forgotten.
func TestSendChecks(t *testing.T) {
	now := time.Unix(1_790_300_000, 0)
	c := newSendChecks()
	if !c.start("a/1", now) {
		t.Fatal("the first check")
	}
	<-c.slots
	if c.start("a/1", now.Add(30*time.Second)) {
		t.Fatal("the same connection and number within the minute")
	}
	for i := range sendChecksInFlight {
		if !c.start("b/"+strconv.Itoa(i), now) {
			t.Fatalf("check %d of the slots", i)
		}
	}
	if c.start("c/1", now) {
		t.Fatal("a check past the slots")
	}
	if _, ok := c.seen["c/1"]; ok {
		t.Fatal("a skipped check counted as checked")
	}
	<-c.slots
	if !c.start("c/1", now) {
		t.Fatal("a check once a slot is free")
	}
	for range len(c.slots) {
		<-c.slots
	}
	later := now.Add(sendCheckEvery)
	if !c.start("a/1", later) || len(c.seen) != 1 {
		t.Fatalf("a minute on: %d keys", len(c.seen))
	}
}

// The revoke-only link's page speaks the company's language cookie
// (thehappie_locale, platform decision 0052) where it arrives, its English
// as the web client's own French or German where that cookie keeps one, and
// Accept-Language otherwise: with no cookie, one outside pt-BR, en and es,
// or two that disagree.
func TestRevokePageLanguage(t *testing.T) {
	for _, c := range []struct {
		cookies []string
		accept  string
		want    string
	}{
		{nil, "", "en"},
		{nil, "fr-FR,es;q=0.8", "fr"},
		{nil, "pt-BR,pt;q=0.9", "pt"},
		{[]string{"thehappie_locale=es"}, "fr-FR", "es"},
		{[]string{"thehappie_locale=pt-BR"}, "de", "pt"},
		{[]string{"thehappie_locale=en"}, "pt-BR", "en"},
		{[]string{"other=1", "thehappie_locale=es", "wappie_theme=dark"}, "", "es"},
		// Two that agree are one; two that disagree, none.
		{[]string{"thehappie_locale=es", "thehappie_locale=es"}, "de", "es"},
		{[]string{"thehappie_locale=es", "thehappie_locale=pt-BR"}, "de", "de"},
		// Outside the cookie's three: none. An emptied one: none.
		{[]string{"thehappie_locale=fr"}, "pt", "pt"},
		{[]string{"thehappie_locale=pt"}, "es", "es"},
		{[]string{"thehappie_locale=EN"}, "de", "de"},
		{[]string{"thehappie_locale="}, "es", "es"},
		{[]string{"thehappie_locales=es"}, "pt", "pt"},
		// The company's English is the client's French or German, kept in its own cookie.
		{[]string{"thehappie_locale=en", "wappie_locale=fr"}, "pt", "fr"},
		{[]string{"wappie_locale=de", "thehappie_locale=en"}, "", "de"},
		{[]string{"thehappie_locale=en", "wappie_locale=es"}, "fr", "en"},
		{[]string{"thehappie_locale=en", "wappie_locale=fr", "wappie_locale=de"}, "fr", "en"},
		// Portuguese or Spanish from the company's cookie wins over the client's own.
		{[]string{"thehappie_locale=es", "wappie_locale=fr"}, "fr", "es"},
		// The client's own alone is not the company's: Accept-Language, as before.
		{[]string{"wappie_locale=fr"}, "es", "es"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/v1/mcp/revoke-link/x", nil)
		if c.cookies != nil {
			r.Header.Set("Cookie", strings.Join(c.cookies, "; "))
		}
		if c.accept != "" {
			r.Header.Set("Accept-Language", c.accept)
		}
		if got := revokePageLanguage(r); got != c.want {
			t.Errorf("cookies %v, Accept-Language %q: %s, want %s", c.cookies, c.accept, got, c.want)
		}
	}
}

// A consent request's id opens its description to whoever holds it, so a
// reader that does not answer must not put it in the log.
func TestAnUnavailableReaderDoesNotNameTheRequest(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	const id = "request-id-in-the-path"
	for name, get := range map[string]func(context.Context, string) (json.RawMessage, error){
		"loopback": (&Relay{BaseURL: srv.URL, Secret: "s"}).Descriptor,
		"signed":   (&SignedRelay{ReaderID: "enclave", BaseURL: srv.URL, Secret: "s", Client: srv.Client()}).Descriptor,
	} {
		_, err := get(context.Background(), id)
		if !errors.Is(err, ErrReaderUnavailable) || strings.Contains(err.Error(), id) || !strings.Contains(err.Error(), "refused") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A deadline is still told from a refusal.
	slow := &url.Error{Op: "Get", URL: "http://reader/" + id, Err: context.DeadlineExceeded}
	if !errors.Is(withoutURL(slow), context.DeadlineExceeded) {
		t.Error("the cause was lost")
	}
}

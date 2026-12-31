package obs

import (
	"strings"
	"testing"
)

// TestRedactMasksAPlatformTokensSecret: a platform token keeps its selector,
// which the logs name it by, and loses its secret: one with no digit in it,
// one cut short, one in upper case, in a header, a URL or a quoted value.
func TestRedactMasksAPlatformTokensSecret(t *testing.T) {
	const selector = "thc_0123456789abcdef"
	noDigit := strings.Repeat("aBcD-_x", 6) + "Z"
	for _, c := range []struct{ in, want string }{
		{selector + "." + noDigit, selector + ".…"},
		{"Authorization: Bearer " + selector + "." + noDigit + ", next", "Authorization: Bearer " + selector + ".…, next"},
		{`"` + selector + "." + noDigit[:20] + `"`, `"` + selector + `.…"`},
		{strings.ToUpper(selector + "." + noDigit), strings.ToUpper(selector) + ".…"},
		{"selector " + selector + " stopped", "selector " + selector + " stopped"},
	} {
		if got := Redact(c.in); got != c.want {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := Redact("https://x.test/a?k=" + selector + "." + noDigit); strings.Contains(got, noDigit) {
		t.Errorf("in a URL: %q", got)
	}
}

package membership

import "slices"

// sentEndReasons are the end reasons Wappie sends for a connection of the
// mcp section and for an integration: the kit's list for Wappie as of
// v0.15.0, held here and not read from the kit, so that a kit release never
// starts to send a word by itself. kc.EndReasons has one more since v0.16.0,
// credentials_revoked (a recovery of the person's account ended it), which
// store holds and Wappie does not send yet: a platform on an earlier kit
// refuses the whole section that carries it, so from the first one sent
// neither side goes back below the release that knows the word.
var sentEndReasons = []string{
	"console", "reader", "reuse_detected", "relay_failed", "pending_expired", "expired", "service_removed",
	"service_disabled", "member_removed", "member_disabled", "access_lost", "ai_key_deleted", "replaced", "idle",
}

// sentEndReason is a stored reason as the platform is told it, null for one
// Wappie does not send.
func sentEndReason(stored string) *string {
	if !slices.Contains(sentEndReasons, stored) {
		return nil
	}
	return &stored
}

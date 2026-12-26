package wa

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"strings"

	waBinary "go.mau.fi/whatsmeow/binary"
	"go.mau.fi/whatsmeow/types"
	waLog "go.mau.fi/whatsmeow/util/log"
)

// slogAdapter routes whatsmeow's logging into the process logger.
//
// whatsmeow predates log/slog and has its own printf-style interface. Without
// this adapter its output would go somewhere else entirely, which is how the v1
// server ended up with one stray log.Printf that silently swallowed pairing
// failures because nothing was watching stderr.
type slogAdapter struct {
	lg     *slog.Logger
	module string
	wire   bool
	// redactJIDs prints a JID argument as its server only: a pairing's
	// logger, whose JIDs are a phone number.
	redactJIDs bool
}

// NewWALogger adapts a slog.Logger to whatsmeow's logger interface.
//
// Debug output is dropped. whatsmeow's debug level logs every binary node in
// both directions, which is every message in the clear — the exact thing the
// sealed archive exists to keep off disk. A log level is a knob somebody turns
// during an incident, and "everyone's messages are now in the log aggregator"
// is not a consequence a knob should have. See NewWireLogger.
func NewWALogger(lg *slog.Logger, module string) waLog.Logger {
	return &slogAdapter{lg: lg, module: module}
}

// NewWireLogger is NewWALogger with whatsmeow's debug output included.
//
// For development only. The caller is expected to have refused this in
// production already (config does), and the name says what it does so a call
// site cannot look innocuous.
func NewWireLogger(lg *slog.Logger, module string) waLog.Logger {
	return &slogAdapter{lg: lg, module: module, wire: true}
}

func (a *slogAdapter) log(level slog.Level, msg string, args ...any) {
	if !a.lg.Enabled(context.Background(), level) {
		return
	}
	if a.redactJIDs {
		args = redactJIDArgs(args)
	}
	if !a.wire {
		args = outlineNodeArgs(args)
	}
	// whatsmeow formats its own messages printf-style, so the arguments are
	// substitution values, not slog key/value pairs.
	a.lg.Log(context.Background(), level, fmt.Sprintf(msg, args...), "module", a.module)
}

// redactJIDArgs replaces every JID among a log line's arguments with its
// server alone.
func redactJIDArgs(args []any) []any {
	out := make([]any, len(args))
	for i, arg := range args {
		switch v := arg.(type) {
		case types.JID:
			out[i] = redactedJID(v)
		case *types.JID:
			if v == nil {
				out[i] = "<nil>"
			} else {
				out[i] = redactedJID(*v)
			}
		default:
			out[i] = arg
		}
	}
	return out
}

// outlineNodeArgs replaces every WhatsApp node among a log line's arguments
// with its outline. whatsmeow prints a node whole at WARN and ERROR when it
// is slow or unknown, and a node carries names, group subjects, status texts
// and tokens, which no pattern can tell from the rest.
func outlineNodeArgs(args []any) []any {
	out := make([]any, len(args))
	for i, arg := range args {
		switch v := arg.(type) {
		case waBinary.Node:
			out[i] = nodeOutline(v)
		case *waBinary.Node:
			if v == nil {
				out[i] = "<nil>"
			} else {
				out[i] = nodeOutline(*v)
			}
		case []waBinary.Node:
			each := make([]string, len(v))
			for i, n := range v {
				each[i] = nodeOutline(n)
			}
			out[i] = each
		default:
			out[i] = arg
		}
	}
	return out
}

// plainWord is an attribute's value that is one of the protocol's own words
// or codes.
var plainWord = regexp.MustCompile(`^[a-z0-9_:-]{1,32}$`)

// nodeOutline is a node's tag, the few attributes that say what kind it is,
// and its children's tags: enough to tell a refusal's code, never a content.
// Not in XML, which the log's own mask cuts wherever it meets it.
func nodeOutline(n waBinary.Node) string {
	const most = 8
	words := []string{n.Tag}
	for _, name := range []string{"type", "xmlns", "code", "reason", "location"} {
		if v := fmt.Sprint(n.Attrs[name]); n.Attrs[name] != nil && plainWord.MatchString(v) {
			words = append(words, name+"="+v)
		}
	}
	children := n.GetChildren()
	for i, child := range children {
		if i == most {
			words = append(words, fmt.Sprintf("and %d more", len(children)-most))
			break
		}
		words = append(words, "+"+child.Tag)
	}
	return "[node " + strings.Join(words, " ") + "]"
}

func redactedJID(j types.JID) string {
	if j.IsEmpty() {
		return ""
	}
	return "<redacted>@" + j.Server
}

func (a *slogAdapter) Errorf(msg string, args ...any) { a.log(slog.LevelError, msg, args...) }
func (a *slogAdapter) Warnf(msg string, args ...any)  { a.log(slog.LevelWarn, msg, args...) }
func (a *slogAdapter) Infof(msg string, args ...any)  { a.log(slog.LevelInfo, msg, args...) }

// Debugf is a no-op unless the wire log was asked for explicitly. This is
// where message plaintext would otherwise reach the log.
func (a *slogAdapter) Debugf(msg string, args ...any) {
	if !a.wire {
		return
	}
	a.log(slog.LevelDebug, msg, args...)
}

func (a *slogAdapter) Sub(module string) waLog.Logger {
	return &slogAdapter{lg: a.lg, module: a.module + "/" + module, wire: a.wire, redactJIDs: a.redactJIDs}
}

package wa

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	signallog "go.mau.fi/libsignal/logger"
	"go.mau.fi/libsignal/protocol"
	waBinary "go.mau.fi/whatsmeow/binary"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
)

// whatsmeow logs every binary node at debug level, which is every message in
// the clear. The adapter is the one place that can stop that reaching a log
// file, so it is tested as a property rather than trusted as a comment.
func TestDebugOutputIsDroppedUnlessTheWireLogWasAskedFor(t *testing.T) {
	var buf bytes.Buffer
	lg := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	NewWALogger(lg, "device").Debugf("<message from=%s>hello</message>", "5511@s.whatsapp.net")
	NewWALogger(lg, "device").Sub("recv").Debugf("node %s", "body")
	if buf.Len() != 0 {
		t.Fatalf("debug output reached the log even though nobody asked for the wire log:\n%s", buf.String())
	}

	NewWALogger(lg, "device").Infof("connected as %s", "device")
	if !strings.Contains(buf.String(), "connected") {
		t.Fatal("info output was dropped too; only debug should be")
	}

	buf.Reset()
	NewWireLogger(lg, "device").Sub("recv").Debugf("node %s", "body")
	if !strings.Contains(buf.String(), "node body") {
		t.Fatal("the wire logger should pass debug output through")
	}
}

// whatsmeow prints a node whole when it is slow or unknown to it. What says
// which node it was stays; whom it is about and what it says does not.
func TestANodeIsLoggedAsItsOutline(t *testing.T) {
	node := waBinary.Node{
		Tag: "notification",
		Attrs: waBinary.Attrs{
			"type": "w:gp2", "code": 401, "id": "secret-id", "notify": "Ana Push Name", "reason": "Not a plain word",
			"from": types.NewJID("120363012345678901", types.GroupServer),
		},
		Content: []waBinary.Node{
			{Tag: "subject", Attrs: waBinary.Attrs{"subject": "Family dinner"}},
			{Tag: "ref", Content: []byte("pairing-secret")},
		},
	}
	const want = `[node notification type=w:gp2 code=401 +subject +ref]`
	for name, arg := range map[string]any{"pointer": &node, "value": node, "list": []waBinary.Node{node}} {
		var buf bytes.Buffer
		NewWALogger(slog.New(slog.NewTextHandler(&buf, nil)), "device").Warnf("slow: %s", arg)
		got := strings.ReplaceAll(buf.String(), `\"`, `"`)
		if !strings.Contains(got, want) {
			t.Errorf("%s: want %s in %s", name, want, got)
		}
		for _, secret := range []string{"Ana", "Family", "secret", "120363", "plain word"} {
			if strings.Contains(got, secret) {
				t.Errorf("%s: %q reached the log: %s", name, secret, got)
			}
		}
	}
	many := waBinary.Node{Tag: "list", Content: make([]waBinary.Node, 10)}
	if got := nodeOutline(many); !strings.HasSuffix(got, "+ and 2 more]") {
		t.Errorf("a long list: %s", got)
	}
	var none *waBinary.Node
	if got := outlineNodeArgs([]any{none, "text", 3}); got[0] != "<nil>" || got[1] != "text" || got[2] != 3 {
		t.Errorf("other arguments changed: %v", got)
	}
}

// The wire log is asked for to see the nodes themselves.
func TestTheWireLogKeepsTheNode(t *testing.T) {
	var buf bytes.Buffer
	NewWireLogger(slog.New(slog.NewTextHandler(&buf, nil)), "device").Warnf("slow: %s", &waBinary.Node{Tag: "iq", Attrs: waBinary.Attrs{"id": "abc"}})
	if !strings.Contains(buf.String(), "abc") {
		t.Error(buf.String())
	}
}

// The Signal library's own line, for a message it cannot read, is a record of
// the log like any other, and its debug lines are none.
func TestTheSignalLibraryLogsThroughTheLogger(t *testing.T) {
	before := signallog.Logger
	t.Cleanup(func() { signallog.Logger = before })
	var buf bytes.Buffer
	LogSignal(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))

	signallog.Debug("Decrypting ciphertext body: ", "hello")
	if buf.Len() != 0 {
		t.Fatalf("a debug line reached the log: %s", buf.String())
	}
	if _, err := protocol.NewSignalMessageFromBytes([]byte("\x33not a message"), store.SignalProtobufSerializer.SignalMessage); err == nil {
		t.Fatal("the library read a message that is none, so this test proves nothing")
	}
	if got := buf.String(); !strings.Contains(got, "level=ERROR") || !strings.Contains(got, "signal message: ") || !strings.Contains(got, "module=signal caller=ProtoBufferSerializer.go:") {
		t.Errorf("the library's line: %q", got)
	}
}

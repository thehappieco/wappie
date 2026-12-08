package main

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"testing"

	"whatserver2/internal/config"
	"whatserver2/internal/wa"
)

func TestLinkedDeviceNameMatchesConfig(t *testing.T) {
	if config.WALinkedDeviceName != wa.LinkedDeviceName {
		t.Fatalf("config names links %q, wa registers %q", config.WALinkedDeviceName, wa.LinkedDeviceName)
	}
}

func TestLogObsoleteDeviceName(t *testing.T) {
	for _, tc := range []struct{ old, want string }{
		{"", ""},
		{"whappie cloud", `level=WARN msg="WS_WA_DEVICE_NAME is obsolete and can be removed; new WhatsApp links are named wappie and existing links keep their name until linked again" value="whappie cloud"`},
	} {
		var buf bytes.Buffer
		cfg := config.Config{WADeviceName: config.WALinkedDeviceName, WADeviceNameObsolete: tc.old}
		logObsoleteSettings(cfg, slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{
			ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
				if a.Key == slog.TimeKey {
					return slog.Attr{}
				}
				return a
			},
		})))
		if got := strings.TrimSpace(buf.String()); got != tc.want {
			t.Fatalf("obsolete %q logged %q, want %q", tc.old, got, tc.want)
		}
	}
}

// The warning is documented as one line at start, right after "starting". In
// serve (runServe), logObsoleteSettings is called once, after that line.
func TestServeLogsObsoleteSettingsAfterStarting(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "runServe" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch f := call.Fun.(type) {
			case *ast.Ident:
				if f.Name == "logObsoleteSettings" {
					order = append(order, f.Name)
				}
			case *ast.SelectorExpr:
				if f.Sel.Name != "Info" || len(call.Args) == 0 {
					return true
				}
				if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Value == strconv.Quote("starting") {
					order = append(order, "starting")
				}
			}
			return true
		})
	}
	if !slices.Equal(order, []string{"starting", "logObsoleteSettings"}) {
		t.Fatalf("serve's order: %v", order)
	}
}

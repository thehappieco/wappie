package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"whatserver2/internal/obs"
)

// What the program says as it stops goes to its unit's journal without the
// logger, so it is masked on its own.
func TestWhatTheProgramStopsWithIsMasked(t *testing.T) {
	cause := fmt.Errorf(`parse "postgres://user:hunter2@db/x": %w for 5511999998888@s.whatsapp.net`, errors.New("no route"))
	for name, tc := range map[string]struct {
		err  error
		code int
	}{
		"fatal":   {cause, 1},
		"exit":    {exitError{code: 3, err: cause}, 3},
		"usage":   {usageError{cause.Error()}, 2},
		"nothing": {nil, 0},
		"silent":  {exitError{code: 1}, 1},
	} {
		var out bytes.Buffer
		if code := exitCode(tc.err, obs.Stderr(&out)); code != tc.code {
			t.Errorf("%s: exit %d, want %d", name, code, tc.code)
		}
		said := tc.code != 0 && name != "silent"
		if got := out.String(); strings.Contains(got, "hunter2") || strings.Contains(got, "55119") || strings.Contains(got, "no route") != said {
			t.Errorf("%s: %q", name, got)
		}
	}
}

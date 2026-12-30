package restapi

import (
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An answer JSON cannot carry is an error, never an empty success.
func TestAnAnswerThatCannotBeWrittenIsAnError(t *testing.T) {
	w := httptest.NewRecorder()
	writeJSON(w, http.StatusOK, map[string]float64{"lat": math.NaN()})
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), `"internal"`) {
		t.Errorf("answered %d %q", w.Code, w.Body)
	}
}

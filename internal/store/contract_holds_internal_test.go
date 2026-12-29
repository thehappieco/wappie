package store

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

// An open hold whose person is gone is an error wherever the person is
// needed, never a crash of the pass.
func TestForgottenHoldDoesNotPanic(t *testing.T) {
	ctx := context.Background()
	h := heldAccount{Hold: Hold{ID: uuid.New(), Workspace: uuid.New(), Sub: uuid.New()}}
	if _, err := h.readmit(ctx, nil, "member", ""); err == nil {
		t.Error("a return of nobody")
	}
	if _, err := h.savedKeysEndTx(ctx, nil, HoldGone); err == nil {
		t.Error("the saved AI keys of nobody")
	}
	if _, err := h.emptyTx(ctx, nil, []uuid.UUID{uuid.New()}); err == nil {
		t.Error("nobody's saved AI keys emptied")
	}
	if _, err := h.savedKeysAction(1); err == nil {
		t.Error("nobody's saved AI keys told")
	}
}

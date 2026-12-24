package membership

import (
	"context"
	"time"

	"whatserver2/internal/store"
)

// stateFor is how long a process trusts the contract's state it read: a
// switch of mode reaches every returning sign-in and every freshness check
// within it (the plan's 4.4). A new account never uses it: whether Wappie
// may still choose its home is read afresh (Observed).
const stateFor = 5 * time.Second

// cachedState is contract_state as read at most ModeCache ago.
func (m *Members) cachedState(ctx context.Context) (store.ContractState, error) {
	keep := m.ModeCache
	if keep == 0 {
		keep = stateFor
	}
	m.mu.Lock()
	if keep > 0 && !m.read.IsZero() && time.Since(m.read) < keep {
		s := m.state
		m.mu.Unlock()
		return s, nil
	}
	m.mu.Unlock()
	s, err := m.Contract.State(ctx)
	if err != nil {
		return store.ContractState{}, err
	}
	m.mu.Lock()
	m.state, m.read = s, time.Now()
	m.mu.Unlock()
	return s, nil
}

// mode is the contract's mode as this process knows it: read at most
// ModeCache ago, or, when the read fails, the last one it read, however
// old. It errs only when the read fails and it never read one.
func (m *Members) mode(ctx context.Context) (string, error) {
	s, err := m.cachedState(ctx)
	if err == nil {
		return s.Mode, nil
	}
	m.log().Warn("contract: could not read the contract's state", "error", err)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.read.IsZero() {
		return "", err
	}
	return m.state.Mode, nil
}

// enforcing reports whether refusals bind now. A state never read counts as
// enforce: the gated act fails closed.
func (m *Members) enforcing(ctx context.Context) bool {
	mode, err := m.mode(ctx)
	return err != nil || mode == store.ContractEnforce
}

// on reports whether the contract is on, by the mode this process knows:
// the modes in which returning sign-ins subscribe and freshness is checked
// (the plan's DB2). That is every mode but off. A state never read counts
// as on, so no gate opens for it; a process that read off once stays off
// through a database fault.
func (m *Members) on(ctx context.Context) bool {
	mode, err := m.mode(ctx)
	return err != nil || mode != store.ContractOff
}

// Observed reports whether the contract was ever switched to observe, read
// afresh: from then on a new account's home is the platform's, in every
// mode, and an account the platform does not answer for is refused rather
// than given a home of Wappie's choosing (the plan's DB2).
func (m *Members) Observed(ctx context.Context) (bool, error) {
	s, err := m.Contract.State(ctx)
	if err != nil {
		return false, err
	}
	return s.Observed(), nil
}

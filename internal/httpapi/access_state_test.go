package httpapi

import "testing"

func TestAccessStateRevocation(t *testing.T) {
	state := newAccessState()
	for token, owner := range map[string]string{"keep": "a", "old": "a", "other": "b"} {
		state.sessions[token] = session{AccountID: owner}
		state.enrollments[token] = enrollment{AccountID: owner}
		state.transfers[token] = importTicket{AccountID: owner}
		state.challenges[token] = loginChallenge{AccountID: owner}
	}
	state.publicLogin.limits = map[string]bucket{"client": {Tokens: 2}}
	state.publicLogin.global = bucket{Tokens: 3}
	state.mu.Lock()
	defer state.mu.Unlock()
	state.revokeAccountLocked("a", "keep")
	if len(state.sessions) != 2 || state.sessions["keep"].AccountID != "a" || state.sessions["other"].AccountID != "b" {
		t.Fatal("incorrect session revocation scope")
	}
	if len(state.enrollments) != 1 || len(state.transfers) != 1 || len(state.challenges) != 1 {
		t.Fatal("pending authorization survived revocation")
	}
	state.revokeSessionLocked("other")
	if len(state.enrollments) != 0 || len(state.transfers) != 0 {
		t.Fatal("session cleanup left pending operations")
	}
	state.clearLocked()
	if len(state.sessions)+len(state.challenges)+len(state.enrollments)+len(state.transfers) != 0 {
		t.Fatal("access state survived full revocation")
	}
	if state.publicLogin.limits["client"].Tokens != 2 || state.publicLogin.global.Tokens != 3 {
		t.Fatal("revocation reset attempt throttling")
	}
}

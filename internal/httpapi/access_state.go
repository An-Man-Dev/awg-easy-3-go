package httpapi

import (
	"sync"
	"time"
)

// accessState owns the temporary HTTP access state. It contains no persistent
// credential hashes. Its mutex protects maps and rate limits; configMu remains
// the outer admission lock across credential changes and session revocation.
type accessState struct {
	mu                                   sync.Mutex
	sessions                             map[string]session
	challenges                           map[string]loginChallenge
	enrollments                          map[string]enrollment
	transfers                            map[string]importTicket
	publicLogin, vpnLogin, authenticated attemptPool
}

func newAccessState() *accessState {
	return &accessState{
		sessions: make(map[string]session), challenges: make(map[string]loginChallenge),
		enrollments: make(map[string]enrollment), transfers: make(map[string]importTicket),
	}
}

// Caller holds mu. Revocation must not reset attempt throttling.
func (a *accessState) clearLocked() {
	clear(a.sessions)
	clear(a.challenges)
	clear(a.enrollments)
	clear(a.transfers)
}
func (a *accessState) revokeSessionLocked(token string) {
	delete(a.sessions, token)
	delete(a.enrollments, token)
	delete(a.transfers, token)
}

func (a *accessState) pruneMFALocked() {
	now := time.Now()
	for token, c := range a.challenges {
		if !now.Before(c.Expires) {
			delete(a.challenges, token)
		}
	}
	for token, c := range a.enrollments {
		if !now.Before(c.Expires) {
			delete(a.enrollments, token)
		}
	}
}

// Caller holds mu. Keep only the session that just supplied fresh credentials.
func (a *accessState) revokeAccountLocked(id, keep string) {
	for token, t := range a.transfers {
		if t.AccountID == id {
			delete(a.transfers, token)
		}
	}
	for token, s := range a.sessions {
		if s.AccountID == id && token != keep {
			delete(a.sessions, token)
		}
	}
	for token, c := range a.challenges {
		if c.AccountID == id {
			delete(a.challenges, token)
		}
	}
	for token, c := range a.enrollments {
		if c.AccountID == id {
			delete(a.enrollments, token)
		}
	}
}

package service

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"awg-panel/internal/auth"
	"awg-panel/internal/model"
	"awg-panel/internal/store"
)

var ErrInvalidLogin = errors.New("invalid login or password")

// Identity contains only the account data needed by session admission and proof
// challenges. Password hashes never cross the application boundary.
type Identity struct {
	ID, Login, Role string
	Revision        int64
	TOTPEnabled     bool
}

func identity(a store.Account) Identity {
	return Identity{ID: a.ID, Login: a.Login, Role: a.Role, Revision: a.Revision, TOTPEnabled: a.TOTPEnabled}
}

type Proof struct{ Password, Code string }
type SecondFactorStatus struct {
	Enabled           bool `json:"enabled"`
	RecoveryRemaining int  `json:"recoveryRemaining"`
}
type TOTPSetup struct {
	Secret, URI string
	Revision    int64
}

// Security owns credential verification and account-security operations. Its
// lock is the service mutation lock, so scope checks cannot race account edits.
// HTTP still owns cookies and temporary challenges and must serialize session
// admission with revocation around these operations.
type Security struct {
	mu        *sync.Mutex
	store     *store.Store
	dummyHash string
}

func (s *Service) Security() (*Security, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store == nil {
		return nil, fmt.Errorf("account store is required")
	}
	account, err := s.store.Account(model.BootstrapAccountID)
	if err != nil || !account.Enabled || account.Role != "superadmin" {
		return nil, fmt.Errorf("initial superadministrator account is unavailable")
	}
	if err = s.store.ConfigureMFAKey(s.config.TOTPKeyFile); err != nil {
		return nil, err
	}
	return &Security{mu: &s.mu, store: s.store, dummyHash: account.PasswordHash}, nil
}

func (s *Security) current(id string) (store.Account, error) {
	account, err := s.store.Account(id)
	if err != nil {
		return store.Account{}, err
	}
	if !account.Active {
		return store.Account{}, store.ErrCredentialsChanged
	}
	return account, nil
}

func (s *Security) Current(id string) (Identity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	account, err := s.current(id)
	return identity(account), err
}

func (s *Security) Login(login, password string) (Identity, error) {
	return s.PrepareLogin(login, password)()
}

// PrepareLogin does the expensive work outside the mutation lock. The
// transport calls the returned check under its admission lock immediately
// before issuing a session or challenge, including after a concurrent import.
func (s *Security) PrepareLogin(login, password string) func() (Identity, error) {
	if login == "" {
		login = "admin"
	}
	s.mu.Lock()
	account, err := s.store.AccountByLogin(login)
	s.mu.Unlock()
	hash := account.PasswordHash
	if err != nil {
		hash = s.dummyHash
	}
	valid := auth.VerifyPassword(hash, password) && err == nil && account.Active
	return func() (Identity, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if !valid {
			actor := account.ID
			if actor == "" {
				actor = "anonymous"
			}
			if auditErr := s.store.RecordAudit(store.AuditRecord{Actor: actor, Action: "login.password.failed", Target: actor}); auditErr != nil {
				return Identity{}, auditErr
			}
			return Identity{}, ErrInvalidLogin
		}
		if err := s.checkCurrent(account); err != nil {
			return Identity{}, ErrInvalidLogin
		}
		return identity(account), nil
	}
}

// Caller holds mu. Full replacement can reset revisions, so compare the
// credential itself as well as identity, factor state and account revision.
func (s *Security) checkCurrent(before store.Account) error {
	after, err := s.current(before.ID)
	if err != nil {
		return err
	}
	if identity(after) != identity(before) || after.PasswordHash != before.PasswordHash {
		return store.ErrCredentialsChanged
	}
	return nil
}

func (s *Security) VerifyLoginCode(id string, revision int64, code string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Login alone accepts recovery codes. The transaction verifies the account
	// revision and consumes the code before the transport admits a session.
	err := s.store.VerifyLoginMFA(id, revision, strings.TrimSpace(code), now)
	if err != nil {
		if auditErr := s.store.RecordAudit(store.AuditRecord{Actor: id, Action: "login.mfa.failed", Target: id}); auditErr != nil {
			return auditErr
		}
	}
	return err
}

// LoginSucceeded is called only when all factors and session capacity checks
// pass. Never record the cookie, CSRF token or submitted login credentials.
func (s *Security) LoginSucceeded(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.current(id); err != nil {
		return err
	}
	return s.store.RecordAudit(store.AuditRecord{Actor: id, Action: "login.succeeded", Target: id})
}

func (s *Security) Status(id string) (SecondFactorStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.current(id); err != nil {
		return SecondFactorStatus{}, err
	}
	status, err := s.store.MFAStatus(id)
	return SecondFactorStatus{Enabled: status.Enabled, RecoveryRemaining: status.RecoveryRemaining}, err
}

func validTOTP(code string) bool {
	if len(code) != 6 {
		return false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// prepareProof takes its own snapshot and runs expensive password checks
// outside the lock. Callers must recheck the account under mu before acting.
// For TOTP this only checks syntax. The operation verifies and consumes the code.
func (s *Security) prepareProof(id string, proof Proof) (store.Account, error) {
	s.mu.Lock()
	account, err := s.current(id)
	s.mu.Unlock()
	if err != nil {
		return store.Account{}, err
	}
	if account.TOTPEnabled {
		if !validTOTP(proof.Code) {
			return store.Account{}, invalidMessage("Enter a six-digit authenticator code")
		}
	} else if !auth.VerifyPassword(account.PasswordHash, proof.Password) {
		return store.Account{}, invalidMessage("Current password is incorrect")
	}
	return account, nil
}

func (s *Security) Confirm(id string, proof Proof, now time.Time) error {
	account, err := s.prepareProof(id, proof)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err = s.checkCurrent(account); err != nil {
		return err
	}
	if account.TOTPEnabled {
		return s.store.VerifyMFA(id, account.Revision, proof.Code, now)
	}
	return nil
}

func (s *Security) ChangePassword(id, password, confirmation string, proof Proof) error {
	commit, err := s.PreparePasswordChange(id, password, confirmation, proof)
	if err != nil {
		return err
	}
	return commit()
}

// PreparePasswordChange records failed TOTP attempts but never consumes a valid code.
// The transport must reauthorize the session before invoking commit.
func (s *Security) PreparePasswordChange(id, password, confirmation string, proof Proof) (commit func() error, err error) {
	if len(proof.Password) > 256 || len(password) < 12 || len(password) > 256 {
		return nil, invalidMessage("Password must contain 12 to 256 bytes")
	}
	if password != confirmation {
		return nil, invalidMessage("New passwords do not match")
	}
	if password == proof.Password {
		return nil, invalidMessage("Choose a different password")
	}
	proof.Code = strings.TrimSpace(proof.Code)
	account, err := s.prepareProof(id, proof)
	if err != nil {
		return nil, err
	}
	if account.TOTPEnabled {
		s.mu.Lock()
		err = s.store.CheckPasswordTOTP(id, account.Revision, proof.Code, time.Now())
		s.mu.Unlock()
		if err != nil {
			return nil, err
		}
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return nil, err
	}
	code := proof.Code
	return func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.checkCurrent(account); err != nil {
			return err
		}
		return s.store.ReplacePasswordHash(id, account.PasswordHash, hash, code)
	}, nil
}

func (s *Security) BeginMFA(id string, proof Proof) (TOTPSetup, error) {
	proof.Code = strings.TrimSpace(proof.Code)
	account, err := s.prepareProof(id, proof)
	if err != nil {
		return TOTPSetup{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err = s.checkCurrent(account); err != nil {
		return TOTPSetup{}, err
	}
	if account.TOTPEnabled {
		return TOTPSetup{}, &Failure{Kind: Conflict, Message: "TOTP is already enabled"}
	}
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		return TOTPSetup{}, err
	}
	return TOTPSetup{Secret: secret, URI: auth.TOTPURI(secret, account.Login), Revision: account.Revision}, nil
}

func (s *Security) EnableMFA(id string, revision int64, secret, code string, now time.Time) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.store.EnableMFA(id, revision, secret, strings.TrimSpace(code), now)
}

func (s *Security) ManageMFA(id string, proof Proof, disable bool, now time.Time) ([]string, error) {
	proof.Code = strings.TrimSpace(proof.Code)
	account, err := s.prepareProof(id, proof)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err = s.checkCurrent(account); err != nil {
		return nil, err
	}
	return s.store.ManageMFA(id, account.PasswordHash, proof.Code, disable, now)
}

func (s *Security) resetActor(actor, target string) (store.Account, error) {
	account, err := s.current(actor)
	if err != nil {
		return store.Account{}, err
	}
	other, err := s.store.Account(target)
	if err != nil || account.Role == "user" || !account.CanManage(other) {
		return store.Account{}, ErrAccess
	}
	return account, nil
}

func (s *Security) CanResetMFA(actor, target string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.resetActor(actor, target)
	return err
}

func (s *Security) ResetMFA(actor, target string, proof Proof, now time.Time) error {
	if err := s.CanResetMFA(actor, target); err != nil {
		return err
	}
	proof.Code = strings.TrimSpace(proof.Code)
	account, err := s.prepareProof(actor, proof)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err = s.checkCurrent(account); err != nil {
		return err
	}
	// The target may have changed managers during password verification.
	if _, err = s.resetActor(actor, target); err != nil {
		return err
	}
	return s.store.AdminResetMFA(actor, target, account.PasswordHash, proof.Code, now)
}

func (s *Security) RevokeSessions(actor, target string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	account, err := s.current(actor)
	if err != nil {
		return err
	}
	other, err := s.store.Account(target)
	if err != nil || !account.CanManage(other) {
		return ErrAccess
	}
	return s.store.RecordSessionRevocation(actor, target)
}

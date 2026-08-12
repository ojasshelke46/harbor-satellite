package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/container-registry/harbor-satellite/internal/crypto"
	"github.com/container-registry/harbor-satellite/internal/groundcontrol/auth"
	"github.com/container-registry/harbor-satellite/internal/groundcontrol/database"
	auditlog "github.com/container-registry/harbor-satellite/internal/groundcontrol/logger"
)

const maxFailedAttempts = 5

// passwordAuthResult reports how a username/password check ended, so callers
// can tell credentials that were refused apart from a backend failure.
type passwordAuthResult int

const (
	passwordAuthOK passwordAuthResult = iota
	passwordAuthRejected
	passwordAuthError
)

// authenticateUserPassword applies the whole password policy to a
// username/password pair: it refuses locked accounts, verifies the password in
// constant time whether or not the account exists, records failed attempts and
// locks the account once maxFailedAttempts is reached, emits an audit event for
// every failure, and clears the failure count on success.
//
// Every path that accepts a Ground Control password must go through here.
// Checking a password anywhere else reopens the hole this replaced, where an
// attacker moved off /login onto an endpoint that skipped the lockout and could
// then guess indefinitely without being counted, locked out or logged.
func (s *Server) authenticateUserPassword(r *http.Request, username, password string) (database.User, passwordAuthResult) {
	auditFailure := func(reason auditlog.Reason) {
		s.auditEvent(r, auditlog.AuditEvent{
			Operation:    auditlog.OpLogin,
			ResourceType: auditlog.ResSession,
			Outcome:      auditlog.OutcomeFailure,
			Actor:        username,
			ActorType:    auditlog.ActorUser,
			Reason:       reason,
		})
	}

	attempts, err := s.dbQueries.GetLoginAttempts(r.Context(), username)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return database.User{}, passwordAuthError
	}

	if err == nil && attempts.LockedUntil.Valid && attempts.LockedUntil.Time.After(time.Now()) {
		auditFailure(auditlog.ReasonAccountLocked)
		return database.User{}, passwordAuthRejected
	}

	user, err := s.dbQueries.GetUserByUsername(r.Context(), username)
	if err != nil {
		// Verify against a dummy hash so that an unknown username costs the
		// same as a known one and cannot be told apart by response time.
		_ = crypto.VerifySecret(password, crypto.TimingMitigationHash)
		s.recordFailedAttempt(r, username)
		auditFailure(auditlog.ReasonUnknownUser)
		return database.User{}, passwordAuthRejected
	}

	if !auth.VerifyPassword(password, user.PasswordHash) {
		s.recordFailedAttempt(r, username)
		auditFailure(auditlog.ReasonBadPassword)
		return database.User{}, passwordAuthRejected
	}

	_ = s.dbQueries.ResetLoginAttempts(r.Context(), username) //nolint:errcheck // Reset failed attempts on success (ignore errors)

	return user, passwordAuthOK
}

func (s *Server) Login(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteJSONError(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if req.Username == "" || req.Password == "" {
		s.auditEvent(r, auditlog.AuditEvent{
			Operation:    auditlog.OpLogin,
			ResourceType: auditlog.ResSession,
			Outcome:      auditlog.OutcomeFailure,
			Actor:        req.Username,
			ActorType:    auditlog.ActorUser,
			Reason:       auditlog.ReasonMissingCredentials,
		})
		WriteJSONError(w, "Invalid credentials", http.StatusUnauthorized)
		return
	}

	// Lockout, password verification, failed-attempt accounting and the audit
	// trail all live in the shared helper, which the Basic auth branch of
	// AuthMiddleware uses as well.
	user, result := s.authenticateUserPassword(r, req.Username, req.Password)
	switch result {
	case passwordAuthError:
		WriteJSONError(w, "Internal server error", http.StatusInternalServerError)
		return
	case passwordAuthRejected:
		WriteJSONError(w, "Invalid credentials", http.StatusUnauthorized)
		return
	case passwordAuthOK:
	}

	// Generate session token
	token, err := auth.GenerateSessionToken()
	if err != nil {
		WriteJSONError(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	expiresAt := time.Now().Add(s.sessionDuration)
	_, err = s.dbQueries.CreateSession(r.Context(), database.CreateSessionParams{
		UserID:    user.ID,
		Token:     token,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		WriteJSONError(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	s.auditEvent(r, auditlog.AuditEvent{
		Operation:    auditlog.OpLogin,
		ResourceType: auditlog.ResSession,
		Outcome:      auditlog.OutcomeSuccess,
		Actor:        req.Username,
		ActorType:    auditlog.ActorUser,
	})

	WriteJSONResponse(w, http.StatusOK, LoginResponse{
		Token:     token,
		ExpiresAt: expiresAt,
	})
}

func (s *Server) Logout(w http.ResponseWriter, r *http.Request) {
	token := extractToken(r)
	if token == "" {
		WriteJSONError(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	if err := s.dbQueries.DeleteSession(r.Context(), token); err != nil {
		WriteJSONError(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) recordFailedAttempt(r *http.Request, username string) {
	attempts, err := s.dbQueries.UpsertLoginAttempt(r.Context(), username)
	if err != nil {
		return
	}

	if attempts.FailedCount >= maxFailedAttempts {
		lockUntil := time.Now().Add(s.lockoutDuration)
		if err := s.dbQueries.LockAccount(r.Context(), database.LockAccountParams{
			Username:    username,
			LockedUntil: sql.NullTime{Time: lockUntil, Valid: true},
		}); err != nil {
			log.Printf("Failed to lock account %s: %v", username, err)
		}
	}
}

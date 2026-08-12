package server

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/container-registry/harbor-satellite/internal/crypto"
	"github.com/container-registry/harbor-satellite/internal/groundcontrol/auth"
	"github.com/container-registry/harbor-satellite/internal/groundcontrol/spiffe"
	"github.com/stretchr/testify/require"
)

func TestRequestIDMiddleware_GeneratesWhenAbsent(t *testing.T) {
	var s Server
	var seen string
	h := s.RequestIDMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = requestIDFromContext(r.Context())
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))

	require.NotEmpty(t, seen, "a request ID should be generated when none is supplied")
	require.Equal(t, seen, rec.Header().Get("X-Request-ID"), "generated ID should be echoed on the response")
}

func TestRequestIDMiddleware_ReusesInboundHeader(t *testing.T) {
	var s Server
	var seen string
	h := s.RequestIDMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = requestIDFromContext(r.Context())
	}))

	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.Header.Set("X-Request-ID", "abc-123")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	require.Equal(t, "abc-123", seen, "an inbound X-Request-ID should be reused")
	require.Equal(t, "abc-123", rec.Header().Get("X-Request-ID"))
}

func TestRequestIDMiddleware_RejectsMalformedHeader(t *testing.T) {
	var s Server
	var seen string
	h := s.RequestIDMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = requestIDFromContext(r.Context())
	}))

	for name, bad := range map[string]string{
		"too long":          strings.Repeat("a", maxRequestIDLen+1),
		"control chars":     "abc\ndef",
		"disallowed symbol": "id;rm -rf",
		"spaces":            "id with spaces",
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/login", nil)
			req.Header.Set("X-Request-ID", bad)
			h.ServeHTTP(httptest.NewRecorder(), req)

			require.NotEqual(t, bad, seen, "malformed header must be rejected")
			require.True(t, validRequestID(seen), "fallback ID must itself be valid")
		})
	}
}

func TestRequestIDFromContext_DefaultsToEmpty(t *testing.T) {
	require.Empty(t, requestIDFromContext(httptest.NewRequest(http.MethodGet, "/", nil).Context()))
}

func TestSatelliteAuthMiddleware_NoCredentials(t *testing.T) {
	server, _ := newMockServer(t)

	h := server.SatelliteAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/satellites/sync", nil))

	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Contains(t, rec.Body.String(), "Unauthorized")
}

func TestSatelliteAuthMiddleware_ValidBasicAuth(t *testing.T) {
	server, mock := newMockServer(t)
	t.Cleanup(func() { require.NoError(t, mock.ExpectationsWereMet()) })

	hashed, err := crypto.HashSecret("robot-secret")
	require.NoError(t, err)

	// Mock GetRobotAccByRobotName
	robotRows := sqlmock.NewRows([]string{"id", "robot_name", "robot_secret_hash", "robot_id", "satellite_id", "robot_expiry", "created_at", "updated_at"}).
		AddRow(1, "robot$satellite-edge-01", hashed, "100", 10, nil, time.Now(), time.Now())
	mock.ExpectQuery("SELECT id, robot_name, robot_secret_hash, robot_id, satellite_id, robot_expiry, created_at, updated_at FROM robot_accounts WHERE robot_name = \\$1").
		WithArgs("robot$satellite-edge-01").
		WillReturnRows(robotRows)

	// Mock GetSatellite
	satRows := sqlmock.NewRows([]string{"id", "name", "created_at", "updated_at", "last_seen", "heartbeat_interval"}).
		AddRow(10, "edge-01", time.Now(), time.Now(), sql.NullTime{}, sql.NullString{})
	mock.ExpectQuery("SELECT id, name, created_at, updated_at, last_seen, heartbeat_interval FROM satellites WHERE id = \\$1").
		WithArgs(int32(10)).
		WillReturnRows(satRows)

	var nextCalled bool
	var seenName string
	h := server.SatelliteAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		if name, ok := spiffe.GetSatelliteName(r.Context()); ok {
			seenName = name
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/satellites/sync", nil)
	req.SetBasicAuth("robot$satellite-edge-01", "robot-secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	require.True(t, nextCalled)
	require.Equal(t, "edge-01", seenName)
	require.Equal(t, http.StatusOK, rec.Code)
}

func TestSatelliteAuthMiddleware_ValidSPIFFE(t *testing.T) {
	server, mock := newMockServer(t)
	t.Cleanup(func() { require.NoError(t, mock.ExpectationsWereMet()) })

	// Mock GetSatelliteByName
	satRows := sqlmock.NewRows([]string{"id", "name", "created_at", "updated_at", "last_seen", "heartbeat_interval"}).
		AddRow(10, "edge-01", time.Now(), time.Now(), sql.NullTime{}, sql.NullString{})
	mock.ExpectQuery("SELECT id, name, created_at, updated_at, last_seen, heartbeat_interval FROM satellites WHERE name = \\$1").
		WithArgs("edge-01").
		WillReturnRows(satRows)

	var nextCalled bool
	var seenName string
	h := server.SatelliteAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		if name, ok := spiffe.GetSatelliteName(r.Context()); ok {
			seenName = name
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/satellites/sync", nil)
	ctx := spiffe.ContextWithSatelliteName(req.Context(), "edge-01")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req.WithContext(ctx))

	require.True(t, nextCalled)
	require.Equal(t, "edge-01", seenName)
	require.Equal(t, http.StatusOK, rec.Code)
}

func TestSatelliteAuthMiddleware_UnknownRobotBasicAuth(t *testing.T) {
	server, mock := newMockServer(t)
	t.Cleanup(func() { require.NoError(t, mock.ExpectationsWereMet()) })

	mock.ExpectQuery("SELECT id, robot_name, robot_secret_hash, robot_id, satellite_id, robot_expiry, created_at, updated_at FROM robot_accounts WHERE robot_name = \\$1").
		WithArgs("robot$satellite-unknown").
		WillReturnError(sql.ErrNoRows)

	h := server.SatelliteAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/satellites/sync", nil)
	req.SetBasicAuth("robot$satellite-unknown", "any-password")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Contains(t, rec.Body.String(), "Invalid credentials")
}

func TestSatelliteAuthMiddleware_InvalidBasicAuth(t *testing.T) {
	server, mock := newMockServer(t)
	t.Cleanup(func() { require.NoError(t, mock.ExpectationsWereMet()) })

	hashed, err := crypto.HashSecret("robot-secret")
	require.NoError(t, err)

	// Mock GetRobotAccByRobotName
	robotRows := sqlmock.NewRows([]string{"id", "robot_name", "robot_secret_hash", "robot_id", "satellite_id", "robot_expiry", "created_at", "updated_at"}).
		AddRow(1, "robot$satellite-edge-01", hashed, "100", 10, nil, time.Now(), time.Now())
	mock.ExpectQuery("SELECT id, robot_name, robot_secret_hash, robot_id, satellite_id, robot_expiry, created_at, updated_at FROM robot_accounts WHERE robot_name = \\$1").
		WithArgs("robot$satellite-edge-01").
		WillReturnRows(robotRows)

	h := server.SatelliteAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/satellites/sync", nil)
	req.SetBasicAuth("robot$satellite-edge-01", "wrong-secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Contains(t, rec.Body.String(), "Invalid credentials")
}

func TestSatelliteAuthMiddleware_ExpiredBasicAuth(t *testing.T) {
	server, mock := newMockServer(t)
	t.Cleanup(func() { require.NoError(t, mock.ExpectationsWereMet()) })

	hashed, err := crypto.HashSecret("robot-secret")
	require.NoError(t, err)

	// Mock GetRobotAccByRobotName with expired time (1 hour ago)
	expiredTime := time.Now().Add(-1 * time.Hour)
	robotRows := sqlmock.NewRows([]string{"id", "robot_name", "robot_secret_hash", "robot_id", "satellite_id", "robot_expiry", "created_at", "updated_at"}).
		AddRow(1, "robot$satellite-edge-01", hashed, "100", 10, expiredTime, time.Now(), time.Now())
	mock.ExpectQuery("SELECT id, robot_name, robot_secret_hash, robot_id, satellite_id, robot_expiry, created_at, updated_at FROM robot_accounts WHERE robot_name = \\$1").
		WithArgs("robot$satellite-edge-01").
		WillReturnRows(robotRows)

	h := server.SatelliteAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/satellites/sync", nil)
	req.SetBasicAuth("robot$satellite-edge-01", "robot-secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Contains(t, rec.Body.String(), "Unauthorized")
}

// TestAuthMiddleware_BasicAuthEnforcesLockout guards the fix for the lockout
// bypass: password guesses sent as Basic auth to an ordinary API endpoint used
// to skip the login endpoint's lockout entirely, so they were never counted,
// never locked the account and never reached the audit log. Ten failed guesses
// must now trip the same lockout /login applies.
func TestAuthMiddleware_BasicAuthEnforcesLockout(t *testing.T) {
	server, mock := newMockServerWithAuth(t)
	t.Cleanup(func() { require.NoError(t, mock.ExpectationsWereMet()) })

	now := time.Now().UTC().Truncate(time.Second)
	hash, err := auth.HashPassword("CorrectPass1")
	require.NoError(t, err)

	const attemptsBeforeLock = maxFailedAttempts

	// The guesses that are still counted: each one looks the account up, fails
	// the password check and increments the failure counter.
	for i := 1; i <= attemptsBeforeLock; i++ {
		mock.ExpectQuery("SELECT .+ FROM login_attempts").
			WithArgs("admin").
			WillReturnRows(sqlmock.NewRows([]string{"id", "username", "failed_count", "locked_until", "last_attempt"}).
				AddRow(1, "admin", int32(i-1), sql.NullTime{}, now))

		mock.ExpectQuery("SELECT .+ FROM users WHERE username").
			WithArgs("admin").
			WillReturnRows(sqlmock.NewRows([]string{"id", "username", "password_hash", "role", "created_at", "updated_at"}).
				AddRow(1, "admin", hash, "system_admin", now, now))

		mock.ExpectQuery("INSERT INTO login_attempts").
			WithArgs("admin").
			WillReturnRows(sqlmock.NewRows([]string{"id", "username", "failed_count", "locked_until", "last_attempt"}).
				AddRow(1, "admin", int32(i), sql.NullTime{}, now))

		// The threshold attempt locks the account.
		if i == attemptsBeforeLock {
			mock.ExpectExec("UPDATE login_attempts").
				WithArgs("admin", sqlmock.AnyArg()).
				WillReturnResult(sqlmock.NewResult(0, 1))
		}
	}

	// Every later guess is refused on the lockout alone, without the password
	// being looked at.
	for i := attemptsBeforeLock + 1; i <= 10; i++ {
		mock.ExpectQuery("SELECT .+ FROM login_attempts").
			WithArgs("admin").
			WillReturnRows(sqlmock.NewRows([]string{"id", "username", "failed_count", "locked_until", "last_attempt"}).
				AddRow(1, "admin", int32(attemptsBeforeLock), sql.NullTime{Time: now.Add(15 * time.Minute), Valid: true}, now))
	}

	var reachedHandler int
	h := server.AuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reachedHandler++
		w.WriteHeader(http.StatusOK)
	}))

	for i := 1; i <= 10; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/satellites", nil)
		req.SetBasicAuth("admin", "WrongPass1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		require.Equal(t, http.StatusUnauthorized, rec.Code, "guess %d must be refused", i)
	}

	require.Zero(t, reachedHandler, "no guess may reach the protected handler")
}

// TestAuthMiddleware_BasicAuthRefusesLockedAccount checks the lockout holds on
// the API path even when the guess finally lands on the right password.
func TestAuthMiddleware_BasicAuthRefusesLockedAccount(t *testing.T) {
	server, mock := newMockServerWithAuth(t)
	t.Cleanup(func() { require.NoError(t, mock.ExpectationsWereMet()) })

	now := time.Now().UTC().Truncate(time.Second)

	mock.ExpectQuery("SELECT .+ FROM login_attempts").
		WithArgs("admin").
		WillReturnRows(sqlmock.NewRows([]string{"id", "username", "failed_count", "locked_until", "last_attempt"}).
			AddRow(1, "admin", int32(maxFailedAttempts), sql.NullTime{Time: now.Add(15 * time.Minute), Valid: true}, now))

	h := server.AuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/satellites", nil)
	req.SetBasicAuth("admin", "CorrectPass1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	require.Equal(t, http.StatusUnauthorized, rec.Code, "a locked account must stay locked on the API path")
}

// TestAuthMiddleware_BasicAuthSuccessClearsAttempts checks that valid Basic
// credentials still authenticate and reset the failure count.
func TestAuthMiddleware_BasicAuthSuccessClearsAttempts(t *testing.T) {
	server, mock := newMockServerWithAuth(t)
	t.Cleanup(func() { require.NoError(t, mock.ExpectationsWereMet()) })

	now := time.Now().UTC().Truncate(time.Second)
	hash, err := auth.HashPassword("CorrectPass1")
	require.NoError(t, err)

	mock.ExpectQuery("SELECT .+ FROM login_attempts").
		WithArgs("admin").
		WillReturnError(sql.ErrNoRows)

	mock.ExpectQuery("SELECT .+ FROM users WHERE username").
		WithArgs("admin").
		WillReturnRows(sqlmock.NewRows([]string{"id", "username", "password_hash", "role", "created_at", "updated_at"}).
			AddRow(7, "admin", hash, "system_admin", now, now))

	mock.ExpectExec("UPDATE login_attempts").
		WithArgs("admin").
		WillReturnResult(sqlmock.NewResult(0, 1))

	var seen AuthUser
	h := server.AuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = GetUserFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/satellites", nil)
	req.SetBasicAuth("admin", "CorrectPass1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, int32(7), seen.ID)
	require.Equal(t, "admin", seen.Username)
	require.Equal(t, "system_admin", seen.Role)
}

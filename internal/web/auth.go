package web

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"time"

	"golang.org/x/crypto/bcrypt"

	"server-monitor/internal/storage"
)

type Auth struct {
	username      string
	passwordHash  []byte
	store         *storage.Storage
	sessionExpire time.Duration
}

func NewAuth(username, password string, store *storage.Storage, sessionExpire time.Duration) *Auth {
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return &Auth{
		username:      username,
		passwordHash:  hash,
		store:         store,
		sessionExpire: sessionExpire,
	}
}

func (a *Auth) ValidateCredentials(username, password string) bool {
	if username != a.username {
		return false
	}
	return bcrypt.CompareHashAndPassword(a.passwordHash, []byte(password)) == nil
}

func (a *Auth) CreateSession(username string) (string, error) {
	// Generate random session ID
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	sessionID := hex.EncodeToString(bytes)

	expiresAt := time.Now().Add(a.sessionExpire)
	if err := a.store.CreateSession(sessionID, username, expiresAt); err != nil {
		return "", err
	}

	return sessionID, nil
}

func (a *Auth) ValidateSession(sessionID string) bool {
	username, expiresAt, err := a.store.GetSession(sessionID)
	if err != nil {
		return false
	}
	if username == "" || time.Now().After(expiresAt) {
		a.store.DeleteSession(sessionID)
		return false
	}
	return true
}

func (a *Auth) DeleteSession(sessionID string) {
	a.store.DeleteSession(sessionID)
}

func (a *Auth) RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session")
		if err != nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}

		if !a.ValidateSession(cookie.Value) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}

		next(w, r)
	}
}

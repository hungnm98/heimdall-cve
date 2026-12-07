package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hungnm98/heimdall-cve/internal/service"
)

// Login enables the built-in login: one user, a signed session cookie.
type Login struct {
	Username string
	Password string
	// Secret signs session cookies (at least 32 random bytes). Sessions
	// survive a restart and work across replicas only if it is fixed.
	Secret []byte
	// TTL is how long a session lasts (default 12h).
	TTL time.Duration
	// SecureCookie marks the cookie Secure (HTTPS public URL). It is also
	// set when the request itself came over TLS.
	SecureCookie bool
}

const (
	sessionCookie   = "heimdall_session"
	loginMaxFails   = 10
	loginFailWindow = 15 * time.Minute
)

type loginDTO struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type sessionDTO struct {
	AuthEnabled bool    `json:"auth_enabled"`
	Username    *string `json:"username"`
}

// sessions signs and checks session cookies and throttles failed logins.
type sessions struct {
	l   Login
	key []byte // HMAC key: changes with the secret and the password, so a new password ends old sessions

	mu    sync.Mutex
	fails map[string]*failCount // by client IP
	now   func() time.Time
}

type failCount struct {
	n     int
	since time.Time
}

func newSessions(l *Login) *sessions {
	if l == nil {
		return nil
	}
	if l.TTL <= 0 {
		l.TTL = 12 * time.Hour
	}
	k := sha256.Sum256(append(append(append([]byte{}, l.Secret...), 0), []byte(l.Password)...))
	return &sessions{l: *l, key: k[:], fails: map[string]*failCount{}, now: time.Now}
}

func (s *sessions) mac(payload string) string {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// issue returns a cookie value for user, valid until exp.
func (s *sessions) issue(user string, exp time.Time) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(user)) + "." + strconv.FormatInt(exp.Unix(), 10)
	return payload + "." + s.mac(payload)
}

// user returns the logged-in user of r, or "".
func (s *sessions) user(r *http.Request) string {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return ""
	}
	i := strings.LastIndexByte(c.Value, '.')
	if i < 0 {
		return ""
	}
	payload, sig := c.Value[:i], c.Value[i+1:]
	if !hmac.Equal([]byte(sig), []byte(s.mac(payload))) {
		return ""
	}
	u64, expS, ok := strings.Cut(payload, ".")
	exp, err := strconv.ParseInt(expS, 10, 64)
	if !ok || err != nil || s.now().Unix() >= exp {
		return ""
	}
	u, err := base64.RawURLEncoding.DecodeString(u64)
	if err != nil || string(u) != s.l.Username {
		return ""
	}
	return string(u)
}

func equalSecret(a, b string) bool {
	ha, hb := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// throttled reports whether ip has too many recent failed logins.
func (s *sessions) throttled(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.fails[ip]
	return f != nil && s.now().Sub(f.since) < loginFailWindow && f.n >= loginMaxFails
}

func (s *sessions) fail(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if len(s.fails) > 10_000 { // bound memory: drop windows that are over
		for k, f := range s.fails {
			if now.Sub(f.since) >= loginFailWindow {
				delete(s.fails, k)
			}
		}
	}
	f := s.fails[ip]
	if f == nil || now.Sub(f.since) >= loginFailWindow {
		f = &failCount{since: now}
		s.fails[ip] = f
	}
	f.n++
}

func (s *sessions) setCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: s.l.SecureCookie || r.TLS != nil, SameSite: http.SameSiteLaxMode,
	})
}

// withLogin requires a session for every API call except /session when the
// login is enabled, and makes the logged-in user the audit actor.
func withLogin(s *sessions, next http.Handler) http.Handler {
	if s == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u := s.user(r); u != "" {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxActor, service.Actor(u))))
			return
		}
		if r.URL.Path == Prefix+"/session" {
			next.ServeHTTP(w, r)
			return
		}
		writeProblem(w, problem{Status: http.StatusUnauthorized, Title: "Login required", Detail: "log in to use the API"})
	})
}

func (h *handler) getSession(w http.ResponseWriter, r *http.Request) {
	out := sessionDTO{AuthEnabled: h.sess != nil}
	if h.sess != nil {
		if u := h.sess.user(r); u != "" {
			out.Username = &u
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) login(w http.ResponseWriter, r *http.Request) {
	if h.sess == nil {
		writeProblem(w, problem{Status: http.StatusNotFound, Title: "Not found", Detail: "login is not enabled"})
		return
	}
	var in loginDTO
	if !decode(w, r, &in) {
		return
	}
	ip := clientIP(r)
	if h.sess.throttled(ip) {
		writeProblem(w, problem{Status: http.StatusTooManyRequests, Title: "Too many attempts", Detail: "too many failed logins: try again later"})
		return
	}
	// Both compared every time: no early exit on a wrong username.
	userOK := equalSecret(in.Username, h.sess.l.Username)
	passOK := equalSecret(in.Password, h.sess.l.Password)
	if !userOK || !passOK {
		h.sess.fail(ip)
		h.log.Warn("login failed", "ip", ip, "request_id", requestID(r.Context()))
		writeProblem(w, problem{Status: http.StatusUnauthorized, Title: "Login failed", Detail: "wrong username or password"})
		return
	}
	exp := h.sess.now().Add(h.sess.l.TTL)
	h.sess.setCookie(w, r, h.sess.issue(h.sess.l.Username, exp), int(h.sess.l.TTL/time.Second))
	h.log.Info("login", "user", h.sess.l.Username, "ip", ip)
	u := h.sess.l.Username
	writeJSON(w, http.StatusOK, sessionDTO{AuthEnabled: true, Username: &u})
}

func (h *handler) logout(w http.ResponseWriter, r *http.Request) {
	if h.sess != nil {
		h.sess.setCookie(w, r, "", -1)
	}
	w.WriteHeader(http.StatusNoContent)
}

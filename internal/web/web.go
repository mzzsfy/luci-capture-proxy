package web

import (
	"errors"
	"net/http"
	"sync"
	"time"
)

const (
	sessionCookieName = "cp_web_session"
	csrfHeaderName    = "X-CSRF-Token"
	tokenBytes        = 32
	sessionTTL        = 24 * time.Hour
)

type Options struct {
	Username     string
	PasswordHash string
	RPC          http.Handler
	Certificate  func() ([]byte, error)
	Now          func() time.Time
}

type Server struct {
	username     string
	passwordHash string
	rpc          http.Handler
	certificate  func() ([]byte, error)
	now          func() time.Time

	mu               sync.Mutex
	sessions         map[string]sessionState
	failures         map[string]loginFailures
	certificateLinks map[string]certificateLink
}

type sessionState struct {
	username string
	csrf     string
	expires  time.Time
}

type loginFailures struct {
	windowStart time.Time
	lockedUntil time.Time
	count       int
}

func New(opts Options) (*Server, error) {
	if opts.RPC == nil {
		return nil, errors.New("缺少管理 RPC 处理器")
	}
	if opts.Certificate == nil {
		return nil, errors.New("缺少 CA 根证书读取器")
	}
	if opts.Username == "" || opts.PasswordHash == "" {
		return nil, errors.New("Web 管理员凭据不完整")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Server{
		username:         opts.Username,
		passwordHash:     opts.PasswordHash,
		rpc:              opts.RPC,
		certificate:      opts.Certificate,
		now:              now,
		sessions:         make(map[string]sessionState),
		failures:         make(map[string]loginFailures),
		certificateLinks: make(map[string]certificateLink),
	}, nil
}

func (s *Server) UpdateCredentials(username, passwordHash string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.username == username && s.passwordHash == passwordHash {
		return false
	}
	s.username = username
	s.passwordHash = passwordHash
	clear(s.sessions)
	clear(s.certificateLinks)
	return true
}

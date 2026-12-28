package httpapi

import (
	"os"
	"sync"
	"time"

	"awg-panel/internal/config"
	"awg-panel/internal/service"
)

type session struct {
	AccountID string
	Role      string
	Login     string
	CSRF      string
	Expires   time.Time
	Secure    bool
}
type bucket struct {
	Tokens float64
	Last   time.Time
}
type API struct {
	access            *accessState
	security          *service.Security
	configMu          sync.RWMutex
	service           *service.Service
	config            config.Config
	root              *os.Root
	vpnLoginGate      chan struct{}
	externalLoginGate chan struct{}
	passwordGate      chan struct{}
	transferGate      chan struct{}
	origins           map[string]bool
}

func New(s *service.Service) (*API, error) {
	c := s.Configuration()
	r, err := os.OpenRoot(c.WebDir)
	if err != nil {
		return nil, err
	}
	a := &API{
		access:            newAccessState(),
		service:           s,
		config:            c,
		root:              r,
		vpnLoginGate:      make(chan struct{}, 1),
		externalLoginGate: make(chan struct{}, 1),
		passwordGate:      make(chan struct{}, 1),
		transferGate:      make(chan struct{}, 1),
		origins:           make(map[string]bool),
	}
	a.config.Password = ""
	a.security, err = s.Security()
	if err != nil {
		r.Close()
		return nil, err
	}
	a.setOrigins()
	return a, nil
}

func (a *API) Close() error { return a.root.Close() }

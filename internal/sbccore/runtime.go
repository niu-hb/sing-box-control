package sbccore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"strings"
	"sync"

	"sing-box-control/internal/protocol"
)

type session struct {
	kind, key, user string
	close           func()
	counters        *Counters
}

type Runtime struct {
	mu           sync.Mutex
	generation   string
	version      string
	revision     uint64
	digest       string
	inbounds     map[string]string
	ports        map[string]uint16
	grants       map[string]map[string]string
	sessions     map[*session]bool
	counters     map[string]*Counters
	counterOrder []*Counters
	lastCounter  uint64
}

type contextKey struct{}
type sessionKey struct{}

func New(ctx context.Context, version string) (context.Context, *Runtime) {
	var seed [16]byte
	rand.Read(seed[:])
	r := &Runtime{
		generation: hex.EncodeToString(seed[:]),
		version:    version,
		inbounds:   make(map[string]string),
		ports:      make(map[string]uint16),
		sessions:   make(map[*session]bool),
		counters:   make(map[string]*Counters),
	}
	return context.WithValue(ctx, contextKey{}, r), r
}

func FromContext(ctx context.Context) *Runtime {
	r, _ := ctx.Value(contextKey{}).(*Runtime)
	return r
}

func User(ctx context.Context) (string, *Counters) {
	s, _ := ctx.Value(sessionKey{}).(*session)
	if s == nil {
		return "", nil
	}
	return s.user, s.counters
}

func (r *Runtime) Register(tag, kind string, port uint16) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.inbounds[tag] = kind
	r.ports[tag] = port
}

func (r *Runtime) Status() protocol.CoreStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	status := protocol.CoreStatus{Generation: r.generation, Version: r.version, Revision: r.revision, Digest: r.digest,
		Inbounds: maps.Clone(r.inbounds), Ports: maps.Clone(r.ports), Connections: len(r.sessions)}
	users := make(map[string]bool)
	for _, grants := range r.grants {
		for _, user := range grants {
			users[user] = true
		}
	}
	for user := range users {
		status.Users = append(status.Users, user)
	}
	return status
}

func credentialKey(kind, value string) (string, bool) {
	switch kind {
	case "vless":
		b, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
		return string(b), len(b) == 16 && err == nil
	case "anytls":
		sum := sha256.Sum256([]byte(value))
		return string(sum[:]), len(value) >= 16 && len(value) <= 256
	case "hysteria2":
		return value, len(value) >= 16 && len(value) <= 256
	default:
		return "", false
	}
}

func (r *Runtime) Apply(want protocol.CoreAuthorization) error {
	r.mu.Lock()
	if want.Revision == r.revision && want.Revision != 0 && want.Digest == r.digest {
		r.mu.Unlock()
		return nil
	}
	next, err := r.validate(want)
	if err != nil {
		r.mu.Unlock()
		return err
	}
	var revoked []func()
	// The applied user list is the authorization instruction from Control.
	for s := range r.sessions {
		if next[s.kind][s.key] != s.user {
			revoked = append(revoked, s.close)
			delete(r.sessions, s)
		}
	}
	r.grants, r.revision, r.digest = next, want.Revision, want.Digest
	r.mu.Unlock()
	for _, closeSession := range revoked {
		closeSession()
	}
	return nil
}

func (r *Runtime) validate(want protocol.CoreAuthorization) (map[string]map[string]string, error) {
	if want.Revision <= r.revision || want.Digest != protocol.UserDigest(want.Users) || len(want.Users) > protocol.MaxUsers {
		return nil, errors.New("invalid authorization snapshot")
	}
	next := make(map[string]map[string]string)
	for _, kind := range r.inbounds {
		next[kind] = make(map[string]string, len(want.Users))
	}
	seen := make(map[string]bool)
	for _, u := range want.Users {
		if len(u.ID) != 36 || seen[u.ID] {
			return nil, errors.New("invalid user authorization")
		}
		seen[u.ID] = true
		for kind, grants := range next {
			key, ok := credentialKey(kind, u.Credentials[kind])
			if !ok || grants[key] != "" {
				return nil, errors.New("invalid or duplicate protocol credential")
			}
			grants[key] = u.ID
		}
	}
	return next, nil
}

func (r *Runtime) Authenticate(ctx context.Context, kind, key string, closeSession func()) (context.Context, string, func(), bool) {
	r.mu.Lock()
	user, ok := r.grants[kind][key]
	if !ok {
		r.mu.Unlock()
		return ctx, "", nil, false
	}
	c := r.counter(user)
	s := &session{kind: kind, key: key, user: user, close: sync.OnceFunc(closeSession), counters: c}
	r.sessions[s] = true
	r.mu.Unlock()
	release := func() {
		r.mu.Lock()
		delete(r.sessions, s)
		r.mu.Unlock()
	}
	return context.WithValue(ctx, sessionKey{}, s), user, release, true
}

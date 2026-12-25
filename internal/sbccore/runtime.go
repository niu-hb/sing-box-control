package sbccore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"sing-box-control/internal/protocol"
)

type session struct {
	kind, key, user string
	local           bool
	close           func()
	counters        *Counters
}

type Runtime struct {
	// applyMu keeps the saved authorization in the order it was applied.
	applyMu   sync.Mutex
	stateFile string

	mu sync.Mutex
	// managed is set once Control has authorized this node and disables local users.
	managed      bool
	generation   string
	version      string
	revision     uint64
	digest       string
	inbounds     map[string]string
	ports        map[string]uint16
	grants       map[string]map[string]string
	users        []string
	unsaved      bool
	stale        bool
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
	return protocol.CoreStatus{Generation: r.generation, Version: r.version, Revision: r.revision, Digest: r.digest,
		Inbounds: maps.Clone(r.inbounds), Ports: maps.Clone(r.ports), Users: slices.Clone(r.users), Unsaved: r.unsaved, Stale: r.stale}
}

func credentialKey(kind, value string) (string, bool) {
	switch kind {
	case "vless":
		b, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
		return string(b), len(b) == 16 && err == nil
	case "hysteria2":
		return value, len(value) >= 16 && len(value) <= 256
	default:
		return "", false
	}
}

func (r *Runtime) Apply(want protocol.CoreAuthorization) error {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	changed, err := r.apply(want)
	if err != nil {
		return err
	}
	// The Agent repeats an unchanged authorization until it has been saved.
	if changed || r.Status().Unsaved {
		// The change is already in effect, so a full disk must not reject it.
		saved, err := r.save(want)
		if err != nil {
			log.Printf("save core authorization: %v", err)
		}
		r.mu.Lock()
		r.unsaved, r.stale = !saved, err != nil
		r.mu.Unlock()
	}
	return nil
}

func (r *Runtime) apply(want protocol.CoreAuthorization) (bool, error) {
	r.mu.Lock()
	if want.Revision == r.revision && want.Revision != 0 && want.Digest == r.digest {
		r.mu.Unlock()
		return false, nil
	}
	next, err := r.validate(want)
	if err != nil {
		r.mu.Unlock()
		return false, err
	}
	var revoked []func()
	// The applied user list is the authorization instruction from Control.
	for s := range r.sessions {
		if s.local || next[s.kind][s.key] != s.user {
			revoked = append(revoked, s.close)
			delete(r.sessions, s)
		}
	}
	r.managed, r.grants, r.revision, r.digest = true, next, want.Revision, want.Digest
	r.users = r.users[:0]
	if len(next) != 0 {
		for _, u := range want.Users {
			r.users = append(r.users, u.ID)
		}
	}
	r.mu.Unlock()
	for _, closeSession := range revoked {
		closeSession()
	}
	return true, nil
}

func (r *Runtime) validate(want protocol.CoreAuthorization) (map[string]map[string]string, error) {
	if want.Revision <= r.revision {
		return nil, protocol.AuthorizationRevisionConflict
	}
	if len(want.Users) > protocol.MaxUsers {
		return nil, protocol.AuthorizationTooManyUsers
	}
	if want.Digest != protocol.UserDigest(want.Users) {
		return nil, protocol.AuthorizationDigestMismatch
	}
	next := make(map[string]map[string]string)
	for _, kind := range r.inbounds {
		if next[kind] == nil {
			next[kind] = make(map[string]string, len(want.Users))
		}
	}
	seen := make(map[string]bool)
	for _, u := range want.Users {
		if len(u.ID) != 36 || seen[u.ID] {
			return nil, protocol.AuthorizationInvalidUser
		}
		seen[u.ID] = true
		for kind, grants := range next {
			key, ok := credentialKey(kind, u.Credentials[kind])
			if !ok {
				return nil, protocol.AuthorizationInvalidCredential
			}
			if grants[key] != "" {
				return nil, protocol.AuthorizationDuplicateCredential
			}
			grants[key] = u.ID
		}
	}
	return next, nil
}

// LocalUser names a user of the node's own configuration the way sing-box does.
func LocalUser(name string, index int) string {
	if name == "" {
		return strconv.Itoa(index)
	}
	return name
}

// Authenticate accepts users from Control. Until Control has issued any authorization, it accepts
// the matching user of the node's own configuration, so that Core also works on its own.
func (r *Runtime) Authenticate(ctx context.Context, kind, key, localUser string, closeSession func()) (context.Context, string, func(), bool) {
	r.mu.Lock()
	user, ok := r.grants[kind][key]
	local := !r.managed
	if local {
		user, ok = localUser, localUser != ""
	}
	if !ok {
		r.mu.Unlock()
		return ctx, "", nil, false
	}
	subject := user
	if local {
		subject = protocol.LocalUserPrefix + user
	}
	c := r.counter(subject)
	s := &session{kind: kind, key: key, user: user, local: local, close: sync.OnceFunc(closeSession), counters: c}
	r.sessions[s] = true
	r.mu.Unlock()
	release := func() {
		r.mu.Lock()
		delete(r.sessions, s)
		r.mu.Unlock()
	}
	return context.WithValue(ctx, sessionKey{}, s), user, release, true
}

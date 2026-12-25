package server

import (
	"encoding/json"
	"errors"
	"sort"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/protocol"
	"sing-box-control/internal/subscription"
)

type Administrator struct{ Username, Hash string }
type Node struct {
	Archived                                          bool `json:",omitempty"`
	ReportIP                                          string
	ID, Name, TokenHash, PendingHash, TicketHash      string
	TicketUntil, Heartbeat                            time.Time
	Revoked, Drained                                  bool
	CoreRunning, CoreStopped, StopRequested, Removing bool
	Applied, DesiredRevision                          uint64
	AppliedInbounds                                   map[string]string
	Interval                                          int
	Status                                            protocol.Status
	Authorization                                     protocol.AuthorizationStatus `json:",omitzero"`
	AuthorizationMismatch                             bool                         `json:",omitempty"`
	Endpoints                                         []subscription.Endpoint
	Group                                             string            `json:",omitempty"`
	GroupSince                                        string            `json:",omitempty"`
	GroupHistory                                      []groupMembership `json:",omitempty"`
	// GroupBlocked stops the Core while its group is over the allowance. It is kept
	// apart from StopRequested so an administrator's own stop survives recovery.
	GroupBlocked bool `json:",omitempty"`
	// OldestBatch is the earliest sampling time the Agent may still resend.
	OldestBatch time.Time `json:",omitzero"`
}

func (n Node) stopWanted() bool { return n.StopRequested || n.GroupBlocked }

func (n Node) DisplayName() string {
	if n.Name != "" {
		return n.Name
	}
	if n.Status.Hostname != "" {
		return n.Status.Hostname
	}
	return "待注册主机"
}

type User struct {
	Archived                   bool `json:",omitempty"`
	StatsHosts                 map[string]bool
	ID, Name, SubscriptionHash string
	SubscriptionCiphertext     string
	Enabled                    bool
	Nodes                      []string
	Credentials                map[string]string
	CredentialRevision         uint64
	TrafficPlan                *trafficPlan `json:",omitempty"`
	QuotaBlocked               bool         `json:",omitempty"`
	QuotaBlockReason           string       `json:",omitempty"`
	ActiveCycle                int64        `json:",omitempty"`
}

func (u User) proxyAllowed() bool {
	return !u.Archived && u.Enabled && !u.QuotaBlocked && u.ActiveCycle != 0
}

type Rules struct {
	Published    json.RawMessage
	ProfileTitle string `json:",omitempty"`
}

const (
	modelVersion = 3
	auditLimit   = 500
	// maxNameLength applies to users, nodes and groups.
	maxNameLength = 120
)

type Model struct {
	Version       int
	DefaultUserID string
	Bootstrapped  bool
	Nodes         map[string]Node
	Users         map[string]User
	Groups        map[string]NodeGroup `json:",omitempty"`
	Revision      uint64
	Rules         Rules
	Audit         []string
}

func model(db core.Store) (Model, error) {
	m := Model{Nodes: map[string]Node{}, Users: map[string]User{}, Revision: 1}
	found, err := db.Get("settings", "model", &m)
	if err != nil {
		return m, err
	}
	if found && m.Version != modelVersion {
		return m, errors.New("旧版状态目录不能用于本迭代，请备份后配置新状态目录")
	}
	m.Version = modelVersion
	if m.Groups == nil {
		m.Groups = map[string]NodeGroup{}
	}
	return m, nil
}
func CheckState(db core.Store) error {
	_, err := model(db)
	return err
}

func modelSQL(m Model) string { return core.Put("settings", "model", m) }

func (m *Model) log(message string) {
	m.Audit = append([]string{time.Now().UTC().Format(time.RFC3339) + "  " + message}, m.Audit...)
	if len(m.Audit) > auditLimit {
		m.Audit = m.Audit[:auditLimit]
	}
}

func assigned(u User, nodeID string) bool {
	for _, id := range u.Nodes {
		if id == nodeID {
			return true
		}
	}
	return false
}

func (s *Server) stoppedAuthorization(node Node) *protocol.Desired {
	users := []protocol.User{}
	return &protocol.Desired{CoreAuthorization: protocol.CoreAuthorization{Revision: node.DesiredRevision, Users: users, Digest: protocol.UserDigest(users)}, Stopped: true}
}

func (s *Server) desired(m Model, nodeID string) (*protocol.Desired, error) {
	node := m.Nodes[nodeID]
	users := make([]protocol.User, 0)
	for _, u := range m.Users {
		if !u.proxyAllowed() || !assigned(u, nodeID) {
			continue
		}
		credentials, err := s.desiredCredentials(u)
		if err != nil {
			return nil, err
		}
		users = append(users, protocol.User{ID: u.ID, Credentials: credentials})
	}
	sort.Slice(users, func(i, j int) bool { return users[i].ID < users[j].ID })
	return &protocol.Desired{CoreAuthorization: protocol.CoreAuthorization{Revision: node.DesiredRevision, Users: users, Digest: protocol.UserDigest(users)}}, nil
}

func (n Node) authorizationResyncing() bool {
	return n.AuthorizationMismatch || n.Applied > n.DesiredRevision
}

func (s *Server) nodeOnline(n Node, now time.Time) bool {
	return !n.stopWanted() && n.CoreRunning && n.Applied > 0 && !n.authorizationResyncing() && s.agentOnline(n, now)
}

func (s *Server) agentOnline(n Node, now time.Time) bool {
	return !n.Archived && !n.Revoked && n.Interval > 0 &&
		now.Sub(n.Heartbeat) < core.Seconds(s.config.HeartbeatMisses*n.Interval)
}

func Initialize(db core.Store, username, password string, reset bool) error {
	var admin Administrator
	exists, err := db.Get("settings", "admin", &admin)
	if err != nil {
		return err
	}
	if exists && !reset {
		return errors.New("administrator already exists")
	}
	if reset && (!exists || admin.Username != username) {
		return errors.New("administrator does not exist")
	}
	if len(username) < 1 || len(username) > 100 {
		return errors.New("invalid administrator username")
	}
	hash, err := core.HashPassword(password)
	if err != nil {
		return err
	}
	return db.Write(core.Put("settings", "admin", Administrator{username, hash}))
}

func CheckInitialized(db core.Store) error {
	var admin Administrator
	ok, err := db.Get("settings", "admin", &admin)
	if err == nil && !ok {
		err = errors.New("run init to create the administrator")
	}
	return err
}

func (s *Server) bootstrap() error {
	m, err := model(s.db)
	if err != nil || m.Bootstrapped {
		return err
	}
	m.Bootstrapped = true
	name := s.config.BootstrapUserName
	if name == "" || len(m.Users) > 0 {
		return s.db.Write(modelSQL(m))
	}
	if len(name) > maxNameLength {
		return errors.New("default user name is too long")
	}
	id := core.UUID()
	encrypted, err := s.initialCredentials()
	if err != nil {
		return err
	}
	// Without a plan the user has no active period and cannot connect.
	var unlimited uint64
	plan := trafficPlan{Mode: quotaPermanent, QuotaBytes: &unlimited}
	m.Users[id] = User{ID: id, Name: name, Enabled: true, Credentials: encrypted, TrafficPlan: &plan}
	m.DefaultUserID = id
	m.log("创建默认接入用户")
	return s.db.Write(modelSQL(m))
}

func assignDefault(m *Model, id string) {
	u, ok := m.Users[m.DefaultUserID]
	if !ok || u.Archived || !u.Enabled || assigned(u, id) {
		return
	}
	u.Nodes = append(u.Nodes, id)
	rememberStatsHosts(&u)
	m.Users[u.ID] = u
	m.Revision++
	n := m.Nodes[id]
	n.DesiredRevision = m.Revision
	m.Nodes[id] = n
}

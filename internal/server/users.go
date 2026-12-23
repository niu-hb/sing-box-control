package server

import (
	"errors"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"sing-box-control/internal/core"
)

func (s *Server) updateUser(m *Model, id string, form url.Values, act string, now time.Time) (string, error) {
	u, ok := m.Users[id]
	if id == "" && act == "user-save" {
		id = core.UUID()
		keys, err := s.newCredentials("")
		if err != nil {
			return "", err
		}
		u = User{ID: id, Enabled: true, Credentials: keys}
	} else if !ok {
		return "", errors.New("用户不存在")
	}

	if u.Archived && act != "user-restore" {
		return "", errors.New("请先恢复已归档用户")
	}
	if !u.Archived && act == "user-restore" {
		return "", errors.New("用户尚未归档")
	}
	oldNodes := append([]string(nil), u.Nodes...)
	var secret string
	var err error
	switch act {
	case "user-save":
		err = saveUser(*m, &u, form, now)
	case "user-traffic-plan":
		switch form.Get("traffic_operation") {
		case "edit":
			// The stored period supplies the start time when editing in place.
		case "new":
			u.TrafficPlan, err = parseTrafficPlan(form, now)
		default:
			err = errors.New("请选择有效的配额操作")
		}
	case "user-toggle":
		u.Enabled = !u.Enabled
	case "user-archive":
		u.Archived, u.Enabled = true, false
		u.SubscriptionHash, u.SubscriptionCiphertext = "", ""
	case "user-restore":
		u.Archived = false
	case "user-rotate":
		if !u.Enabled || len(u.Nodes) == 0 {
			return "", errors.New("请先启用用户并分配节点")
		}
		u.Credentials, err = s.newCredentials("")
		u.SubscriptionHash, u.SubscriptionCiphertext = "", ""
	case "user-disable-subscription":
		u.SubscriptionHash, u.SubscriptionCiphertext = "", ""
	case "user-credential":
		secret, err = s.protocolCredential(u, form.Get("protocol"))
	case "user-subscription":
		if !u.Enabled {
			return "", errors.New("请先启用用户")
		}
		items, e := s.publishedEndpoints(*m, u)
		if e != nil || len(items) == 0 {
			return "", errors.New("至少有一个已发布的协议入口应用当前凭据后，才能生成订阅链接")
		}
		token := core.Token()
		u.SubscriptionCiphertext, err = s.sealCredential(token)
		if err == nil {
			u.SubscriptionHash = core.Digest(token)
			secret = s.subscriptionAddress(token)
		}
	case "user-import-subscription":
		u.SubscriptionCiphertext, err = s.importSubscription(u, form.Get("subscription"))
	}
	if err != nil {
		return "", err
	}
	switch act {
	case "user-save", "user-toggle", "user-rotate", "user-archive":
		m.Revision++
		if act == "user-rotate" || (act == "user-save" && !ok) {
			u.CredentialRevision = m.Revision
		}
		for _, host := range append(oldNodes, u.Nodes...) {
			n, ok := m.Nodes[host]
			if ok {
				n.DesiredRevision = m.Revision
				m.Nodes[host] = n
			}
		}
	}
	m.Users[id] = u
	switch act {
	case "user-archive":
		m.log("归档用户 " + u.Name)
	case "user-credential":
		m.log("查看用户接入凭据 " + u.Name + " · " + form.Get("protocol"))
	case "user-restore":
		m.log("恢复用户 " + u.Name)
	default:
		m.log("更新用户 " + u.Name + " · " + act)
	}
	return secret, nil
}

func saveUser(m Model, u *User, form url.Values, now time.Time) error {
	name := strings.TrimSpace(form.Get("name"))
	if name == "" || len(name) > maxNameLength {
		return errors.New("请填写有效的用户名称")
	}
	if form.Has("traffic_mode") {
		plan, err := parseTrafficPlan(form, now)
		if err != nil {
			return err
		}
		u.TrafficPlan = plan
	}
	nodes := make([]string, 0, len(form["nodes"]))
	for _, id := range form["nodes"] {
		if node, exists := m.Nodes[id]; !exists || node.Archived {
			return errors.New("节点分配无效")
		}
		if !slices.Contains(nodes, id) {
			nodes = append(nodes, id)
		}
	}
	u.Name, u.Nodes = name, nodes
	rememberStatsHosts(u)
	return nil
}

type endpointState struct {
	Label, State string
}

type userStatsIssue struct {
	Node, State string
}

func userStatsState(n Node, userID string, now time.Time) string {
	switch {
	case n.Revoked:
		return "节点凭证已撤销"
	case n.Heartbeat.IsZero():
		return "等待节点上报"
	case n.Status.Stats == "" || n.Status.Stats == "未配置":
		return "统计未配置"
	case !n.Status.LastStatsAt.IsZero() &&
		now.Sub(n.Status.LastStatsAt) > core.Seconds(3*max(n.Interval, n.Status.SampleInterval, 10)):
		return "采集数据已过期"
	case n.Status.Stats == "采集异常":
		return "采集异常"
	case n.Status.LastStatsAt.IsZero() || !slices.Contains(n.Status.StatsUsers, userID):
		return "尚无该用户计数"
	default:
		return ""
	}
}

func (s *Server) userPageView(m Model, u User, traffic [2]uint64) userView {
	view := userView{User: u, RX: traffic[0], TX: traffic[1]}
	now := time.Now()
	for _, id := range u.Nodes {
		n, found := m.Nodes[id]
		if !found || n.Archived {
			continue
		}
		view.NodeAccess = append(view.NodeAccess, userNodeAccess{ID: n.ID, Name: n.DisplayName(), State: s.userNodeAccess(n, u.proxyAllowed(), now)})
		if u.QuotaBlocked && !n.Revoked {
			view.QuotaManaged++
			if n.Applied < n.DesiredRevision || n.authorizationResyncing() || !s.agentOnline(n, now) {
				view.QuotaPending++
			}
		}
		if state := userStatsState(n, u.ID, now); state != "" {
			view.StatsIssues = append(view.StatsIssues, userStatsIssue{Node: n.DisplayName(), State: state})
		} else {
			view.StatsReady++
		}
		for _, e := range n.Endpoints {
			state := endpointState{Label: n.DisplayName() + " / " + e.Tag + " (" + e.Protocol + ")"}
			switch {
			case n.Revoked:
				state.State = "节点凭证已撤销"
			case !e.Published || n.Drained:
				state.State = "未发布"
			case !s.nodeOnline(n, now):
				state.State = "节点暂未纳入订阅"
			case n.AppliedInbounds[e.Tag] != e.Protocol:
				state.State = "Core 未报告匹配入站"
			case credentialReady(n, e, u):
				state.State = "已纳入订阅"
				view.Ready = true
			default:
				state.State = "等待节点应用"
			}
			view.EndpointStates = append(view.EndpointStates, state)
		}
	}
	view.StatsAvailable = view.StatsReady > 0
	switch {
	case len(view.StatsIssues) == 1:
		view.StatsStatus = view.StatsIssues[0].State
	case len(view.StatsIssues) > 1:
		view.StatsStatus = "多个节点统计待确认"
	case !view.StatsAvailable:
		view.StatsStatus = "暂无统计节点"
	}
	sort.Slice(view.StatsIssues, func(i, j int) bool { return view.StatsIssues[i].Node < view.StatsIssues[j].Node })
	sort.Slice(view.EndpointStates, func(i, j int) bool { return view.EndpointStates[i].Label < view.EndpointStates[j].Label })
	return view
}

func (v userView) StatsNodeCount() int { return v.StatsReady + len(v.StatsIssues) }

func rememberStatsHosts(u *User) {
	if u.StatsHosts == nil {
		u.StatsHosts = map[string]bool{}
	}
	for _, id := range u.Nodes {
		u.StatsHosts[id] = true
	}
}

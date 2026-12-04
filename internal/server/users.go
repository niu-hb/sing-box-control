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

func (s *Server) updateUser(m *Model, id string, form url.Values, act string) (string, error) {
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
		err = saveUser(*m, &u, form)
	case "user-traffic-plan":
		switch form.Get("traffic_operation") {
		case "edit":
			// The stored period supplies the start time when editing in place.
		case "", "new":
			u.TrafficPlan, err = parseTrafficPlan(form)
		default:
			err = errors.New("请选择有效的配额操作")
		}
	case "user-quota-reset":
		p := u.Plan()
		if p.Mode == quotaMonthly {
			return "", errors.New("月度配额在每月 1 日自动刷新")
		}
		if p.Mode == quotaFixed {
			start := time.Now().UTC().Truncate(time.Minute)
			p.Start = &start
			p.End = nil
		}
		u.TrafficPlan = &p
	case "user-toggle":
		u.Enabled = !u.Enabled
	case "user-archive":
		u.Archived, u.Enabled = true, false
		u.SubscriptionHash, u.SubscriptionCiphertext = "", ""
		u.Confirmed = nil
	case "user-restore":
		u.Archived = false
	case "user-rotate":
		if !u.Enabled || len(u.Nodes) == 0 {
			return "", errors.New("请先启用用户并分配节点")
		}
		u.Credentials, err = s.newCredentials("")
		u.SubscriptionHash, u.SubscriptionCiphertext = "", ""
		u.Confirmed = nil
	case "user-disable-subscription":
		u.SubscriptionHash, u.SubscriptionCiphertext = "", ""
	case "user-credential":
		return s.protocolCredential(u, form.Get("protocol"))
	case "user-confirm":
		err = s.confirmEndpoint(*m, &u, form.Get("endpoint"))
	case "user-subscription":
		if !u.Enabled {
			return "", errors.New("请先启用用户")
		}
		items, e := s.publishedEndpoints(*m, u)
		if e != nil || len(items) == 0 {
			return "", errors.New("至少确认一个已发布的协议入口接受当前凭据后，再生成订阅链接")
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
		if act == "user-rotate" {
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
	case "user-restore":
		m.log("恢复用户 " + u.Name)
	default:
		m.log("更新用户 " + u.Name + " · " + act)
	}
	return secret, nil
}

func saveUser(m Model, u *User, form url.Values) error {
	name := strings.TrimSpace(form.Get("name"))
	if name == "" || len(name) > 120 {
		return errors.New("请填写有效的用户名称")
	}
	if form.Has("traffic_mode") {
		plan, err := parseTrafficPlan(form)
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
	for _, id := range u.Nodes {
		if slices.Contains(nodes, id) {
			continue
		}
		for _, e := range m.Nodes[id].Endpoints {
			delete(u.Confirmed, e.ID)
		}
	}
	u.Name, u.Nodes = name, nodes
	rememberStatsHosts(u)
	return nil
}

type endpointState struct {
	ID, Label, State    string
	ManuallyConfirmable bool
}

func (s *Server) userPageView(m Model, u User, traffic [2]uint64) userView {
	view := userView{User: u, RX: traffic[0], TX: traffic[1], StatsStatus: "用户统计未启用"}
	for _, id := range u.Nodes {
		n := m.Nodes[id]
		if n.Archived {
			continue
		}
		if u.QuotaBlocked && !n.Revoked {
			if n.MonitoringOnly {
				view.QuotaMonitor++
			} else {
				view.QuotaManaged++
				if n.Applied < n.DesiredRevision || n.Heartbeat.IsZero() {
					view.QuotaPending++
				}
			}
		}
		if n.Status.Stats != "" && n.Status.Stats != "未配置" {
			view.StatsStatus = n.Status.Stats
		}
		if !n.Status.LastStatsAt.IsZero() && n.Status.Stats == "已采集" {
			if time.Since(n.Status.LastStatsAt) <= core.Seconds(3*max(n.Interval, n.Status.SampleInterval, 10)) {
				if slices.Contains(n.Status.StatsUsers, u.ID) {
					view.StatsAvailable = true
				} else {
					view.StatsStatus = "尚未采集到该用户的计数"
				}
			} else {
				view.StatsStatus = "统计数据已过期"
			}
		}
		for _, e := range n.Endpoints {
			state := endpointState{ID: e.ID, Label: n.DisplayName() + " / " + e.Tag + " (" + e.Protocol + ")"}
			switch {
			case n.Revoked:
				state.State = "节点凭证已撤销"
			case !e.Published || n.Drained:
				state.State = "未发布"
			case credentialReady(n, e, u):
				state.State = "已确认"
				view.Ready = true
			case n.MonitoringOnly:
				state.State = "等待本机更新及确认"
				state.ManuallyConfirmable = true
			default:
				state.State = "等待节点应用"
			}
			view.EndpointStates = append(view.EndpointStates, state)
		}
	}
	sort.Slice(view.EndpointStates, func(i, j int) bool { return view.EndpointStates[i].Label < view.EndpointStates[j].Label })
	return view
}

func rememberStatsHosts(u *User) {
	if u.StatsHosts == nil {
		u.StatsHosts = map[string]bool{}
	}
	for _, id := range u.Nodes {
		u.StatsHosts[id] = true
	}
}

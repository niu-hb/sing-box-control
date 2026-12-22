package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/subscription"
)

type nodeView struct {
	Node
	Online                                    bool
	RX, TX                                    uint64
	AgentState, CoreState, AuthorizationState string
	AuthorizationAlert                        bool
	AuthorizationFailure                      string
	ProbeSummary, BacklogAge                  string
	GroupName                                 string
	PublicEndpoints                           []publicEndpointView
}
type userView struct {
	Traffic                    []trafficHour
	QuotaPeriods               []quotaPeriod
	SubscriptionURL            string
	StatsAvailable             bool
	StatsStatus                string
	StatsIssues                []userStatsIssue
	StatsReady                 int
	EndpointStates             []endpointState
	NodeAccess                 []userNodeAccess
	Ready                      bool
	QuotaPending, QuotaManaged int
	User
	RX, TX uint64
}
type trafficDay struct {
	Day    string
	RX, TX uint64
}
type pageView struct {
	QuotaPause                                            *quotaPauseConfirmation
	RejectedBatches                                       []rejectedBatchView
	PendingBatches                                        int
	RulePreview                                           []policyOutput
	Page                                                  panelPage
	Navigation                                            []panelPage
	UserHistory                                           []uint64
	Week, ProxyWeek                                       []trafficDay
	NetTotal, ProxyTotal                                  [2]uint64
	UserCount                                             int
	ShowArchived                                          bool
	Selected, Period                                      string
	QuotaDefaultStart, QuotaDefaultEnd, DefaultQuotaLabel string
	DefaultQuotaBytes                                     uint64
	NewUserPlan                                           trafficPlan
	RuleHistory                                           []uint64
	PendingNodes                                          int
	CertificateWarning                                    string
	Groups                                                []groupView
	Month, GroupFilter, NodeFilter                        string
	Stats                                                 *trafficStats
	BlockedGroups                                         []string
	AuthorizationAlerts                                   int
	Base, CSRF, Revealed, Notice                          string
	Secure                                                bool
	Nodes                                                 []nodeView
	Users                                                 []userView
	Online                                                int
	Rules                                                 Rules
	Draft, DraftDigest                                    string
	DraftRejected                                         bool
	Audit                                                 []string
	Logins                                                []loginRecord
}

func (s *Server) totals() (map[string][2]uint64, map[string][2]uint64, error) {
	var rows []struct {
		Subject, Source string
		RX, TX          uint64
	}
	err := s.db.Query(netDailySQL+`
SELECT node subject,'net' source,sum(rx) rx,sum(tx) tx FROM net_days GROUP BY node
UNION ALL SELECT user_id,'user',sum(rx),sum(tx) FROM user_traffic_daily GROUP BY user_id;`, &rows)
	if err != nil {
		return nil, nil, err
	}
	nodes, users := map[string][2]uint64{}, map[string][2]uint64{}
	for _, r := range rows {
		target := nodes
		if r.Source == "user" {
			target = users
		}
		target[r.Subject] = [2]uint64{r.RX, r.TX}
	}
	return nodes, users, nil
}
func (s *Server) action(w http.ResponseWriter, r *http.Request) {
	admin, se, ok := s.authenticated(r)
	if !ok {
		http.Error(w, "请重新登录", 401)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "无效表单", 400)
		return
	}
	if !same(se.CSRF, r.PostForm.Get("csrf")) {
		http.Error(w, "请求验证失败", 403)
		return
	}
	act := r.PostForm.Get("action")
	if act == "logout" {
		s.logout(w, r)
		return
	}
	destination := panelActionDestination(act)
	if destination == "" {
		http.Error(w, "未知操作", http.StatusBadRequest)
		return
	}
	notice, secret, err := s.update(r.PostForm, act, admin.Username)
	result := panelFeedback{Notice: notice, Revealed: secret}
	if err != nil {
		result.Notice = err.Error()
		if errors.Is(err, core.ErrStore) {
			log.Printf("panel action %q: %v", act, err)
			result.Notice = "数据暂不可用，操作未完成"
		}
		errors.As(err, &result.QuotaPause)
		if act == "rules-draft" {
			draft := r.PostForm.Get("rules")
			result.RuleDraft = &draft
		}
	}
	s.redirectWithFeedback(w, r, destination, result)
}
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("sbc_session")
	if err == nil {
		s.mu.Lock()
		delete(s.sessions, core.Digest(c.Value))
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "sbc_session", Value: "", Path: s.panelPath(), MaxAge: -1, HttpOnly: true, Secure: s.protected(r), SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, s.panelPath(), http.StatusSeeOther)
}

func (s *Server) update(form url.Values, act, operator string) (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := model(s.db)
	if err != nil {
		log.Printf("panel action %q: %v", act, err)
		return "", "", errors.New("数据暂不可用")
	}
	previousRevision := m.Revision
	var secret, extra string
	id := form.Get("id")
	switch act {
	case "node-create", "node-ticket", "node-save", "node-archive", "node-restore", "node-start", "node-stop":
		secret, err = s.updateNode(&m, id, form, act)
	case "batch-ignore", "batch-retry":
		return "流量档案已处理", "", s.resolveBatch(m, form, act, operator)
	case "user-save", "user-traffic-plan", "user-toggle", "user-subscription", "user-rotate", "user-credential", "user-disable-subscription", "user-import-subscription", "user-archive", "user-restore":
		now := time.Now().UTC()
		if act == "user-traffic-plan" {
			if err := s.refreshQuotaPeriods(m, now); err != nil {
				log.Printf("panel action %q: %v", act, err)
				return "", "", errors.New("暂时无法读取当前配额周期")
			}
		}
		secret, err = s.updateUser(&m, id, form, act, now)
		if err == nil && act == "user-traffic-plan" {
			user := m.Users[id]
			if form.Get("traffic_operation") == "edit" {
				extra, err = s.editCurrentQuota(&user, form, now)
			} else {
				extra, err = s.openQuotaPeriod(user, now)
			}
			m.Users[id] = user
		}
	case "group-create", "group-save", "group-calibrate", "group-delete":
		err = s.updateGroup(&m, form, act, time.Now().UTC())
	case "users-revert":
		err = s.revertUsers(&m, form.Get("revision"))
	case "rules-profile-title":
		err = updateProfileTitle(&m, form.Get("profile_title"))
	case "rules-draft", "rules-publish", "rules-revert", "rules-default":
		extra, err = s.updateRules(&m, form, act)
	default:
		return "", "", errors.New("未知操作")
	}
	if err != nil {
		return "", "", err
	}
	if previousRevision != m.Revision {
		extra += policySQL(m)
	}
	if err = s.db.Write(modelSQL(m) + extra); err != nil {
		log.Printf("panel action %q: %v", act, err)
		return "", "", errors.New("保存失败")
	}
	if act == "user-save" || act == "user-traffic-plan" || act == "user-restore" {
		now := time.Now().UTC()
		if err := s.refreshQuotaPeriods(m, now); err != nil {
			log.Printf("panel action %q: %v", act, err)
			return "", "", errors.New("已保存，流量周期将在后台重试更新")
		}
		if err := s.reconcileQuotaBlocks(&m, now); err != nil {
			log.Printf("panel action %q: %v", act, err)
			return "", "", errors.New("已保存，流量限制将在后台重试更新")
		}
	}
	if strings.HasPrefix(act, "group-") {
		if err := s.reconcileGroups(&m, time.Now().UTC()); err != nil {
			log.Printf("panel action %q: %v", act, err)
			return "", "", errors.New("已保存，服务器组流量限制将在后台重试更新")
		}
	}
	return "操作已保存", secret, nil
}

func (s *Server) updateNode(m *Model, id string, form url.Values, act string) (string, error) {
	n, ok := m.Nodes[id]
	if act == "node-create" {
		id = core.UUID()
		n = Node{ID: id, Name: strings.TrimSpace(form.Get("name"))}
		if len(n.Name) > 120 {
			return "", errors.New("请填写有效的节点名称")
		}
	} else if !ok {
		return "", errors.New("节点不存在")
	}
	if n.Archived && act != "node-restore" {
		return "", errors.New("请先恢复已归档节点")
	}
	if !n.Archived && act == "node-restore" {
		return "", errors.New("节点尚未归档")
	}
	if n.Removing && act != "node-archive" {
		return "", errors.New("节点正在移除，请等待关机回执")
	}
	secret := ""
	switch act {
	case "node-create", "node-ticket":
		secret = core.Token()
		n.TicketHash = core.Digest(secret)
		n.TicketUntil = time.Now().Add(time.Duration(s.config.TicketMinutes) * time.Minute)
		n.PendingHash = ""
		if act == "node-create" {
			m.Revision++
			n.DesiredRevision = m.Revision
		}
		m.log("签发节点注册票据 " + n.DisplayName())
	case "node-restore":
		// Removal requested the stop, so a restored node has to run again.
		n.Archived, n.StopRequested = false, false
		m.Revision++
		n.DesiredRevision = m.Revision
		m.log("恢复节点 " + n.DisplayName())
	case "node-archive", "node-start", "node-stop":
		if n.Removing {
			return "", nil
		}
		m.Revision++
		n.DesiredRevision = m.Revision
		n.StopRequested, n.Removing = act != "node-start", act == "node-archive"
		if n.Removing && n.TokenHash == "" && n.Heartbeat.IsZero() {
			n.Removing, n.Archived, n.Revoked = false, true, true
			n.TicketHash = ""
		}
		m.log("更新节点运行目标 " + n.DisplayName() + " · " + act)
	case "node-save":
		name := strings.TrimSpace(form.Get("name"))
		if len(name) > 120 {
			return "", errors.New("请填写有效的节点名称")
		}
		n.Name, n.Drained = name, form.Get("drained") == "on"
		m.log("更新节点 " + n.DisplayName())
	}
	m.Nodes[id] = n
	if act == "node-create" {
		assignDefault(m, id)
	}
	return secret, nil
}

type userPolicy struct {
	Enabled bool
	Nodes   []string
}

func policySQL(m Model) string {
	users := map[string]userPolicy{}
	for id, u := range m.Users {
		users[id] = userPolicy{u.Enabled, u.Nodes}
	}
	return core.Put("user-policy", fmt.Sprintf("%020d", m.Revision), users)
}

func (s *Server) revertUsers(m *Model, value string) error {
	revision, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return errors.New("无效用户配置版本")
	}
	var historical map[string]userPolicy
	ok, err := s.db.Get("user-policy", fmt.Sprintf("%020d", revision), &historical)
	if err != nil || !ok {
		return errors.New("历史用户配置不存在")
	}
	m.Revision++
	for id, u := range m.Users {
		if u.Archived {
			continue
		}
		policy := historical[id]
		if u.Enabled == policy.Enabled && slices.Equal(u.Nodes, policy.Nodes) {
			continue
		}
		for _, id := range append(append([]string(nil), u.Nodes...), policy.Nodes...) {
			n, ok := m.Nodes[id]
			if ok {
				n.DesiredRevision = m.Revision
				m.Nodes[id] = n
			}
		}
		u.Enabled, u.Nodes = policy.Enabled, policy.Nodes
		rememberStatsHosts(&u)
		m.Users[id] = u
	}
	m.log("恢复用户分配版本 " + value)
	return nil
}
func (s *Server) updateRules(m *Model, form url.Values, act string) (string, error) {
	switch act {
	case "rules-draft":
		raw := []byte(form.Get("rules"))
		if err := s.validatePolicy(*m, raw); err != nil {
			return "", err
		}
		m.Rules.Draft = raw
	case "rules-publish":
		if !hasPolicy(m.Rules.Draft) {
			return "", errors.New("没有待发布规则")
		}
		if !same(core.Digest(string(m.Rules.Draft)), form.Get("draft_digest")) {
			return "", errors.New("草稿已在其他页面更新，请查看最新预览后再发布")
		}
		if err := s.validatePolicy(*m, m.Rules.Draft); err != nil {
			return "", err
		}
		m.Rules.Published = append(json.RawMessage(nil), m.Rules.Draft...)
	case "rules-default":
		m.Rules.Published = subscription.Default()
	case "rules-revert":
		revision, err := strconv.ParseUint(form.Get("revision"), 10, 64)
		if err != nil {
			return "", errors.New("无效版本")
		}
		var old json.RawMessage
		ok, err := s.db.Get("rules", fmt.Sprintf("%020d", revision), &old)
		if err != nil || !ok {
			return "", errors.New("版本不存在")
		}
		if err := s.validatePolicy(*m, old); err != nil {
			return "", err
		}
		m.Rules.Published = old
		m.Rules.Draft = old
	}
	m.log("更新订阅规则 " + act)
	if act == "rules-draft" {
		return "", nil
	}
	m.Rules.Revision++
	return core.Put("rules", fmt.Sprintf("%020d", m.Rules.Revision), m.Rules.Published), nil
}

func (s *Server) certificate(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authenticated(r); !ok {
		http.Error(w, "请登录", 401)
		return
	}
	state := s.access.active.Load()
	if state.Certificate == nil {
		http.NotFound(w, r)
		return
	}
	// Encode the parsed public leaf so unexpected private PEM blocks never leave the process.
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.Header().Set("Content-Disposition", `attachment; filename="control-certificate.pem"`)
	writePublicCertificate(w, state.Certificate.Certificate[0])
}

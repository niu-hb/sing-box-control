package server

import (
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"sing-box-control/internal/core"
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
	VersionLabel                              string
	VersionMismatch                           bool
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
	Page                                                  panelPage
	Navigation                                            []panelPage
	Week, ProxyWeek                                       []trafficDay
	NetTotal, ProxyTotal                                  [2]uint64
	UserCount                                             int
	ShowArchived                                          bool
	Selected, Period                                      string
	QuotaDefaultStart, QuotaDefaultEnd, DefaultQuotaLabel string
	DefaultQuotaBytes                                     uint64
	NewUserPlan                                           trafficPlan
	PendingNodes                                          int
	CertificateWarning                                    string
	Groups                                                []groupView
	Month, GroupFilter, NodeFilter                        string
	Stats                                                 *trafficStats
	BlockedGroups                                         []string
	AuthorizationAlerts, VersionMismatches                int
	LastBackup                                            *backupFile
	BackupFailed                                          bool
	Base, CSRF, Revealed, Notice                          string
	Secure                                                bool
	Nodes                                                 []nodeView
	Users                                                 []userView
	Online                                                int
	Rules                                                 Rules
	RuleText                                              string
	CustomRules, RulesRejected                            bool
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
		http.Error(w, "请重新登录", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "无效表单", http.StatusBadRequest)
		return
	}
	if !same(se.CSRF, r.PostForm.Get("csrf")) {
		http.Error(w, "请求验证失败", http.StatusForbidden)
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
		if act == "rules-save" {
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
	var secret, extra string
	id := form.Get("id")
	switch act {
	case "node-create", "node-ticket", "node-save", "node-archive", "node-restore", "node-start", "node-stop":
		secret, err = s.updateNode(&m, id, form, act)
	case "batch-ignore":
		return "流量档案已处理", "", s.ignoreBatch(m, form.Get("batch_key"), operator)
	case "user-save", "user-traffic-plan", "user-toggle", "user-subscription", "user-rotate", "user-credential", "user-disable-subscription", "user-archive", "user-restore":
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
	case "rules-profile-title":
		err = updateProfileTitle(&m, form.Get("profile_title"))
	case "rules-save":
		err = s.saveRules(&m, []byte(form.Get("rules")))
	case "rules-default":
		m.Rules.Published = nil
		m.log("订阅规则恢复为内置默认")
	default:
		return "", "", errors.New("未知操作")
	}
	if err != nil {
		return "", "", err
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
		if len(n.Name) > maxNameLength {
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
		if len(name) > maxNameLength {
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

func (s *Server) saveRules(m *Model, raw []byte) error {
	if err := s.validatePolicy(*m, raw); err != nil {
		return err
	}
	m.Rules.Published = raw
	m.log("更新订阅规则")
	return nil
}

func (s *Server) certificate(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authenticated(r); !ok {
		http.Error(w, "请登录", http.StatusUnauthorized)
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

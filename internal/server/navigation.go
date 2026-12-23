package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/subscription"
)

type panelPage struct {
	Path  string
	Title string
}

var panelNavigation = []panelPage{
	{"overview", "概览"},
	{"nodes", "节点"},
	{"groups", "服务器组"},
	{"traffic", "流量统计"},
	{"users", "用户"},
	{"rules", "订阅规则"},
	{"audit", "审计"},
	{"help", "帮助"},
}

func findPanelPage(path string) (panelPage, bool) {
	if path == "" {
		path = "overview"
	}
	for _, page := range panelNavigation {
		if page.Path == path {
			return page, true
		}
	}
	return panelPage{}, false
}

type panelFeedback struct {
	Notice     string
	Revealed   string
	QuotaPause *quotaPauseConfirmation
	RuleDraft  *string
}

func (s *Server) rememberFeedback(r *http.Request, page string, result panelFeedback) {
	cookie, err := r.Cookie("sbc_session")
	if err != nil {
		return
	}
	key := core.Digest(cookie.Value)
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sessions[key]
	if !ok || time.Now().After(current.Expires) {
		return
	}
	if current.Feedback == nil {
		current.Feedback = make(map[string]panelFeedback)
	}
	current.Feedback[page] = result
	s.sessions[key] = current
}

func (s *Server) takeFeedback(r *http.Request, page string) panelFeedback {
	cookie, err := r.Cookie("sbc_session")
	if err != nil {
		return panelFeedback{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.sessions[core.Digest(cookie.Value)]
	result := current.Feedback[page]
	delete(current.Feedback, page)
	return result
}

func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	page, known := findPanelPage(r.PathValue("section"))
	if !known {
		s.notFound(w, r)
		return
	}
	_, se, ok := s.authenticated(r)
	if !ok {
		s.render(w, "login.html", pageView{Base: s.panelPath(), Secure: s.protected(r), Page: page})
		return
	}
	if r.PathValue("section") == "" {
		http.Redirect(w, r, s.panelPath()+page.Path, http.StatusSeeOther)
		return
	}
	var result panelFeedback
	if r.Method == http.MethodGet {
		result = s.takeFeedback(r, page.Path)
	}
	s.show(w, r, se, page, result)
}

func (s *Server) show(w http.ResponseWriter, r *http.Request, se session, page panelPage, result panelFeedback) {
	view := pageView{
		Base: s.panelPath(), CSRF: se.CSRF, Secure: s.protected(r), Page: page,
		Selected: r.URL.Query().Get("selected"),
		Period:   r.URL.Query().Get("period"), ShowArchived: r.URL.Query().Get("archived") == "1",
		Month: r.URL.Query().Get("month"), GroupFilter: r.URL.Query().Get("group"), NodeFilter: r.URL.Query().Get("node"),
		CompareRevision: r.URL.Query().Get("compare"),
		Navigation:      panelNavigation, Notice: result.Notice, Revealed: result.Revealed, QuotaPause: result.QuotaPause,
	}
	if err := s.loadPanelPage(&view); err != nil {
		log.Printf("load panel page %s: %v", page.Path, err)
		http.Error(w, "页面数据暂不可用", http.StatusServiceUnavailable)
		return
	}
	if page.Path == "rules" && result.RuleDraft != nil {
		view.Draft, view.DraftRejected = *result.RuleDraft, true
	}
	s.render(w, "panel.html", view)
}

func (s *Server) loadPanelPage(view *pageView) error {
	if view.Page.Path == "help" {
		return nil
	}

	m, err := model(s.db)
	if err != nil {
		return err
	}
	switch view.Page.Path {
	case "overview":
		view.CertificateWarning = s.access.certificateWarning(time.Now())
		for _, g := range m.Groups {
			if g.Blocked {
				view.BlockedGroups = append(view.BlockedGroups, g.Name)
			}
		}
		sort.Strings(view.BlockedGroups)
		if err := s.loadBackupState(view); err != nil {
			return err
		}
		if err := s.loadGroupViews(view, m, time.Now().UTC(), true); err != nil {
			return err
		}
		if err := s.loadRejectedBatches(view, m); err != nil {
			return err
		}
		return s.loadTrafficPage(view, m)
	case "nodes", "users":
		return s.loadTrafficPage(view, m)
	case "groups":
		return s.loadGroupsPage(view, m)
	case "traffic":
		return s.loadTrafficStats(view, m, time.Now().UTC())
	case "rules":
		view.Rules, view.Draft = m.Rules, string(m.Rules.Draft)
		if hasPolicy(m.Rules.Draft) {
			view.DraftDigest = core.Digest(view.Draft)
		} else {
			view.Draft = string(subscription.Default())
		}
		var formatted bytes.Buffer
		if json.Indent(&formatted, []byte(view.Draft), "", "  ") == nil {
			view.Draft = formatted.String()
		}
		if view.RuleHistory, err = s.recentVersions(ruleHistoryBucket); err != nil {
			return err
		}
		for _, version := range view.RuleHistory {
			if version.Revision == m.Rules.Revision {
				view.PublishedVersion = version.Title()
			}
		}
		view.RulePreview, _ = s.previewPolicy(m, []byte(view.Draft))
		if view.CompareRevision != "" {
			view.Comparison, err = s.compareRules(m, view.CompareRevision)
		}
	case "audit":
		view.Audit = m.Audit
		view.Logins, err = s.loginRecords()
	}
	return err
}

// loadTrafficPage fills the overview, node and user pages, which share node state.
func (s *Server) loadTrafficPage(view *pageView, m Model) error {
	if view.Page.Path == "users" && (view.Period == "24h" || view.Period == "30d") {
		return s.loadUserTraffic(view, m)
	}
	view.Period = ""
	nodes, users, err := s.totals()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := s.loadNodeViews(view, m, nodes, now); err != nil {
		return err
	}
	switch view.Page.Path {
	case "overview":
		for _, user := range m.Users {
			if !user.Archived {
				view.UserCount++
			}
		}
		return s.loadOverviewTraffic(view, now)
	case "nodes":
		if node, found := m.Nodes[view.Selected]; (!found || node.Archived != view.ShowArchived) && len(view.Nodes) > 0 {
			view.Selected = view.Nodes[0].ID
		}
	case "users":
		return s.loadUserViews(view, m, users, now)
	}
	return nil
}

func (s *Server) loadUserTraffic(view *pageView, m Model) error {
	user, found := m.Users[view.Selected]
	if !found || user.Archived != view.ShowArchived {
		return nil
	}
	traffic, err := s.userTraffic(user.ID, view.Period)
	if err != nil {
		return err
	}
	view.Users = []userView{{User: user, Traffic: traffic}}
	return nil
}

func (s *Server) loadNodeViews(view *pageView, m Model, totals map[string][2]uint64, now time.Time) error {
	var snapshot probeSnapshot
	probeEnabled := view.Page.Path == "nodes" && s.config.ProbeUserID != ""
	var targets map[string]subscription.Endpoint
	if probeEnabled {
		if _, err := s.db.Get("settings", probeSnapshotKey, &snapshot); err != nil {
			return err
		}
		if snapshot.UserID != s.config.ProbeUserID {
			snapshot = probeSnapshot{}
		}
		if user := m.Users[s.config.ProbeUserID]; user.proxyAllowed() {
			targets = probeEndpoints(m, user)
		}
	}
	for _, node := range m.Nodes {
		if node.Archived != (view.Page.Path == "nodes" && view.ShowArchived) {
			continue
		}
		if !node.Archived && !node.Revoked && (node.DesiredRevision > node.Applied || node.authorizationResyncing()) {
			view.PendingNodes++
		}
		if !node.Status.LastStatsAt.IsZero() && node.Status.Stats == "已采集" && time.Since(node.Status.LastStatsAt) > core.Seconds(3*max(node.Interval, node.Status.SampleInterval, 10)) {
			node.Status.Stats = "统计数据已过期"
		}
		item := s.nodeDiagnostics(node, now)
		if item.AuthorizationAlert {
			view.AuthorizationAlerts++
		}
		if item.VersionMismatch {
			view.VersionMismatches++
		}
		if item.Online {
			view.Online++
		}
		item.RX, item.TX = totals[node.ID][0], totals[node.ID][1]
		item.GroupName = m.Groups[node.Group].Name
		if view.Page.Path == "nodes" {
			populateProbeView(&item, probeEnabled, targets, snapshot, now)
		}
		view.Nodes = append(view.Nodes, item)
	}
	sort.Slice(view.Nodes, func(i, j int) bool { return view.Nodes[i].DisplayName() < view.Nodes[j].DisplayName() })
	return nil
}

func (s *Server) loadUserViews(view *pageView, m Model, totals map[string][2]uint64, now time.Time) error {
	view.QuotaDefaultStart = now.Format(quotaStartForm)
	view.QuotaDefaultEnd = fixedPeriodEnd(now, 1).Format(quotaStartForm)
	view.DefaultQuotaLabel = (quotaPeriod{Quota: s.periodQuota(trafficPlan{})}).QuotaLabel()
	view.DefaultQuotaBytes = s.config.SubscriptionQuotaBytes
	for _, user := range m.Users {
		if user.Archived != view.ShowArchived {
			continue
		}
		view.Users = append(view.Users, s.userPageView(m, user, totals[user.ID]))
	}
	sort.Slice(view.Users, func(i, j int) bool { return view.Users[i].Name < view.Users[j].Name })
	if user, found := m.Users[view.Selected]; (!found || user.Archived != view.ShowArchived) && len(view.Users) > 0 {
		view.Selected = view.Users[0].ID
	}
	for i := range view.Users {
		item := &view.Users[i]
		if item.ID != view.Selected {
			continue
		}
		query := fmt.Sprintf("SELECT %s FROM user_quota_periods WHERE user_id=%s ORDER BY start_at DESC LIMIT %d;",
			quotaColumns, core.Quote(item.ID), displayedQuotaPeriods)
		if err := s.db.Query(query, &item.QuotaPeriods); err != nil {
			return err
		}
		if item.SubscriptionCiphertext != "" {
			var err error
			if item.SubscriptionURL, err = s.subscriptionURL(item.User); err != nil {
				return err
			}
		}
	}
	var err error
	if view.UserHistory, err = s.recentVersions(userHistoryBucket); err != nil {
		return err
	}
	if view.CompareRevision != "" && !view.ShowArchived {
		view.Comparison, err = s.compareUsers(m, view.CompareRevision)
	}
	return err
}

func panelActionDestination(action string) string {
	switch {
	case strings.HasPrefix(action, "node-"):
		return "nodes"
	case strings.HasPrefix(action, "group-"):
		return "groups"
	case strings.HasPrefix(action, "batch-"):
		return "overview"
	case strings.HasPrefix(action, "user-"), action == "users-revert":
		return "users"
	case strings.HasPrefix(action, "rules-"):
		return "rules"
	default:
		return ""
	}
}

func (s *Server) redirectWithFeedback(w http.ResponseWriter, r *http.Request, destination string, result panelFeedback) {
	s.rememberFeedback(r, destination, result)
	query := url.Values{}
	if r.PostForm.Get("action") == "user-archive" {
		query.Set("archived", "1")
	}
	if destination == "nodes" || destination == "users" || destination == "groups" {
		if selected := r.PostForm.Get("id"); idPattern.MatchString(selected) {
			query.Set("selected", selected)
		}
	}
	target := s.panelPath() + destination
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

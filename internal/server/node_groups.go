package server

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"sing-box-control/internal/core"
)

const (
	groupSourceNet   = "net"
	groupSourceProxy = "proxy"

	groupDirectionTotal    = "total"
	groupDirectionOutbound = "tx"
	groupDirectionInbound  = "rx"
	groupDirectionLarger   = "max"

	maxGroupNameLength = 120
	groupPercentScale  = 100
	groupPeriodLayout  = "2006-01-02 15:04"
	// Hour keys sort as text, so this bound is later than any recorded hour.
	groupOpenHourBound = "9999"
)

// NodeGroup models servers that share one provider traffic allowance.
type NodeGroup struct {
	ID, Name          string
	Source, Direction string
	Plan              trafficPlan
	// AdjustBytes aligns the measured usage with the provider panel for the
	// period starting at AdjustStart, and is ignored in any other period.
	AdjustBytes int64 `json:",omitempty"`
	AdjustStart int64 `json:",omitempty"`
	Blocked     bool  `json:",omitempty"`
}

func (g NodeGroup) SourceLabel() string {
	if g.Source == groupSourceProxy {
		return "sing-box 代理流量"
	}
	return "网卡流量"
}

func (g NodeGroup) DirectionLabel() string {
	switch g.Direction {
	case groupDirectionOutbound:
		return "仅出站"
	case groupDirectionInbound:
		return "仅入站"
	case groupDirectionLarger:
		return "入站与出站取较大值"
	default:
		return "双向合计"
	}
}

func (g NodeGroup) LimitLabel() string {
	if g.Plan.QuotaBytes == nil {
		return "不限制"
	}
	return g.LimitAmount() + " " + g.LimitUnit()
}

// LimitUnit keeps the unit the limit was most likely entered in, so 1500 M is
// not shown as a long fraction of a gigabyte.
func (g NodeGroup) LimitUnit() string {
	if g.Plan.QuotaBytes != nil && *g.Plan.QuotaBytes%quotaUnitG != 0 && *g.Plan.QuotaBytes%quotaUnitM == 0 {
		return "M"
	}
	return g.Plan.QuotaUnit()
}

func (g NodeGroup) LimitAmount() string {
	if g.Plan.QuotaBytes == nil || g.LimitUnit() == g.Plan.QuotaUnit() {
		return g.Plan.QuotaInput()
	}
	return strconv.FormatUint(*g.Plan.QuotaBytes/quotaUnitM, 10)
}

func (g NodeGroup) StartInput() string {
	if g.Plan.Start == nil {
		return time.Now().UTC().Format(quotaStartForm)
	}
	return g.Plan.Start.UTC().Format(quotaStartForm)
}

func (g NodeGroup) EndInput() string {
	if g.Plan.End == nil {
		return ""
	}
	return g.Plan.End.UTC().Format(quotaStartForm)
}

type groupMemberUsage struct {
	ID, Name string
	Used     uint64
	Former   bool
}

type groupUsage struct {
	Start, End     time.Time
	Active, Ended  bool
	MemberCount    int
	Measured, Used uint64
	Adjust         int64
	Limit          uint64
	Members        []groupMemberUsage
}

func (u groupUsage) exceeded() bool { return u.Active && u.Limit != 0 && u.Used >= u.Limit }

func (u groupUsage) Percent() uint64 {
	if u.Limit == 0 {
		return 0
	}
	return min(u.Used, u.Limit) * groupPercentScale / u.Limit
}

// ShortPeriodLabel fits the period into a table cell.
func (u groupUsage) ShortPeriodLabel() string {
	const layout = "01-02 15:04"
	if u.End.IsZero() {
		return u.Start.UTC().Format(layout) + " 起"
	}
	return u.Start.UTC().Format(layout) + " 至 " + u.End.UTC().Format(layout)
}

func (u groupUsage) PeriodLabel() string {
	end := "长期"
	if !u.End.IsZero() {
		end = u.End.UTC().Format(groupPeriodLayout)
	}
	return u.Start.UTC().Format(groupPeriodLayout) + " 至 " + end + " UTC"
}

func (u groupUsage) AdjustLabel() string {
	if u.Adjust < 0 {
		return "-" + formatBytes(uint64(-u.Adjust))
	}
	return "+" + formatBytes(uint64(u.Adjust))
}

// Membership changes take effect at the next hour boundary because counters
// cannot split an hour. Existing groups with no recorded start keep their
// historical accounting, and the first assignment includes existing traffic.
type groupMembership struct {
	Group, From, To string
}

func (n *Node) changeGroup(group string, now time.Time) {
	if n.Group == group {
		return
	}
	boundary := now.UTC().Truncate(time.Hour)
	if !now.Equal(boundary) {
		boundary = boundary.Add(time.Hour)
	}
	hour := boundary.Format(core.TrafficHourLayout)
	if n.Group != "" && n.GroupSince < hour {
		n.GroupHistory = append(n.GroupHistory, groupMembership{Group: n.Group, From: n.GroupSince, To: hour})
	}
	if n.Group != "" || n.GroupSince != "" {
		n.GroupSince = hour
	}
	n.Group = group
}

// metered converts one server's counters into the provider's billing metric.
func (g NodeGroup) metered(rx, tx uint64) uint64 {
	if g.Source == groupSourceProxy {
		// sing-box counts each relayed byte once, while the interface receives
		// and sends it once each.
		rx, tx = rx+tx, rx+tx
	}
	switch g.Direction {
	case groupDirectionOutbound:
		return tx
	case groupDirectionInbound:
		return rx
	case groupDirectionLarger:
		return max(rx, tx)
	default:
		return rx + tx
	}
}

func groupTrafficSQL(source string, nodes []string, from, to string) string {
	quoted := make([]string, len(nodes))
	for i, id := range nodes {
		quoted[i] = core.Quote(id)
	}
	scope := fmt.Sprintf("node IN (%s) AND %%[1]s>=%s AND %%[1]s<%s", strings.Join(quoted, ","), core.Quote(from), core.Quote(to))
	if source == groupSourceProxy {
		// Agents without proxy counters only report per-user traffic. An empty proxy
		// row only marks a failed collection and must not hide that traffic.
		return `WITH hours AS (
 SELECT node,hour,source,sum(rx) rx,sum(tx) tx FROM node_traffic_hourly
 WHERE source IN ('proxy','user') AND ` + fmt.Sprintf(scope, "hour") + ` GROUP BY node,hour,source
 HAVING source='user' OR sum(rx)<>0 OR sum(tx)<>0
)
SELECT node,sum(rx) rx,sum(tx) tx FROM hours h WHERE source='proxy' OR NOT EXISTS (
 SELECT 1 FROM hours p WHERE p.node=h.node AND p.hour=h.hour AND p.source='proxy'
) GROUP BY node;`
	}
	// A vnStat hour describes the same interface as kernel deltas; prefer it
	// because it survives Agent restarts and reporting gaps.
	return `WITH snapshots AS (
 SELECT node,period hour,rx,tx FROM net_traffic_snapshots WHERE length(period)=13 AND ` + fmt.Sprintf(scope, "period") + `
), kernel AS (
 SELECT node,hour,sum(rx) rx,sum(tx) tx FROM node_traffic_hourly k
 WHERE source='net' AND ` + fmt.Sprintf(scope, "hour") + `
  AND NOT EXISTS (SELECT 1 FROM snapshots s WHERE s.node=k.node AND s.hour=k.hour)
 GROUP BY node,hour
)
SELECT node,sum(rx) rx,sum(tx) tx FROM (SELECT * FROM snapshots UNION ALL SELECT * FROM kernel) GROUP BY node;`
}

func (s *Server) groupUsage(m Model, g NodeGroup, now time.Time) (groupUsage, error) {
	usage := groupUsage{}
	usage.Start, usage.End = g.Plan.window(now)
	usage.Ended = !usage.End.IsZero() && !now.Before(usage.End)
	usage.Active = !now.Before(usage.Start) && !usage.Ended
	if g.Plan.QuotaBytes != nil {
		usage.Limit = *g.Plan.QuotaBytes
	}
	from := usage.Start.UTC().Truncate(time.Hour).Format(core.TrafficHourLayout)
	to := groupOpenHourBound
	if !usage.End.IsZero() {
		end := usage.End.UTC()
		if !end.Equal(end.Truncate(time.Hour)) {
			end = end.Add(time.Hour)
		}
		to = end.Format(core.TrafficHourLayout)
	}
	for _, n := range m.Nodes {
		member, found, err := s.groupNodeUsage(g, n, from, to)
		if err != nil {
			return usage, err
		}
		if found {
			usage.Members = append(usage.Members, member)
			usage.Measured += member.Used
		}
		if n.Group == g.ID && !n.Archived {
			usage.MemberCount++
		}
	}
	slices.SortFunc(usage.Members, func(a, b groupMemberUsage) int { return strings.Compare(a.Name, b.Name) })
	usage.Used = usage.Measured
	if g.AdjustStart == usage.Start.Unix() && g.AdjustBytes != 0 {
		usage.Adjust = g.AdjustBytes
		if g.AdjustBytes > 0 {
			usage.Used += uint64(g.AdjustBytes)
		} else {
			usage.Used -= min(usage.Used, uint64(-g.AdjustBytes))
		}
	}
	return usage, nil
}

func (s *Server) groupNodeUsage(g NodeGroup, n Node, from, to string) (groupMemberUsage, bool, error) {
	current := n.Group == g.ID
	member := groupMemberUsage{ID: n.ID, Name: n.DisplayName(), Former: !current || n.Archived}
	periods := slices.Clone(n.GroupHistory)
	if current {
		periods = append(periods, groupMembership{Group: g.ID, From: n.GroupSince, To: groupOpenHourBound})
	}
	var rx, tx uint64
	found := current && !n.Archived
	for _, period := range periods {
		start, end := max(from, period.From), min(to, period.To)
		if period.Group != g.ID || start >= end {
			continue
		}
		var rows []struct {
			RX, TX uint64
		}
		if err := s.db.Query(groupTrafficSQL(g.Source, []string{n.ID}, start, end), &rows); err != nil {
			return member, false, err
		}
		for _, row := range rows {
			found = true
			rx, tx = rx+row.RX, tx+row.TX
		}
	}
	member.Used = g.metered(rx, tx)
	return member, found, nil
}

// reconcileGroups stops every node of a group that reached its allowance and
// restarts them when a new period begins or the limit is raised.
func (s *Server) reconcileGroups(m *Model, now time.Time) error {
	changed := false
	for id, g := range m.Groups {
		blocked := false
		if g.Plan.QuotaBytes != nil {
			usage, err := s.groupUsage(*m, g, now)
			if err != nil {
				return err
			}
			blocked = usage.exceeded()
		}
		if blocked == g.Blocked {
			continue
		}
		g.Blocked = blocked
		m.Groups[id] = g
		changed = true
		if blocked {
			m.log("服务器组 " + g.Name + " 达到流量上限，停止组内节点代理")
		} else {
			m.log("服务器组 " + g.Name + " 解除流量限制")
		}
	}
	var affected []string
	for id, n := range m.Nodes {
		want := n.Group != "" && m.Groups[n.Group].Blocked
		if n.GroupBlocked == want {
			continue
		}
		n.GroupBlocked = want
		m.Nodes[id] = n
		changed = true
		if !n.Archived && !n.Revoked {
			affected = append(affected, id)
		}
	}
	if len(affected) != 0 {
		m.Revision++
		for _, id := range affected {
			n := m.Nodes[id]
			n.DesiredRevision = m.Revision
			m.Nodes[id] = n
		}
	}
	if !changed {
		return nil
	}
	return s.db.Write(modelSQL(*m))
}

func (s *Server) updateGroup(m *Model, form url.Values, act string, now time.Time) error {
	id := form.Get("id")
	g, ok := m.Groups[id]
	if act == "group-create" {
		id = core.UUID()
		g = NodeGroup{ID: id, Source: groupSourceNet, Direction: groupDirectionTotal, Plan: trafficPlan{Mode: quotaCalendar}}
		// The redirect selects the new group from the submitted form.
		form.Set("id", id)
	} else if !ok {
		return errors.New("服务器组不存在")
	}
	switch act {
	case "group-create":
		if err := setGroupName(&g, form.Get("name")); err != nil {
			return err
		}
		m.log("新建服务器组 " + g.Name)
	case "group-save":
		if err := s.saveGroup(m, &g, form, now); err != nil {
			return err
		}
		m.log("更新服务器组 " + g.Name)
	case "group-calibrate":
		if err := s.calibrateGroup(*m, &g, form, now); err != nil {
			return err
		}
		m.log("校准服务器组用量 " + g.Name)
	case "group-delete":
		for nodeID, n := range m.Nodes {
			if n.Group == id {
				n.changeGroup("", now)
			}
			n.GroupHistory = slices.DeleteFunc(n.GroupHistory, func(period groupMembership) bool { return period.Group == id })
			m.Nodes[nodeID] = n
		}
		delete(m.Groups, id)
		form.Del("id")
		m.log("删除服务器组 " + g.Name)
		return nil
	}
	m.Groups[id] = g
	return nil
}

func setGroupName(g *NodeGroup, raw string) error {
	name := strings.TrimSpace(raw)
	if name == "" || len(name) > maxGroupNameLength {
		return errors.New("请填写有效的服务器组名称")
	}
	g.Name = name
	return nil
}

func (s *Server) saveGroup(m *Model, g *NodeGroup, form url.Values, now time.Time) error {
	if err := setGroupName(g, form.Get("name")); err != nil {
		return err
	}
	source, direction := form.Get("source"), form.Get("direction")
	if source != groupSourceNet && source != groupSourceProxy {
		return errors.New("请选择有效的统计来源")
	}
	if !slices.Contains([]string{groupDirectionTotal, groupDirectionOutbound, groupDirectionInbound, groupDirectionLarger}, direction) {
		return errors.New("请选择有效的计量方式")
	}
	mode := form.Get("traffic_mode")
	if mode != quotaCalendar && mode != quotaMonthly && mode != quotaFixed {
		return errors.New("请选择有效的重置周期")
	}
	plan, err := parseTrafficPlan(form, now)
	if err != nil {
		return err
	}
	if plan.QuotaBytes != nil && *plan.QuotaBytes == 0 {
		plan.QuotaBytes = nil
	}
	// Hourly history is the usage source, so a period must not outlast it.
	if plan.Mode == quotaFixed && plan.End.Sub(*plan.Start) > core.TrafficHistoryDays*24*time.Hour {
		return fmt.Errorf("固定期限不能超过 %d 天", core.TrafficHistoryDays)
	}
	members := map[string]bool{}
	for _, nodeID := range form["node"] {
		n, ok := m.Nodes[nodeID]
		if !ok || n.Archived {
			return errors.New("所选节点不存在或已归档")
		}
		members[nodeID] = true
	}
	if source != g.Source || direction != g.Direction {
		// A calibration measured against another metric no longer applies.
		g.AdjustBytes, g.AdjustStart = 0, 0
	}
	g.Source, g.Direction, g.Plan = source, direction, *plan
	for nodeID, n := range m.Nodes {
		if n.Archived {
			continue
		}
		switch {
		case members[nodeID]:
			n.changeGroup(g.ID, now)
		case n.Group == g.ID:
			n.changeGroup("", now)
		}
		m.Nodes[nodeID] = n
	}
	return nil
}

func (s *Server) calibrateGroup(m Model, g *NodeGroup, form url.Values, now time.Time) error {
	raw := strings.TrimSpace(form.Get("calibrate_amount"))
	if raw == "" {
		g.AdjustBytes, g.AdjustStart = 0, 0
		return nil
	}
	unit := quotaUnitBytes(form.Get("calibrate_unit"))
	if unit == 0 {
		return errors.New("请选择 M 或 G 作为流量单位")
	}
	reported, err := parseQuotaAmount(raw, unit)
	if err != nil {
		return err
	}
	usage, err := s.groupUsage(m, *g, now)
	if err != nil {
		return errors.New("暂时无法读取服务器组用量")
	}
	const maxAdjust = uint64(1 << 62)
	if reported > maxAdjust || usage.Measured > maxAdjust {
		return errors.New("流量用量超出可用范围")
	}
	g.AdjustBytes = int64(reported) - int64(usage.Measured)
	g.AdjustStart = usage.Start.Unix()
	return nil
}

type groupView struct {
	NodeGroup
	Usage groupUsage
}

func (s *Server) loadGroupViews(view *pageView, m Model, now time.Time, limitedOnly bool) error {
	for _, g := range m.Groups {
		if limitedOnly && g.Plan.QuotaBytes == nil {
			continue
		}
		usage, err := s.groupUsage(m, g, now)
		if err != nil {
			return err
		}
		view.Groups = append(view.Groups, groupView{NodeGroup: g, Usage: usage})
	}
	slices.SortFunc(view.Groups, func(a, b groupView) int { return strings.Compare(a.Name, b.Name) })
	return nil
}

func (s *Server) loadGroupsPage(view *pageView, m Model) error {
	now := time.Now().UTC()
	if err := s.loadGroupViews(view, m, now, false); err != nil {
		return err
	}
	if _, found := m.Groups[view.Selected]; !found && len(view.Groups) > 0 {
		view.Selected = view.Groups[0].ID
	}
	for _, n := range m.Nodes {
		if !n.Archived {
			view.Nodes = append(view.Nodes, nodeView{Node: n, GroupName: m.Groups[n.Group].Name})
		}
	}
	slices.SortFunc(view.Nodes, func(a, b nodeView) int { return strings.Compare(a.DisplayName(), b.DisplayName()) })
	return nil
}

package server

import (
	"html/template"
	"net/url"
	"slices"
	"strings"
	"time"

	"sing-box-control/internal/core"
)

const (
	statsMonthLayout = "2006-01"
	// Daily history is kept for core.TrafficHistoryDays, about twelve months.
	statsMonths       = 12
	statsUngrouped    = "none"
	statsArchivedNote = "（已归档）"
)

type trafficTotals struct {
	NetRX, NetTX, ProxyRX, ProxyTX uint64
}

// Query keeps the validated filters, for links that reload the same view.
func (st trafficStats) Query() template.URL {
	query := url.Values{"month": {st.Month}}
	if st.Group != "" {
		query.Set("group", st.Group)
	}
	if st.Node != "" {
		query.Set("node", st.Node)
	}
	return template.URL(query.Encode())
}

func (t trafficTotals) NetTotal() uint64   { return t.NetRX + t.NetTX }
func (t trafficTotals) ProxyTotal() uint64 { return t.ProxyRX + t.ProxyTX }

func (t *trafficTotals) add(other trafficTotals) {
	t.NetRX += other.NetRX
	t.NetTX += other.NetTX
	t.ProxyRX += other.ProxyRX
	t.ProxyTX += other.ProxyTX
}

type trafficStatsRow struct {
	trafficTotals
	ID, Name, GroupName string
	Nodes               int
}

type trafficStats struct {
	Month, Group, Node  string
	Months              []string
	GroupOptions        []NodeGroup
	NodeOptions         []Node
	GroupRows, NodeRows []trafficStatsRow
	Total               trafficTotals
	NetDays, ProxyDays  []trafficDay
}

type nodeTrafficDay struct {
	Node, Day string
	RX, TX    uint64
}

// statsMonth accepts one of the listed months and falls back to the current one.
func statsMonth(raw string, now time.Time) (time.Time, []string) {
	current := calendarMonth(now)
	months := make([]string, statsMonths)
	selected := current
	for i := range months {
		month := current.AddDate(0, -i, 0)
		months[i] = month.Format(statsMonthLayout)
		if months[i] == raw {
			selected = month
		}
	}
	return selected, months
}

func (s *Server) monthTraffic(from, to string) (net, proxy []nodeTrafficDay, err error) {
	between := " WHERE day BETWEEN " + core.Quote(from) + " AND " + core.Quote(to) + " GROUP BY node,day;"
	if err = s.db.Query(netDailySQL+"SELECT node,day,sum(rx) rx,sum(tx) tx FROM net_days"+between, &net); err != nil {
		return nil, nil, err
	}
	err = s.db.Query("SELECT node,day,sum(rx) rx,sum(tx) tx FROM proxy_traffic_daily"+between, &proxy)
	return net, proxy, err
}

func statsGroupKey(m Model, n Node) string {
	if _, ok := m.Groups[n.Group]; ok {
		return n.Group
	}
	return statsUngrouped
}

// statsScope reports whether a node matches the page filters. Groups are
// matched by current membership, as no membership history is recorded.
func (st trafficStats) statsScope(m Model, n Node) bool {
	return (st.Group == "" || statsGroupKey(m, n) == st.Group) && (st.Node == "" || n.ID == st.Node)
}

func (s *Server) loadTrafficStats(view *pageView, m Model, now time.Time) error {
	month, months := statsMonth(view.Month, now)
	st := trafficStats{Month: month.Format(statsMonthLayout), Months: months, Group: view.GroupFilter, Node: view.NodeFilter}
	if _, ok := m.Groups[st.Group]; !ok && st.Group != statsUngrouped {
		st.Group = ""
	}
	if n, ok := m.Nodes[st.Node]; !ok || !st.statsScope(m, n) {
		st.Node = ""
	}
	for _, g := range m.Groups {
		st.GroupOptions = append(st.GroupOptions, g)
	}
	slices.SortFunc(st.GroupOptions, func(a, b NodeGroup) int { return strings.Compare(a.Name, b.Name) })

	last := month.AddDate(0, 1, -1)
	if month.Equal(calendarMonth(now)) {
		last = now.UTC()
	}
	from, to := month.Format(time.DateOnly), last.Format(time.DateOnly)
	net, proxy, err := s.monthTraffic(from, to)
	if err != nil {
		return err
	}
	perNode := map[string]trafficTotals{}
	netDays, proxyDays := map[string]trafficDay{}, map[string]trafficDay{}
	collect := func(rows []nodeTrafficDay, days map[string]trafficDay, isProxy bool) {
		for _, row := range rows {
			n, ok := m.Nodes[row.Node]
			if !ok || !st.statsScope(m, n) {
				continue
			}
			totals := perNode[row.Node]
			if isProxy {
				totals.ProxyRX, totals.ProxyTX = totals.ProxyRX+row.RX, totals.ProxyTX+row.TX
			} else {
				totals.NetRX, totals.NetTX = totals.NetRX+row.RX, totals.NetTX+row.TX
			}
			perNode[row.Node] = totals
			day := days[row.Day]
			day.RX, day.TX = day.RX+row.RX, day.TX+row.TX
			days[row.Day] = day
		}
	}
	collect(net, netDays, false)
	collect(proxy, proxyDays, true)
	for day := month; !day.After(last); day = day.AddDate(0, 0, 1) {
		key := day.Format(time.DateOnly)
		st.NetDays = append(st.NetDays, trafficDay{Day: key[5:], RX: netDays[key].RX, TX: netDays[key].TX})
		st.ProxyDays = append(st.ProxyDays, trafficDay{Day: key[5:], RX: proxyDays[key].RX, TX: proxyDays[key].TX})
	}
	st.buildRows(m, perNode)
	view.Stats = &st
	return nil
}

func (st *trafficStats) buildRows(m Model, perNode map[string]trafficTotals) {
	groups := map[string]*trafficStatsRow{}
	for _, n := range m.Nodes {
		totals, hasTraffic := perNode[n.ID]
		if !st.statsScope(m, n) || (n.Archived && !hasTraffic) {
			continue
		}
		if !n.Archived && (st.Group == "" || statsGroupKey(m, n) == st.Group) {
			st.NodeOptions = append(st.NodeOptions, n)
		}
		key := statsGroupKey(m, n)
		row := trafficStatsRow{trafficTotals: totals, ID: n.ID, Name: n.DisplayName(), GroupName: "未分组"}
		if key != statsUngrouped {
			row.GroupName = m.Groups[key].Name
		}
		if n.Archived {
			row.Name += statsArchivedNote
		}
		st.NodeRows = append(st.NodeRows, row)
		group, ok := groups[key]
		if !ok {
			group = &trafficStatsRow{ID: key, Name: row.GroupName}
			groups[key] = group
		}
		group.Nodes++
		group.add(totals)
		st.Total.add(totals)
	}
	if st.Group == "" && st.Node == "" {
		// Empty groups still appear so a new group is visible before any traffic.
		for id, g := range m.Groups {
			if _, ok := groups[id]; !ok {
				groups[id] = &trafficStatsRow{ID: id, Name: g.Name}
			}
		}
	}
	for _, row := range groups {
		st.GroupRows = append(st.GroupRows, *row)
	}
	byName := func(a, b trafficStatsRow) int {
		// Ungrouped nodes are listed last.
		if (a.ID == statsUngrouped) != (b.ID == statsUngrouped) {
			if a.ID == statsUngrouped {
				return 1
			}
			return -1
		}
		return strings.Compare(a.Name, b.Name)
	}
	slices.SortFunc(st.GroupRows, byName)
	slices.SortFunc(st.NodeRows, func(a, b trafficStatsRow) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(st.NodeOptions, func(a, b Node) int { return strings.Compare(a.DisplayName(), b.DisplayName()) })
}

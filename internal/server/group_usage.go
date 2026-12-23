package server

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"sing-box-control/internal/core"
)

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
		// Early records hold node totals as proxy rows, later ones only per-user traffic.
		// An empty proxy row marks a failed collection and must not hide that traffic.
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

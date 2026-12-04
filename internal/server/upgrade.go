package server

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/protocol"
)

func (s *Server) migrateQuotaSchedules(now time.Time) error {
	const marker = "rolling-monthly-quota-v1"
	done, err := s.db.Get("settings", marker, new(bool))
	if err != nil || done {
		return err
	}
	m, err := model(s.db)
	if err != nil {
		return err
	}
	periods, err := s.latestQuotaPeriods()
	if err != nil {
		return err
	}
	var sql strings.Builder
	for id, user := range m.Users {
		if user.TrafficPlan == nil {
			continue
		}
		p, current := user.Plan(), periods[id]
		switch {
		case p.Mode == quotaMonthly && p.Start == nil:
			p.Mode = quotaCalendar
			if current.UserID != "" {
				fmt.Fprintf(&sql, "UPDATE user_quota_periods SET mode=%s WHERE user_id=%s AND start_at=%d;\n",
					core.Quote(p.Mode), core.Quote(id), current.StartAt)
			}
		case p.Mode == quotaFixed && p.AutoRenew:
			// Honor the already promised expiry, then renew monthly from that cutoff.
			start, _ := p.window(now)
			if current.EndAt != nil {
				start = time.Unix(*current.EndAt, 0).UTC()
			}
			p.Mode, p.Start, p.End = quotaMonthly, &start, nil
		case p.Mode == quotaFixed && p.End == nil:
			_, end := p.window(now)
			p.End = &end
		}
		p.Months, p.AutoRenew = 0, false
		user.TrafficPlan = &p
		m.Users[id] = user
	}
	return s.db.Write(sql.String() + modelSQL(m) + core.Put("settings", marker, true))
}

// ImportSettings upgrades a restored v2 state while resetting all historical usage.
func ImportSettings(db core.Store) error {
	var m Model
	found, err := db.Get("settings", "model", &m)
	if err != nil {
		return err
	}
	if !found || m.Version != 2 {
		return errors.New("expected a restored v2 control database")
	}
	periods, err := (&Server{db: db}).latestQuotaPeriods()
	if err != nil {
		return err
	}
	m.Version = modelVersion
	m.Revision++
	for id, n := range m.Nodes {
		n.Heartbeat, n.Status = time.Time{}, protocol.Status{}
		n.CoreRunning, n.CoreStopped, n.Removing = false, false, false
		n.Applied, n.DesiredRevision = 0, m.Revision
		n.AppliedInbounds = nil
		m.Nodes[id] = n
	}
	for id, u := range m.Users {
		if u.TrafficPlan == nil && periods[id].Mode == quotaMonthly {
			u.TrafficPlan = &trafficPlan{Mode: quotaMonthly}
		}
		u.ActiveCycle = 0
		u.QuotaBlocked, u.QuotaBlockReason = false, ""
		m.Users[id] = u
	}
	m.log("导入旧配置和凭据，开始重新统计流量")
	return db.Write(`
DELETE FROM records WHERE bucket IN ('report','traffic','rejected_report');
DELETE FROM traffic_daily;
DELETE FROM user_traffic_daily;
DELETE FROM traffic_gaps_daily;
DELETE FROM proxy_traffic_daily;
DELETE FROM user_traffic_hourly;
DELETE FROM node_traffic_hourly;
DELETE FROM user_quota_traffic;
DELETE FROM user_quota_gaps;
DELETE FROM net_traffic_snapshots;
DELETE FROM net_latest;
DELETE FROM user_quota_periods AS p WHERE start_at < (SELECT max(start_at) FROM user_quota_periods WHERE user_id=p.user_id);
UPDATE user_quota_periods SET start_at=unixepoch('now') WHERE start_at<=0 AND end_at IS NULL;
UPDATE user_quota_periods SET rx=0,tx=0,exceeded_at=NULL;
` + modelSQL(m))
}

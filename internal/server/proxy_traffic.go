package server

import (
	"time"

	"sing-box-control/internal/core"
)

const overviewTrendDays = 7
const proxyMigration = "proxy-traffic-v1"

// vnStat snapshots and kernel deltas describe the same interface. Select one
// source per node/day; within the snapshot source an aligned day covers its hours.
const netDailySQL = `WITH daily_snapshots AS (
 SELECT node,period day,rx,tx FROM net_traffic_snapshots WHERE length(period)=10
), hourly_days AS (
 SELECT node,substr(period,1,10) day,sum(rx) rx,sum(tx) tx
 FROM net_traffic_snapshots h WHERE length(period)=13
  AND NOT EXISTS (SELECT 1 FROM daily_snapshots d WHERE d.node=h.node AND d.day=substr(h.period,1,10))
 GROUP BY node,day
), net_days AS (
 SELECT node,day,rx,tx FROM daily_snapshots
 UNION ALL SELECT node,day,rx,tx FROM hourly_days
 UNION ALL
 SELECT subject node,day,rx,tx FROM traffic_daily d
 WHERE source IN ('net','vnstat')
  AND NOT EXISTS (SELECT 1 FROM daily_snapshots s WHERE s.node=d.subject AND s.day=d.day)
  AND NOT EXISTS (SELECT 1 FROM hourly_days h WHERE h.node=d.subject AND h.day=d.day)
  AND (source='vnstat' OR NOT EXISTS (
    SELECT 1 FROM traffic_daily v WHERE v.subject=d.subject AND v.day=d.day AND v.source='vnstat'
  ))
) `

func (s *Server) backfillProxyTraffic() error {
	return s.db.Write(`INSERT INTO proxy_traffic_daily
 SELECT node,day,sum(rx),sum(tx) FROM user_traffic_daily
 WHERE NOT EXISTS (SELECT 1 FROM records WHERE bucket='settings' AND key=` + core.Quote(proxyMigration) + `)
 GROUP BY node,day;
 INSERT OR IGNORE INTO records VALUES('settings',` + core.Quote(proxyMigration) + `,'true');`)
}

func (s *Server) backfillTrafficGaps() error {
	const marker = trafficGapsMigration
	return s.db.Write(`INSERT OR IGNORE INTO traffic_gaps_daily
SELECT CASE json_extract(j.value,'$.Source') WHEN 'net' THEN 'net' ELSE 'proxy' END, substr(r.key,1,10)
FROM records r,json_each(r.value,'$.Traffic') j
WHERE r.bucket='traffic' AND instr(r.value,'"Gap":true')>0
  AND json_extract(j.value,'$.Gap')=1 AND json_extract(j.value,'$.Source') IN ('net','user','proxy')
  AND NOT EXISTS (SELECT 1 FROM records WHERE bucket='settings' AND key=` + core.Quote(marker) + `);
INSERT OR IGNORE INTO records VALUES('settings',` + core.Quote(marker) + `,'true');`)
}

func (s *Server) loadOverviewTraffic(view *pageView, now time.Time) error {
	monthStart := now.Format("2006-01") + "-01"
	start := core.Quote(min(monthStart, now.AddDate(0, 0, 1-overviewTrendDays).Format(time.DateOnly)))
	end := core.Quote(now.Format(time.DateOnly))

	var net []trafficDay
	if err := s.db.Query(netDailySQL+"SELECT day,SUM(rx) rx,SUM(tx) tx FROM net_days WHERE day BETWEEN "+
		start+" AND "+end+" GROUP BY day;", &net); err != nil {
		return err
	}
	var proxy []trafficDay
	if err := s.db.Query(`
SELECT day, SUM(rx) rx, SUM(tx) tx
FROM proxy_traffic_daily
WHERE day BETWEEN `+start+` AND `+end+`
GROUP BY day;`, &proxy); err != nil {
		return err
	}

	view.Week, view.ProxyWeek = fillDays(now, overviewTrendDays, net), fillDays(now, overviewTrendDays, proxy)
	view.NetTotal, view.ProxyTotal = sumTraffic(net, monthStart), sumTraffic(proxy, monthStart)
	return nil
}

func sumTraffic(rows []trafficDay, since string) (total [2]uint64) {
	for _, row := range rows {
		if row.Day >= since {
			total[0] += row.RX
			total[1] += row.TX
		}
	}
	return total
}

func fillDays(now time.Time, days int, rows []trafficDay) []trafficDay {
	byDay := make(map[string]trafficDay, len(rows))
	for _, row := range rows {
		byDay[row.Day] = row
	}
	trend := make([]trafficDay, 0, days)
	for offset := 1 - days; offset <= 0; offset++ {
		key := now.AddDate(0, 0, offset).Format(time.DateOnly)
		point := byDay[key]
		point.Day = key[5:]
		trend = append(trend, point)
	}
	return trend
}

package server

import (
	"time"

	"sing-box-control/internal/core"
)

const overviewTrendDays = 7
const overviewTotalDays = 30
const proxyMigration = "proxy-traffic-v1"

func (s *Server) backfillProxyTraffic() error {
	return s.db.Write(`INSERT INTO proxy_traffic_daily
 SELECT node,day,sum(rx),sum(tx) FROM user_traffic_daily
 WHERE NOT EXISTS (SELECT 1 FROM records WHERE bucket='settings' AND key=` + core.Quote(proxyMigration) + `)
 GROUP BY node,day;
 INSERT OR IGNORE INTO records VALUES('settings',` + core.Quote(proxyMigration) + `,'true');`)
}

func (s *Server) backfillTrafficGaps() error {
	const marker = "traffic-gaps-v1"
	return s.db.Write(`INSERT OR IGNORE INTO traffic_gaps_daily
SELECT CASE json_extract(j.value,'$.Source') WHEN 'net' THEN 'net' ELSE 'proxy' END, substr(r.key,1,10)
FROM records r,json_each(r.value,'$.Traffic') j
WHERE r.bucket='traffic' AND instr(r.value,'"Gap":true')>0
  AND json_extract(j.value,'$.Gap')=1 AND json_extract(j.value,'$.Source') IN ('net','user','proxy')
  AND NOT EXISTS (SELECT 1 FROM records WHERE bucket='settings' AND key=` + core.Quote(marker) + `);
INSERT OR IGNORE INTO records VALUES('settings',` + core.Quote(marker) + `,'true');`)
}

func (s *Server) loadOverviewTraffic(view *pageView, now time.Time) error {
	start := core.Quote(now.AddDate(0, 0, 1-overviewTotalDays).Format(time.DateOnly))
	end := core.Quote(now.Format(time.DateOnly))

	// A node/day already covered by vnStat must not also count the kernel deltas.
	var net []trafficDay
	if err := s.db.Query(`
SELECT day, SUM(rx) rx, SUM(tx) tx
FROM traffic_daily d
WHERE day BETWEEN `+start+` AND `+end+` AND source IN ('net','vnstat')
  AND (source='vnstat' OR NOT EXISTS (
    SELECT 1 FROM traffic_daily v WHERE v.subject=d.subject AND v.day=d.day AND v.source='vnstat'
  ))
GROUP BY day;`, &net); err != nil {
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

	var gaps []struct{ Source, Day string }
	if err := s.db.Query("SELECT source,day FROM traffic_gaps_daily WHERE day BETWEEN "+start+" AND "+end+";", &gaps); err != nil {
		return err
	}
	netGaps, proxyGaps := map[string]bool{}, map[string]bool{}
	for _, gap := range gaps {
		if gap.Source == "net" {
			netGaps[gap.Day] = true
		} else {
			proxyGaps[gap.Day] = true
		}
	}
	netDays, proxyDays := fillDays(now, overviewTotalDays, net, netGaps), fillDays(now, overviewTotalDays, proxy, proxyGaps)
	view.NetGapDays, view.ProxyGapDays = gapDays(netDays), gapDays(proxyDays)
	view.Week, view.ProxyWeek = netDays[overviewTotalDays-overviewTrendDays:], proxyDays[overviewTotalDays-overviewTrendDays:]
	view.NetTotal, view.ProxyTotal = sumTraffic(net), sumTraffic(proxy)
	return nil
}

func sumTraffic(rows []trafficDay) (total [2]uint64) {
	for _, row := range rows {
		total[0] += row.RX
		total[1] += row.TX
	}
	return total
}

func gapDays(rows []trafficDay) (count int) {
	for _, row := range rows {
		if !row.Recorded || row.Gap {
			count++
		}
	}
	return count
}

func fillDays(now time.Time, days int, rows []trafficDay, gaps map[string]bool) []trafficDay {
	byDay := make(map[string]trafficDay, len(rows))
	for _, row := range rows {
		byDay[row.Day] = row
	}
	trend := make([]trafficDay, 0, days)
	for offset := 1 - days; offset <= 0; offset++ {
		key := now.AddDate(0, 0, offset).Format(time.DateOnly)
		point, found := byDay[key]
		point.Day, point.Recorded, point.Gap = key[5:], found, gaps[key]
		trend = append(trend, point)
	}
	return trend
}

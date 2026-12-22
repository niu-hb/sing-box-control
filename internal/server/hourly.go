package server

import (
	"time"

	"sing-box-control/internal/core"
)

const displayedHours = 24

type trafficHour struct {
	Hour   string
	RX, TX uint64
}

func (s *Server) userTraffic(userID, period string) ([]trafficHour, error) {
	if period == "30d" {
		return s.dailyUserTraffic(userID)
	}
	var rows []trafficHour
	const query = "SELECT hour,rx,tx FROM user_traffic_hourly WHERE user_id="
	now := time.Now().UTC()
	if err := s.db.Query(query+core.Quote(userID)+" AND hour>="+core.Quote(now.Add(-time.Duration(displayedHours-1)*time.Hour).Format(core.TrafficHourLayout))+" ORDER BY hour DESC;", &rows); err != nil {
		return nil, err
	}
	byHour := make(map[string]trafficHour, len(rows))
	for _, row := range rows {
		byHour[row.Hour] = row
	}
	result := make([]trafficHour, 0, displayedHours)
	for i := 0; i < displayedHours; i++ {
		key := now.Add(-time.Duration(i) * time.Hour).Format(core.TrafficHourLayout)
		row := byHour[key]
		row.Hour = key[:10] + " " + key[11:] + ":00"
		result = append(result, row)
	}
	return result, nil
}

const displayedDays = 30

func (s *Server) dailyUserTraffic(userID string) ([]trafficHour, error) {
	now := time.Now().UTC()
	start := now.AddDate(0, 0, 1-displayedDays).Format(time.DateOnly)
	var rows []trafficDay
	query := "SELECT day,sum(rx) rx,sum(tx) tx FROM user_traffic_daily WHERE user_id=" + core.Quote(userID) + " AND day>=" + core.Quote(start) + " GROUP BY day;"
	if err := s.db.Query(query, &rows); err != nil {
		return nil, err
	}
	byDay := make(map[string]trafficDay, len(rows))
	for _, row := range rows {
		byDay[row.Day] = row
	}
	result := make([]trafficHour, 0, displayedDays)
	for i := 0; i < displayedDays; i++ {
		key := now.AddDate(0, 0, -i).Format(time.DateOnly)
		row := byDay[key]
		result = append(result, trafficHour{Hour: key, RX: row.RX, TX: row.TX})
	}
	return result, nil
}

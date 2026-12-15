package server

import (
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"sing-box-control/internal/core"
)

const (
	quotaPermanent = "permanent"
	quotaCalendar  = "calendar"
	quotaMonthly   = "monthly"
	quotaFixed     = "fixed"
	quotaStartForm = "2006-01-02T15:04"
	quotaUnitM     = 1 << 20
	quotaUnitG     = 1 << 30
	quotaMaxDigits = 10
	quotaInputSize = 42
)

type trafficPlan struct {
	Mode       string
	QuotaBytes *uint64    `json:",omitempty"`
	Start      *time.Time `json:",omitempty"`
	End        *time.Time `json:",omitempty"`
	Months     int        `json:",omitempty"`
	AutoRenew  bool       `json:",omitempty"`
}

func (u User) Plan() trafficPlan {
	if u.TrafficPlan != nil {
		return *u.TrafficPlan
	}
	return trafficPlan{Mode: quotaCalendar}
}

func (p trafficPlan) QuotaUnit() string {
	if p.QuotaBytes != nil && *p.QuotaBytes >= quotaUnitG {
		return "G"
	}
	return "M"
}

func (p trafficPlan) QuotaInput() string {
	if p.QuotaBytes == nil {
		return ""
	}
	unit := quotaUnitBytes(p.QuotaUnit())
	value := new(big.Rat).SetFrac(new(big.Int).SetUint64(*p.QuotaBytes), big.NewInt(unit))
	// Keep the shortest decimal that can round-trip a stored byte count.
	for digits := 0; digits < quotaMaxDigits; digits++ {
		raw := value.FloatString(digits)
		if bytes, err := parseQuotaAmount(raw, unit); err == nil && bytes == *p.QuotaBytes {
			return raw
		}
	}
	return value.FloatString(quotaMaxDigits)
}

func parseTrafficPlan(form url.Values, now time.Time) (*trafficPlan, error) {
	p := &trafficPlan{Mode: form.Get("traffic_mode")}
	var err error
	if p.QuotaBytes, err = parseQuotaLimit(form); err != nil {
		return nil, err
	}
	switch p.Mode {
	case quotaPermanent, quotaCalendar:
		return p, nil
	case quotaMonthly, quotaFixed:
		start, err := time.Parse(quotaStartForm, form.Get("traffic_start"))
		if err != nil || start.Year() < 1 || start.Year() >= 9999 {
			return nil, errors.New("请选择有效的 UTC 开始时间")
		}
		p.Start = &start
		if p.Mode == quotaMonthly {
			return p, nil
		}
		end, err := time.Parse(quotaStartForm, form.Get("traffic_end"))
		if err != nil || !end.After(now) || !end.After(start) {
			return nil, errors.New("结束时间须晚于当前时间和开始时间")
		}
		p.End = &end
		return p, nil
	default:
		return nil, errors.New("请选择有效的流量有效期")
	}
}

func quotaUnitBytes(unit string) int64 {
	switch unit {
	case "M":
		return quotaUnitM
	case "G":
		return quotaUnitG
	default:
		return 0
	}
}

func parseQuotaLimit(form url.Values) (*uint64, error) {
	if form.Has("traffic_quota_amount") {
		raw := strings.TrimSpace(form.Get("traffic_quota_amount"))
		unit := quotaUnitBytes(form.Get("traffic_quota_unit"))
		if unit == 0 {
			return nil, errors.New("请选择 M 或 G 作为流量单位")
		}
		if raw == "" {
			return nil, nil
		}
		quota, err := parseQuotaAmount(raw, unit)
		return &quota, err
	}
	return nil, nil
}

func parseQuotaAmount(raw string, unit int64) (uint64, error) {
	whole, fraction, decimal := strings.Cut(raw, ".")
	digits := func(value string) bool {
		return value != "" && strings.Trim(value, "0123456789") == ""
	}
	if len(raw) > quotaInputSize || !digits(whole) || (decimal && !digits(fraction)) {
		return 0, errors.New("流量总量须为非负数，支持小数")
	}
	value, _ := new(big.Rat).SetString(raw)
	value.Mul(value, new(big.Rat).SetInt64(unit))
	quota, err := strconv.ParseUint(value.FloatString(0), 10, 64)
	if err != nil || (quota == 0 && value.Sign() > 0) {
		return 0, errors.New("流量总量超出可用范围")
	}
	return quota, nil
}

func quotaMinute(t time.Time) int64 {
	return t.Truncate(time.Minute).Unix() / int64(time.Minute/time.Second)
}

func (p trafficPlan) window(now time.Time) (start, expiry time.Time) {
	switch p.Mode {
	case quotaPermanent:
		start = now.Truncate(time.Second)
	case quotaCalendar:
		start = calendarMonth(now)
		expiry = start.AddDate(0, 1, 0)
	case quotaMonthly:
		start = now.UTC().Truncate(time.Minute)
		if p.Start != nil {
			start = p.Start.UTC()
		}
		anchor := start
		if now.After(anchor) {
			months := monthDistance(anchor, now)
			start = fixedPeriodEnd(anchor, months)
			if start.After(now) {
				start = fixedPeriodEnd(anchor, months-1)
			}
		}
		expiry = nextMonthlyEnd(anchor, start)
	case quotaFixed:
		start = p.Start.UTC()
		if p.End != nil {
			return start, p.End.UTC()
		}
		expiry = fixedPeriodEnd(start, p.Months)
	}
	return start, expiry
}

func calendarMonth(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

func monthDistance(anchor, other time.Time) int {
	return (other.Year()-anchor.Year())*12 + int(other.Month()-anchor.Month())
}

func nextMonthlyEnd(anchor, start time.Time) time.Time {
	months := monthDistance(anchor, start)
	end := fixedPeriodEnd(anchor, months)
	if !end.After(start) {
		end = fixedPeriodEnd(anchor, months+1)
	}
	return end
}

func fixedPeriodEnd(start time.Time, months int) time.Time {
	// Use the target month's last day when the original day does not exist.
	first := time.Date(start.Year(), start.Month()+time.Month(months), 1,
		start.Hour(), start.Minute(), start.Second(), 0, time.UTC)
	lastDay := first.AddDate(0, 1, -1).Day()
	return first.AddDate(0, 0, min(start.Day(), lastDay)-1)
}

type quotaUsage struct {
	RX, TX, Total uint64
	Expiry        time.Time
	Remaining     int64
}

func (u quotaUsage) writeHeaders(header http.Header) {
	info := fmt.Sprintf("upload=%d; download=%d; total=%d", u.TX, u.RX, u.Total)
	if !u.Expiry.IsZero() {
		info += fmt.Sprintf("; expire=%d", u.Expiry.Unix())
		header.Set("Subscription-Remaining-Seconds", strconv.FormatInt(u.Remaining, 10))
	}
	header.Set("Subscription-Userinfo", info)
}

func (s *Server) subscriptionUsage(u User, now time.Time) (quotaUsage, error) {
	p := u.Plan()
	usage := quotaUsage{Total: s.config.SubscriptionQuotaBytes}
	if p.QuotaBytes != nil {
		usage.Total = *p.QuotaBytes
	}
	start, expiry := p.window(now.UTC())
	rows, err := s.latestUserQuota(u.ID)
	if err != nil {
		return quotaUsage{}, err
	}
	if len(rows) != 0 {
		period := rows[0]
		usage.Total = period.limit()
		start = time.Unix(period.StartAt, 0)
		expiry = time.Time{}
		if period.EndAt != nil {
			expiry = time.Unix(*period.EndAt, 0)
		}
		if !now.Before(start) {
			usage.RX, usage.TX = period.RX, period.TX
		}
	}
	if !expiry.IsZero() {
		usage.Expiry = expiry
		usage.Remaining = max(0, expiry.Unix()-now.Unix())
	}
	return usage, nil
}

func (s *Server) backfillQuotaTraffic() error {
	const marker = quotaTrafficMigration
	found, err := s.db.Get("settings", marker, new(bool))
	if err != nil || found {
		return err
	}
	pending := "NOT EXISTS (SELECT 1 FROM records WHERE bucket='settings' AND key=" + core.Quote(marker) + ")"
	// Some days only have a daily aggregate left after retention. Keep its
	// residual at midnight, since its original times cannot be recovered.
	return s.db.Write(`
INSERT INTO user_quota_traffic
SELECT json_extract(j.value,'$.Subject'), unixepoch(substr(r.key,1,16)||':00Z')/60,
       sum(json_extract(j.value,'$.RX')), sum(json_extract(j.value,'$.TX'))
FROM records r,json_each(r.value,'$.Traffic') j
WHERE ` + pending + ` AND r.bucket='traffic' AND json_extract(j.value,'$.Source')='user'
GROUP BY 1,2 HAVING sum(json_extract(j.value,'$.RX'))<>0 OR sum(json_extract(j.value,'$.TX'))<>0;
WITH days AS (
 SELECT user_id,unixepoch(day)/60 minute,unixepoch(day,'+1 day')/60 end_minute,sum(rx) rx,sum(tx) tx
 FROM user_traffic_daily WHERE ` + pending + ` GROUP BY user_id,day
), residual AS (
 SELECT d.user_id,d.minute,max(0,d.rx-COALESCE(sum(q.rx),0)) rx,max(0,d.tx-COALESCE(sum(q.tx),0)) tx
 FROM days d LEFT JOIN user_quota_traffic q
 ON q.user_id=d.user_id AND q.minute>=d.minute AND q.minute<d.end_minute
 GROUP BY d.user_id,d.minute
)
INSERT INTO user_quota_traffic
SELECT user_id,minute,rx,tx FROM residual WHERE rx<>0 OR tx<>0
ON CONFLICT(user_id,minute) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx;
` + core.Put("settings", marker, true))
}

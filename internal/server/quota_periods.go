package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"
	"time"

	"sing-box-control/internal/core"
)

const quotaCheckInterval = time.Minute

const (
	quotaBlockedExceeded = "exceeded"
	quotaBlockedExpired  = "expired"
	quotaBlockedPending  = "pending"
)

func (u User) QuotaBlockLabel() string {
	switch u.QuotaBlockReason {
	case quotaBlockedExpired:
		return "配额到期"
	case quotaBlockedPending:
		return "配额未生效"
	default:
		return "配额超量"
	}
}

type quotaPeriod struct {
	UserID, Mode, Quota, State string
	StartAt                    int64
	EndAt, ExceededAt          *int64
	RX, TX                     uint64
}

const quotaColumns = "user_id UserID, mode, quota, state, start_at StartAt, end_at EndAt, exceeded_at ExceededAt, rx, tx"
const displayedQuotaPeriods = 12

func (p quotaPeriod) StartLabel() string { return time.Unix(p.StartAt, 0).UTC().Format(time.DateTime) }

func (p quotaPeriod) StartInput() string { return time.Unix(p.StartAt, 0).UTC().Format(quotaStartForm) }

func (p quotaPeriod) EndInput() string {
	if p.EndAt == nil {
		return ""
	}
	return time.Unix(*p.EndAt, 0).UTC().Format(quotaStartForm)
}

func (p quotaPeriod) EndLabel() string {
	if p.EndAt == nil {
		return "永久"
	}
	return time.Unix(*p.EndAt, 0).UTC().Format(time.DateTime)
}

func (p quotaPeriod) Used() uint64 { return p.RX + p.TX }

func (p quotaPeriod) StateLabel() string {
	switch p.State {
	case "active":
		return "生效中"
	case "pending":
		return "待生效"
	default:
		return "已结束"
	}
}

func (s *Server) periodQuota(p trafficPlan) string {
	if p.QuotaBytes != nil {
		return strconv.FormatUint(*p.QuotaBytes, 10)
	}
	return strconv.FormatUint(s.config.SubscriptionQuotaBytes, 10)
}

func (p quotaPeriod) limit() uint64 {
	limit, _ := strconv.ParseUint(p.Quota, 10, 64)
	return limit
}

func (p quotaPeriod) QuotaLabel() string {
	limit := p.limit()
	if limit == 0 {
		return "不限量"
	}
	plan := trafficPlan{QuotaBytes: &limit}
	return plan.QuotaInput() + " " + plan.QuotaUnit()
}

func (p quotaPeriod) overLimit() bool {
	total := p.limit()
	return total != 0 && (p.RX >= total || p.TX >= total-p.RX)
}

func (s *Server) latestQuotaPeriods() (map[string]quotaPeriod, error) {
	var rows []quotaPeriod
	err := s.db.Query("SELECT "+quotaColumns+" FROM user_quota_periods p WHERE start_at=(SELECT max(start_at) FROM user_quota_periods WHERE user_id=p.user_id);", &rows)
	result := make(map[string]quotaPeriod, len(rows))
	for _, p := range rows {
		result[p.UserID] = p
	}
	return result, err
}

func quotaEndSQL(end time.Time) string {
	if end.IsZero() {
		return "NULL"
	}
	return strconv.FormatInt(end.Unix(), 10)
}

func insertQuotaPeriod(id string, p trafficPlan, quota string, start, end, now time.Time, seed bool) string {
	state := quotaPeriodState(start, end, now)
	values := fmt.Sprintf("%s,%d,%s,%s,%s,%s", core.Quote(id), start.Unix(), quotaEndSQL(end),
		core.Quote(p.Mode), core.Quote(quota), core.Quote(state))
	if !seed {
		return "INSERT INTO user_quota_periods(user_id,start_at,end_at,mode,quota,state) VALUES(" + values + ");\n"
	}
	query := fmt.Sprintf(" FROM user_quota_traffic WHERE user_id=%s AND minute>=%d",
		core.Quote(id), quotaMinute(start))
	if !end.IsZero() {
		query += fmt.Sprintf(" AND minute<%d", quotaMinute(end))
	}
	return "INSERT INTO user_quota_periods(user_id,start_at,end_at,mode,quota,state,rx,tx) SELECT " +
		values + ",COALESCE(sum(rx),0),COALESCE(sum(tx),0)" + query + ";\n"
}

func quotaPeriodState(start, end, now time.Time) string {
	if now.Before(start) {
		return "pending"
	}
	if !end.IsZero() && !now.Before(end) {
		return "ended"
	}
	return "active"
}

func (s *Server) quotaPeriodUpdates(u User, current quotaPeriod, now time.Time) string {
	p := u.Plan()
	quota := s.periodQuota(p)
	start, end := p.window(now)
	if current.UserID == "" {
		return insertQuotaPeriod(u.ID, p, quota, start, end, now, true)
	}
	var sql strings.Builder
	state := current.State
	if current.EndAt != nil && *current.EndAt <= now.Unix() {
		state = "ended"
	} else if current.StartAt <= now.Unix() {
		state = "active"
	}
	if state != current.State || quota != current.Quota {
		fmt.Fprintf(&sql, "UPDATE user_quota_periods SET state=%s,quota=%s WHERE user_id=%s AND start_at=%d;\n",
			core.Quote(state), core.Quote(quota), core.Quote(u.ID), current.StartAt)
	}
	if (p.Mode == quotaCalendar || p.Mode == quotaMonthly) && current.EndAt != nil {
		anchor := start
		if p.Start != nil {
			anchor = *p.Start
		}
		for next := time.Unix(*current.EndAt, 0).UTC(); !next.After(now); {
			end := calendarMonth(next).AddDate(0, 1, 0)
			if p.Mode == quotaMonthly {
				end = nextMonthlyEnd(anchor, next)
			}
			sql.WriteString(insertQuotaPeriod(u.ID, p, quota, next, end, now, false))
			next = end
		}
	}
	return sql.String()
}

func (s *Server) refreshQuotaPeriods(m Model, now time.Time) error {
	periods, err := s.latestQuotaPeriods()
	if err != nil {
		return err
	}
	var sql strings.Builder
	for id, u := range m.Users {
		if u.Archived || u.TrafficPlan == nil {
			continue
		}
		sql.WriteString(s.quotaPeriodUpdates(u, periods[id], now))
	}
	if sql.Len() == 0 {
		return nil
	}
	return s.db.Write(sql.String())
}

func (s *Server) reconcileQuotaBlocks(m *Model, now time.Time) error {
	periods, err := s.latestQuotaPeriods()
	if err != nil {
		return err
	}
	var sql strings.Builder
	nodes := map[string]bool{}
	modelChanged := false
	for id, u := range m.Users {
		p := periods[id]
		reason := quotaBlockReason(u, p, now)
		blocked := reason != ""
		var cycle int64
		if !blocked && !u.Archived {
			cycle = p.StartAt
		}
		if reason == quotaBlockedExceeded && p.ExceededAt == nil {
			fmt.Fprintf(&sql, "UPDATE user_quota_periods SET exceeded_at=%d WHERE user_id=%s AND start_at=%d;\n",
				now.Unix(), core.Quote(id), p.StartAt)
		}
		if blocked == u.QuotaBlocked && reason == u.QuotaBlockReason && cycle == u.ActiveCycle {
			continue
		}
		wasBlocked, wasAllowed := u.QuotaBlocked, u.proxyAllowed()
		u.QuotaBlocked = blocked
		u.QuotaBlockReason = reason
		u.ActiveCycle = cycle
		// Renewal can change the accounting period while leaving the node's authorization intact.
		if wasAllowed != u.proxyAllowed() {
			for _, nodeID := range u.Nodes {
				nodes[nodeID] = true
			}
		}
		m.Users[id] = u
		modelChanged = true
		if blocked && !wasBlocked {
			m.log(u.QuotaBlockLabel() + "停用用户 " + u.Name)
		} else if !blocked && wasBlocked {
			m.log("解除用户流量限制 " + u.Name)
		}
	}
	if len(nodes) != 0 {
		m.Revision++
		for id := range nodes {
			if n, ok := m.Nodes[id]; ok && !n.Archived && !n.Revoked {
				n.DesiredRevision = m.Revision
				m.Nodes[id] = n
			}
		}
	}
	if modelChanged {
		sql.WriteString(modelSQL(*m))
	}
	if sql.Len() == 0 {
		return nil
	}
	return s.db.Write(sql.String())
}

func quotaBlockReason(u User, p quotaPeriod, now time.Time) string {
	if u.Archived {
		return ""
	}
	switch {
	case p.UserID == "" || p.StartAt > now.Unix():
		return quotaBlockedPending
	case p.EndAt != nil && *p.EndAt <= now.Unix():
		return quotaBlockedExpired
	case p.overLimit():
		return quotaBlockedExceeded
	default:
		return ""
	}
}

func (s *Server) maintainQuotas(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := model(s.db)
	if err != nil {
		return err
	}
	if err := s.refreshQuotaPeriods(m, now); err != nil {
		return err
	}
	if err := s.reconcileQuotaBlocks(&m, now); err != nil {
		return err
	}
	return s.reconcileGroups(&m, now)
}

func (s *Server) runQuotaMaintenance(ctx context.Context) {
	for core.Wait(ctx, time.Until(time.Now().Truncate(quotaCheckInterval).Add(quotaCheckInterval))) {
		if err := s.maintainQuotas(time.Now().UTC()); err != nil {
			log.Printf("quota maintenance: %v", err)
		}
	}
}

func (s *Server) latestUserQuota(id string) ([]quotaPeriod, error) {
	var rows []quotaPeriod
	err := s.db.Query("SELECT "+quotaColumns+" FROM user_quota_periods WHERE user_id="+core.Quote(id)+" ORDER BY start_at DESC LIMIT 1;", &rows)
	return rows, err
}

type quotaPauseConfirmation struct {
	UserID, PeriodStart, Mode, Amount, Unit, End, PreviousQuota string
}

func (*quotaPauseConfirmation) Error() string {
	return "新上限已达到或低于当前已用量。确认保存后，该账户将暂停使用代理。"
}

func (s *Server) editCurrentQuota(user *User, form url.Values, now time.Time) (string, error) {
	rows, err := s.latestUserQuota(user.ID)
	if err != nil {
		return "", err
	}
	if len(rows) == 0 {
		return "", errors.New("当前没有可修改的配额周期，请开启新周期")
	}
	current := rows[0]
	periodStart := strconv.FormatInt(current.StartAt, 10)
	if form.Get("traffic_period_start") != periodStart {
		return "", errors.New("配额周期已变化，请重新打开后再修改")
	}
	plan, end, err := reviseQuotaPlan(user.Plan(), current, form, now)
	if err != nil {
		return "", err
	}
	quota := s.periodQuota(plan)
	updated := current
	updated.Quota = quota
	if updated.overLimit() && (current.limit() == 0 || updated.limit() < current.limit()) &&
		form.Get("confirm_quota_pause") != current.Quota {
		return "", &quotaPauseConfirmation{UserID: user.ID, PeriodStart: periodStart,
			Mode: plan.Mode, Amount: form.Get("traffic_quota_amount"), Unit: form.Get("traffic_quota_unit"),
			End: form.Get("traffic_end"), PreviousQuota: current.Quota}
	}
	user.TrafficPlan = &plan
	id := core.Quote(user.ID)
	state := quotaPeriodState(time.Unix(current.StartAt, 0), end, now)
	sql := fmt.Sprintf("UPDATE user_quota_periods SET quota=%s,mode=%s,end_at=%s,state=%s WHERE user_id=%s AND start_at=%d;\n",
		core.Quote(quota), core.Quote(plan.Mode), quotaEndSQL(end), core.Quote(state), id, current.StartAt)
	if current.EndAt != nil && *current.EndAt < now.Unix() && (end.IsZero() || end.After(now)) {
		// Reopening the row must not make traffic from the expired interval billable.
		sql += fmt.Sprintf("INSERT INTO user_quota_gaps(user_id,start_at,end_at) VALUES(%s,%d,%d);\n",
			id, *current.EndAt, now.Unix())
	}
	return sql, nil
}

func reviseQuotaPlan(previous trafficPlan, current quotaPeriod, form url.Values, now time.Time) (trafficPlan, time.Time, error) {
	quota, err := parseQuotaLimit(form)
	plan := trafficPlan{Mode: form.Get("traffic_mode"), QuotaBytes: quota}
	if err != nil {
		return plan, time.Time{}, err
	}
	start := time.Unix(current.StartAt, 0).UTC()
	var end time.Time
	if current.EndAt != nil {
		end = time.Unix(*current.EndAt, 0).UTC()
	}
	switch plan.Mode {
	case quotaPermanent:
		end = time.Time{}
	case quotaCalendar:
		if plan.Mode != previous.Mode {
			end = calendarMonth(maxTime(start, now)).AddDate(0, 1, 0)
		}
	case quotaMonthly:
		plan.Start = &start
		if plan.Mode == previous.Mode && previous.Start != nil {
			plan.Start = previous.Start
		} else {
			end = nextMonthlyEnd(start, maxTime(start, now))
		}
	case quotaFixed:
		if raw := strings.TrimSpace(form.Get("traffic_end")); previous.Mode != quotaFixed || raw != current.EndInput() {
			end, err = time.Parse(quotaStartForm, raw)
			if err != nil || !end.After(maxTime(start, now)) {
				return plan, end, errors.New("结束时间须晚于当前时间及周期开始时间")
			}
		}
		plan.Start, plan.End = &start, &end
	default:
		return plan, end, errors.New("请选择有效的流量有效期")
	}
	return plan, end, nil
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func (s *Server) openQuotaPeriod(after User, now time.Time) (string, error) {
	rows, err := s.latestUserQuota(after.ID)
	if err != nil {
		return "", err
	}
	p := after.Plan()
	start, end := p.window(now)
	quota := s.periodQuota(p)
	if len(rows) == 0 {
		return insertQuotaPeriod(after.ID, p, quota, start, end, now, false), nil
	}
	current := rows[0]
	id := core.Quote(after.ID)
	// A replacement may use an earlier renewal anchor, while accounting starts at the cutover.
	if start.Before(now) {
		start = now.Truncate(time.Second)
	}
	if !end.IsZero() && !end.After(start) {
		return "", errors.New("新流量周期的结束时间须晚于当前时间")
	}
	var closeSQL string
	switch {
	case current.StartAt >= now.Unix():
		if current.RX != 0 || current.TX != 0 {
			return "", errors.New("当前周期已开始计量，请稍后再重置")
		}
		closeSQL = fmt.Sprintf("DELETE FROM user_quota_periods WHERE user_id=%s AND start_at=%d;\n", id, current.StartAt)
	case current.EndAt == nil || *current.EndAt > now.Unix():
		closeSQL = fmt.Sprintf("UPDATE user_quota_periods SET state='ended',end_at=%d WHERE user_id=%s AND start_at=%d;\n",
			now.Unix(), id, current.StartAt)
	default:
		closeSQL = fmt.Sprintf("UPDATE user_quota_periods SET state='ended' WHERE user_id=%s AND start_at=%d;\n", id, current.StartAt)
	}
	return closeSQL + insertQuotaPeriod(after.ID, p, quota, start, end, now, false), nil
}

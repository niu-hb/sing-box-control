package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/protocol"
)

var idPattern = regexp.MustCompile(`^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$`)

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	if !s.allowAttempt(r, "enroll") {
		http.Error(w, "rate limited", 429)
		return
	}
	var req protocol.Enroll
	if core.Decode(w, r, &req) != nil || len(req.Ticket) != 43 {
		http.Error(w, "invalid ticket", 400)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := model(s.db)
	if err != nil {
		http.Error(w, "store unavailable", 503)
		return
	}
	for id, n := range m.Nodes {
		if n.Archived || n.TicketHash == "" || time.Now().After(n.TicketUntil) || !same(core.Digest(req.Ticket), n.TicketHash) {
			continue
		}
		token := core.Token()
		n.TicketHash = ""
		if n.TokenHash == "" || n.Revoked {
			n.TokenHash = core.Digest(token)
			n.Revoked = false
		} else {
			n.PendingHash = core.Digest(token)
		}
		m.Nodes[id] = n
		m.log("节点完成注册 " + n.Name)
		if err = s.db.Write(modelSQL(m)); err != nil {
			http.Error(w, "store unavailable", 503)
			return
		}
		core.JSON(w, protocol.Identity{ID: id, Token: token})
		return
	}
	http.Error(w, "invalid or expired ticket", 401)
}

type trafficRecord struct {
	NodeID string
	protocol.Batch
}

func (s *Server) syncAgent(w http.ResponseWriter, r *http.Request) {
	token := bearer(r)
	if token == "" {
		http.Error(w, "invalid credential", 401)
		return
	}
	var req protocol.Report
	if core.Decode(w, r, &req) != nil || !validReport(req) {
		http.Error(w, "invalid report", 400)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := model(s.db)
	if err != nil {
		http.Error(w, "store unavailable", 503)
		return
	}
	hash := core.Digest(token)
	for id, n := range m.Nodes {
		if n.Archived || n.Revoked || (!same(n.TokenHash, hash) && !same(n.PendingHash, hash)) {
			continue
		}
		now := time.Now().UTC()
		if now.Before(s.actions[id]) {
			http.Error(w, "rate limited", 429)
			return
		}
		s.actions[id] = now.Add(500 * time.Millisecond)
		if same(n.PendingHash, hash) {
			n.TokenHash = n.PendingHash
			n.PendingHash = ""
			m.log("节点凭证完成轮换 " + n.Name)
		}
		n.Heartbeat, n.Interval, n.Status = now, req.Interval, req.Status
		n.ReportIP = remote(r)
		n.Applied = req.Applied
		n.AppliedInbounds = req.AppliedInbounds
		n.MonitoringOnly = req.MonitoringOnly
		m.Nodes[id] = n
		resp, err := s.commitReport(m, n, req)
		if err != nil {
			http.Error(w, "sync unavailable", 503)
			return
		}
		core.JSON(w, resp)
		return
	}
	http.Error(w, "invalid credential", 401)
}

func validReport(r protocol.Report) bool {
	if len(r.Status.Hostname) > 253 || len(r.Status.IPs) > 32 {
		return false
	}
	for _, address := range r.Status.IPs {
		if _, err := netip.ParseAddr(address); err != nil {
			return false
		}
	}
	if len(r.AppliedInbounds) > 32 || len(r.Status.StatsUsers) > 850 {
		return false
	}
	for _, id := range r.Status.StatsUsers {
		if !idPattern.MatchString(id) {
			return false
		}
	}
	for tag, kind := range r.AppliedInbounds {
		if !inboundTag.MatchString(tag) || (kind != "vless" && kind != "hysteria2" && kind != "anytls") {
			return false
		}
	}
	if r.Interval < 1 || r.Interval > 3600 || len(r.Batches) > protocol.MaxBatches {
		return false
	}
	for _, b := range r.Batches {
		if !idPattern.MatchString(b.ID) || b.At.IsZero() || b.At.After(time.Now().Add(10*time.Minute)) || len(b.Traffic) > 1000 {
			return false
		}
		for _, t := range b.Traffic {
			if (t.Source != "user" && t.Source != "net" && t.Source != "vnstat" && t.Source != "proxy") || len(t.Subject) > 120 || len(t.Period) > 64 || t.RX > 1<<50 || t.TX > 1<<50 {
				return false
			}
		}
	}
	return true
}

const stampKey = "2006-01-02T15:04:05.000000000Z"

func (s *Server) commitReport(m Model, n Node, req protocol.Report) (protocol.Sync, error) {
	resp := protocol.Sync{}
	var sql strings.Builder
	if !req.MonitoringOnly && req.Applied > n.DesiredRevision {
		return resp, errors.New("node revision is ahead")
	}
	if !req.MonitoringOnly && req.Applied != n.DesiredRevision {
		d, err := s.desired(m, n.ID)
		if err != nil {
			return resp, err
		}
		resp.Desired = d
	}
	for _, b := range req.Batches {
		allowed := b.Traffic[:0]
		for _, t := range b.Traffic {
			if t.Source == "user" {
				u, ok := m.Users[t.Subject]
				if !ok || (!assigned(u, n.ID) && !u.StatsHosts[n.ID]) {
					continue
				}
			}
			allowed = append(allowed, t)
		}
		b.Traffic = allowed
		key := n.ID + "/" + b.ID
		rowKey := b.At.UTC().Format(stampKey) + "/" + key
		sql.WriteString("INSERT OR IGNORE INTO records VALUES('report'," + core.Quote(key) + ",'true');\n")
		onlyNew := strings.Replace(core.Put("traffic", rowKey, trafficRecord{n.ID, b}), "INSERT OR REPLACE INTO records VALUES (", "INSERT INTO records SELECT ", 1)
		sql.WriteString(strings.TrimSuffix(onlyNew, ");\n") + " WHERE changes()=1;\n")
		sql.WriteString(trafficSQL(rowKey, n.ID, b.At.UTC()))
		resp.Accepted = append(resp.Accepted, b.ID)
	}
	sql.WriteString(modelSQL(m))
	if err := s.db.Write(sql.String()); err != nil {
		return protocol.Sync{}, err
	}
	return resp, nil
}

func trafficSQL(rowKey, node string, at time.Time) string {
	// The temporary table tracks whether this batch inserted a payload in this transaction.
	// Duplicate reports acknowledge the existing batch without adding any traffic again.
	quotedNode, quotedDay := core.Quote(node), core.Quote(at.Format(time.DateOnly))
	key := core.Quote(rowKey)
	return fmt.Sprintf(`
CREATE TEMP TABLE IF NOT EXISTS accepted (id INTEGER);
INSERT INTO accepted SELECT 1 WHERE changes()=1;
INSERT INTO traffic_daily
SELECT CASE WHEN json_extract(j.value,'$.Source')='net' THEN %[1]s ELSE json_extract(j.value,'$.Subject') END,
       json_extract(j.value,'$.Source'),%[2]s,
       json_extract(j.value,'$.RX'),json_extract(j.value,'$.TX')
FROM records r,json_each(r.value,'$.Traffic') j
WHERE EXISTS(SELECT 1 FROM accepted) AND r.bucket='traffic' AND r.key=%[3]s
  AND json_extract(j.value,'$.Source')='net'
ON CONFLICT(subject,source,day) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx;
INSERT INTO traffic_daily
SELECT %[1]s,'vnstat',json_extract(j.value,'$.Period'),json_extract(j.value,'$.RX'),json_extract(j.value,'$.TX')
FROM records r,json_each(r.value,'$.Traffic') j
WHERE EXISTS(SELECT 1 FROM accepted) AND r.bucket='traffic' AND r.key=%[3]s
  AND json_extract(j.value,'$.Source')='vnstat'
  AND date(json_extract(j.value,'$.Period'))=json_extract(j.value,'$.Period')
ON CONFLICT(subject,source,day) DO UPDATE SET rx=max(rx,excluded.rx),tx=max(tx,excluded.tx);
INSERT INTO user_traffic_daily
SELECT %[1]s,json_extract(j.value,'$.Subject'),%[2]s,json_extract(j.value,'$.RX'),json_extract(j.value,'$.TX')
FROM records r,json_each(r.value,'$.Traffic') j
WHERE EXISTS(SELECT 1 FROM accepted) AND r.bucket='traffic' AND r.key=%[3]s
 AND json_extract(j.value,'$.Source')='user'
ON CONFLICT(node,user_id,day) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx;
INSERT INTO proxy_traffic_daily
SELECT %[1]s,%[2]s,sum(json_extract(j.value,'$.RX')),sum(json_extract(j.value,'$.TX'))
FROM records r,json_each(r.value,'$.Traffic') j
WHERE EXISTS(SELECT 1 FROM accepted) AND r.bucket='traffic' AND r.key=%[3]s
 AND (json_extract(j.value,'$.Source')='proxy'
      OR (json_extract(j.value,'$.Source')='user' AND NOT EXISTS (
          SELECT 1 FROM json_each(r.value,'$.Traffic') p WHERE json_extract(p.value,'$.Source')='proxy')))
GROUP BY r.key
ON CONFLICT(node,day) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx;
INSERT INTO user_traffic_hourly
SELECT json_extract(j.value,'$.Subject'),%[4]s,
       json_extract(j.value,'$.RX'),json_extract(j.value,'$.TX')
FROM records r,json_each(r.value,'$.Traffic') j
WHERE EXISTS(SELECT 1 FROM accepted) AND r.bucket='traffic' AND r.key=%[3]s
  AND json_extract(j.value,'$.Source')='user'
ON CONFLICT(user_id,hour) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx;
INSERT OR IGNORE INTO traffic_gaps_daily
SELECT CASE json_extract(j.value,'$.Source') WHEN 'net' THEN 'net' ELSE 'proxy' END,%[2]s
FROM records r,json_each(r.value,'$.Traffic') j
WHERE EXISTS(SELECT 1 FROM accepted) AND r.bucket='traffic' AND r.key=%[3]s
  AND json_extract(j.value,'$.Gap')=1 AND json_extract(j.value,'$.Source') IN ('net','user','proxy');
INSERT INTO net_latest
SELECT %[1]s,json_extract(j.value,'$.Source'),%[3]s,
       json_extract(j.value,'$.RX'),json_extract(j.value,'$.TX')
FROM records r,json_each(r.value,'$.Traffic') j
WHERE EXISTS(SELECT 1 FROM accepted) AND r.bucket='traffic' AND r.key=%[3]s
  AND (json_extract(j.value,'$.Source')='net' OR
       (json_extract(j.value,'$.Source')='vnstat' AND json_extract(j.value,'$.Period')='total'))
ON CONFLICT(node) DO UPDATE SET source=excluded.source,stamp=excluded.stamp,rx=excluded.rx,tx=excluded.tx WHERE excluded.stamp>net_latest.stamp;
DELETE FROM accepted;
`, quotedNode, quotedDay, key, core.Quote(at.Format(hourLayout)))
}

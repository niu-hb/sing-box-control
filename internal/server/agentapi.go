package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/protocol"
)

var idPattern = regexp.MustCompile(`^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$`)

const maxAuthorizationStatusHeaderBytes = 384

const (
	maxTrafficDelta = 1 << 50
	// vnStat reports lifetime totals, which can exceed any plausible sampling delta.
	maxTrafficTotal = 1 << 56
)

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
		log.Printf("load state: %v", err)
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
		m.log("节点完成注册 " + n.DisplayName())
		if err = s.db.Write(modelSQL(m)); err != nil {
			log.Printf("agent enrollment: %v", err)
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
		log.Printf("load state: %v", err)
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
			m.log("节点凭证完成轮换 " + n.DisplayName())
		}
		n.Heartbeat, n.Interval, n.Status = now, req.Interval, req.Status
		n.Authorization = readAuthorizationStatus(r)
		n.ReportIP = s.clientAddress(r)
		n.OldestBatch = oldestBatch(req.Batches, now)
		if n.DesiredRevision == 0 {
			m.Revision = max(m.Revision, 1)
			n.DesiredRevision = m.Revision
		}
		if req.Applied > n.DesiredRevision && n.Applied <= n.DesiredRevision {
			m.log(fmt.Sprintf("节点 %s 的授权版本 %d 高于管理端目标 %d，开始重同步", n.DisplayName(), req.Applied, n.DesiredRevision))
		}
		n.Applied = req.Applied
		n.AppliedInbounds = req.AppliedInbounds
		n.CoreRunning, n.CoreStopped = req.CoreRunning, req.CoreStopped
		if req.CoreStopped && req.Applied == n.DesiredRevision {
			n.AuthorizationMismatch = false
		}
		if n.Removing && req.CoreStopped && req.Applied == n.DesiredRevision && req.Status.Pending <= len(req.Batches) {
			n.Removing, n.Archived, n.Revoked = false, true, true
			n.TokenHash, n.PendingHash, n.TicketHash = "", "", ""
			m.log("节点已确认关机并移除 " + n.DisplayName())
		}
		m.Nodes[id] = n
		resp, err := s.commitReport(m, n, req)
		if err != nil {
			log.Printf("agent sync %s: %v", id, err)
			http.Error(w, "sync unavailable", 503)
			return
		}
		core.JSON(w, resp)
		return
	}
	http.Error(w, "invalid credential", 401)
}

// oldestBatch relies on the Agent sending its queue from the oldest batch. These
// batches stay queued until the Agent receives the acknowledgment.
func oldestBatch(batches []protocol.Batch, now time.Time) time.Time {
	oldest := now
	for _, b := range batches {
		if b.At.Before(oldest) {
			oldest = b.At
		}
	}
	return oldest
}

func readAuthorizationStatus(r *http.Request) protocol.AuthorizationStatus {
	var status protocol.AuthorizationStatus
	value := r.Header.Get(protocol.AuthorizationStatusHeader)
	if len(value) > maxAuthorizationStatusHeaderBytes || json.Unmarshal([]byte(value), &status) != nil {
		return protocol.AuthorizationStatus{}
	}
	if decoded, err := hex.DecodeString(status.AppliedDigest); err != nil || len(decoded) != sha256.Size {
		status.AppliedDigest = ""
	} else {
		status.AppliedDigest = strings.ToLower(status.AppliedDigest)
	}
	return status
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
	if len(r.AppliedInbounds) > 32 || len(r.Status.CorePorts) > 32 || len(r.Status.CoreVersion) > 120 ||
		len(r.Status.StatsUsers) > protocol.MaxUsers || (r.CoreRunning && r.CoreStopped) {
		return false
	}
	for _, id := range r.Status.StatsUsers {
		if !idPattern.MatchString(id) {
			return false
		}
	}
	for tag, kind := range r.AppliedInbounds {
		if !inboundTag.MatchString(tag) || (kind != "vless" && kind != "hysteria2") {
			return false
		}
	}
	for tag := range r.Status.CorePorts {
		if r.AppliedInbounds[tag] == "" {
			return false
		}
	}
	if r.Interval < 1 || r.Interval > 3600 || len(r.Batches) > protocol.MaxBatches ||
		r.Status.Pending < 0 || (r.Status.PendingExact && r.Status.Pending < len(r.Batches)) {
		return false
	}
	for _, b := range r.Batches {
		if !idPattern.MatchString(b.ID) {
			return false
		}
	}
	return true
}

func batchProblem(b protocol.Batch) string {
	if b.At.IsZero() || len(b.Traffic) > protocol.MaxTraffic {
		return "采样时间或批次大小无效"
	}
	for _, t := range b.Traffic {
		limit := uint64(maxTrafficDelta)
		if t.Source == "vnstat" {
			limit = maxTrafficTotal
		}
		if len(t.Subject) > 120 || len(t.Period) > 64 || t.RX > limit || t.TX > limit {
			return "流量字段超出支持范围"
		}
		switch t.Source {
		case "net", "proxy":
		case "user":
			if !idPattern.MatchString(t.Subject) || t.Cycle < 0 {
				return "用户或周期标识无效"
			}
		case "vnstat":
			if !validVnstatPeriod(t.Period) {
				return "网卡快照周期无效"
			}
		default:
			return "未知流量类型"
		}
	}
	return ""
}

func validVnstatPeriod(period string) bool {
	if period == "total" {
		return true
	}
	layout := time.DateOnly
	if len(period) == len(core.TrafficHourLayout) {
		layout = core.TrafficHourLayout
	}
	_, err := time.Parse(layout, period)
	return err == nil
}

const stampKey = "2006-01-02T15:04:05.000000000Z"

func (s *Server) commitReport(m Model, n Node, req protocol.Report) (protocol.Sync, error) {
	resp := protocol.Sync{}
	var sql strings.Builder
	now := time.Now().UTC()
	if err := s.refreshQuotaPeriods(m, now); err != nil {
		return resp, err
	}
	for _, b := range req.Batches {
		if reason := batchProblem(b); reason != "" {
			entry := rejectedBatch{Node: n.ID, Batch: b, Reason: reason}
			sql.WriteString(strings.Replace(core.Put("rejected_report", n.ID+"/"+b.ID, entry), "INSERT OR REPLACE", "INSERT OR IGNORE", 1))
			resp.Archived = append(resp.Archived, b.ID)
			continue
		}
		sql.WriteString(trafficBatchSQL(m, n.ID, b, now))
		resp.Accepted = append(resp.Accepted, b.ID)
	}
	n.Status.Pending = max(0, req.Status.Pending-len(resp.Accepted)-len(resp.Archived))
	m.Nodes[n.ID] = n
	sql.WriteString(modelSQL(m))
	if err := s.db.Write(sql.String()); err != nil {
		return protocol.Sync{}, err
	}
	// A large report can finish after the period boundary. Evaluate access using
	// the successor period before sending the node an authorization change.
	finished := time.Now().UTC()
	if finished.Unix() != now.Unix() {
		if err := s.refreshQuotaPeriods(m, finished); err != nil {
			return protocol.Sync{}, err
		}
	}
	if err := s.reconcileQuotaBlocks(&m, finished); err != nil {
		return protocol.Sync{}, err
	}
	if n.Archived {
		return resp, nil
	}
	desired, err := s.desiredForReport(m, n.ID)
	resp.Desired = desired
	return resp, err
}

func (s *Server) desiredForReport(m Model, nodeID string) (*protocol.Desired, error) {
	n := m.Nodes[nodeID]
	if n.stopWanted() || n.Applied > n.DesiredRevision {
		return s.stoppedAuthorization(n), nil
	}
	if !n.CoreRunning || n.Applied != n.DesiredRevision {
		return s.desired(m, nodeID)
	}
	if n.Authorization.AppliedDigest == "" {
		return nil, nil
	}
	desired, err := s.desired(m, nodeID)
	if err != nil {
		return nil, err
	}
	mismatch := n.Authorization.AppliedDigest != desired.Digest
	if mismatch != n.AuthorizationMismatch {
		n.AuthorizationMismatch = mismatch
		m.Nodes[nodeID] = n
		if mismatch {
			m.log(fmt.Sprintf("节点 %s 的授权版本 %d 摘要与管理端不一致，开始重同步", n.DisplayName(), n.Applied))
		}
		if err := s.db.Write(modelSQL(m)); err != nil {
			return nil, err
		}
	}
	if mismatch {
		// Core only accepts a different snapshot at a higher revision while running.
		return s.stoppedAuthorization(n), nil
	}
	return nil, nil
}

func trafficBatchSQL(m Model, nodeID string, b protocol.Batch, now time.Time) string {
	marker := core.Quote(reportMarker(b.At))
	if b.At.After(now) {
		b.At = now
	}
	allowed := make([]protocol.Traffic, 0, len(b.Traffic))
	for _, t := range b.Traffic {
		if t.Source == "user" {
			u, ok := m.Users[t.Subject]
			if !ok || (!assigned(u, nodeID) && !u.StatsHosts[nodeID]) {
				continue
			}
		}
		allowed = append(allowed, t)
	}
	b.Traffic = allowed
	key := nodeID + "/" + b.ID
	rowKey := b.At.UTC().Format(stampKey) + "/" + key
	// The marker outlives raw traffic until the Agent drops the batch from its queue.
	onlyNew := strings.Replace(core.Put("traffic", rowKey, trafficRecord{nodeID, b}), "INSERT OR REPLACE INTO records VALUES (", "INSERT OR IGNORE INTO records SELECT ", 1)
	return "INSERT OR IGNORE INTO records VALUES('report'," + core.Quote(key) + "," + marker + ");\n" +
		strings.TrimSuffix(onlyNew, ");\n") + " WHERE changes()=1;\n" + trafficSQL(rowKey, nodeID, b.At.UTC())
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
INSERT INTO net_traffic_snapshots
SELECT %[1]s,json_extract(j.value,'$.Period'),%[6]s,json_extract(j.value,'$.RX'),json_extract(j.value,'$.TX')
FROM records r,json_each(r.value,'$.Traffic') j
WHERE EXISTS(SELECT 1 FROM accepted) AND r.bucket='traffic' AND r.key=%[3]s
  AND json_extract(j.value,'$.Source')='vnstat'
ON CONFLICT(node,period) DO UPDATE SET observed_at=excluded.observed_at,rx=excluded.rx,tx=excluded.tx
WHERE excluded.observed_at>net_traffic_snapshots.observed_at;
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
INSERT INTO node_traffic_hourly
SELECT %[1]s,json_extract(j.value,'$.Source'),json_extract(j.value,'$.Subject'),%[4]s,
       json_extract(j.value,'$.RX'),json_extract(j.value,'$.TX')
FROM records r,json_each(r.value,'$.Traffic') j
WHERE EXISTS(SELECT 1 FROM accepted) AND r.bucket='traffic' AND r.key=%[3]s
  AND json_extract(j.value,'$.Source') IN ('user','net','proxy')
ON CONFLICT(node,source,subject,hour) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx;
WITH usage AS (
 SELECT json_extract(j.value,'$.Subject') id, COALESCE(json_extract(j.value,'$.Cycle'),0) cycle,
        sum(json_extract(j.value,'$.RX')) rx, sum(json_extract(j.value,'$.TX')) tx
 FROM records r,json_each(r.value,'$.Traffic') j
 WHERE EXISTS(SELECT 1 FROM accepted) AND r.bucket='traffic' AND r.key=%[3]s
   AND json_extract(j.value,'$.Source')='user'
 GROUP BY id,cycle
), rated AS (
 SELECT usage.*,CASE WHEN cycle>0 THEN cycle ELSE
  (SELECT start_at FROM user_quota_periods p WHERE p.user_id=usage.id
   AND p.start_at<=%[5]d AND (p.end_at IS NULL OR p.end_at>%[5]d) ORDER BY start_at DESC LIMIT 1)
 END start_at
 FROM usage WHERE NOT EXISTS (
  SELECT 1 FROM user_quota_gaps g WHERE g.user_id=usage.id AND g.start_at<=%[5]d AND g.end_at>%[5]d
 )
), amounts AS (
 SELECT id,start_at,sum(rx) rx,sum(tx) tx FROM rated GROUP BY id,start_at
)
UPDATE user_quota_periods AS p SET rx=p.rx+amounts.rx,tx=p.tx+amounts.tx,
 exceeded_at=COALESCE(p.exceeded_at, CASE WHEN p.quota<>'0' AND
    p.rx+amounts.rx+p.tx+amounts.tx>=CAST(p.quota AS NUMERIC) THEN max(%[5]d,p.start_at) END)
FROM amounts WHERE p.user_id=amounts.id AND p.start_at=amounts.start_at;
INSERT OR IGNORE INTO traffic_gaps_daily
SELECT CASE json_extract(j.value,'$.Source') WHEN 'net' THEN 'net' ELSE 'proxy' END,%[2]s
FROM records r,json_each(r.value,'$.Traffic') j
WHERE EXISTS(SELECT 1 FROM accepted) AND r.bucket='traffic' AND r.key=%[3]s
  AND json_extract(j.value,'$.Source') IN ('net','user','proxy')
  AND (json_extract(j.value,'$.Gap')=1 OR (json_extract(j.value,'$.Source')='user' AND (EXISTS (
    SELECT 1 FROM user_quota_gaps g WHERE g.user_id=json_extract(j.value,'$.Subject') AND g.start_at<=%[5]d AND g.end_at>%[5]d
  ) OR NOT EXISTS (
    SELECT 1 FROM user_quota_periods p WHERE p.user_id=json_extract(j.value,'$.Subject') AND (
      (COALESCE(json_extract(j.value,'$.Cycle'),0)>0 AND p.start_at=json_extract(j.value,'$.Cycle')) OR
      (COALESCE(json_extract(j.value,'$.Cycle'),0)=0 AND p.start_at<=%[5]d AND (p.end_at IS NULL OR p.end_at>%[5]d))
    )
  ))));
INSERT INTO net_latest
SELECT %[1]s,json_extract(j.value,'$.Source'),%[3]s,
       json_extract(j.value,'$.RX'),json_extract(j.value,'$.TX')
FROM records r,json_each(r.value,'$.Traffic') j
WHERE EXISTS(SELECT 1 FROM accepted) AND r.bucket='traffic' AND r.key=%[3]s
  AND (json_extract(j.value,'$.Source')='net' OR
       (json_extract(j.value,'$.Source')='vnstat' AND json_extract(j.value,'$.Period')='total'))
ON CONFLICT(node) DO UPDATE SET source=excluded.source,stamp=excluded.stamp,rx=excluded.rx,tx=excluded.tx WHERE excluded.stamp>net_latest.stamp;
DELETE FROM accepted;
`, quotedNode, quotedDay, key, core.Quote(at.Format(core.TrafficHourLayout)), at.Unix(), core.Quote(at.Format(stampKey)))
}

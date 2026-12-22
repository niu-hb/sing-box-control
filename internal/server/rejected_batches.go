package server

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/protocol"
)

type rejectedBatch struct {
	Node, Reason, Resolution string
	ResolvedBy               string
	Batch                    protocol.Batch
	ResolvedAt               time.Time
}

type rejectedBatchView struct {
	Key, Node, BatchID, Reason, Resolution string
	ResolvedBy                             string
	At, ResolvedAt                         time.Time
	Count                                  int
}

func (s *Server) downloadRejectedBatch(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authenticated(r); !ok {
		http.Error(w, "请重新登录", http.StatusUnauthorized)
		return
	}
	var item rejectedBatch
	found, err := s.db.Get("rejected_report", r.URL.Query().Get("id"), &item)
	if err != nil {
		log.Printf("load rejected batch: %v", err)
		http.Error(w, "档案暂不可用", http.StatusServiceUnavailable)
		return
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="traffic-batch.json"`)
	core.JSON(w, item.Batch)
}

func (s *Server) loadRejectedBatches(view *pageView, m Model) error {
	query := `SELECT key Key, json_extract(value,'$.Node') Node, json_extract(value,'$.Batch.ID') BatchID,
		json_extract(value,'$.Batch.At') At, json_extract(value,'$.Reason') Reason,
		json_extract(value,'$.Resolution') Resolution, json_extract(value,'$.ResolvedAt') ResolvedAt,
		COALESCE(json_extract(value,'$.ResolvedBy'),'') ResolvedBy,
		count(*) OVER (PARTITION BY json_extract(value,'$.Resolution')='') Count
		FROM records WHERE bucket='rejected_report'`
	var pending []rejectedBatchView
	if err := s.db.Query(query+" ORDER BY (json_extract(value,'$.Resolution')<>'') ASC, At DESC LIMIT 50;", &pending); err != nil {
		return err
	}
	for i := range pending {
		if n, ok := m.Nodes[pending[i].Node]; ok {
			pending[i].Node = n.DisplayName()
		}
	}
	view.RejectedBatches = pending
	if len(pending) > 0 && pending[0].Resolution == "" {
		view.PendingBatches = pending[0].Count
	}
	return nil
}

func (s *Server) resolveBatch(m Model, form url.Values, action, operator string) error {
	key := form.Get("batch_key")
	var item rejectedBatch
	found, err := s.db.Get("rejected_report", key, &item)
	if err != nil {
		return err
	}
	if !found || item.Resolution != "" {
		return errors.New("批次不存在或已处理")
	}
	now := time.Now().UTC()
	var sql string
	item.ResolvedAt = now
	item.ResolvedBy = operator
	item.Resolution = "已忽略"
	if action == "batch-retry" {
		var corrected protocol.Batch
		if err := json.Unmarshal([]byte(form.Get("corrected_batch")), &corrected); err != nil {
			return errors.New("请提交有效的流量批次 JSON")
		}
		corrected.ID = item.Batch.ID
		if reason := batchProblem(corrected); reason != "" {
			return errors.New(reason)
		}
		if err := s.refreshQuotaPeriods(m, now); err != nil {
			return err
		}
		item.Resolution = "已修正并入账"
		sql = trafficBatchSQL(m, item.Node, corrected, now)
	}
	m.log(item.Resolution + "异常流量批次 " + item.Batch.ID)
	if err := s.db.Write(sql + core.Put("rejected_report", key, item) + modelSQL(m)); err != nil {
		return err
	}
	if action == "batch-retry" {
		if err := s.reconcileQuotaBlocks(&m, now); err != nil {
			log.Printf("panel action %q: %v", action, err)
			return errors.New("已入账，流量限制将在后台重试更新")
		}
	}
	return nil
}

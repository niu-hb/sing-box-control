package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/protocol"
)

type Agent struct {
	sampleMu sync.Mutex
	Config   core.AgentConfig
	DB       core.Store
	client   *http.Client
	core     *http.Client
}

type Applied struct {
	Inbounds map[string]string
	Owned    map[string]string
	Target   string
	Revision uint64
	Message  string
}

func New(c core.AgentConfig, db core.Store) (*Agent, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	cl, err := core.Client(c.CAFile)
	if err != nil {
		return nil, err
	}
	if err := backfillLocalHours(db); err != nil {
		cl.CloseIdleConnections()
		return nil, err
	}
	return &Agent{Config: c, DB: db, client: cl, core: coreHTTP(c.CoreSocket)}, nil
}

func (a *Agent) identity() (protocol.Identity, error) {
	var id protocol.Identity
	err := core.Load(filepath.Join(a.Config.DataDir, "identity.json"), &id)
	return id, err
}

// Enroll persists an issued credential before any reporting or application takes place.
func (a *Agent) Enroll(ctx context.Context, ticketFile string) error {
	ticket, err := core.ReadSecret(ticketFile)
	if err != nil {
		return err
	}
	var id protocol.Identity
	if err = a.request(ctx, "enroll", "", protocol.Enroll{Ticket: ticket}, &id); err != nil {
		return err
	}
	if id.ID == "" || len(id.Token) != 43 {
		return errors.New("invalid enrollment response")
	}
	return core.Save(filepath.Join(a.Config.DataDir, "identity.json"), id)
}

func (a *Agent) request(ctx context.Context, route, token string, data, out any) error {
	body, err := json.Marshal(data)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", core.URL(a.Config.ManagerURL, "/api/v1/agent/"+route), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return fmt.Errorf("manager %s returned HTTP %d", route, response.StatusCode)
	}
	d := json.NewDecoder(io.LimitReader(response.Body, 2<<20))
	d.DisallowUnknownFields()
	if err = d.Decode(out); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("unexpected data after response")
	}
	return nil
}

func (a *Agent) Run(ctx context.Context) error {
	if _, err := a.identity(); errors.Is(err, os.ErrNotExist) && a.Config.TicketFile != "" {
		if err = a.Enroll(ctx, a.Config.TicketFile); err != nil {
			return err
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if a.Config.CoreSocket != "" {
		return a.runManaged(ctx)
	}
	if err := a.recover(ctx); err != nil {
		log.Printf("pending configuration recovery: %v", err)
	}
	go a.collectLoop(ctx)
	delay := core.Seconds(a.Config.ReportInterval)
	backoff := delay
	for ctx.Err() == nil {
		if err := a.sync(ctx); err != nil {
			log.Printf("sync: %v", err)
			if !core.Wait(ctx, backoff) {
				break
			}
			backoff = min(backoff*2, 5*time.Minute)
			continue
		}
		backoff = delay
		if !core.Wait(ctx, delay) {
			break
		}
	}
	return nil
}

func (a *Agent) collectLoop(ctx context.Context) {
	var nextCleanup time.Time
	for ctx.Err() == nil {
		now := time.Now().UTC()
		if !now.Before(nextCleanup) {
			before := now.AddDate(0, 0, -core.TrafficHistoryDays).Format(core.TrafficHourLayout)
			if err := a.DB.Write("DELETE FROM node_traffic_hourly WHERE hour<" + core.Quote(before) +
				"; DELETE FROM net_traffic_snapshots WHERE period<" + core.Quote(before[:len(time.DateOnly)]) + ";"); err != nil {
				log.Printf("hourly traffic retention: %v", err)
			}
			nextCleanup = now.AddDate(0, 0, 1)
		}
		if err := a.collect(ctx); err != nil {
			log.Printf("collection: %v", err)
		}
		if !core.Wait(ctx, core.Seconds(a.Config.SampleInterval)) {
			return
		}
	}
}

func (a *Agent) sync(ctx context.Context) error {
	_, err := a.syncNode(ctx, nil)
	return err
}

func (a *Agent) syncNode(ctx context.Context, ctl *coreControl) (bool, error) {
	id, err := a.identity()
	if err != nil {
		return false, err
	}
	var status protocol.Status
	if _, err = a.DB.Get("local", "status", &status); err != nil {
		return false, err
	}
	var applied Applied
	if _, err = a.DB.Get("local", "applied", &applied); err != nil {
		return false, err
	}
	if status.Name == "" {
		status.Name = a.Config.Name
	}
	status.Apply = applied.Message
	if a.Config.BoxConfig == "" {
		status.Apply = "未配置托管"
	}
	rows, err := a.DB.Rows("outbox", protocol.MaxBatches)
	if err != nil {
		return false, err
	}
	req := protocol.Report{AppliedInbounds: applied.Inbounds, MonitoringOnly: a.Config.BoxConfig == "", Status: status, Interval: a.Config.ReportInterval, Applied: applied.Revision}
	if ctl != nil {
		a.managedReport(ctx, ctl, &req)
	}
	keys := map[string]string{}
	payloadSize := 0
	for _, row := range rows {
		var batch protocol.Batch
		if err = json.Unmarshal([]byte(row.Value), &batch); err != nil {
			return false, err
		}
		payloadSize += len(row.Value)
		if payloadSize > 1<<20 && len(req.Batches) > 0 {
			break
		}
		req.Batches = append(req.Batches, batch)
		keys[batch.ID] = row.Key
	}
	req.Status.Pending = len(rows)
	if len(rows) == protocol.MaxBatches {
		req.Status.Pending++
	}
	var response protocol.Sync
	if err = a.request(ctx, "sync", id.Token, req, &response); err != nil {
		return false, err
	}
	var ops strings.Builder
	for _, ack := range append(response.Accepted, response.Archived...) {
		key, ok := keys[ack]
		if !ok {
			return false, errors.New("manager returned an unknown batch acknowledgment")
		}
		delete(keys, ack)
		ops.WriteString(core.Drop("outbox", key))
	}
	now := time.Now().UTC()
	ops.WriteString(core.Put("local", "last_sync", now))
	if ctl != nil {
		ctl.LastSuccess = now
		ops.WriteString(core.Put("local", "core_control", *ctl))
		if response.Desired != nil {
			ops.WriteString(core.Put("local", "core_desired", response.Desired))
		}
	}
	if err = a.DB.Write(ops.String()); err != nil {
		return false, err
	}
	core.StatusSnapshot(map[string]any{"last_sync": now, "hostname": status.Hostname, "stats": status.Stats, "monitoring_only": req.MonitoringOnly})
	if ctl != nil {
		pending, err := a.DB.Rows("outbox", 1)
		if err != nil {
			return false, err
		}
		if response.Desired != nil {
			if err := a.applyCore(ctx, *response.Desired, ctl, len(pending) > 0); err != nil {
				log.Printf("core authorization application: %v", err)
			} else if err := a.DB.Write(core.Put("local", "core_control", *ctl)); err != nil {
				return false, err
			}
		}
		return len(pending) > 0, nil
	}
	if response.Desired == nil || a.Config.BoxConfig == "" {
		return false, nil
	}
	if err = a.apply(ctx, *response.Desired, applied); err != nil {
		applied.Message = "应用未完成：" + err.Error()
		if writeErr := a.DB.Write(core.Put("local", "applied", applied)); writeErr != nil {
			return false, errors.Join(err, writeErr)
		}
		log.Printf("desired version %d: %v", response.Desired.Revision, err)
	}
	return false, nil
}

func (a *Agent) Status() (map[string]any, error) {
	id, _ := a.identity()
	rows, err := a.DB.Rows("outbox", protocol.MaxBatches)
	if err != nil {
		return nil, err
	}
	var status protocol.Status
	if _, err = a.DB.Get("local", "status", &status); err != nil {
		return nil, err
	}
	var applied Applied
	if _, err = a.DB.Get("local", "applied", &applied); err != nil {
		return nil, err
	}
	var last time.Time
	if _, err = a.DB.Get("local", "last_sync", &last); err != nil {
		return nil, err
	}
	pending := strconv.Itoa(len(rows))
	if len(rows) == protocol.MaxBatches {
		pending += "+"
	}
	view := map[string]any{"id": id.ID, "version": core.Version, "manager_url": a.Config.ManagerURL, "pending_batches": pending, "last_sync": last, "sample": status, "applied": applied}
	if a.Config.CoreSocket != "" {
		managed, err := a.coreStatus(context.Background())
		view["core_online"] = err == nil
		view["applied"] = managed.Revision
		view["inbounds"] = managed.Inbounds
	}
	return view, nil
}

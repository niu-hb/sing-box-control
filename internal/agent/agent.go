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

func New(c core.AgentConfig, db core.Store) (*Agent, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	cl, err := core.Client(c.CAFile)
	if err != nil {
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
	if !a.Config.Managed() {
		return errors.New("set manager_url before enrolling")
	}
	ticket, err := core.ReadSecret(ticketFile)
	if err != nil {
		return err
	}
	var id protocol.Identity
	if err = a.request(ctx, "enroll", "", protocol.Enroll{Ticket: ticket}, &id); err != nil {
		return err
	}
	if id.ID == "" || len(id.Token) != core.TokenLength {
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
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("manager %s returned HTTP %d", route, response.StatusCode)
	}
	// Unknown fields come from a Control of another version and are ignored.
	d := json.NewDecoder(io.LimitReader(response.Body, 2<<20))
	if err = d.Decode(out); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("unexpected data after response")
	}
	return nil
}

func (a *Agent) Run(ctx context.Context) error {
	return a.runManaged(ctx)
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

func (a *Agent) syncNode(ctx context.Context, ctl *coreControl) (bool, error) {
	id, err := a.identity()
	if errors.Is(err, os.ErrNotExist) && a.Config.TicketFile != "" {
		// Enroll here so that an unreachable Control only delays registration.
		if err = a.Enroll(ctx, a.Config.TicketFile); err == nil {
			id, err = a.identity()
		}
	}
	if err != nil {
		return false, err
	}
	var status protocol.Status
	if _, err = a.DB.Get("local", "status", &status); err != nil {
		return false, err
	}
	if status.Name == "" {
		status.Name = a.Config.Name
	}
	rows, err := a.DB.Rows("outbox", protocol.MaxBatches)
	if err != nil {
		return false, err
	}
	req := protocol.Report{Status: status, Interval: a.Config.ReportInterval}
	req.Status.Version = core.Version
	appliedDigest := a.managedReport(ctx, ctl, &req)
	req.Authorization = ctl.Authorization
	req.Authorization.AppliedDigest = appliedDigest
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
	lastKey := ""
	if sent := len(req.Batches); sent > 0 {
		lastKey = rows[sent-1].Key
	}
	var queue []struct {
		Count  int
		Oldest string
	}
	if err := a.DB.Query("SELECT count(*) Count, COALESCE(min(CASE WHEN key>"+core.Quote(lastKey)+
		" THEN substr(key,1,instr(key,'/')-1) END),'') Oldest FROM records WHERE bucket='outbox';", &queue); err != nil {
		return false, err
	}
	req.Status.Pending = queue[0].Count
	if queue[0].Oldest != "" {
		req.Status.OldestUnsent, err = time.Parse(time.RFC3339Nano, queue[0].Oldest)
		if err != nil {
			return false, fmt.Errorf("invalid outbox timestamp: %w", err)
		}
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
	ops.WriteString(core.Put("local", "core_control", *ctl))
	if response.Desired != nil {
		ops.WriteString(core.Put("local", "core_desired", response.Desired))
	}
	if err = a.DB.Write(ops.String()); err != nil {
		return false, err
	}
	defer func() {
		core.StatusSnapshot(map[string]any{"last_sync": now, "authorization": ctl.Authorization, "hostname": status.Hostname, "stats": status.Stats})
	}()
	pending, err := a.DB.Rows("outbox", 1)
	if err != nil {
		return false, err
	}
	previousStop := ctl.Stopped
	if response.Desired != nil {
		if err := a.applyCore(ctx, *response.Desired, ctl); err != nil {
			log.Printf("core authorization application: %v", err)
		}
		if err := a.DB.Write(core.Put("local", "core_control", *ctl)); err != nil {
			return false, err
		}
	} else if err := a.keepCore(ctx, ctl); err != nil {
		// Control is satisfied, but Core may still have to save the authorization.
		log.Printf("keep core state: %v", err)
	}
	// Report a newly confirmed stop promptly so Control can finish a reset or removal.
	return len(pending) > 0 || (ctl.Stopped != 0 && ctl.Stopped != previousStop), nil
}

func (a *Agent) Status() (map[string]any, error) {
	id, err := a.identity()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	rows, err := a.DB.Rows("outbox", protocol.MaxBatches)
	if err != nil {
		return nil, err
	}
	var status protocol.Status
	if _, err = a.DB.Get("local", "status", &status); err != nil {
		return nil, err
	}
	var last time.Time
	if _, err = a.DB.Get("local", "last_sync", &last); err != nil {
		return nil, err
	}
	var ctl coreControl
	if _, err := a.DB.Get("local", "core_control", &ctl); err != nil {
		return nil, err
	}
	var desired protocol.Desired
	if _, err := a.DB.Get("local", "core_desired", &desired); err != nil {
		return nil, err
	}
	traffic, err := a.monthTraffic(time.Now().UTC())
	if err != nil {
		return nil, err
	}
	pending := strconv.Itoa(len(rows))
	if len(rows) == protocol.MaxBatches {
		pending += "+"
	}
	managed, err := a.coreStatus(context.Background())
	return map[string]any{
		"id": id.ID, "version": core.Version, "manager_url": a.Config.ManagerURL,
		"pending_batches": pending, "last_sync": last, "authorization": ctl.Authorization, "sample": status,
		"core_online": err == nil, "applied": managed.Revision, "inbounds": managed.Inbounds, "month_traffic": traffic,
		"desired_revision": desired.Revision, "desired_stopped": desired.Stopped,
	}, nil
}

type trafficTotal struct {
	Source  string `json:"source"`
	Subject string `json:"subject"`
	RX      uint64 `json:"rx"`
	TX      uint64 `json:"tx"`
}

// monthTraffic sums what the node itself recorded in the current UTC month.
func (a *Agent) monthTraffic(now time.Time) ([]trafficTotal, error) {
	month := now.Format("2006-01")
	totals := []trafficTotal{}
	err := a.DB.Query(fmt.Sprintf(`SELECT source,subject,sum(rx) rx,sum(tx) tx FROM node_traffic_hourly
WHERE hour>=%[1]s GROUP BY source,subject
UNION ALL SELECT 'vnstat','',sum(rx),sum(tx) FROM net_traffic_snapshots
WHERE period>=%[1]s AND length(period)=%[2]d GROUP BY node;`, core.Quote(month), len(time.DateOnly)), &totals)
	return totals, err
}

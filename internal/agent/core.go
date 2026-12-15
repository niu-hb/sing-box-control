package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/protocol"
)

const managedCoreUnit = "sbc-core.service"
const backlogRetry = time.Second
const finalCollectionTimeout = 20 * time.Second
const (
	coreReadyTimeout  = 10 * time.Second
	coreReadyInterval = 200 * time.Millisecond
)
const authorizationErrorBodyLimit = 128

var errCoreUnavailable = errors.New("core management socket unavailable")

type coreControl struct {
	LastSuccess               time.Time
	Recovery                  bool
	Stopped                   uint64
	Authorization             protocol.AuthorizationStatus
	FailedAuthorizationDigest string `json:",omitempty"`
}

func coreHTTP(socket string) *http.Client {
	dial := &net.Dialer{}
	return &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dial.DialContext(ctx, "unix", socket)
		},
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (a *Agent) coreRequest(ctx context.Context, method, route string, payload []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, "http://core"+route, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	resp, err := a.core.Do(req)
	if err != nil {
		return errors.Join(errCoreUnavailable, err)
	}
	defer resp.Body.Close()
	if out == nil && resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if resp.StatusCode != http.StatusOK || out == nil {
		statusErr := fmt.Errorf("core %s returned HTTP %d", route, resp.StatusCode)
		if route == "/authorization" {
			return errors.Join(statusErr, coreAuthorizationFailure(resp.Body))
		}
		return statusErr
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out)
}

func coreAuthorizationFailure(body io.Reader) error {
	raw, err := io.ReadAll(io.LimitReader(body, authorizationErrorBodyLimit))
	if err != nil {
		return err
	}
	switch code := protocol.AuthorizationFailure(strings.TrimSpace(string(raw))); code {
	case protocol.AuthorizationInvalidSnapshot, protocol.AuthorizationRevisionConflict, protocol.AuthorizationDigestMismatch,
		protocol.AuthorizationTooManyUsers, protocol.AuthorizationInvalidUser, protocol.AuthorizationInvalidCredential, protocol.AuthorizationDuplicateCredential:
		return code
	case "invalid user authorization":
		return protocol.AuthorizationInvalidUser
	case "invalid authorization snapshot":
		return protocol.AuthorizationInvalidSnapshot
	case "invalid or duplicate protocol credential":
		return protocol.AuthorizationInvalidCredential
	}
	return nil
}

func (a *Agent) coreStatus(ctx context.Context) (protocol.CoreStatus, error) {
	var status protocol.CoreStatus
	err := a.coreRequest(ctx, http.MethodGet, "/status", nil, &status)
	return status, err
}

// waitCoreReady polls because systemd reports the start before Core opens its management socket.
func (a *Agent) waitCoreReady(ctx context.Context) (protocol.CoreStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, coreReadyTimeout)
	defer cancel()
	for {
		status, err := a.coreStatus(ctx)
		if !errors.Is(err, errCoreUnavailable) || !core.Wait(ctx, coreReadyInterval) {
			return status, err
		}
	}
}

func (a *Agent) stopCore(ctx context.Context) error {
	if _, err := a.coreStatus(ctx); err == nil {
		if err := a.collect(ctx); err != nil {
			log.Printf("save final traffic before stopping core: %v", err)
		}
	}
	if err := command(ctx, "systemctl", "--no-ask-password", "stop", managedCoreUnit); err != nil {
		return fmt.Errorf("stop sbc-core: %w", err)
	}
	return nil
}

func (a *Agent) collectCore(ctx context.Context, old checkpoint, current *checkpoint, status *protocol.Status) ([]protocol.Traffic, protocol.CoreCounterAck, error) {
	sample, err := a.coreStatus(ctx)
	if errors.Is(err, errCoreUnavailable) {
		status.Stats, status.SingBox = "节点未上线", "已停止或不可达"
		return nil, protocol.CoreCounterAck{}, nil
	}
	var counters []protocol.CoreCounter
	if err == nil {
		counters, err = a.coreCounters(ctx, sample.Generation)
	}
	if err != nil {
		status.Stats = "采集异常"
		return []protocol.Traffic{{Source: "proxy", Gap: true}}, protocol.CoreCounterAck{}, err
	}
	status.Stats, status.SingBox = "已采集", "运行中"
	status.Connections, status.StatsUsers = sample.Connections, sample.Users
	status.LastStatsAt = time.Now().UTC()
	current.CoreGeneration = sample.Generation
	current.CoreCounters = make(map[string]counter, len(counters))
	reset := old.CoreGeneration != sample.Generation
	ack := protocol.CoreCounterAck{Generation: sample.Generation}
	var traffic []protocol.Traffic
	for _, user := range counters {
		key := strconv.FormatUint(user.ID, 10)
		next := counter{RX: user.RX, TX: user.TX}
		previous := old.CoreCounters[key]
		change, gap := delta(previous, next, false)
		if reset || gap {
			change = next
			gap = old.CoreGeneration != ""
		}
		current.CoreCounters[key] = next
		if user.Retired {
			ack.Counters = append(ack.Counters, user)
		}
		if change != (counter{}) || gap {
			traffic = append(traffic, protocol.Traffic{Source: "user", Subject: user.User, RX: change.RX, TX: change.TX, Gap: gap})
		}
	}
	return traffic, ack, nil
}

func (a *Agent) coreCounters(ctx context.Context, generation string) ([]protocol.CoreCounter, error) {
	var items []protocol.CoreCounter
	var after, through uint64
	for {
		var page protocol.CoreCounterPage
		route := fmt.Sprintf("/counters?after=%d&through=%d", after, through)
		if err := a.coreRequest(ctx, http.MethodGet, route, nil, &page); err != nil {
			return nil, err
		}
		if page.Generation != generation || (through != 0 && page.Through != through) {
			return nil, errors.New("core generation changed during collection")
		}
		items = append(items, page.Counters...)
		if page.Next == 0 {
			return items, nil
		}
		if page.Next <= after || page.Next > page.Through {
			return nil, errors.New("invalid core counter cursor")
		}
		after, through = page.Next, page.Through
	}
}

func (a *Agent) acknowledgeCoreCounters(ctx context.Context, ack protocol.CoreCounterAck) error {
	for counters := range slices.Chunk(ack.Counters, protocol.CoreCounterPageSize) {
		payload, err := json.Marshal(protocol.CoreCounterAck{Generation: ack.Generation, Counters: counters})
		if err != nil {
			return err
		}
		if err := a.coreRequest(ctx, http.MethodPost, "/counters/ack", payload, nil); err != nil {
			return err
		}
	}
	return nil
}

func (a *Agent) applyCore(ctx context.Context, want protocol.Desired, ctl *coreControl, hasBacklog bool) (err error) {
	if !want.Stopped && !(ctl.Recovery && hasBacklog) {
		defer func() { ctl.recordAuthorizationResult(want, err) }()
	}
	if want.Revision == 0 {
		return protocol.AuthorizationInvalidSnapshot
	}
	if want.Digest != protocol.UserDigest(want.Users) {
		return protocol.AuthorizationDigestMismatch
	}
	if want.Stopped {
		_, statusErr := a.coreStatus(ctx)
		if ctl.Stopped != want.Revision || statusErr == nil {
			if err := a.stopCore(ctx); err != nil {
				return err
			}
			ctl.Stopped = want.Revision
		}
		ctl.clearAuthorizationFailures()
		return nil
	}
	if ctl.Recovery && hasBacklog {
		return nil
	}
	status, err := a.coreStatus(ctx)
	if errors.Is(err, errCoreUnavailable) {
		if err = command(ctx, "systemctl", "--no-ask-password", "start", managedCoreUnit); err != nil {
			return fmt.Errorf("start sbc-core: %w", err)
		}
		status, err = a.waitCoreReady(ctx)
	}
	if err != nil {
		return err
	}
	if status.Revision != want.Revision || status.Digest != want.Digest {
		payload, err := json.Marshal(want.CoreAuthorization)
		if err != nil {
			return err
		}
		if err := a.coreRequest(ctx, http.MethodPut, "/authorization", payload, nil); err != nil {
			return err
		}
		ctl.Authorization.LastAppliedAt = time.Now().UTC()
	} else {
		ctl.observeAuthorization(status)
	}
	ctl.Recovery, ctl.Stopped = false, 0
	return nil
}

func (ctl *coreControl) clearAuthorizationFailures() {
	ctl.Authorization.FailedRevision, ctl.Authorization.ConsecutiveFailures = 0, 0
	ctl.Authorization.FailureReason = ""
	ctl.FailedAuthorizationDigest = ""
}

func (ctl *coreControl) recordAuthorizationResult(want protocol.Desired, err error) {
	status := &ctl.Authorization
	if err == nil {
		ctl.clearAuthorizationFailures()
		return
	}
	if status.FailedRevision != want.Revision || ctl.FailedAuthorizationDigest != want.Digest {
		status.FailedRevision, status.ConsecutiveFailures = want.Revision, 0
		ctl.FailedAuthorizationDigest = want.Digest
	}
	status.ConsecutiveFailures++
	status.FailureReason = ""
	if errors.As(err, &status.FailureReason) {
		return
	}
	if errors.Is(err, errCoreUnavailable) {
		status.FailureReason = protocol.AuthorizationCoreUnavailable
	}
}

func (ctl *coreControl) observeAuthorization(status protocol.CoreStatus) {
	// Core can finish applying a snapshot even if its response was lost.
	if ctl.Authorization.FailedRevision != 0 && status.Revision == ctl.Authorization.FailedRevision && status.Digest == ctl.FailedAuthorizationDigest {
		ctl.Authorization.LastAppliedAt = time.Now().UTC()
		ctl.clearAuthorizationFailures()
	}
}

func (a *Agent) managedReport(ctx context.Context, ctl *coreControl, req *protocol.Report) string {
	status, err := a.coreStatus(ctx)
	if err == nil {
		ctl.observeAuthorization(status)
		req.CoreRunning = true
		if status.Revision != 0 {
			req.Status.Apply = "已生效"
		}
		req.Applied, req.AppliedInbounds = status.Revision, status.Inbounds
		req.Status.CoreVersion, req.Status.CorePorts = status.Version, status.Ports
		return status.Digest
	}
	if ctl.Stopped != 0 {
		req.CoreStopped, req.Applied = true, ctl.Stopped
		req.Status.Apply = "已确认关机"
	} else if ctl.Recovery {
		req.Status.Apply = "上报中断保护，等待补报"
	}
	return ""
}

func (a *Agent) runManaged(ctx context.Context) error {
	var ctl coreControl
	found, err := a.DB.Get("local", "core_control", &ctl)
	if err != nil {
		return err
	}
	if !found {
		ctl.LastSuccess = time.Now().UTC()
		if err := a.DB.Write(core.Put("local", "core_control", ctl)); err != nil {
			return err
		}
	}
	collectionDone := make(chan struct{})
	go func() {
		defer close(collectionDone)
		a.collectLoop(ctx)
	}()
	defer func() {
		<-collectionDone
		final, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalCollectionTimeout)
		defer cancel()
		if err := a.collect(final); err != nil {
			log.Printf("final agent traffic collection: %v", err)
		}
	}()
	period := core.Seconds(a.Config.ReportInterval)
	delay := period
	for ctx.Err() == nil {
		if err := a.coreTimeout(ctx, &ctl); err != nil {
			log.Printf("core timeout protection: %v", err)
		}
		backlog, err := a.syncNode(ctx, &ctl)
		wait := delay
		switch {
		case err != nil:
			log.Printf("sync: %v", err)
			if err := a.recoverCoreWithinGrace(ctx, &ctl); err != nil {
				log.Printf("recover core: %v", err)
			}
			delay = min(delay*2, 5*time.Minute)
		case backlog:
			wait, delay = backlogRetry, period
		default:
			wait, delay = period, period
		}
		if !ctl.Recovery {
			remaining := time.Until(ctl.LastSuccess.Add(protocol.ControlTimeout))
			wait = min(wait, max(backlogRetry, remaining))
		}
		if !core.Wait(ctx, wait) {
			break
		}
	}
	return nil
}

func (a *Agent) recoverCoreWithinGrace(ctx context.Context, ctl *coreControl) error {
	if ctl.Recovery || ctl.Stopped != 0 || time.Since(ctl.LastSuccess) >= protocol.ControlTimeout {
		return nil
	}
	if _, err := a.coreStatus(ctx); !errors.Is(err, errCoreUnavailable) {
		return err
	}
	var cached protocol.Desired
	found, err := a.DB.Get("local", "core_desired", &cached)
	if err != nil || !found || cached.Stopped {
		return err
	}
	applyErr := a.applyCore(ctx, cached, ctl, false)
	return errors.Join(applyErr, a.DB.Write(core.Put("local", "core_control", *ctl)))
}

func (a *Agent) coreTimeout(ctx context.Context, ctl *coreControl) error {
	if time.Since(ctl.LastSuccess) < protocol.ControlTimeout || ctl.Recovery {
		return nil
	}
	// Keep the timeout pending until the service manager confirms the stop.
	if err := a.stopCore(ctx); err != nil {
		return err
	}
	ctl.Recovery = true
	return a.DB.Write(core.Put("local", "core_control", *ctl))
}

func command(ctx context.Context, name string, args ...string) error {
	c, cancel := context.WithTimeout(ctx, finalCollectionTimeout)
	defer cancel()
	return exec.CommandContext(c, name, args...).Run()
}

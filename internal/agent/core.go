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
	"os"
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
const maxSyncDelay = 5 * time.Minute
const finalCollectionTimeout = 20 * time.Second
const (
	coreReadyTimeout  = 10 * time.Second
	coreReadyInterval = 200 * time.Millisecond
)
const authorizationErrorBodyLimit = 128

// coreClearUnit empties the saved authorization without running Core.
const coreClearUnit = "sbc-core-clear.service"
const coreClearUnitPath = "/etc/systemd/system/" + coreClearUnit
const coreBinaryPath = "/usr/local/lib/sing-box-control/sbc-core"

// coreBlockFile exists while users that were withdrawn are still saved. It keeps systemd from
// starting Core, also after a reboot and without the Agent. The path is fixed because the Core
// unit checks it, independent of the configured data_dir.
const coreBlockFile = "/var/lib/sing-box-control/agent/core.blocked"

var errCoreUnavailable = errors.New("core management socket unavailable")

type coreControl struct {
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

func (a *Agent) startCore(ctx context.Context) (protocol.CoreStatus, error) {
	if coreBlocked() {
		if err := clearSavedUsers(ctx); err != nil {
			return protocol.CoreStatus{}, err
		}
	}
	if err := command(ctx, "systemctl", "--no-ask-password", "start", managedCoreUnit); err != nil {
		return protocol.CoreStatus{}, fmt.Errorf("start sbc-core: %w", err)
	}
	return a.waitCoreReady(ctx)
}

// coreBlocked also reports true when the file cannot be checked, which is the safe assumption.
func coreBlocked() bool {
	_, err := os.Stat(coreBlockFile)
	return !errors.Is(err, os.ErrNotExist)
}

func blockCore() error {
	if err := os.WriteFile(coreBlockFile, nil, 0600); err != nil {
		return fmt.Errorf("block core start: %w", err)
	}
	return nil
}

func unblockCore() error {
	if err := os.Remove(coreBlockFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("unblock core start: %w", err)
	}
	return nil
}

// A missing unit alone cannot distinguish a legacy Core from an incomplete installation.
func checkLegacyCore(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, finalCollectionTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, coreBinaryPath, "version", "-n").Output()
	if err != nil {
		return fmt.Errorf("%s missing, cannot verify Core version: %w", coreClearUnit, err)
	}
	// Only these published releases predate authorization persistence.
	switch strings.TrimSpace(string(out)) {
	case "v0.5.0", "v0.5.2", "v0.5.3", "v0.5.4", "v0.5.5", "v0.5.6",
		"v0.5.7", "v0.5.8", "v0.5.9", "v0.5.10", "v0.5.11":
		return nil
	default:
		return fmt.Errorf("%s missing, repair the Core installation before clearing saved users", coreClearUnit)
	}
}

// clearSavedUsers works while Core is stopped or broken and lifts the block once they are gone.
func clearSavedUsers(ctx context.Context) error {
	if _, err := os.Stat(coreClearUnitPath); errors.Is(err, os.ErrNotExist) {
		if err := checkLegacyCore(ctx); err != nil {
			return err
		}
	} else if err != nil {
		return fmt.Errorf("check %s: %w", coreClearUnit, err)
	} else if err := command(ctx, "systemctl", "--no-ask-password", "start", coreClearUnit); err != nil {
		return fmt.Errorf("clear saved core authorization: %w", err)
	}
	return unblockCore()
}

// stopCore succeeds only once the saved users are gone, so that Control does not remove a node
// that could serve them again. cleared tells that an earlier stop has already removed them.
func (a *Agent) stopCore(ctx context.Context, cleared bool) error {
	// An exiting Agent must not leave Core running between these steps. Each has its own timeout.
	ctx = context.WithoutCancel(ctx)
	cleared = cleared && !coreBlocked()
	if _, err := a.coreStatus(ctx); !errors.Is(err, errCoreUnavailable) {
		// A running Core disconnects its users at once.
		err := a.coreRequest(ctx, http.MethodDelete, "/authorization", nil, nil)
		if err != nil {
			log.Printf("clear core authorization: %v", err)
		}
		cleared = err == nil
		final, cancel := context.WithTimeout(ctx, finalCollectionTimeout)
		defer cancel()
		if err := a.collect(final); err != nil {
			log.Printf("save final traffic before stopping core: %v", err)
		}
	}
	var blockErr error
	if !cleared {
		blockErr = blockCore()
	}
	if err := command(ctx, "systemctl", "--no-ask-password", "stop", managedCoreUnit); err != nil {
		return errors.Join(blockErr, fmt.Errorf("stop sbc-core: %w", err))
	}
	if cleared {
		return unblockCore()
	}
	if err := clearSavedUsers(ctx); err != nil {
		return errors.Join(blockErr, err)
	}
	return nil
}

func (a *Agent) collectCore(ctx context.Context, old checkpoint, current *checkpoint, status *protocol.Status) ([]protocol.Traffic, protocol.CoreCounterAck, error) {
	sample, err := a.coreStatus(ctx)
	if errors.Is(err, errCoreUnavailable) {
		status.Stats = "节点未上线"
		return nil, protocol.CoreCounterAck{}, nil
	}
	var counters []protocol.CoreCounter
	if err == nil {
		counters, err = a.coreCounters(ctx, sample.Generation)
	}
	if err != nil {
		status.Stats = "采集异常"
		return nil, protocol.CoreCounterAck{}, err
	}
	status.Stats, status.StatsUsers = "已采集", sample.Users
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
		change, restarted := delta(previous, next)
		if reset || restarted {
			change = next
		}
		current.CoreCounters[key] = next
		if user.Retired {
			ack.Counters = append(ack.Counters, user)
		}
		if change != (counter{}) {
			source := "user"
			name, local := strings.CutPrefix(user.User, protocol.LocalUserPrefix)
			if local {
				source = localSource
			}
			traffic = append(traffic, protocol.Traffic{Source: source, Subject: name, RX: change.RX, TX: change.TX})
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

func (a *Agent) applyCore(ctx context.Context, want protocol.Desired, ctl *coreControl) (err error) {
	if !want.Stopped {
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
			if err := a.stopCore(ctx, ctl.Stopped != 0); err != nil {
				return err
			}
			ctl.Stopped = want.Revision
		}
		ctl.clearAuthorizationFailures()
		return nil
	}
	status, err := a.coreStatus(ctx)
	if errors.Is(err, errCoreUnavailable) {
		status, err = a.startCore(ctx)
	}
	if err != nil {
		return err
	}
	if status.Revision != want.Revision || status.Digest != want.Digest || status.Unsaved {
		payload, err := json.Marshal(want.CoreAuthorization)
		if err != nil {
			return err
		}
		if err := a.coreRequest(ctx, http.MethodPut, "/authorization", payload, nil); err != nil {
			return err
		}
		ctl.Authorization.LastAppliedAt = time.Now().UTC()
		if status, err = a.coreStatus(ctx); err != nil {
			return err
		}
	} else {
		ctl.observeAuthorization(status)
	}
	ctl.Stopped = 0
	// Core has withdrawn the users, but a restart would bring back those it could not remove from disk.
	if status.Stale {
		return blockCore()
	}
	return unblockCore()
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
	if !status.Stale && ctl.Authorization.FailedRevision != 0 && status.Revision == ctl.Authorization.FailedRevision && status.Digest == ctl.FailedAuthorizationDigest {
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
			switch {
			case status.Stale:
				req.Status.Apply = "已生效，但节点磁盘仍保留旧授权，Core 停止后需先清除才能启动"
			case status.Unsaved:
				req.Status.Apply = "已生效，但未能保存到节点磁盘"
			}
		}
		req.Applied, req.AppliedInbounds = status.Revision, status.Inbounds
		req.Status.CoreVersion, req.Status.CorePorts = status.Version, status.Ports
		return status.Digest
	}
	if ctl.Stopped != 0 {
		req.CoreStopped, req.Applied = true, ctl.Stopped
		req.Status.Apply = "已确认关机"
	}
	return ""
}

func (a *Agent) runManaged(ctx context.Context) error {
	var ctl coreControl
	if _, err := a.DB.Get("local", "core_control", &ctl); err != nil {
		return err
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
	if !a.Config.Managed() {
		<-ctx.Done()
		return nil
	}
	// Recover Core from the saved instruction before waiting on Control.
	if err := a.keepCore(ctx, &ctl); err != nil {
		log.Printf("keep core state: %v", err)
	}
	period := core.Seconds(a.Config.ReportInterval)
	delay := period
	var nextSync time.Time
	for ctx.Err() == nil {
		wait := period
		if !time.Now().Before(nextSync) {
			backlog, err := a.syncNode(ctx, &ctl)
			switch {
			case err != nil:
				log.Printf("sync: %v", err)
				nextSync = time.Now().Add(delay)
				delay = min(delay*2, maxSyncDelay)
			case backlog:
				wait, delay = backlogRetry, period
			default:
				delay = period
			}
		}
		// Control may be unreachable for any length of time, so keep its last instruction in force.
		if time.Now().Before(nextSync) {
			if err := a.keepCore(ctx, &ctl); err != nil {
				log.Printf("keep core state: %v", err)
			}
		}
		if !core.Wait(ctx, wait) {
			break
		}
	}
	return nil
}

// keepCore reapplies the last instruction from Control after Core or the host restarts.
func (a *Agent) keepCore(ctx context.Context, ctl *coreControl) error {
	var cached protocol.Desired
	found, err := a.DB.Get("local", "core_desired", &cached)
	if err != nil || !found {
		return err
	}
	if !cached.Stopped {
		status, err := a.coreStatus(ctx)
		if err != nil && !errors.Is(err, errCoreUnavailable) {
			return err
		}
		// Core can start from an older saved snapshot, so compare the revisions.
		if err == nil && status.Revision >= cached.Revision && !status.Unsaved && !coreBlocked() {
			return nil
		}
	}
	before := *ctl
	applyErr := a.applyCore(ctx, cached, ctl)
	if *ctl == before {
		return applyErr
	}
	return errors.Join(applyErr, a.DB.Write(core.Put("local", "core_control", *ctl)))
}

func command(ctx context.Context, name string, args ...string) error {
	c, cancel := context.WithTimeout(ctx, finalCollectionTimeout)
	defer cancel()
	return exec.CommandContext(c, name, args...).Run()
}

package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/protocol"
)

const (
	probeTimeout   = 12 * time.Second
	listenTimeout  = 2 * time.Second
	listenInterval = 50 * time.Millisecond
	probeBodyLimit = 2 << 20
)

type Config struct {
	ManagerURL, TokenFile, CAFile, SingBox string
}

// Run probes every configured endpoint once from the machine invoking the command.
func Run(ctx context.Context, cfg Config) (int, int, error) {
	origin, err := core.Origin(cfg.ManagerURL)
	if err != nil || origin.Scheme != "https" {
		return 0, 0, errors.New("probe requires an HTTPS manager origin")
	}
	if cfg.TokenFile == "" {
		return 0, 0, errors.New("provide the diagnostic subscription token with --token-file")
	}
	token, err := core.ReadSecret(cfg.TokenFile)
	if err != nil || len(token) != core.TokenLength {
		return 0, 0, errors.New("cannot read a valid diagnostic subscription token")
	}
	binary, err := exec.LookPath(cfg.SingBox)
	if err != nil {
		return 0, 0, errors.New("sing-box client is unavailable")
	}
	binary, err = filepath.Abs(binary)
	if err != nil {
		return 0, 0, err
	}
	client, err := core.Client(cfg.CAFile)
	if err != nil {
		return 0, 0, err
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer client.CloseIdleConnections()
	base := core.URL(origin.String(), protocol.ProbePath)
	if _, err := request(ctx, client, http.MethodGet, base+"check", "", nil, http.StatusNoContent); err != nil {
		return 0, 0, fmt.Errorf("control check is unavailable: %w", err)
	}
	body, err := request(ctx, client, http.MethodGet, base+"targets", token, nil, http.StatusOK)
	if err != nil {
		return 0, 0, err
	}
	var targets []protocol.ProbeTarget
	if err := json.Unmarshal(body, &targets); err != nil || len(targets) > protocol.MaxProbeTargets {
		return 0, 0, errors.New("invalid diagnostic targets")
	}
	results := make([]protocol.ProbeResult, 0, len(targets))
	for _, target := range targets {
		if ctx.Err() != nil {
			return 0, 0, ctx.Err()
		}
		results = append(results, runTarget(ctx, client, binary, base+"check", target))
	}
	payload, err := json.Marshal(results)
	if err != nil {
		return 0, 0, err
	}
	if _, err := request(ctx, client, http.MethodPost, base+"results", token, payload, http.StatusNoContent); err != nil {
		return 0, 0, err
	}
	successful := 0
	for _, result := range results {
		if result.Status == protocol.ProbeOK {
			successful++
		}
	}
	return successful, len(results), nil
}

func request(ctx context.Context, client *http.Client, method, endpoint, token string, body []byte, expected int) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != expected {
		return nil, fmt.Errorf("diagnostic endpoint returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, probeBodyLimit+1))
	if len(data) > probeBodyLimit {
		return nil, errors.New("diagnostic response is too large")
	}
	return data, err
}

func runTarget(ctx context.Context, client *http.Client, binary, endpoint string, target protocol.ProbeTarget) protocol.ProbeResult {
	result := protocol.ProbeResult{ID: target.ID, Status: protocol.ProbeClient}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return result
	}
	address, port := listener.Addr().String(), listener.Addr().(*net.TCPAddr).Port
	if listener.Close() != nil {
		return result
	}
	dir, err := os.MkdirTemp("", "sbc-probe-")
	if err != nil {
		return result
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "client.json")
	if err := writeClientConfig(path, port, target.Outbound); err != nil {
		return result
	}
	run, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	cmd := exec.CommandContext(run, binary, "-c", path, "run")
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		return result
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait() // Client stderr can contain credentials. Only the result category is reported.
		close(done)
	}()
	defer func() { cancel(); <-done }()
	if !waitListener(run, done, address) {
		return result
	}
	transport := client.Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	transport.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: address})
	proxied := &http.Client{Transport: transport, CheckRedirect: client.CheckRedirect}
	req, err := http.NewRequestWithContext(run, http.MethodGet, endpoint, nil)
	if err != nil {
		return result
	}
	start := time.Now()
	resp, err := proxied.Do(req)
	if err != nil {
		result.Status = protocol.ProbeRoute
		return result
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		result.Status = protocol.ProbeResponse
		return result
	}
	result.Status, result.LatencyMS = protocol.ProbeOK, time.Since(start).Milliseconds()
	return result
}

func waitListener(ctx context.Context, stopped <-chan struct{}, address string) bool {
	ctx, cancel := context.WithTimeout(ctx, listenTimeout)
	defer cancel()
	dialer := net.Dialer{Timeout: listenInterval}
	for ctx.Err() == nil {
		select {
		case <-stopped:
			return false
		default:
		}
		conn, err := dialer.DialContext(ctx, "tcp", address)
		if err == nil {
			conn.Close()
			return true
		}
		if !core.Wait(ctx, listenInterval) {
			break
		}
	}
	return false
}

func writeClientConfig(path string, port int, outbound json.RawMessage) error {
	conf := map[string]any{
		"log": map[string]any{"disabled": true},
		"dns": map[string]any{"servers": []map[string]string{{"type": "local", "tag": "local"}}},
		"inbounds": []map[string]any{
			{"type": "mixed", "listen": "127.0.0.1", "listen_port": port},
		},
		"outbounds": []json.RawMessage{outbound},
		"route":     map[string]string{"final": "probe", "default_domain_resolver": "local"},
	}
	body, err := json.Marshal(conf)
	if err != nil {
		return err
	}
	return os.WriteFile(path, body, 0600)
}

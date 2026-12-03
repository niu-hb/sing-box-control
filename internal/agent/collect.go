package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/protocol"
)

type counter struct{ RX, TX uint64 }
type checkpoint struct {
	LastStatsAt                                       time.Time
	Boot, Invocation, NetworkSource, NetworkInterface string
	Network                                           counter
	Users                                             map[string]counter
}

var ifacePattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,32}$`)

func (a *Agent) collect(ctx context.Context) error {
	a.sampleMu.Lock()
	defer a.sampleMu.Unlock()
	now := time.Now().UTC()
	st := protocol.Status{Name: a.Config.Name, Version: core.Version, Interface: a.Config.Interface, SampledAt: now, SampleInterval: a.Config.SampleInterval}
	st.Hostname, _ = os.Hostname()
	if st.Name == "" {
		st.Name = st.Hostname
	}
	st.IPs = hostIPs()
	var old checkpoint
	have, err := a.DB.Get("local", "checkpoint", &old)
	if err != nil {
		return err
	}
	current := old
	st.SingBox = "未知"
	invocation, active := a.service(ctx)
	if active {
		st.SingBox = "运行中"
	} else if a.Config.BoxService != "" {
		st.SingBox = "未确认运行"
	}
	var traffic []protocol.Traffic
	if a.Config.Interface != "" {
		if !ifacePattern.MatchString(a.Config.Interface) {
			return errors.New("invalid network interface")
		}
		boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
		current.Boot = string(boot)
		current.NetworkInterface = a.Config.Interface
		netTraffic, netValue, source := a.network(ctx, old, current.Boot)
		if source != "" {
			current.Network, current.NetworkSource = netValue, source
			traffic = append(traffic, netTraffic...)
		} else {
			traffic = append(traffic, protocol.Traffic{Source: "net", Subject: a.Config.Interface, Gap: true})
		}
	}
	st.Clash, st.Connections = a.clash(ctx)
	st.Stats = "未配置"
	if a.Config.StatsAddress != "" {
		samples := a.collectUsers(ctx, old, &current, &st, now, invocation, have)
		traffic = append(traffic, samples...)
	}
	ops := core.Put("local", "status", st) + core.Put("local", "checkpoint", current)
	if len(traffic) > 0 {
		b := protocol.Batch{ID: core.UUID(), At: now, Traffic: traffic}
		ops += core.Put("outbox", now.Format("2006-01-02T15:04:05.000000000Z")+"/"+b.ID, b)
	}
	return a.DB.Write(ops)
}

func (a *Agent) collectUsers(ctx context.Context, old checkpoint, current *checkpoint, status *protocol.Status, now time.Time, invocation string, have bool) []protocol.Traffic {
	status.LastStatsAt = old.LastStatsAt
	readings, err := queryStats(ctx, a.Config.StatsAddress)
	if err != nil || len(readings) > 850 {
		status.Stats = "采集异常"
		return []protocol.Traffic{{Source: "proxy", Gap: true}}
	}
	status.LastStatsAt, status.Stats = now, "已采集"
	current.Users, current.Invocation, current.LastStatsAt = readings, invocation, now
	names := make([]string, 0, len(readings))
	for name := range readings {
		names = append(names, name)
	}
	sort.Strings(names)
	traffic := make([]protocol.Traffic, 0, len(names)+1)
	total := protocol.Traffic{Source: "proxy"}
	observed := map[string]bool{}
	for _, name := range names {
		prev, known := old.Users[name]
		change, gap := delta(prev, readings[name], !have || !known || invocation != old.Invocation)
		total.RX += change.RX
		total.TX += change.TX
		total.Gap = total.Gap || gap
		id, explicit := a.Config.StatsUsers[name]
		if !explicit && userID.MatchString(name) {
			id = name
		}
		if id == "" {
			status.Stats = "存在未映射用户"
			continue
		}
		if !observed[id] {
			observed[id] = true
			status.StatsUsers = append(status.StatsUsers, id)
		}
		traffic = append(traffic, protocol.Traffic{Source: "user", Subject: id, RX: change.RX, TX: change.TX, Gap: gap})
	}
	return append(traffic, total)
}
func delta(old, new counter, reset bool) (counter, bool) {
	if reset || old.RX > new.RX || old.TX > new.TX {
		return counter{}, true
	}
	return counter{new.RX - old.RX, new.TX - old.TX}, false
}

func (a *Agent) service(ctx context.Context) (string, bool) {
	if a.Config.BoxService == "" {
		return "", false
	}
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	b, err := exec.CommandContext(c, "systemctl", "show", "--property=ActiveState,InvocationID", "--", a.Config.BoxService).Output()
	if err != nil {
		return "", false
	}
	var invocation string
	active := false
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "InvocationID=") {
			invocation = strings.TrimPrefix(line, "InvocationID=")
		}
		if line == "ActiveState=active" {
			active = true
		}
	}
	return invocation, active
}

func (a *Agent) network(ctx context.Context, old checkpoint, boot string) ([]protocol.Traffic, counter, string) {
	name := a.Config.Interface
	if a.Config.VNStat != "" {
		if traffic, err := vnstat(ctx, a.Config.VNStat, name); err == nil {
			return traffic, counter{}, "vnstat"
		}
	}
	folder := filepath.Join("/sys/class/net", name, "statistics")
	rx, errRX := readCounter(filepath.Join(folder, "rx_bytes"))
	tx, errTX := readCounter(filepath.Join(folder, "tx_bytes"))
	if errRX != nil || errTX != nil {
		return nil, counter{}, ""
	}
	value := counter{rx, tx}
	change, gap := delta(old.Network, value, old.Boot != boot || old.NetworkSource != "linux" || old.NetworkInterface != name)
	return []protocol.Traffic{{Source: "net", Subject: name, RX: change.RX, TX: change.TX, Gap: gap}}, value, "linux"
}

func readCounter(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}

type vnRecord struct {
	Timestamp int64
	RX, TX    uint64
}

func vnstat(ctx context.Context, binary, name string) ([]protocol.Traffic, error) {
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	b, err := exec.CommandContext(c, binary, "--json", "d", "3", "-i", name).Output()
	if err != nil {
		return nil, err
	}
	var result struct {
		JSONVersion string
		Interfaces  []struct {
			Name    string
			Traffic struct {
				Total counter
				Day   []vnRecord
			}
		}
	}
	if err = json.Unmarshal(b, &result); err != nil {
		return nil, err
	}
	for _, item := range result.Interfaces {
		if item.Name != name || result.JSONVersion != "2" {
			continue
		}
		t := item.Traffic
		out := []protocol.Traffic{{Source: "vnstat", Subject: name, Period: "total", RX: t.Total.RX, TX: t.Total.TX}}
		for _, day := range t.Day {
			out = append(out, protocol.Traffic{Source: "vnstat", Subject: name, Period: time.Unix(day.Timestamp, 0).UTC().Format(time.DateOnly), RX: day.RX, TX: day.TX})
		}
		return out, nil
	}
	return nil, errors.New("no supported vnStat counters")
}

func (a *Agent) clash(ctx context.Context) (string, int) {
	if a.Config.ClashURL == "" {
		return "未配置", 0
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, "GET", core.URL(a.Config.ClashURL, "/connections"), nil)
	if err != nil {
		return "不可用", 0
	}
	if a.Config.ClashSecretFile != "" {
		secret, err := core.ReadSecret(a.Config.ClashSecretFile)
		if err != nil {
			return "不可用", 0
		}
		r.Header.Set("Authorization", "Bearer "+secret)
	}
	// Keep the management origin's private CA configuration out of local adapter traffic.
	client, err := core.Client("")
	if err != nil {
		return "不可用", 0
	}
	defer client.CloseIdleConnections()
	resp, err := client.Do(r)
	if err != nil {
		return "不可用", 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "不可用", 0
	}
	var detail struct{ Connections []json.RawMessage }
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&detail) != nil {
		return "不可用", 0
	}
	return "已连接", len(detail.Connections)
}

func hostIPs() []string {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var ips []string
	for _, address := range addresses {
		ip, _, err := net.ParseCIDR(address.String())
		if err == nil && ip.IsGlobalUnicast() && !slices.Contains(ips, ip.String()) {
			ips = append(ips, ip.String())
		}
	}
	slices.Sort(ips)
	return ips[:min(len(ips), 32)]
}

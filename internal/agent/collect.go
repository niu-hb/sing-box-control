package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	CoreGeneration                                    string
	CoreCounters                                      map[string]counter
	LastStatsAt                                       time.Time
	StatsStartedAt                                    time.Time `json:",omitzero"`
	Boot, Invocation, NetworkSource, NetworkInterface string
	Network                                           counter
	Users                                             map[string]counter
	VNStat                                            map[string]counter
}

var ifacePattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,32}$`)

func (a *Agent) collect(ctx context.Context) error {
	a.sampleMu.Lock()
	defer a.sampleMu.Unlock()
	now := time.Now().UTC()
	st := protocol.Status{Name: a.Config.Name, Version: core.Version, Interface: a.Config.Interface, SampleInterval: a.Config.SampleInterval}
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
		netTraffic, netValue, source := a.network(ctx, old, &current, now)
		if source != "" {
			current.Network, current.NetworkSource = netValue, source
			traffic = append(traffic, netTraffic...)
		} else {
			traffic = append(traffic, protocol.Traffic{Source: "net", Subject: a.Config.Interface, Gap: true})
		}
	}
	st.Clash, st.Connections = a.clash(ctx)
	st.Stats = "未配置"
	var statsErr error
	var counterAck protocol.CoreCounterAck
	if a.Config.CoreSocket != "" {
		var samples []protocol.Traffic
		samples, counterAck, statsErr = a.collectCore(ctx, old, &current, &st)
		traffic = append(traffic, samples...)
	} else if a.Config.StatsAddress != "" {
		var samples []protocol.Traffic
		samples, statsErr = a.collectUsers(ctx, old, &current, &st, invocation, have)
		traffic = append(traffic, samples...)
	}
	st.SampledAt = time.Now().UTC()
	batchAt := st.SampledAt
	if !st.LastStatsAt.IsZero() && statsErr == nil && (a.Config.CoreSocket != "" || a.Config.StatsAddress != "") {
		batchAt = st.LastStatsAt
	}
	ops := core.Put("local", "status", st) + core.Put("local", "checkpoint", current)
	const samplesPerBatch = 500
	for len(traffic) > 0 {
		count := min(len(traffic), samplesPerBatch)
		samples := traffic[:count]
		b := protocol.Batch{ID: core.UUID(), At: batchAt, Traffic: samples}
		ops += core.Put("outbox", batchAt.Format("2006-01-02T15:04:05.000000000Z")+"/"+b.ID, b)
		ops += localHourlySQL(batchAt, samples)
		traffic = traffic[count:]
	}
	if err := a.DB.Write(ops); err != nil {
		return errors.Join(err, statsErr)
	}
	return errors.Join(statsErr, a.acknowledgeCoreCounters(ctx, counterAck))
}

func (a *Agent) collectUsers(ctx context.Context, old checkpoint, current *checkpoint, status *protocol.Status, invocation string, have bool) ([]protocol.Traffic, error) {
	status.LastStatsAt = old.LastStatsAt
	sample, err := queryStats(ctx, a.Config.StatsAddress)
	if err == nil && len(sample.Users) > 850 {
		err = errors.New("Stats API returned too many users")
	}
	if err != nil {
		status.Stats = "采集异常"
		return []protocol.Traffic{{Source: "proxy", Gap: true}}, err
	}
	status.LastStatsAt, status.Stats = sample.At, "已采集"
	readings := sample.Users
	current.Users, current.LastStatsAt, current.StatsStartedAt = readings, sample.At, sample.StartedAt
	restarted := invocation != "" && old.Invocation != "" && invocation != old.Invocation
	if !sample.StartedAt.IsZero() && !old.StatsStartedAt.IsZero() {
		// A systemd poll can race a reload. Prefer the generation of the counters themselves.
		restarted = sample.StartedAt.Sub(old.StatsStartedAt) > statsStartTolerance
	}
	if invocation != "" {
		current.Invocation = invocation
	}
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
		change, gap := userDelta(prev, readings[name], have && known, restarted)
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
	return append(traffic, total), nil
}

func userDelta(old, current counter, known, restarted bool) (counter, bool) {
	if restarted {
		return current, true
	}
	if !known {
		return counter{}, true
	}
	rx, tx := current.RX, current.TX
	if rx >= old.RX {
		rx -= old.RX
	}
	if tx >= old.TX {
		tx -= old.TX
	}
	return counter{rx, tx}, current.RX < old.RX || current.TX < old.TX
}

func localHourlySQL(now time.Time, samples []protocol.Traffic) string {
	var sql strings.Builder
	hour := core.Quote(now.Format(core.TrafficHourLayout))
	for _, sample := range samples {
		if sample.Source == "vnstat" {
			fmt.Fprintf(&sql, "INSERT INTO net_traffic_snapshots VALUES('',%s,%s,%d,%d) "+
				"ON CONFLICT(node,period) DO UPDATE SET observed_at=excluded.observed_at,rx=excluded.rx,tx=excluded.tx;\n",
				core.Quote(sample.Period), core.Quote(now.Format(time.RFC3339Nano)), sample.RX, sample.TX)
			continue
		}
		if sample.RX == 0 && sample.TX == 0 {
			continue
		}
		fmt.Fprintf(&sql, "INSERT INTO node_traffic_hourly VALUES('',%s,%s,%s,%d,%d) "+
			"ON CONFLICT(node,source,subject,hour) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx;\n",
			core.Quote(sample.Source), core.Quote(sample.Subject), hour, sample.RX, sample.TX)
	}
	return sql.String()
}

func backfillLocalHours(db core.Store) error {
	const marker = "local-hours-v1"
	return db.Write(`
INSERT INTO node_traffic_hourly
SELECT '',json_extract(j.value,'$.Source'),json_extract(j.value,'$.Subject'),
       substr(r.key,1,13),sum(json_extract(j.value,'$.RX')),sum(json_extract(j.value,'$.TX'))
FROM records r,json_each(r.value,'$.Traffic') j
WHERE r.bucket='outbox' AND json_extract(j.value,'$.Source') IN ('net','proxy','user')
 AND NOT EXISTS (SELECT 1 FROM records WHERE bucket='local' AND key=` + core.Quote(marker) + `)
GROUP BY 1,2,3,4
HAVING sum(json_extract(j.value,'$.RX'))<>0 OR sum(json_extract(j.value,'$.TX'))<>0
ON CONFLICT(node,source,subject,hour) DO NOTHING;
INSERT OR IGNORE INTO records VALUES('local',` + core.Quote(marker) + `,'true');`)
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

func (a *Agent) network(ctx context.Context, old checkpoint, current *checkpoint, now time.Time) ([]protocol.Traffic, counter, string) {
	name := a.Config.Interface
	if a.Config.VNStat != "" {
		binary, err := exec.LookPath(a.Config.VNStat)
		if err == nil {
			snapshots, err := vnstat(ctx, binary, name, now)
			if err != nil {
				return nil, counter{}, ""
			}
			current.VNStat = make(map[string]counter, len(snapshots))
			changed := snapshots[:0]
			for _, item := range snapshots {
				value := counter{item.RX, item.TX}
				current.VNStat[item.Period] = value
				previous, ok := old.VNStat[item.Period]
				if !ok || old.NetworkInterface != name || previous != value {
					changed = append(changed, item)
				}
			}
			return changed, counter{}, "vnstat"
		}
		if !errors.Is(err, exec.ErrNotFound) && !errors.Is(err, os.ErrNotExist) {
			return nil, counter{}, ""
		}
	}
	folder := filepath.Join("/sys/class/net", name, "statistics")
	rx, errRX := readCounter(filepath.Join(folder, "rx_bytes"))
	tx, errTX := readCounter(filepath.Join(folder, "tx_bytes"))
	if errRX != nil || errTX != nil {
		return nil, counter{}, ""
	}
	value := counter{rx, tx}
	change, gap := delta(old.Network, value, old.Boot != current.Boot || old.NetworkSource != "linux" || old.NetworkInterface != name)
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

const (
	vnstatDays  = 32
	vnstatHours = 96
)

type vnTraffic struct {
	Total     counter
	Day, Hour []vnRecord
}

func queryVNStat(ctx context.Context, binary, name, mode string, limit int) (vnTraffic, error) {
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	b, err := exec.CommandContext(c, binary, "--json", mode, strconv.Itoa(limit), "-i", name).Output()
	if err != nil {
		return vnTraffic{}, err
	}
	var result struct {
		JSONVersion string
		Interfaces  []struct {
			Name    string
			Traffic vnTraffic
		}
	}
	if err = json.Unmarshal(b, &result); err != nil {
		return vnTraffic{}, err
	}
	for _, item := range result.Interfaces {
		if item.Name != name || result.JSONVersion != "2" {
			continue
		}
		return item.Traffic, nil
	}
	return vnTraffic{}, errors.New("no supported vnStat counters")
}

func vnstat(ctx context.Context, binary, name string, now time.Time) ([]protocol.Traffic, error) {
	days, err := queryVNStat(ctx, binary, name, "d", vnstatDays)
	if err != nil {
		return nil, err
	}
	hours, err := queryVNStat(ctx, binary, name, "h", vnstatHours)
	if err != nil {
		return nil, err
	}
	out := []protocol.Traffic{{Source: "vnstat", Subject: name, Period: "total", RX: days.Total.RX, TX: days.Total.TX}}
	for _, day := range days.Day {
		at := time.Unix(day.Timestamp, 0).UTC()
		// A day from a local-time vnStat database cannot represent a UTC calendar day.
		if day.Timestamp > 0 && at.Equal(at.Truncate(24*time.Hour)) && !at.After(now) {
			out = append(out, protocol.Traffic{Source: "vnstat", Subject: name, Period: at.Format(time.DateOnly), RX: day.RX, TX: day.TX})
		}
	}
	for _, hour := range hours.Hour {
		at := time.Unix(hour.Timestamp, 0).UTC()
		if hour.Timestamp > 0 && !at.After(now) {
			out = append(out, protocol.Traffic{Source: "vnstat", Subject: name, Period: at.Format(core.TrafficHourLayout), RX: hour.RX, TX: hour.TX})
		}
	}
	return out, nil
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

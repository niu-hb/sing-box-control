package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sing-box-control/internal/core"
	"sing-box-control/internal/protocol"
	"slices"
	"strconv"
	"strings"
	"time"
)

type counter struct{ RX, TX uint64 }
type checkpoint struct {
	CoreGeneration                        string
	CoreCounters                          map[string]counter
	Boot, NetworkSource, NetworkInterface string
	Network                               counter
	VNStat                                map[string]counter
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
	_, err := a.DB.Get("local", "checkpoint", &old)
	if err != nil {
		return err
	}
	current := old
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
	samples, counterAck, statsErr := a.collectCore(ctx, old, &current, &st)
	traffic = append(traffic, samples...)
	st.SampledAt = time.Now().UTC()
	batchAt := st.SampledAt
	if !st.LastStatsAt.IsZero() && statsErr == nil {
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

func (a *Agent) network(ctx context.Context, old checkpoint, current *checkpoint, now time.Time) ([]protocol.Traffic, counter, string) {
	name := a.Config.Interface
	if a.Config.VNStat != "" {
		binary, err := exec.LookPath(a.Config.VNStat)
		if err == nil {
			snapshots, err := vnstat(ctx, binary, name, now)
			if err != nil {
				log.Printf("vnStat collection: %v", err)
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
			log.Printf("vnStat lookup: %v", err)
			return nil, counter{}, ""
		}
	}
	folder := filepath.Join("/sys/class/net", name, "statistics")
	rx, errRX := readCounter(filepath.Join(folder, "rx_bytes"))
	tx, errTX := readCounter(filepath.Join(folder, "tx_bytes"))
	if err := errors.Join(errRX, errTX); err != nil {
		log.Printf("network counters: %v", err)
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

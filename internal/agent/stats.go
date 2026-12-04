package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	statsRPCBase        = "/v2ray.core.app.stats.command.StatsService/"
	statsQueryTimeout   = 4 * time.Second
	statsProbeTimeout   = 350 * time.Millisecond
	statsStartTolerance = 2 * time.Second
	statsUptimeField    = 10
)

type statsSample struct {
	Users         map[string]counter
	At, StartedAt time.Time
}

func queryStats(ctx context.Context, address string) (statsSample, error) {
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	tr := &http.Transport{Protocols: &protocols}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	before := probeStatsStart(ctx, client, address)
	body, err := statsRPC(ctx, client, address, "QueryStats", statsQueryTimeout)
	if err != nil {
		return statsSample{}, err
	}
	at := time.Now().UTC()
	readings, err := decodeStats(body)
	if err != nil {
		return statsSample{}, err
	}
	var startedAt time.Time
	if !before.IsZero() {
		startedAt = probeStatsStart(ctx, client, address)
		if !startedAt.IsZero() && startedAt.Sub(before).Abs() > statsStartTolerance {
			return statsSample{}, errors.New("Stats API restarted during sampling")
		}
	}
	return statsSample{Users: readings, At: at, StartedAt: startedAt}, nil
}

func probeStatsStart(ctx context.Context, client *http.Client, address string) time.Time {
	sentAt := time.Now()
	body, err := statsRPC(ctx, client, address, "GetSysStats", statsProbeTimeout)
	midpoint := sentAt.Add(time.Since(sentAt) / 2)
	if err != nil {
		return time.Time{}
	}
	for len(body) != 0 {
		wireType := body[0] & 7
		field, uptime, _, rest, ok := parseField(body)
		if !ok {
			return time.Time{}
		}
		if field == statsUptimeField {
			if wireType != 0 || uptime > uint64(^uint32(0)) {
				return time.Time{}
			}
			return midpoint.Add(-time.Duration(uptime) * time.Second).UTC()
		}
		body = rest
	}
	// Proto3 omits zero, so a valid response with no uptime means less than a second.
	return midpoint.UTC()
}

// statsRPC performs an uncompressed gRPC unary call on the local h2c listener.
func statsRPC(ctx context.Context, client *http.Client, address, method string, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", "http://"+address+statsRPCBase+method, bytes.NewReader(make([]byte, 5)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	const max = 1 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 || resp.Trailer.Get("Grpc-Status") != "0" || len(b) < 5 || len(b) > max || b[0] != 0 || int(binary.BigEndian.Uint32(b[1:5])) != len(b)-5 {
		return nil, errors.New("invalid Stats API response")
	}
	return b[5:], nil
}

func decodeStats(b []byte) (map[string]counter, error) {
	users := map[string]counter{}
	for len(b) > 0 {
		field, _, data, rest, ok := parseField(b)
		if !ok {
			return nil, errors.New("invalid QueryStats protobuf")
		}
		b = rest
		if field != 1 || data == nil {
			continue
		}
		name, value, err := stat(data)
		if err != nil {
			return nil, err
		}
		parts := strings.Split(name, ">>>")
		if len(parts) != 4 || parts[0] != "user" || parts[2] != "traffic" || len(parts[1]) > 120 {
			continue
		}
		v := users[parts[1]]
		switch parts[3] {
		case "uplink":
			v.TX = value
		case "downlink":
			v.RX = value
		default:
			continue
		}
		users[parts[1]] = v
	}
	return users, nil
}

func stat(b []byte) (string, uint64, error) {
	var name string
	var value uint64
	for len(b) > 0 {
		field, v, data, rest, ok := parseField(b)
		if !ok {
			return "", 0, errors.New("invalid Stat protobuf")
		}
		if field == 1 {
			name = string(data)
		}
		if field == 2 {
			value = v
		}
		b = rest
	}
	return name, value, nil
}

func parseField(b []byte) (field, value uint64, data, rest []byte, ok bool) {
	tag, n := binary.Uvarint(b)
	if n <= 0 || tag>>3 == 0 {
		return
	}
	b = b[n:]
	switch tag & 7 {
	case 0:
		value, n = binary.Uvarint(b)
		if n <= 0 {
			return
		}
	case 1:
		n = 8
	case 2:
		length, k := binary.Uvarint(b)
		if k <= 0 || length > uint64(len(b)-k) {
			return
		}
		data = b[k : k+int(length)]
		n = k + int(length)
	case 5:
		n = 4
	default:
		return
	}
	if n > len(b) {
		return
	}
	return tag >> 3, value, data, b[n:], true
}

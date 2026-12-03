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

const queryPath = "/v2ray.core.app.stats.command.StatsService/QueryStats"

// queryStats performs one uncompressed gRPC unary call on the local h2c listener.
// This adapter only decodes the QueryStatsResponse fields used by sing-box.
func queryStats(ctx context.Context, address string) (map[string]counter, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	tr := &http.Transport{Protocols: &protocols}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://"+address+queryPath, bytes.NewReader(make([]byte, 5)))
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
	users := map[string]counter{}
	for b = b[5:]; len(b) > 0; {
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

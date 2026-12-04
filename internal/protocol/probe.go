package protocol

import "encoding/json"

const (
	ProbePath       = "/api/v1/probe/"
	MaxProbeTargets = 128
)

type ProbeTarget struct {
	ID       string
	Outbound json.RawMessage
}

type ProbeResult struct {
	ID        string
	Status    string
	LatencyMS int64
}

const (
	ProbeOK       = "ok"
	ProbeClient   = "client_error"
	ProbeRoute    = "route_error"
	ProbeResponse = "unexpected_response"
)

package server

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/protocol"
	"sing-box-control/internal/subscription"
)

const probeSnapshotKey = "public-probe"
const probeFreshness = 15 * time.Minute
const maxProbeLatency = 30 * time.Second

type probeSnapshot struct {
	At      time.Time
	UserID  string
	Results map[string]protocol.ProbeResult
}

func probeEndpointKey(nodeID string, e subscription.Endpoint) string {
	config, _ := json.Marshal(e)
	return core.Digest(nodeID + "\x00" + string(config))
}

func (s *Server) probeUser(w http.ResponseWriter, r *http.Request, m Model) (User, bool) {
	if !s.protected(r) {
		http.Error(w, "HTTPS required", http.StatusForbidden)
		return User{}, false
	}
	u, found := m.Users[s.config.ProbeUserID]
	token := bearer(r)
	if !found || !u.proxyAllowed() || len(token) != core.TokenLength || !same(core.Digest(token), u.SubscriptionHash) {
		http.Error(w, "invalid or inactive diagnostic credential", http.StatusUnauthorized)
		return User{}, false
	}
	return u, true
}

func probeEndpoints(m Model, u User) map[string]subscription.Endpoint {
	items := map[string]subscription.Endpoint{}
	for _, id := range u.Nodes {
		n, ok := m.Nodes[id]
		if !ok || n.Archived || n.Revoked || n.Drained || n.stopWanted() {
			continue
		}
		// An Agent can be offline while its independent Core still accepts connections.
		for _, e := range n.Endpoints {
			if e.Published && credentialReady(n, e, u) {
				items[probeEndpointKey(n.ID, e)] = e
			}
		}
	}
	return items
}

func (s *Server) probeTargets(w http.ResponseWriter, r *http.Request) {
	if !s.allowAttempt(r, "probe-targets") {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	m, err := model(s.db)
	if err != nil {
		log.Printf("load state: %v", err)
		http.Error(w, "store unavailable", http.StatusServiceUnavailable)
		return
	}
	u, ok := s.probeUser(w, r, m)
	if !ok {
		return
	}
	endpoints := probeEndpoints(m, u)
	if len(endpoints) > protocol.MaxProbeTargets {
		http.Error(w, "too many diagnostic endpoints", http.StatusConflict)
		return
	}
	targets := make([]protocol.ProbeTarget, 0, len(endpoints))
	for id, e := range endpoints {
		e, err := s.endpointCredentials(u, e)
		if err != nil {
			http.Error(w, "diagnostic credentials unavailable", http.StatusServiceUnavailable)
			return
		}
		outbound, err := subscription.ProbeOutbound(e)
		if err != nil {
			http.Error(w, "diagnostic endpoint unavailable", http.StatusServiceUnavailable)
			return
		}
		targets = append(targets, protocol.ProbeTarget{ID: id, Outbound: outbound})
	}
	core.JSON(w, targets)
}

func (s *Server) saveProbeResults(w http.ResponseWriter, r *http.Request) {
	if !s.allowAttempt(r, "probe-results") {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	var results []protocol.ProbeResult
	if core.Decode(w, r, &results) != nil || len(results) > protocol.MaxProbeTargets {
		http.Error(w, "invalid probe results", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := model(s.db)
	if err != nil {
		log.Printf("load state: %v", err)
		http.Error(w, "store unavailable", http.StatusServiceUnavailable)
		return
	}
	u, ok := s.probeUser(w, r, m)
	if !ok {
		return
	}
	endpoints := probeEndpoints(m, u)
	if len(results) != len(endpoints) {
		http.Error(w, "diagnostic endpoints changed", http.StatusConflict)
		return
	}
	snapshot := probeSnapshot{At: time.Now().UTC(), UserID: u.ID, Results: make(map[string]protocol.ProbeResult, len(results))}
	for _, result := range results {
		_, exists := endpoints[result.ID]
		if !exists || snapshot.Results[result.ID].ID != "" || !validProbeResult(result) {
			http.Error(w, "invalid endpoint result", http.StatusBadRequest)
			return
		}
		snapshot.Results[result.ID] = result
	}
	if err := s.db.Write(core.Put("settings", probeSnapshotKey, snapshot)); err != nil {
		log.Printf("save probe results: %v", err)
		http.Error(w, "store unavailable", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func validProbeResult(result protocol.ProbeResult) bool {
	switch result.Status {
	case protocol.ProbeOK:
		return result.LatencyMS >= 0 && result.LatencyMS <= maxProbeLatency.Milliseconds()
	case protocol.ProbeClient, protocol.ProbeRoute, protocol.ProbeResponse:
		return result.LatencyMS == 0
	default:
		return false
	}
}

func probeCheck(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

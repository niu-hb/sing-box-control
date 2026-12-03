package server

import (
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/subscription"
)

func writePublicCertificate(w io.Writer, b []byte) {
	_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: b})
}

func hasPolicy(raw []byte) bool {
	value := strings.TrimSpace(string(raw))
	return value != "" && value != "null"
}

func effectivePolicy(m Model) (subscription.Policy, error) {
	raw := m.Rules.Published
	if !hasPolicy(raw) {
		raw = subscription.Default()
	}
	return subscription.Parse(raw)
}

func (s *Server) subscription(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Vary", "User-Agent")
	token := r.PathValue("token")
	if len(token) != 43 {
		http.NotFound(w, r)
		return
	}
	if !s.allowAttempt(r, "subscription") {
		http.Error(w, "rate limited", 429)
		return
	}
	m, err := model(s.db)
	if err != nil {
		http.Error(w, "store unavailable", 503)
		return
	}
	hash := core.Digest(token)
	for _, u := range m.Users {
		if u.Archived || !u.Enabled || !same(u.SubscriptionHash, hash) {
			continue
		}
		s.writeSubscription(w, r, m, u)
		return
	}
	http.NotFound(w, r)
}

func (s *Server) writeSubscription(w http.ResponseWriter, r *http.Request, m Model, u User) {
	format := subscription.Format(r)
	if format == "" {
		http.Error(w, "unsupported format", 400)
		return
	}
	items, err := s.publishedEndpoints(m, u)
	if err != nil {
		log.Printf("subscription endpoint resolution failed: %v", err)
	}
	if err != nil || len(items) == 0 {
		http.Error(w, "subscription unavailable", 503)
		return
	}
	policy, err := effectivePolicy(m)
	if err != nil {
		log.Printf("subscription policy unavailable: %v", err)
		http.Error(w, "subscription unavailable", 503)
		return
	}
	base := core.URL(s.access.Current().PublicURL, "/rulesets/")
	body, media, err := subscription.Render(format, items, policy, base)
	if err != nil {
		http.Error(w, "subscription unavailable", 503)
		return
	}
	if header, err := s.subscriptionUsage(u.ID, time.Now().UTC()); err != nil {
		log.Printf("subscription usage unavailable: %v", err)
		http.Error(w, "subscription unavailable", 503)
		return
	} else if header != "" {
		w.Header().Set("Subscription-Userinfo", header)
	}
	w.Header().Set("Content-Type", media)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}

func (s *Server) publishedEndpoints(m Model, u User) ([]subscription.PublishedNode, error) {
	var items []subscription.PublishedNode
	for _, id := range u.Nodes {
		n, ok := m.Nodes[id]
		if !ok || n.Archived || n.Revoked || n.Drained {
			continue
		}
		for _, e := range n.Endpoints {
			if !e.Published || !credentialReady(n, e, u) {
				continue
			}
			key, err := s.protocolCredential(u, e.Protocol)
			if err != nil {
				return nil, err
			}
			if e.Protocol == "vless" {
				e.UUID = key
			} else {
				e.Password = key
			}
			if e.Obfs != nil {
				raw, err := decode(e.Obfs.Password)
				if err != nil {
					return nil, err
				}
				value, err := openCredential(raw, s.encryptionKey)
				if err != nil {
					return nil, err
				}
				e.Obfs = &subscription.Obfuscation{Type: e.Obfs.Type, Password: string(value)}
			}
			items = append(items, subscription.PublishedNode{Hostname: n.DisplayName(), Endpoint: e})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		return strings.Compare(a.Hostname+"\x00"+a.Tag+"\x00"+a.ID, b.Hostname+"\x00"+b.Tag+"\x00"+b.ID) < 0
	})
	return items, nil
}

func credentialReady(n Node, e subscription.Endpoint, u User) bool {
	if n.Revoked {
		return false
	}
	if revision, ok := u.Confirmed[e.ID]; ok && revision == u.CredentialRevision {
		return true
	}
	if n.MonitoringOnly || n.Applied < u.CredentialRevision || n.Applied < n.DesiredRevision {
		return false
	}
	return n.AppliedInbounds[e.Tag] == e.Protocol
}

func (s *Server) subscriptionUsage(userID string, now time.Time) (string, error) {
	quota := s.config.SubscriptionQuotaBytes
	if quota == 0 {
		return "", nil
	}
	var rows []struct {
		RX, TX uint64
		Count  int
	}
	start := now.Format("2006-01") + "-01"
	query := "SELECT COALESCE(sum(rx),0) rx,COALESCE(sum(tx),0) tx,count(*) count FROM user_traffic_daily WHERE user_id=" + core.Quote(userID) + " AND day>=" + core.Quote(start) + ";"
	if err := s.db.Query(query, &rows); err != nil {
		return "", err
	}
	if len(rows) == 0 || rows[0].Count == 0 {
		return "", nil
	}
	end := time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC)
	return fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", rows[0].TX, rows[0].RX, quota, end.Unix()), nil
}

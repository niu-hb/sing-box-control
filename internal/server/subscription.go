package server

import (
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"sing-box-control/internal/core"
	"sing-box-control/internal/subscription"
)

const maxProfileTitleLength = 120

func updateProfileTitle(m *Model, title string) error {
	if !utf8.ValidString(title) || strings.ContainsFunc(title, unicode.IsControl) {
		return errors.New("订阅来源须为不含控制字符的文本")
	}
	title = strings.TrimSpace(title)
	if utf8.RuneCountInString(title) > maxProfileTitleLength {
		return fmt.Errorf("订阅来源最多 %d 字", maxProfileTitleLength)
	}
	m.Rules.ProfileTitle = title
	m.log("更新订阅来源")
	return nil
}

func profileTitleHeader(title string) string {
	const prefix = "base64:"
	if strings.HasPrefix(strings.ToLower(title), prefix) || strings.ContainsFunc(title, func(r rune) bool { return r > unicode.MaxASCII }) {
		return prefix + base64.StdEncoding.EncodeToString([]byte(title))
	}
	return title
}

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
	if len(token) != core.TokenLength {
		http.NotFound(w, r)
		return
	}
	if !s.allowAttempt(r, "subscription") {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	m, err := model(s.db)
	if err != nil {
		log.Printf("load state: %v", err)
		http.Error(w, "store unavailable", http.StatusServiceUnavailable)
		return
	}
	hash := core.Digest(token)
	for _, u := range m.Users {
		if u.Archived || !same(u.SubscriptionHash, hash) {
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
		http.Error(w, "unsupported format", http.StatusBadRequest)
		return
	}
	items, err := s.publishedEndpoints(m, u)
	if err != nil {
		log.Printf("subscription endpoint resolution failed: %v", err)
	}
	if err != nil {
		http.Error(w, "subscription unavailable", http.StatusServiceUnavailable)
		return
	}
	// Without nodes the proxy group only offers a direct connection. An error keeps
	// the client on its previous configuration while the nodes are unavailable.
	if len(items) == 0 && hasAssignedNode(m, u) {
		http.Error(w, "no available nodes", http.StatusServiceUnavailable)
		return
	}
	policy, err := effectivePolicy(m)
	if err != nil {
		log.Printf("subscription policy unavailable: %v", err)
		http.Error(w, "subscription unavailable", http.StatusServiceUnavailable)
		return
	}
	base := core.URL(s.access.Current().PublicURL, "/rulesets/")
	body, media, err := subscription.Render(format, items, policy, base)
	if err != nil {
		http.Error(w, "subscription unavailable", http.StatusServiceUnavailable)
		return
	}
	usage, err := s.subscriptionUsage(u, time.Now().UTC())
	if err != nil {
		log.Printf("subscription usage unavailable: %v", err)
		http.Error(w, "subscription unavailable", http.StatusServiceUnavailable)
		return
	}
	usage.writeHeaders(w.Header())
	if title := m.Rules.ProfileTitle; title != "" {
		w.Header().Set("Profile-Title", profileTitleHeader(title))
	}
	w.Header().Set("Content-Type", media)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}

func hasAssignedNode(m Model, u User) bool {
	return slices.ContainsFunc(u.Nodes, func(id string) bool {
		n, ok := m.Nodes[id]
		return ok && !n.Archived
	})
}

func (s *Server) publishedEndpoints(m Model, u User) ([]subscription.PublishedNode, error) {
	var items []subscription.PublishedNode
	for _, id := range u.Nodes {
		n, ok := m.Nodes[id]
		if !ok || !s.nodeOnline(n, time.Now()) || n.Drained {
			continue
		}
		for _, e := range n.Endpoints {
			if !e.Published || !credentialReady(n, e, u) {
				continue
			}
			e, err := s.endpointCredentials(u, e)
			if err != nil {
				return nil, err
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

func (s *Server) endpointCredentials(u User, e subscription.Endpoint) (subscription.Endpoint, error) {
	key, err := s.protocolCredential(u, e.Protocol)
	if err != nil {
		return e, err
	}
	if e.Protocol == "vless" {
		e.UUID = key
	} else {
		e.Password = key
	}
	if e.Obfs != nil {
		raw, err := decode(e.Obfs.Password)
		if err != nil {
			return e, err
		}
		value, err := openCredential(raw, s.encryptionKey)
		if err != nil {
			return e, err
		}
		e.Obfs = &subscription.Obfuscation{Type: e.Obfs.Type, Password: string(value)}
	}
	return e, nil
}

func credentialReady(n Node, e subscription.Endpoint, u User) bool {
	if n.Revoked {
		return false
	}
	if n.Applied < u.CredentialRevision {
		return false
	}
	return n.AppliedInbounds[e.Tag] == e.Protocol
}

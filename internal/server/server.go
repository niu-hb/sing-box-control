package server

import (
	"context"
	"crypto/subtle"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"sing-box-control/internal/core"
	"sing-box-control/internal/protocol"
	"sing-box-control/internal/subscription"
)

//go:embed web/*
var assets embed.FS

var pages = template.Must(template.New("panel").Funcs(template.FuncMap{
	"stamp": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.Local().Format("01-02 15:04:05")
	},
	"bytes": formatBytes,
	"versions": func(versions []historyVersion, comparison *versionComparison) versionOptions {
		options := versionOptions{Versions: versions}
		if comparison != nil {
			options.Selected = comparison.Version.Revision
		}
		return options
	},
}).ParseFS(assets, "web/*.html"))

func formatBytes(n uint64) string {
	v := float64(n)
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	for _, u := range units[:6] {
		if v < 1024 {
			return fmt.Sprintf("%.1f %s", v, u)
		}
		v /= 1024
	}
	return fmt.Sprintf("%.1f EiB", v)
}

const (
	clientAttemptInterval = 200 * time.Millisecond
	sharedAttemptInterval = 20 * time.Millisecond
	// Every login derives a password key, so keep it slower than other requests.
	loginAttempt        = "login"
	loginClientInterval = time.Second
	loginSharedInterval = 100 * time.Millisecond
)

const (
	reportRetentionDays = 7
	legacyReportBatch   = 100000
)

type session struct {
	Feedback        map[string]panelFeedback
	CSRF, AdminHash string
	Expires         time.Time
}

type Server struct {
	access        *Access
	config        core.ServerConfig
	db            core.Store
	encryptionKey string
	mu            sync.Mutex
	sessions      map[string]session
	attempts      map[string]time.Time
	actions       map[string]time.Time
	trusted       []*net.IPNet
}

func New(config core.ServerConfig, db core.Store) (*Server, error) {
	if config.SessionMinutes < 1 || config.SessionMinutes > 1440 || config.TicketMinutes < 1 || config.TicketMinutes > 1440 || config.HeartbeatMisses < 1 || config.HeartbeatMisses > 20 || config.TrafficRetentionDays < 1 || config.TrafficRetentionDays > 3650 {
		return nil, errors.New("invalid server timing or retention settings")
	}
	if err := CheckInitialized(db); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(config.DataDir, "users.key")
	data, err := os.ReadFile(keyPath)
	if errors.Is(err, os.ErrNotExist) {
		data = []byte(core.Token())
		err = core.Atomic(keyPath, data, 0600)
	}
	if err != nil {
		return nil, err
	}
	if len(data) != 43 {
		return nil, errors.New("invalid users key")
	}
	s := &Server{config: config, db: db, encryptionKey: string(data),
		sessions: map[string]session{}, attempts: map[string]time.Time{}, actions: map[string]time.Time{}}
	for _, item := range config.TrustedProxies {
		_, network, err := net.ParseCIDR(item)
		if err != nil {
			return nil, errors.New("invalid trusted proxy network")
		}
		s.trusted = append(s.trusted, network)
	}
	if err := s.bootstrap(); err != nil {
		return nil, err
	}
	if err := s.backfillHourlyTraffic(); err != nil {
		return nil, err
	}
	if err := s.backfillNodeHours(); err != nil {
		return nil, err
	}
	if err := s.backfillProxyTraffic(); err != nil {
		return nil, err
	}
	if err := s.backfillTrafficGaps(); err != nil {
		return nil, err
	}
	if err := s.backfillQuotaTraffic(); err != nil {
		return nil, err
	}
	if err := s.migrateQuotaSchedules(time.Now().UTC()); err != nil {
		return nil, err
	}
	if err := s.loadSubscriptionEndpoints(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) Handler() http.Handler {
	var routes struct {
		sync.Mutex
		panel, subscription string
		mux                 *http.ServeMux
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		panel, sub := s.paths()
		routes.Lock()
		if routes.mux == nil || routes.panel != panel || routes.subscription != sub {
			routes.panel, routes.subscription = panel, sub
			routes.mux = s.routeMux(panel, sub)
		}
		mux := routes.mux
		routes.Unlock()
		if !s.serveBrowserFallback(mux, w, r) {
			mux.ServeHTTP(w, r)
		}
	})
}

func (s *Server) routeMux(panel, sub string) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/enroll", s.enroll)
	mux.HandleFunc("POST /api/v1/agent/sync", s.syncAgent)
	if s.config.ProbeUserID != "" {
		mux.HandleFunc("GET "+protocol.ProbePath+"targets", s.probeTargets)
		mux.HandleFunc("POST "+protocol.ProbePath+"results", s.saveProbeResults)
		mux.HandleFunc("GET "+protocol.ProbePath+"check", probeCheck)
	}
	mux.HandleFunc("GET "+sub+"{token}", s.subscription)
	if sub == core.DefaultSubscriptionPath {
		mux.HandleFunc("GET /subscription/{token}", s.subscription)
	}
	mux.HandleFunc("GET /rulesets/{file...}", subscription.ServeRuleSet)
	mux.HandleFunc("GET "+panel+"{$}", s.page)
	mux.HandleFunc("GET "+panel+"{section}", s.page)
	mux.HandleFunc("POST "+panel+"login", s.login)
	mux.HandleFunc("POST "+panel+"action", s.action)
	mux.HandleFunc("GET "+panel+"certificate", s.certificate)
	mux.HandleFunc("GET "+panel+"batch", s.downloadRejectedBatch)
	mux.HandleFunc("GET "+panel+"subscription-qr/{id}", s.subscriptionQR)
	mux.HandleFunc("GET "+panel+"assets/panel.css", asset("panel.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET "+panel+"assets/panel.js", asset("panel.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /assets/error.css", asset("error.css", "text/css; charset=utf-8"))
	return mux
}

func asset(name, kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := assets.ReadFile("web/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", kind)
		_, _ = w.Write(b)
	}
}

func (s *Server) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		log.Print("template rendering failed")
	}
}

func remote(r *http.Request) string {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}

func (s *Server) trustedProxy(address string) bool {
	ip := net.ParseIP(address)
	for _, network := range s.trusted {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// clientAddress resolves the original client behind trusted proxies. Entries are
// read from the right because anything before the last untrusted hop can be forged.
func (s *Server) clientAddress(r *http.Request) string {
	address := remote(r)
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && s.trustedProxy(address); i-- {
		ip := net.ParseIP(strings.TrimSpace(hops[i]))
		if ip == nil {
			break
		}
		address = ip.String()
	}
	return address
}

func (s *Server) protected(r *http.Request) bool {
	return r.TLS != nil || (s.trustedProxy(remote(r)) && r.Header.Get("X-Forwarded-Proto") == "https")
}

func (s *Server) allowAttempt(r *http.Request, kind string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, t := range s.attempts {
		if now.Sub(t) > time.Minute {
			delete(s.attempts, k)
		}
	}
	key := kind + ":" + s.clientAddress(r)
	if len(s.attempts) >= 10000 || now.Before(s.attempts[key]) || now.Before(s.attempts[kind]) {
		return false
	}
	client, shared := clientAttemptInterval, sharedAttemptInterval
	if kind == loginAttempt {
		client, shared = loginClientInterval, loginSharedInterval
	}
	s.attempts[key] = now.Add(client)
	s.attempts[kind] = now.Add(shared)
	return true
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *Server) authenticated(r *http.Request) (Administrator, session, bool) {
	var a Administrator
	c, err := r.Cookie("sbc_session")
	if err != nil {
		return a, session{}, false
	}
	s.mu.Lock()
	se, ok := s.sessions[core.Digest(c.Value)]
	s.mu.Unlock()
	if !ok || time.Now().After(se.Expires) {
		return a, se, false
	}
	exists, err := s.db.Get("settings", "admin", &a)
	if err != nil {
		log.Printf("authenticate session: %v", err)
	}
	return a, se, err == nil && exists && same(se.AdminHash, core.Digest(a.Hash))
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !s.allowAttempt(r, loginAttempt) {
		http.Error(w, "请求过于频繁", 429)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "无效表单", 400)
		return
	}
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		http.Error(w, "跨站请求", 403)
		return
	}
	var a Administrator
	ok, err := s.db.Get("settings", "admin", &a)
	if err != nil || !ok {
		if err != nil {
			log.Printf("login: %v", err)
		}
		http.Error(w, "服务暂不可用", 503)
		return
	}
	valid := core.VerifyPassword(a.Hash, r.PostForm.Get("password"))
	if !valid || !same(a.Username, r.PostForm.Get("username")) {
		s.recordLogin(r, false)
		http.Error(w, "账号或密码错误", 401)
		return
	}
	key := core.Token()
	expiry := time.Now().Add(time.Duration(s.config.SessionMinutes) * time.Minute)
	s.mu.Lock()
	for k, v := range s.sessions {
		if time.Now().After(v.Expires) {
			delete(s.sessions, k)
		}
	}
	if len(s.sessions) >= 1000 {
		s.mu.Unlock()
		http.Error(w, "会话过多", 503)
		return
	}
	s.sessions[core.Digest(key)] = session{CSRF: core.Token(), AdminHash: core.Digest(a.Hash), Expires: expiry}
	s.mu.Unlock()
	s.recordLogin(r, true)
	http.SetCookie(w, &http.Cookie{Name: "sbc_session", Value: key, Path: s.panelPath(), HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.protected(r), Expires: expiry})
	page, ok := findPanelPage(r.PostForm.Get("page"))
	if !ok {
		page, _ = findPanelPage("")
	}
	http.Redirect(w, r, s.panelPath()+page.Path, http.StatusSeeOther)
}

// tidyReports drops deduplication markers for batches the Agent no longer holds.
// Age alone is not enough because an offline Agent can resend a batch much later.
func (s *Server) tidyReports(now time.Time) error {
	m, err := model(s.db)
	if err != nil {
		return err
	}
	// Markers written before sampling times were recorded start their retention now.
	sql := fmt.Sprintf("UPDATE records SET value=%s WHERE rowid IN (SELECT rowid FROM records WHERE bucket='report' AND value='true' LIMIT %d);\n",
		core.Quote(reportMarker(now)), legacyReportBatch)
	expired := now.AddDate(0, 0, -reportRetentionDays)
	for id, n := range m.Nodes {
		before := expired
		if n.OldestBatch.Before(before) {
			before = n.OldestBatch
		}
		// '0' is the character after '/', so the range covers exactly this node's keys.
		sql += fmt.Sprintf("DELETE FROM records WHERE bucket='report' AND key>%s AND key<%s AND value<%s;\n",
			core.Quote(id+"/"), core.Quote(id+"0"), core.Quote(reportMarker(before)))
	}
	return s.db.Write(sql)
}

func reportMarker(at time.Time) string { return `"` + at.UTC().Format(stampKey) + `"` }

func (s *Server) tidy(ctx context.Context) {
	for {
		before := time.Now().UTC().AddDate(0, 0, -s.config.TrafficRetentionDays).Format(stampKey)
		keepSince := time.Now().UTC().AddDate(0, 0, -core.TrafficHistoryDays)
		hourBefore := core.Quote(keepSince.Format(core.TrafficHourLayout))
		dayBefore := core.Quote(keepSince.Format(time.DateOnly))
		if err := s.db.Write("DELETE FROM records WHERE bucket='traffic' AND key<" + core.Quote(before) + "; DELETE FROM traffic_daily WHERE day<" + dayBefore + "; DELETE FROM user_traffic_daily WHERE day<" + dayBefore + "; DELETE FROM traffic_gaps_daily WHERE day<" + dayBefore + "; DELETE FROM proxy_traffic_daily WHERE day<" + dayBefore + "; DELETE FROM user_traffic_hourly WHERE hour<" + hourBefore + "; DELETE FROM node_traffic_hourly WHERE hour<" + hourBefore + "; DELETE FROM net_traffic_snapshots WHERE period<" + dayBefore + " COLLATE BINARY;"); err != nil {
			log.Printf("traffic retention failed: %v", err)
		}
		if err := s.tidyReports(time.Now().UTC()); err != nil {
			log.Printf("report retention failed: %v", err)
		}
		if !core.Wait(ctx, 6*time.Hour) {
			return
		}
	}
}

func bearer(r *http.Request) string {
	value := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if len(value) != 43 {
		return ""
	}
	return value
}

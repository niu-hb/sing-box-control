package core

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const DefaultPanelPath = "/sbc/panel/"
const DefaultSubscriptionPath = "/sbc/subscription/"

type Transport struct {
	PanelPath        string `json:"panel_path,omitempty"`
	SubscriptionPath string `json:"subscription_path,omitempty"`
	Mode             string `json:"mode"`
	Listen           string `json:"listen"`
	PublicURL        string `json:"public_url"`
	Certificate      string `json:"certificate,omitempty"`
	Key              string `json:"key,omitempty"`
}

type ServerConfig struct {
	BootstrapCredentialsFile string    `json:"bootstrap_credentials_file"`
	SubscriptionQuotaBytes   uint64    `json:"subscription_quota_bytes"`
	BootstrapUserName        string    `json:"bootstrap_user_name"`
	BootstrapUUIDFile        string    `json:"bootstrap_uuid_file"`
	DataDir                  string    `json:"data_dir"`
	SQLite                   string    `json:"sqlite"`
	Transport                Transport `json:"transport"`
	CertificateRoots         []string  `json:"certificate_roots"`
	TrustedProxies           []string  `json:"trusted_proxies"`
	SessionMinutes           int       `json:"session_minutes"`
	TicketMinutes            int       `json:"ticket_minutes"`
	HeartbeatMisses          int       `json:"heartbeat_misses"`
	TrafficRetentionDays     int       `json:"traffic_retention_days"`
}

type AgentConfig struct {
	CoreSocket         string            `json:"core_socket"`
	ApplyValidates     bool              `json:"singbox_apply_validates"`
	AdoptMatchingUsers bool              `json:"singbox_adopt_matching_users"`
	BoxInbounds        []string          `json:"singbox_inbounds"`
	StatsUsers         map[string]string `json:"stats_user_map"`
	BoxFlow            string            `json:"singbox_flow"`
	DataDir            string            `json:"data_dir"`
	SQLite             string            `json:"sqlite"`
	ManagerURL         string            `json:"manager_url"`
	CAFile             string            `json:"ca_file"`
	TicketFile         string            `json:"ticket_file"`
	Name               string            `json:"name"`
	Interface          string            `json:"interface"`
	VNStat             string            `json:"vnstat"`
	SampleInterval     int               `json:"singbox_sample_interval"`
	ReportInterval     int               `json:"report_interval"`
	BoxBinary          string            `json:"singbox_binary"`
	BoxService         string            `json:"singbox_service"`
	BoxConfig          string            `json:"singbox_config"`
	BoxInbound         string            `json:"singbox_inbound"`
	BoxReload          []string          `json:"singbox_reload"`
	BoxVersions        []string          `json:"singbox_verified_versions"`
	ClashURL           string            `json:"clash_url"`
	ClashSecretFile    string            `json:"clash_secret_file"`
	StatsAddress       string            `json:"stats_address"`
}

func ServerDefaults() ServerConfig {
	return ServerConfig{DataDir: "/var/lib/sing-box-control/server", SQLite: "sqlite3",
		Transport:         Transport{Mode: "http", Listen: "0.0.0.0:2026", PublicURL: "http://localhost:2026"},
		BootstrapUserName: "默认用户", SessionMinutes: 480, TicketMinutes: 15, HeartbeatMisses: 3, TrafficRetentionDays: 30}
}

func AgentDefaults() AgentConfig {
	return AgentConfig{DataDir: "/var/lib/sing-box-control/agent", SQLite: "sqlite3", VNStat: "vnstat",
		SampleInterval: 10, ReportInterval: 30, BoxBinary: "sing-box", BoxService: "sing-box.service",
		CoreSocket: "/run/sing-box-control-core/control.sock"}
}

var inboundTagPattern = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,80}$`)
var identityPattern = regexp.MustCompile(`^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$`)

func (c AgentConfig) ManagedInbounds() []string {
	if len(c.BoxInbounds) > 0 {
		return c.BoxInbounds
	}
	if c.BoxInbound != "" {
		return []string{c.BoxInbound}
	}
	return nil
}

var unitPattern = regexp.MustCompile(`^[a-zA-Z0-9_.@-]+\.service$`)

func (c AgentConfig) Validate() error {
	origin, err := Origin(c.ManagerURL)
	if err != nil {
		return err
	}
	if c.SampleInterval < 1 || c.SampleInterval > 3600 || c.ReportInterval < 1 || c.ReportInterval > 3600 {
		return errors.New("interval must be 1–3600 seconds")
	}
	if c.CoreSocket != "" {
		if origin.Scheme != "https" || !filepath.IsAbs(c.CoreSocket) {
			return errors.New("managed core requires an HTTPS manager URL and an absolute socket path")
		}
		return nil
	}
	if c.BoxFlow != "" && c.BoxFlow != "xtls-rprx-vision" {
		return errors.New("unsupported VLESS flow")
	}
	if c.BoxService != "" && !unitPattern.MatchString(c.BoxService) {
		return errors.New("invalid sing-box service")
	}
	targets := c.ManagedInbounds()
	if (c.BoxConfig == "") != (len(targets) == 0) || len(targets) > 32 {
		return errors.New("managed config and inbound tags must be configured together")
	}
	seen := map[string]bool{}
	for _, tag := range targets {
		if !inboundTagPattern.MatchString(tag) || seen[tag] {
			return errors.New("invalid or duplicate managed inbound tag")
		}
		seen[tag] = true
	}
	for name, id := range c.StatsUsers {
		if strings.TrimSpace(name) == "" || len(name) > 120 || !identityPattern.MatchString(id) {
			return errors.New("invalid Stats API user mapping")
		}
	}
	if c.BoxConfig != "" && (len(c.BoxReload) == 0 || len(c.BoxVersions) == 0) {
		return errors.New("managed inbound requires a reload command and verified versions")
	}
	if c.ClashURL != "" {
		u, err := Origin(c.ClashURL)
		if err != nil || !Loopback(u.Hostname()) {
			return errors.New("Clash API must be bound to a loopback IP")
		}
	}
	if c.StatsAddress != "" {
		host, _, err := net.SplitHostPort(c.StatsAddress)
		if err != nil || !Loopback(host) {
			return errors.New("Stats API must be bound to a loopback IP and port")
		}
	}
	return nil
}

func Loopback(host string) bool { return net.ParseIP(host).IsLoopback() }

func Origin(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return nil, errors.New("URL must be an HTTP or HTTPS origin")
	}
	return u, nil
}

func Client(caFile string) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		roots, err := x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		b, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		if !roots.AppendCertsFromPEM(b) {
			return nil, errors.New("CA file contains no certificates")
		}
		transport.TLSClientConfig.RootCAs = roots
	}
	return &http.Client{Transport: transport, Timeout: 12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func URL(origin, path string) string { return strings.TrimRight(origin, "/") + path }

package core

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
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
	ProbeUserID               string    `json:"probe_user_id,omitempty"`
	SubscriptionEndpointsFile string    `json:"subscription_endpoints_file,omitempty"`
	BootstrapCredentialsFile  string    `json:"bootstrap_credentials_file"`
	SubscriptionQuotaBytes    uint64    `json:"subscription_quota_bytes"`
	BootstrapUserName         string    `json:"bootstrap_user_name"`
	BootstrapUUIDFile         string    `json:"bootstrap_uuid_file"`
	DataDir                   string    `json:"data_dir"`
	SQLite                    string    `json:"sqlite"`
	Transport                 Transport `json:"transport"`
	CertificateRoots          []string  `json:"certificate_roots"`
	TrustedProxies            []string  `json:"trusted_proxies"`
	SessionMinutes            int       `json:"session_minutes"`
	TicketMinutes             int       `json:"ticket_minutes"`
	HeartbeatMisses           int       `json:"heartbeat_misses"`
	TrafficRetentionDays      int       `json:"traffic_retention_days"`
}

type AgentConfig struct {
	CoreSocket     string `json:"core_socket"`
	DataDir        string `json:"data_dir"`
	SQLite         string `json:"sqlite"`
	ManagerURL     string `json:"manager_url"`
	CAFile         string `json:"ca_file"`
	TicketFile     string `json:"ticket_file"`
	Name           string `json:"name"`
	Interface      string `json:"interface"`
	VNStat         string `json:"vnstat"`
	SampleInterval int    `json:"singbox_sample_interval"`
	ReportInterval int    `json:"report_interval"`
}

func ServerDefaults() ServerConfig {
	return ServerConfig{DataDir: "/var/lib/sing-box-control/server", SQLite: "sqlite3",
		Transport:         Transport{Mode: "http", Listen: "0.0.0.0:2026", PublicURL: "http://localhost:2026"},
		BootstrapUserName: "默认用户", SessionMinutes: 480, TicketMinutes: 15, HeartbeatMisses: 3, TrafficRetentionDays: 30}
}

func AgentDefaults() AgentConfig {
	return AgentConfig{DataDir: "/var/lib/sing-box-control/agent", SQLite: "sqlite3", VNStat: "vnstat",
		SampleInterval: 10, ReportInterval: 30,
		CoreSocket: "/run/sing-box-control-core/control.sock"}
}

// Managed reports whether the node belongs to a Control. Without one, the Agent only records traffic.
func (c AgentConfig) Managed() bool { return c.ManagerURL != "" }

func (c AgentConfig) Validate() error {
	if c.SampleInterval < 1 || c.SampleInterval > 3600 || c.ReportInterval < 1 || c.ReportInterval > 3600 {
		return errors.New("interval must be 1–3600 seconds")
	}
	if !filepath.IsAbs(c.CoreSocket) {
		return errors.New("Agent requires an absolute Core socket path")
	}
	if !c.Managed() {
		return nil
	}
	origin, err := Origin(c.ManagerURL)
	if err != nil {
		return err
	}
	if origin.Scheme != "https" {
		return errors.New("Agent requires an HTTPS manager URL")
	}
	return nil
}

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

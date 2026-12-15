package subscription

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
)

const (
	clientMixedPort = 7890
	directTag       = "DIRECT"
	localDNS        = "223.5.5.5"
	remoteDNS       = "1.1.1.1"
	fakeIPRange     = "198.18.0.0/15"
)

type fields = map[string]any

type Reality struct{ PublicKey, ShortID string }
type TLS struct {
	ServerName string
	Reality    *Reality
}
type Obfuscation struct {
	Type     string `json:"type"`
	Password string `json:"password"`
}

// Endpoint contains connection parameters. User authentication is attached only to the rendered copy.
type Endpoint struct {
	ID, Tag, Protocol, Server, Flow string
	Port                            uint16
	TLS                             TLS
	Obfs                            *Obfuscation
	Published                       bool
	UUID, Password                  string
}
type PublishedNode struct {
	Hostname string
	Endpoint
}

type Policy struct {
	ProxyGroup           string            `json:"proxy_group"`
	ForcedProxyDomains   []string          `json:"forced_proxy_domains"`
	ForcedDirectDomains  []string          `json:"forced_direct_domains"`
	ForcedProxyCIDRs     []string          `json:"forced_proxy_ip_cidrs"`
	PrivateCIDRs         []string          `json:"private_ip_cidrs"`
	FakeIPDirectSuffixes []string          `json:"fakeip_direct_suffixes"`
	FakeIPDirectPatterns []string          `json:"fakeip_direct_patterns"`
	FakeIPDirectRegex    []string          `json:"fakeip_direct_regex"`
	Sets                 map[string]string `json:"sets"`
}

//go:embed default.json rulesets
var assets embed.FS

func Default() []byte {
	raw, err := assets.ReadFile("default.json")
	if err != nil {
		panic(err)
	}
	return raw
}

func Parse(raw []byte) (Policy, error) {
	var p Policy
	if len(raw) > 128<<10 {
		return p, errors.New("策略文件过大")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil || d.Decode(new(any)) != io.EOF {
		return p, errors.New("请填写完整的订阅策略 JSON 对象")
	}
	if strings.TrimSpace(p.ProxyGroup) == "" || strings.EqualFold(p.ProxyGroup, directTag) ||
		len(p.ProxyGroup) > 100 || strings.ContainsAny(p.ProxyGroup, ",\r\n|") {
		return p, errors.New("代理组名称无效")
	}
	for _, cidr := range append(append([]string(nil), p.PrivateCIDRs...), p.ForcedProxyCIDRs...) {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return p, errors.New("策略包含无效网段")
		}
	}
	for _, list := range [][]string{p.ForcedDirectDomains, p.ForcedProxyDomains, p.FakeIPDirectSuffixes} {
		for i, name := range list {
			domain, ok := Address(name)
			if !ok || net.ParseIP(domain) != nil {
				return p, errors.New("策略包含无效域名")
			}
			// Clients match suffixes literally, so render the normalized form that was validated.
			list[i] = domain
		}
	}
	for _, pattern := range p.FakeIPDirectRegex {
		if _, err := regexp.Compile(pattern); err != nil {
			return p, errors.New("Fake-IP 正则表达式无效")
		}
	}
	for _, pattern := range p.FakeIPDirectPatterns {
		if len(pattern) > 253 || strings.ContainsAny(pattern, ",\r\n") {
			return p, errors.New("Fake-IP 匹配规则无效")
		}
	}
	for _, tag := range []string{"private", "cn", "notcn", "ipcn", "telegram"} {
		if p.Sets[tag] == "" {
			return p, errors.New("缺少规则集 " + tag)
		}
	}
	for tag, asset := range p.Sets {
		if strings.TrimSpace(tag) == "" || !validRuleSet(asset) {
			return p, errors.New("策略引用了未提供的规则集")
		}
	}
	return p, nil
}

func (p Policy) ValidateDomainConflicts() error {
	direct, proxy := domainSet(p.ForcedDirectDomains), domainSet(p.ForcedProxyDomains)
	for _, domain := range p.ForcedProxyDomains {
		name, _ := Address(domain)
		if match := matchingSuffix(name, direct); match != "" {
			return fmt.Errorf("强制直连域名 %s 与强制代理域名 %s 的匹配范围重叠", match, name)
		}
	}
	for _, domain := range p.ForcedDirectDomains {
		name, _ := Address(domain)
		if match := matchingSuffix(name, proxy); match != "" {
			return fmt.Errorf("强制直连域名 %s 与强制代理域名 %s 的匹配范围重叠", name, match)
		}
	}
	return nil
}

func domainSet(domains []string) map[string]bool {
	set := make(map[string]bool, len(domains))
	for _, domain := range domains {
		name, _ := Address(domain)
		set[name] = true
	}
	return set
}

func matchingSuffix(domain string, suffixes map[string]bool) string {
	for domain != "" {
		if suffixes[domain] {
			return domain
		}
		_, domain, _ = strings.Cut(domain, ".")
	}
	return ""
}

func validRuleSet(name string) bool {
	if path.Clean(name) != name || !strings.HasSuffix(name, ".srs") {
		return false
	}
	_, err := assets.ReadFile("rulesets/" + name)
	return err == nil
}

func ServeRuleSet(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if !validRuleSet(name) {
		http.NotFound(w, r)
		return
	}
	data, err := assets.ReadFile("rulesets/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

func Address(input string) (string, bool) {
	value := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(input), "."))
	if ip, err := netip.ParseAddr(value); err == nil && ip.Zone() == "" {
		return ip.Unmap().String(), true
	}
	if value == "" || len(value) > 253 {
		return "", false
	}
	for _, part := range strings.Split(value, ".") {
		if part == "" || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return "", false
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", false
			}
		}
	}
	return value, true
}

func clientDisplayNames(nodes []PublishedNode) []string {
	protocols := map[string]string{"vless": "VLESS", "hysteria2": "Hysteria2", "anytls": "AnyTLS"}
	names := make([]string, len(nodes))
	seen := map[string]int{}
	for i, n := range nodes {
		name := strings.ReplaceAll(n.Hostname, "|", "/") + "|" + protocols[n.Protocol]
		seen[name]++
		if seen[name] > 1 {
			name += " " + strconv.Itoa(seen[name])
		}
		names[i] = name
	}
	return names
}

func serverNames(nodes []PublishedNode) []string {
	seen := map[string]bool{}
	var names []string
	for _, n := range nodes {
		name, ok := Address(n.Server)
		if ok && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names
}

func splitServers(servers []string) (domains, cidrs []string) {
	for _, host := range servers {
		if ip, err := netip.ParseAddr(host); err == nil {
			cidrs = append(cidrs, netip.PrefixFrom(ip, ip.BitLen()).String())
		} else {
			domains = append(domains, host)
		}
	}
	return domains, cidrs
}

package subscription

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

const (
	clashAliDoH     = "dns.alidns.com"
	clashTencentDoH = "doh.pub"
	clashTencentDNS = "119.29.29.29"
	clashGoogleDoH  = "dns.google"
)

func renderClash(nodes []PublishedNode, p Policy) ([]byte, error) {
	var buffer bytes.Buffer
	fmt.Fprintf(&buffer, "mixed-port: %d\nallow-lan: false\nmode: rule\nipv6: false\ngeodata-mode: true\n", clientMixedPort)
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	servers := serverNames(nodes)
	buffer.WriteString("dns: ")
	if err := encoder.Encode(clashDNS(servers, p)); err != nil {
		return nil, err
	}
	// JSON flow mappings in YAML keep credentials and rule strings quoted safely.
	buffer.WriteString("proxies:\n")
	choices := make([]string, 0, len(nodes)+1)
	displayNames := clientDisplayNames(nodes)
	for i, item := range nodes {
		name := displayNames[i]
		proxy, err := clashNode(name, item.Endpoint)
		if err != nil {
			return nil, err
		}
		choices = append(choices, name)
		buffer.WriteString("  - ")
		if err := encoder.Encode(proxy); err != nil {
			return nil, err
		}
	}
	buffer.WriteString("proxy-groups:\n  - ")
	choices = append(choices, directTag)
	if err := encoder.Encode(fields{"name": p.ProxyGroup, "type": "select", "proxies": choices}); err != nil {
		return nil, err
	}
	buffer.WriteString("rules:\n")
	for _, rule := range clashRules(servers, p) {
		buffer.WriteString("  - ")
		if err := encoder.Encode(rule); err != nil {
			return nil, err
		}
	}
	return buffer.Bytes(), nil
}

func clashNode(name string, node Endpoint) (fields, error) {
	proxy := fields{"name": name, "type": node.Protocol, "server": node.Server, "port": node.Port}
	if node.Protocol == "vless" {
		proxy["uuid"], proxy["flow"] = node.UUID, node.Flow
		proxy["tls"], proxy["udp"] = true, true
		proxy["network"], proxy["client-fingerprint"] = "tcp", "chrome"
		proxy["servername"] = node.TLS.ServerName
		if node.TLS.Reality != nil {
			proxy["reality-opts"] = fields{"public-key": node.TLS.Reality.PublicKey, "short-id": node.TLS.Reality.ShortID}
		}
		return proxy, nil
	}
	proxy["sni"], proxy["password"] = node.TLS.ServerName, node.Password
	if node.Protocol == "anytls" {
		// Mihomo keeps UDP relay off for AnyTLS unless it is requested explicitly.
		proxy["udp"] = true
	}
	if node.Protocol == "hysteria2" && node.Obfs != nil {
		proxy["obfs"] = node.Obfs.Type
		proxy["obfs-password"] = node.Obfs.Password
	}
	return proxy, nil
}

func clashDNS(servers []string, p Policy) fields {
	bootstrap := []string{localDNS, clashTencentDNS}
	local := []string{
		"https://" + clashAliDoH + "/dns-query#" + directTag,
		"https://" + clashTencentDoH + "/dns-query#" + directTag,
	}
	remote := []string{
		"https://" + remoteDNS + "/dns-query#" + p.ProxyGroup,
		"https://" + clashGoogleDoH + "/dns-query#" + p.ProxyGroup,
	}
	filter := append(append([]string{}, servers...), "geosite:private", "geosite:cn")
	for _, suffix := range p.FakeIPDirectSuffixes {
		filter = append(filter, "+."+suffix)
	}
	filter = append(filter, p.FakeIPDirectPatterns...)
	policy := fields{"geosite:private": "system", "geosite:cn": local}
	for _, domain := range p.ForcedProxyDomains {
		policy["+."+domain] = remote
	}
	for _, domain := range p.ForcedDirectDomains {
		policy["+."+domain] = local
	}
	return fields{
		"enable": true, "ipv6": false, "enhanced-mode": "fake-ip", "respect-rules": true,
		"fake-ip-range": fakeIPRange, "fake-ip-filter": filter, "default-nameserver": bootstrap,
		"nameserver": remote, "direct-nameserver": local, "proxy-server-nameserver": bootstrap, "nameserver-policy": policy,
	}
}

func clashRules(servers []string, p Policy) []string {
	var rules []string
	domains, cidrs := splitServers(servers)
	for _, server := range domains {
		rules = append(rules, "DOMAIN,"+server+","+directTag)
	}
	for _, cidr := range cidrs {
		rules = append(rules, cidrRule(cidr, directTag))
	}
	// Resolving resolver and node names must work before any proxy is reachable.
	rules = append(rules,
		"DOMAIN,"+clashAliDoH+","+directTag, "DOMAIN,"+clashTencentDoH+","+directTag,
		"IP-CIDR,"+localDNS+"/32,"+directTag+",no-resolve",
		"IP-CIDR,"+clashTencentDNS+"/32,"+directTag+",no-resolve",
	)
	rules = append(rules, "GEOSITE,private,"+directTag)
	for _, cidr := range p.PrivateCIDRs {
		rules = append(rules, cidrRule(cidr, directTag))
	}
	for _, domain := range p.ForcedDirectDomains {
		rules = append(rules, "DOMAIN-SUFFIX,"+domain+","+directTag)
	}
	for _, domain := range p.ForcedProxyDomains {
		rules = append(rules, "DOMAIN-SUFFIX,"+domain+","+p.ProxyGroup)
	}
	rules = append(rules, "GEOSITE,cn,"+directTag, "GEOSITE,geolocation-!cn,"+p.ProxyGroup, "GEOIP,telegram,"+p.ProxyGroup+",no-resolve")
	for _, cidr := range p.ForcedProxyCIDRs {
		rules = append(rules, cidrRule(cidr, p.ProxyGroup))
	}
	return append(rules, "GEOIP,CN,"+directTag, "MATCH,"+p.ProxyGroup)
}

func cidrRule(cidr, out string) string {
	kind := "IP-CIDR"
	if strings.Contains(cidr, ":") {
		kind = "IP-CIDR6"
	}
	return kind + "," + cidr + "," + out + ",no-resolve"
}

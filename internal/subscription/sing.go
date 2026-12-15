package subscription

import (
	"encoding/json"
	"sort"
)

const (
	localResolver     = "local"
	remoteResolver    = "remote"
	fakeResolver      = "fake"
	ruleSetHTTPClient = "rule-set-http"
)

func renderSing(nodes []PublishedNode, policy Policy, rulesBase string) ([]byte, error) {
	choices := make([]string, 0, len(nodes)+1)
	outbounds := make([]fields, 1, len(nodes)+2)
	displayNames := clientDisplayNames(nodes)
	for i, item := range nodes {
		name := displayNames[i]
		choices = append(choices, name)
		outbounds = append(outbounds, singNode(name, item.Endpoint))
	}
	choices = append(choices, directTag)
	outbounds[0] = fields{"type": "selector", "tag": policy.ProxyGroup, "outbounds": choices}
	outbounds = append(outbounds, fields{"type": "direct", "tag": directTag})

	servers := serverNames(nodes)
	return json.MarshalIndent(fields{
		"log": fields{"level": "warn"},
		"dns": singDNS(servers, policy),
		"inbounds": []fields{
			{"type": "tun", "tag": "tun-in", "address": []string{"172.19.0.1/30"}, "auto_route": true, "strict_route": true},
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": clientMixedPort},
		},
		"outbounds":    outbounds,
		"http_clients": []fields{{"tag": ruleSetHTTPClient, "detour": policy.ProxyGroup}},
		"route":        singRoute(servers, policy, rulesBase),
		"experimental": fields{"cache_file": fields{"enabled": true, "store_fakeip": true}, "clash_api": fields{"default_mode": "rule"}},
	}, "", "  ")
}

func singNode(name string, node Endpoint) fields {
	tls := fields{"enabled": true, "server_name": node.TLS.ServerName}
	outbound := fields{"type": node.Protocol, "tag": name, "server": node.Server, "server_port": node.Port, "tls": tls}
	if node.Protocol == "vless" {
		outbound["uuid"], outbound["flow"] = node.UUID, node.Flow
		if node.TLS.Reality != nil {
			tls["utls"] = fields{"enabled": true, "fingerprint": "chrome"}
			tls["reality"] = fields{"enabled": true, "public_key": node.TLS.Reality.PublicKey, "short_id": node.TLS.Reality.ShortID}
		}
	} else {
		outbound["password"] = node.Password
		if node.Obfs != nil && node.Protocol == "hysteria2" {
			outbound["obfs"] = node.Obfs
		}
	}
	return outbound
}

// ProbeOutbound uses the same parameters as a sing-box subscription.
func ProbeOutbound(node Endpoint) (json.RawMessage, error) {
	b, err := json.Marshal(singNode("probe", node))
	return json.RawMessage(b), err
}

func singDNS(servers []string, p Policy) fields {
	domains, _ := splitServers(servers)
	rules := []fields{}
	if len(domains) > 0 {
		rules = append(rules, fields{"domain": domains, "server": localResolver})
	}
	if len(p.ForcedProxyDomains) > 0 {
		rules = append(rules, fields{"domain_suffix": p.ForcedProxyDomains, "server": fakeResolver})
	}
	directSuffixes := append(append([]string(nil), p.ForcedDirectDomains...), p.FakeIPDirectSuffixes...)
	if len(directSuffixes) > 0 {
		rules = append(rules, fields{"domain_suffix": directSuffixes, "server": localResolver})
	}
	if len(p.FakeIPDirectRegex) > 0 {
		rules = append(rules, fields{"domain_regex": p.FakeIPDirectRegex, "server": localResolver})
	}
	rules = append(rules,
		fields{"rule_set": []string{"private", "cn"}, "server": localResolver},
		fields{"rule_set": []string{"notcn"}, "server": fakeResolver},
		fields{"query_type": []string{"A", "AAAA"}, "action": "evaluate", "server": localResolver},
		fields{"match_response": true, "rule_set": []string{"ipcn"}, "action": "respond"},
		fields{"query_type": []string{"A", "AAAA"}, "server": fakeResolver},
	)
	return fields{
		"servers": []fields{
			{"type": "udp", "tag": localResolver, "server": localDNS},
			{"type": "https", "tag": remoteResolver, "server": remoteDNS, "tls": fields{"enabled": true, "server_name": "cloudflare-dns.com"}, "detour": p.ProxyGroup},
			{"type": "fakeip", "tag": fakeResolver, "inet4_range": fakeIPRange},
		},
		"rules": rules, "final": remoteResolver, "strategy": "ipv4_only",
	}
}

func singRoute(servers []string, p Policy, rulesBase string) fields {
	rules := []fields{
		{"action": "sniff"},
		{"protocol": "dns", "action": "hijack-dns"},
	}
	domains, cidrs := splitServers(servers)
	if len(domains) > 0 {
		rules = append(rules, fields{"domain": domains, "outbound": directTag})
	}
	if len(cidrs) > 0 {
		rules = append(rules, fields{"ip_cidr": cidrs, "outbound": directTag})
	}
	rules = append(rules, fields{"rule_set": []string{"private"}, "outbound": directTag}, fields{"ip_is_private": true, "outbound": directTag})
	if len(p.PrivateCIDRs) > 0 {
		rules = append(rules, fields{"ip_cidr": p.PrivateCIDRs, "outbound": directTag})
	}
	if len(p.ForcedDirectDomains) > 0 {
		rules = append(rules, fields{"domain_suffix": p.ForcedDirectDomains, "outbound": directTag})
	}
	if len(p.ForcedProxyDomains) > 0 {
		rules = append(rules, fields{"domain_suffix": p.ForcedProxyDomains, "outbound": p.ProxyGroup})
	}
	rules = append(rules,
		fields{"rule_set": []string{"cn"}, "outbound": directTag},
		fields{"rule_set": []string{"notcn", "telegram"}, "outbound": p.ProxyGroup},
	)
	if len(p.ForcedProxyCIDRs) > 0 {
		rules = append(rules, fields{"ip_cidr": p.ForcedProxyCIDRs, "outbound": p.ProxyGroup})
	}
	rules = append(rules, fields{"action": "resolve", "server": localResolver}, fields{"rule_set": []string{"ipcn"}, "outbound": directTag})

	tags := make([]string, 0, len(p.Sets))
	for tag := range p.Sets {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	sets := make([]fields, 0, len(tags))
	for _, tag := range tags {
		sets = append(sets, fields{"type": "remote", "tag": tag, "format": "binary", "url": rulesBase + p.Sets[tag]})
	}
	return fields{
		"rules":                   rules,
		"rule_set":                sets,
		"final":                   p.ProxyGroup,
		"auto_detect_interface":   true,
		"default_domain_resolver": localResolver,
		"default_http_client":     ruleSetHTTPClient,
	}
}

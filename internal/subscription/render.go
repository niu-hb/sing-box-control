package subscription

import (
	"errors"
	"net/http"
	"strings"
)

func Format(r *http.Request) string {
	if values, ok := r.URL.Query()["format"]; ok {
		if len(values) != 1 {
			return ""
		}
		switch strings.ToLower(strings.TrimSpace(values[0])) {
		case "singbox", "sing-box":
			return "singbox"
		case "clash", "mihomo":
			return "clash"
		case "base64", "xray", "universal":
			return "base64"
		default:
			return ""
		}
	}
	ua := strings.ToLower(r.UserAgent())
	switch {
	case strings.Contains(ua, "clash") || strings.Contains(ua, "mihomo"):
		return "clash"
	case strings.Contains(ua, "sing-box") || strings.Contains(ua, "singbox") || strings.HasPrefix(ua, "sfa/"):
		return "singbox"
	default:
		return "base64"
	}
}

func Render(format string, nodes []PublishedNode, policy Policy, base string) ([]byte, string, error) {
	for _, node := range nodes {
		switch node.Endpoint.Protocol {
		case "vless", "hysteria2":
		default:
			return nil, "", errors.New("unsupported subscription protocol")
		}
	}
	switch format {
	case "singbox":
		body, err := renderSing(nodes, policy, base)
		return body, "application/json; charset=utf-8", err
	case "clash":
		body, err := renderClash(nodes, policy)
		return body, "application/yaml; charset=utf-8", err
	case "base64":
		body, err := renderBase64(nodes)
		return body, "text/plain; charset=utf-8", err
	default:
		return nil, "", errors.New("unsupported subscription format")
	}
}

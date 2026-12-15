package subscription

import (
	"encoding/base64"
	"net"
	"net/url"
	"strconv"
	"strings"
)

func renderBase64(nodes []PublishedNode) ([]byte, error) {
	names := clientDisplayNames(nodes)
	var links strings.Builder
	for i, item := range nodes {
		link, err := nodeLink(names[i], item.Endpoint)
		if err != nil {
			return nil, err
		}
		links.WriteString(link)
		links.WriteByte('\n')
	}
	return []byte(base64.StdEncoding.EncodeToString([]byte(links.String()))), nil
}

func nodeLink(name string, node Endpoint) (string, error) {
	link := url.URL{
		Scheme:   node.Protocol,
		Host:     net.JoinHostPort(node.Server, strconv.Itoa(int(node.Port))),
		User:     url.User(node.Password),
		Fragment: name,
	}
	query := url.Values{"sni": {node.TLS.ServerName}}
	switch node.Protocol {
	case "vless":
		link.User = url.User(node.UUID)
		query.Set("type", "tcp")
		query.Set("encryption", "none")
		query.Set("security", "tls")
		if node.Flow != "" {
			query.Set("flow", node.Flow)
		}
		if node.TLS.Reality != nil {
			query.Set("security", "reality")
			query.Set("fp", "chrome")
			query.Set("pbk", node.TLS.Reality.PublicKey)
			query.Set("sid", node.TLS.Reality.ShortID)
		}
	case "hysteria2", "anytls":
		link.Path = "/"
		query.Set("insecure", "0")
		if node.Obfs != nil && node.Protocol == "hysteria2" {
			query.Set("obfs", node.Obfs.Type)
			query.Set("obfs-password", node.Obfs.Password)
		}
	}
	link.RawQuery = query.Encode()
	return link.String(), nil
}

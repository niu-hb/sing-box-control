package server

import (
	"sort"

	"sing-box-control/internal/core"
	"sing-box-control/internal/subscription"
)

const maxValidationNodes = 24

// validatePolicy renders every subscription format, so rules that cannot be served are never saved.
func (s *Server) validatePolicy(m Model, raw []byte) error {
	policy, err := subscription.Parse(raw)
	if err != nil {
		return err
	}
	if err := policy.ValidateDomainConflicts(); err != nil {
		return err
	}
	const exampleUUID = "8a16c71c-7399-4614-92f7-474ad5fefa95"
	var items []subscription.PublishedNode
	for _, n := range m.Nodes {
		if n.Archived {
			continue
		}
		for _, e := range n.Endpoints {
			if !e.Published {
				continue
			}
			e.UUID, e.Password = exampleUUID, "validation-placeholder"
			if e.Obfs != nil {
				e.Obfs = &subscription.Obfuscation{Type: e.Obfs.Type, Password: "example"}
			}
			items = append(items, subscription.PublishedNode{Hostname: n.DisplayName(), Endpoint: e})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].Hostname+"\x00"+items[i].Tag+"\x00"+items[i].ID <
			items[j].Hostname+"\x00"+items[j].Tag+"\x00"+items[j].ID
	})
	if len(items) > maxValidationNodes {
		items = items[:maxValidationNodes]
	}
	if len(items) == 0 {
		items = []subscription.PublishedNode{{Hostname: "格式校验", Endpoint: subscription.Endpoint{
			Tag: "example", Protocol: "vless", Server: "node.example", Port: 443,
			TLS: subscription.TLS{ServerName: "node.example"}, UUID: exampleUUID,
		}}}
	}
	base := core.URL(s.access.Current().PublicURL, "/rulesets/")
	for _, format := range []string{"singbox", "clash", "base64"} {
		if _, _, err := subscription.Render(format, items, policy, base); err != nil {
			return err
		}
	}
	return nil
}
